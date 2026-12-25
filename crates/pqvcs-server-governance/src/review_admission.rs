//! Journal-derived review admission (task 5.1).
//!
//! This reducer admits `review-verdict/v1` entries only in journal order and
//! derives current review state from that journal. It does not trust a
//! caller-supplied review list, HTTP credential, authorship claim or
//! environment flag. The signed payload supplies the verdict, expiry and
//! involvement claim; the replayed roster and signed prior policy supply key
//! validity, account eligibility and exclusions at the exact pre-state.
//!
//! A veto or withdrawal is journal state, not a message hint: withdrawal must
//! name the same account's existing current verdict, one current verdict per
//! account and generation is retained, and exact redelivery of an already
//! journaled verdict is a duplicate no-op. Veto history remains inspectable
//! after withdrawal or expiry. Signed nonzero involvement is refused under a
//! team policy by the codec and otherwise makes the verdict non-countable;
//! authoritative proposer/author/delegator involvement is always self-review.
//!
//! Approval evaluation is separate from admission so the first verdict in a
//! quorum can be journaled before quorum exists. Stronger assurance is never
//! established by count alone: evaluation uses task-2.16 evidence-bound
//! approval basis and fails closed without independent evidence bound to the
//! exact decision, subject, account, key, role and policy epoch.

use std::collections::BTreeMap;
use std::fmt;

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{Ctx, RecordError, TypedId};
use pqvcs_server_identity::approval_basis::{
    ApprovalAssurance, AssuranceEvidence, AssuranceLevel, AssuranceSatisfaction,
};
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_identity::hard_authorization::{
    check_policy_scope, check_supported_policy, evaluate_review_decision_basis,
    requirement_in_policy, valid_key, AcceptanceWindow, AuthorizationError, AuthorizationErrorKind,
    DecisionAttribution, DecisionEvaluationInput, DecisionPurpose, DecisionRequirement,
    DecisionWitness, DetectorRuleMode, Involvement, PolicyScope, PURPOSE_REVIEW_BIT,
};
use pqvcs_server_identity::identity_replay::Prestate;
use pqvcs_server_ops::hold_approval::SignerClass;
use pqvcs_server_ops::review_verdict::{Carry, Relation, ReviewContext, ReviewVerdict, Verdict};
use pqvcs_wire::policy::Policy;

/// Facts projected from an already verified review signature and scoped
/// authority package. Cryptographic verification belongs to the caller; this
/// reducer re-checks the projected authority facts against replayed state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct VerifiedReview {
    /// Key that signed the verdict.
    pub key: [u8; 48],
    /// Endorsement role verified for the exact signed subject.
    pub role: Role,
    /// Key class established from signer provenance, not a self-label.
    pub signer_class: SignerClass,
    /// Verified authorship/delegation ancestry.
    pub attribution: DecisionAttribution,
    /// Typed ID of the exact encoded `review-verdict/v1` payload.
    pub decision_id: TypedId,
}

/// Inputs shared by admission of one verdict.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct ReviewAdmissionInput<'a> {
    /// Exact replayed journal/roster pre-state.
    pub prestate: &'a Prestate,
    /// Exact signed prior policy preimage.
    pub policy: &'a Policy,
    /// Expected pre-state domain/repo/epoch binding.
    pub scope: PolicyScope,
    /// Complete expected verdict scope, including journal and target log.
    pub expected_ctx: Ctx,
    /// Review requirement copied from signed prior policy.
    pub requirement: &'a DecisionRequirement,
    /// Authoritative involvement exclusions.
    pub involvement: Involvement,
    /// Acceptance interval.
    pub window: AcceptanceWindow,
    /// Profiles active for this log.
    pub active: &'a ProfileSet,
    /// Whether the review companion capability is enabled.
    pub capability_enabled: bool,
    /// Authoritatively selected FD-09 review-vote validity period in
    /// milliseconds. `None` means no profile depending on the duration may run.
    pub review_vote_validity_ms: Option<u64>,
    /// Whether policy permits `NO_CODE_CHANGE` carry.
    pub no_code_change_enabled: bool,
    /// Whether `TRIVIAL_REBASE` carry is enabled.
    pub trivial_rebase_enabled: bool,
    /// Whether the signed policy is a team policy.
    pub team_policy: bool,
    /// Authenticated signing time in milliseconds.
    pub signed_at_ms: u64,
    /// Currently open review generation.
    pub open_generation: u64,
    /// Relation of the current candidate to the reviewed candidate.
    pub relation: pqvcs_server_ops::review_verdict::Relation,
}

/// Opaque relation from a replayed source candidate to one exact evaluation target.
///
/// Only the carry-forward replay reducer can create an externally usable value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReviewCarryRelation {
    /// Original signed candidate ID.
    source_candidate: TypedId,
    /// Verified relation of the evaluation target to that source.
    relation: Relation,
    target_candidate: TypedId,
    policy_scope: PolicyScope,
}

impl ReviewCarryRelation {
    #[doc(hidden)]
    pub fn from_replay(
        source_candidate: TypedId,
        target_candidate: TypedId,
        policy_scope: PolicyScope,
        relation: Relation,
    ) -> Self {
        Self {
            source_candidate,
            relation,
            target_candidate,
            policy_scope,
        }
    }

    /// Returns the reviewed source candidate ID.
    #[doc(hidden)]
    pub fn source_candidate(&self) -> &TypedId {
        &self.source_candidate
    }

    /// Returns the replayed relation for the bound target and policy scope.
    #[doc(hidden)]
    pub fn relation(&self) -> Relation {
        self.relation
    }
}

/// Inputs for evaluating journaled review state.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct ReviewEvaluationInput<'a> {
    /// Complete expected signed context, including journal and target log.
    pub expected_ctx: Ctx,
    /// Verified source-to-target candidate relations for this evaluation only.
    pub carry_relations: &'a [ReviewCarryRelation],
    /// Whether policy permits no-code-change carry at evaluation time.
    pub no_code_change_enabled: bool,
    /// Whether trivial rebase carry is enabled at evaluation time.
    pub trivial_rebase_enabled: bool,
    /// Exact replayed journal/roster pre-state.
    pub prestate: &'a Prestate,
    /// Exact signed prior policy preimage.
    pub policy: &'a Policy,
    /// Expected pre-state domain/repo/epoch binding.
    pub scope: PolicyScope,
    /// Review requirement copied from signed prior policy.
    pub requirement: &'a DecisionRequirement,
    /// Authoritative involvement exclusions.
    pub involvement: Involvement,
    /// Acceptance interval.
    pub window: AcceptanceWindow,
    /// Whether the review companion runtime is enabled.
    pub capability_enabled: bool,
}

/// Exact review-admission failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ReviewAdmissionError {
    /// The record codec refused profile, capability, carry, binding or expiry shape.
    Codec(RecordError),
    /// No authoritatively selected FD-09 validity period was supplied.
    ValidityUnavailable,
    /// The signed carry mode is not permitted by policy/runtime configuration.
    CarryNotPermitted,
    /// The signed expiry is outside the selected validity period.
    InvalidValidityPeriod,
    /// The verdict is expired at signing or no longer covers the acceptance interval.
    ExpiredVerdict,
    /// The verdict or supplied expected context does not match the exact scope.
    ScopeMismatch,
    /// The supplied requirement is not the review requirement in prior policy.
    RequirementMismatch,
    /// The verified endorsement role is not the original-subject review role.
    WrongDecisionRole,
    /// A non-human or unknown attribution was presented as a human review.
    NonHumanDecision,
    /// The reviewing account is outside the eligible prior-policy set.
    IneligibleReviewer,
    /// The reviewer is the proposer, candidate author or a relevant delegator.
    SelfReview,
    /// Withdraw was offered without a current verdict by the same account.
    NoExistingVerdict,
    /// One typed decision ID was presented with conflicting decoded facts.
    ConflictingDecisionId,
    /// Signed human authority failed at the exact replayed pre-state.
    Authorization(AuthorizationError),
    /// The assurance floor is unmet by independent evidence.
    InsufficientAssurance {
        /// Assurance required by signed policy.
        required: AssuranceLevel,
        /// Strongest lower assurance established by valid approvals.
        established: ApprovalAssurance,
        /// Distinct counted accounts below the required assurance level.
        accounts_below_required: Vec<[u8; 16]>,
    },
}

impl ReviewAdmissionError {
    /// Stable machine-readable refusal code.
    #[doc(hidden)]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Codec(_) => "ERR_REVIEW_CODEC",
            Self::ValidityUnavailable => "ERR_REVIEW_VALIDITY_UNAVAILABLE",
            Self::CarryNotPermitted => "ERR_REVIEW_CARRY_NOT_PERMITTED",
            Self::InvalidValidityPeriod => "ERR_REVIEW_INVALID_VALIDITY",
            Self::ExpiredVerdict => "ERR_REVIEW_EXPIRED",
            Self::ScopeMismatch => "ERR_REVIEW_SCOPE_MISMATCH",
            Self::RequirementMismatch => "ERR_REVIEW_REQUIREMENT_MISMATCH",
            Self::WrongDecisionRole => "ERR_REVIEW_WRONG_ROLE",
            Self::NonHumanDecision => "ERR_REVIEW_NON_HUMAN",
            Self::IneligibleReviewer => "ERR_REVIEW_INELIGIBLE_REVIEWER",
            Self::SelfReview => "ERR_REVIEW_SELF_REVIEW",
            Self::NoExistingVerdict => "ERR_REVIEW_NO_EXISTING_VERDICT",
            Self::ConflictingDecisionId => "ERR_REVIEW_CONFLICTING_DECISION_ID",
            Self::Authorization(_) => "ERR_REVIEW_AUTHORIZATION",
            Self::InsufficientAssurance { .. } => "ERR_REVIEW_INSUFFICIENT_ASSURANCE",
        }
    }
}

impl fmt::Display for ReviewAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => write!(f, "{} {error}", self.code()),
            Self::Authorization(error) => write!(f, "{} {error}", self.code()),
            Self::InsufficientAssurance {
                required,
                established,
                ..
            } => write!(
                f,
                "{} required {required:?} established {established:?}",
                self.code()
            ),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for ReviewAdmissionError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GenerationKey {
    candidate: TypedId,
    generation: u64,
}

/// One journaled review action. Withdrawals and superseded verdicts remain in
/// history even though they are not current votes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReviewJournalEntry {
    /// Account that signed the verdict.
    pub account: [u8; 16],
    /// Verdict action.
    pub verdict: Verdict,
    /// Typed ID of the exact verdict payload.
    pub decision_id: TypedId,
    /// Signed involvement value: 0 none, 1 touched content, 2 delegator.
    pub involvement: u64,
    /// Signed expiry in milliseconds.
    pub expires_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CurrentReview {
    witness: DecisionWitness,
    verdict: Verdict,
    involvement: u64,
    expires_ms: u64,
    carry: Carry,
    journal_order: usize,
}

impl CurrentReview {
    const fn countable(&self) -> bool {
        self.involvement == 0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct GenerationReviews {
    current: BTreeMap<[u8; 16], CurrentReview>,
    history: Vec<ReviewJournalEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedReview {
    key: GenerationKey,
    account: [u8; 16],
    verdict: ReviewVerdict,
    verified: VerifiedReview,
}

/// What one admission did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ReviewEffect {
    /// An affirmative review became the account's current verdict.
    ApproveInstalled,
    /// A veto became the account's current verdict.
    VetoInstalled,
    /// The account's existing current verdict was withdrawn.
    Withdrawn,
}

/// Admission result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReviewAdmissionOutcome {
    /// State transition applied by a new journal entry.
    pub effect: ReviewEffect,
    /// Whether this was byte-identical redelivery of an already applied verdict.
    pub duplicate: bool,
}

/// Current evaluation of one subject/generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ReviewEvaluationStatus {
    /// No current unexpired veto is present, but quorum is not yet established.
    Pending,
    /// At least one current countable unexpired veto is present.
    Vetoed,
    /// Numerical quorum and the signed assurance floor are both established.
    Approved,
}

/// Evaluation report. Only `Approved` may be consumed by a release gate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReviewEvaluation {
    /// Current status.
    pub status: ReviewEvaluationStatus,
    /// Current countable unexpired veto payload IDs, sorted.
    pub current_vetoes: Vec<TypedId>,
    /// Distinct eligible accounts counted toward affirmative quorum.
    pub counted_accounts: Vec<[u8; 16]>,
    /// Evidence-bound approval assurance when affirmative evaluation completed.
    pub approval_assurance: Option<ApprovalAssurance>,
    /// Number of journaled review actions, including withdrawn and superseded ones.
    pub journal_entries: usize,
}

/// Journal-derived review state, bound to the full signed context of its first
/// accepted entry. Admissions and evaluations in another context are refused.
/// A refused admission mutates nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReviewAdmission {
    context: Option<Ctx>,
    generations: BTreeMap<GenerationKey, GenerationReviews>,
    applied: BTreeMap<TypedId, AppliedReview>,
}

fn validate_policy(
    policy: &Policy,
    scope: PolicyScope,
    requirement: &DecisionRequirement,
) -> Result<(), ReviewAdmissionError> {
    check_policy_scope(policy, scope).map_err(ReviewAdmissionError::Authorization)?;
    check_supported_policy(policy, DetectorRuleMode::Unsupported, true)
        .map_err(ReviewAdmissionError::Authorization)?;
    if requirement.purpose != DecisionPurpose::Review || !requirement_in_policy(policy, requirement)
    {
        return Err(ReviewAdmissionError::RequirementMismatch);
    }
    Ok(())
}

fn history_entry(verdict: &ReviewVerdict, verified: &VerifiedReview) -> ReviewJournalEntry {
    ReviewJournalEntry {
        account: verdict.account,
        verdict: verdict.verdict,
        decision_id: verified.decision_id.clone(),
        involvement: verdict.involvement,
        expires_ms: verdict.expires_ms,
    }
}

const fn live(record: &CurrentReview, window: AcceptanceWindow) -> bool {
    record.expires_ms >= window.upper_ms
}

impl ReviewAdmission {
    /// Empty journal-derived review state.
    #[doc(hidden)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Admits one signature-verified review verdict in journal order.
    ///
    /// The method checks capability, exact scope, open generation/carry,
    /// authoritatively selected validity, active human review key, prior-policy
    /// account eligibility, authoritative self-review exclusions and withdrawal
    /// shape. Nothing changes when an error is returned.
    #[doc(hidden)]
    pub fn admit(
        &mut self,
        input: &ReviewAdmissionInput<'_>,
        verdict: &ReviewVerdict,
        verified: &VerifiedReview,
    ) -> Result<ReviewAdmissionOutcome, ReviewAdmissionError> {
        pqvcs_server_identity::hard_authorization::validate_window(input.window)
            .map_err(ReviewAdmissionError::Authorization)?;
        self.check_context(&input.expected_ctx, input.scope)?;
        if verdict.ctx != input.expected_ctx {
            return Err(ReviewAdmissionError::ScopeMismatch);
        }
        validate_policy(input.policy, input.scope, input.requirement)?;
        if !input.capability_enabled {
            return Err(ReviewAdmissionError::Codec(RecordError::companion_gated()));
        }
        let key = GenerationKey {
            candidate: verdict.candidate.clone(),
            generation: verdict.generation,
        };
        if let Some(applied) = self.applied.get(&verified.decision_id) {
            if applied.key == key
                && applied.account == verdict.account
                && applied.verdict == *verdict
                && applied.verified == *verified
            {
                let effect = match verdict.verdict {
                    Verdict::Approve => ReviewEffect::ApproveInstalled,
                    Verdict::Veto => ReviewEffect::VetoInstalled,
                    Verdict::Withdraw => ReviewEffect::Withdrawn,
                };
                return Ok(ReviewAdmissionOutcome {
                    effect,
                    duplicate: true,
                });
            }
            return Err(ReviewAdmissionError::ConflictingDecisionId);
        }

        verdict
            .admit(&ReviewContext {
                active: input.active,
                signer: verified.signer_class,
                capability_enabled: input.capability_enabled,
                trivial_rebase_enabled: input.trivial_rebase_enabled,
                team_policy: input.team_policy,
            })
            .map_err(ReviewAdmissionError::Codec)?;
        verdict
            .check_expiry(input.signed_at_ms)
            .map_err(ReviewAdmissionError::Codec)?;
        verdict
            .check_binding(input.open_generation, input.relation)
            .map_err(ReviewAdmissionError::Codec)?;
        if verdict.carry == pqvcs_server_ops::review_verdict::Carry::NoCodeChange
            && !input.no_code_change_enabled
        {
            return Err(ReviewAdmissionError::CarryNotPermitted);
        }

        let Some(validity_ms) = input.review_vote_validity_ms else {
            return Err(ReviewAdmissionError::ValidityUnavailable);
        };
        if validity_ms == 0 {
            return Err(ReviewAdmissionError::InvalidValidityPeriod);
        }
        let Some(duration_ms) = verdict.expires_ms.checked_sub(input.signed_at_ms) else {
            return Err(ReviewAdmissionError::ExpiredVerdict);
        };
        if duration_ms == 0 || verdict.expires_ms < input.window.upper_ms {
            return Err(ReviewAdmissionError::ExpiredVerdict);
        }
        if duration_ms > validity_ms {
            return Err(ReviewAdmissionError::InvalidValidityPeriod);
        }

        if verified.role != Role::OriginalSubject {
            return Err(ReviewAdmissionError::WrongDecisionRole);
        }
        if verified.attribution != DecisionAttribution::Human
            || verified.signer_class != SignerClass::HumanDevice
        {
            return Err(ReviewAdmissionError::NonHumanDecision);
        }
        valid_key(
            input.prestate,
            verdict.account,
            verified.key,
            PURPOSE_REVIEW_BIT,
            input.window,
            true,
            0,
        )
        .map_err(ReviewAdmissionError::Authorization)?;
        if !input.requirement.eligible.contains(&verdict.account) {
            return Err(ReviewAdmissionError::IneligibleReviewer);
        }
        if input.involvement.includes(verdict.account) {
            return Err(ReviewAdmissionError::SelfReview);
        }
        if verdict.verdict == Verdict::Withdraw
            && !self.generations.get(&key).is_some_and(|state| {
                state
                    .current
                    .get(&verdict.account)
                    .is_some_and(|record| record.verdict != Verdict::Withdraw)
            })
        {
            return Err(ReviewAdmissionError::NoExistingVerdict);
        }

        let witness = DecisionWitness {
            account: verdict.account,
            key: verified.key,
            role: verified.role,
            attribution: verified.attribution,
            decision_id: verified.decision_id.clone(),
            subject_id: verdict.candidate.clone(),
        };
        let current = CurrentReview {
            witness,
            verdict: verdict.verdict,
            involvement: verdict.involvement,
            expires_ms: verdict.expires_ms,
            carry: verdict.carry,
            journal_order: self.applied.len(),
        };
        self.context = Some(input.expected_ctx.clone());
        let entry = history_entry(verdict, verified);
        let generation = self.generations.entry(key.clone()).or_default();
        let effect = match verdict.verdict {
            Verdict::Approve => {
                generation.current.insert(verdict.account, current);
                ReviewEffect::ApproveInstalled
            }
            Verdict::Veto => {
                generation.current.insert(verdict.account, current);
                ReviewEffect::VetoInstalled
            }
            Verdict::Withdraw => {
                generation.current.insert(verdict.account, current);
                ReviewEffect::Withdrawn
            }
        };
        generation.history.push(entry);
        self.applied.insert(
            verified.decision_id.clone(),
            AppliedReview {
                key,
                account: verdict.account,
                verdict: verdict.clone(),
                verified: verified.clone(),
            },
        );
        Ok(ReviewAdmissionOutcome {
            effect,
            duplicate: false,
        })
    }

    /// Evaluates current journaled review state for one exact subject and
    /// generation. Veto history comes solely from this reducer's journal state.
    #[doc(hidden)]
    pub fn evaluate(
        &self,
        input: &ReviewEvaluationInput<'_>,
        subject_id: &TypedId,
        generation: u64,
        assurance_evidence: &[AssuranceEvidence],
    ) -> Result<ReviewEvaluation, ReviewAdmissionError> {
        pqvcs_server_identity::hard_authorization::validate_window(input.window)
            .map_err(ReviewAdmissionError::Authorization)?;
        self.check_context(&input.expected_ctx, input.scope)?;
        validate_policy(input.policy, input.scope, input.requirement)?;
        if !input.capability_enabled {
            return Err(ReviewAdmissionError::Codec(RecordError::companion_gated()));
        }
        let mut current = BTreeMap::new();
        let mut journal_entries = 0usize;
        for (key, state) in &self.generations {
            if key.generation != generation {
                continue;
            }
            let relation = if key.candidate == *subject_id {
                Relation::Exact
            } else {
                let mut relations = input
                    .carry_relations
                    .iter()
                    .filter(|relation| relation.source_candidate == key.candidate);
                let Some(relation) = relations.next() else {
                    continue;
                };
                if relation.target_candidate != *subject_id || relation.policy_scope != input.scope
                {
                    return Err(ReviewAdmissionError::CarryNotPermitted);
                }
                // Ambiguous or falsely exact relations cannot authorize carry.
                if relations.next().is_some() || relation.relation == Relation::Exact {
                    return Err(ReviewAdmissionError::CarryNotPermitted);
                }
                relation.relation
            };
            journal_entries = journal_entries.saturating_add(state.history.len());
            for record in state.current.values() {
                let permitted = match relation {
                    Relation::Exact => true,
                    Relation::NoCodeChange => {
                        input.no_code_change_enabled
                            && matches!(record.carry, Carry::NoCodeChange | Carry::TrivialRebase)
                    }
                    Relation::TrivialRebase => {
                        input.trivial_rebase_enabled && record.carry == Carry::TrivialRebase
                    }
                    Relation::Changed => false,
                };
                if !permitted {
                    continue;
                }
                // The latest applicable journal action wins for each account.
                let prior: Option<&&CurrentReview> = current.get(&record.witness.account);
                if prior.is_none_or(|prior| prior.journal_order < record.journal_order) {
                    current.insert(record.witness.account, record);
                }
            }
        }
        let mut current_vetoes = Vec::new();
        let mut decisions = Vec::new();
        let mut all_approvals = Vec::new();
        let mut counted_accounts = Vec::new();
        for record in current.values() {
            if record.verdict == Verdict::Approve {
                all_approvals.push(pqvcs_server_identity::approval_basis::DecisionBasis {
                    account: record.witness.account,
                    key: record.witness.key,
                    key_role: record.witness.role,
                    decision_id: record.witness.decision_id.clone(),
                    subject_id: record.witness.subject_id.clone(),
                });
            }
            if !record.countable()
                || input.involvement.includes(record.witness.account)
                || !input.requirement.eligible.contains(&record.witness.account)
                || valid_key(
                    input.prestate,
                    record.witness.account,
                    record.witness.key,
                    PURPOSE_REVIEW_BIT,
                    input.window,
                    true,
                    0,
                )
                .is_err()
            {
                continue;
            }
            match record.verdict {
                // A veto stops blocking only once the entire interval is past expiry.
                Verdict::Veto if record.expires_ms >= input.window.lower_ms => {
                    current_vetoes.push(record.witness.decision_id.clone());
                }
                Verdict::Approve if live(record, input.window) => {
                    counted_accounts.push(record.witness.account);
                    decisions.push(record.witness.clone());
                }
                _ => {}
            }
        }
        // Validate the whole supplied evidence closure before dropping evidence
        // for stale authority. Malformed evidence must never be silently ignored.
        pqvcs_server_identity::approval_basis::evaluate_carried_review_basis(
            pqvcs_server_identity::approval_basis::ApprovalBasisInput {
                subject_id,
                policy_epoch: input.scope.epoch,
                threshold: 1,
                required: AssuranceLevel::Cooperative,
                decisions: &all_approvals,
                evidence: assurance_evidence,
            },
        )
        .map_err(pqvcs_server_identity::hard_authorization::approval_basis_authorization_error)
        .map_err(ReviewAdmissionError::Authorization)?;
        let retained_evidence: Vec<AssuranceEvidence> = assurance_evidence
            .iter()
            .filter(|item| {
                let binding = match item {
                    AssuranceEvidence::IsolatedKeyProvisioning { binding, .. }
                    | AssuranceEvidence::TrustedConfirmation { binding, .. } => binding,
                };
                decisions
                    .iter()
                    .any(|decision| decision.decision_id == binding.decision_id)
            })
            .cloned()
            .collect();
        current_vetoes.sort();
        counted_accounts.sort();
        counted_accounts.dedup();
        if !current_vetoes.is_empty() {
            return Ok(ReviewEvaluation {
                status: ReviewEvaluationStatus::Vetoed,
                current_vetoes,
                counted_accounts: Vec::new(),
                approval_assurance: None,
                journal_entries,
            });
        }
        let evaluation = match evaluate_review_decision_basis(DecisionEvaluationInput {
            prestate: input.prestate,
            policy: input.policy,
            scope: input.scope,
            requirement: input.requirement,
            involvement: input.involvement,
            window: input.window,
            subject_id: subject_id.clone(),
            decisions: &decisions,
            assurance_evidence: &retained_evidence,
        }) {
            Ok(evaluation) => evaluation,
            Err(error) if error.kind() == AuthorizationErrorKind::InsufficientApprovals => {
                return Ok(ReviewEvaluation {
                    status: ReviewEvaluationStatus::Pending,
                    current_vetoes,
                    counted_accounts,
                    approval_assurance: None,
                    journal_entries,
                });
            }
            Err(error) => return Err(ReviewAdmissionError::Authorization(error)),
        };
        if let AssuranceSatisfaction::MissingEvidence {
            required,
            established,
            accounts_below_required,
        } = evaluation.basis.satisfaction.clone()
        {
            return Err(ReviewAdmissionError::InsufficientAssurance {
                required,
                established,
                accounts_below_required,
            });
        }
        Ok(ReviewEvaluation {
            status: ReviewEvaluationStatus::Approved,
            current_vetoes,
            counted_accounts: evaluation.outcome.counted_accounts.clone(),
            approval_assurance: Some(evaluation.outcome.approval_assurance),
            journal_entries,
        })
    }

    fn check_context(&self, ctx: &Ctx, scope: PolicyScope) -> Result<(), ReviewAdmissionError> {
        if ctx.domain != scope.domain
            || ctx.repo != scope.repo
            || ctx.policy_epoch != scope.epoch
            || self.context.as_ref().is_some_and(|bound| bound != ctx)
        {
            return Err(ReviewAdmissionError::ScopeMismatch);
        }
        Ok(())
    }

    /// Ordered journaled history for one exact subject/generation.
    #[doc(hidden)]
    pub fn history(
        &self,
        expected_ctx: &Ctx,
        subject_id: &TypedId,
        generation: u64,
    ) -> Option<&[ReviewJournalEntry]> {
        if self.context.as_ref() != Some(expected_ctx) {
            return None;
        }
        let key = GenerationKey {
            candidate: subject_id.clone(),
            generation,
        };
        self.generations
            .get(&key)
            .map(|state| state.history.as_slice())
    }

    /// Current verdict payload ID for `account`, whether approve or veto.
    #[doc(hidden)]
    pub fn current_verdict_id(
        &self,
        expected_ctx: &Ctx,
        subject_id: &TypedId,
        generation: u64,
        account: &[u8; 16],
    ) -> Option<&TypedId> {
        if self.context.as_ref() != Some(expected_ctx) {
            return None;
        }
        let key = GenerationKey {
            candidate: subject_id.clone(),
            generation,
        };
        self.generations
            .get(&key)
            .and_then(|state| state.current.get(account))
            .filter(|record| record.verdict != Verdict::Withdraw)
            .map(|record| &record.witness.decision_id)
    }
}
