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

use crate::approval_basis::{
    ApprovalAssurance, AssuranceEvidence, AssuranceLevel, AssuranceSatisfaction,
};
use crate::config::ProfileSet;
use crate::endorsement::Role;
use crate::hard_authorization::{
    check_policy_scope, check_supported_policy, evaluate_review_decision_basis,
    requirement_in_policy, valid_key, AcceptanceWindow, AuthorizationError, AuthorizationErrorKind,
    DecisionAttribution, DecisionEvaluationInput, DecisionPurpose, DecisionRequirement,
    DecisionWitness, DetectorRuleMode, Involvement, PolicyScope, PURPOSE_REVIEW_BIT,
};
use crate::hold_approval::SignerClass;
use crate::identity_replay::Prestate;
use crate::policy::Policy;
use crate::rec_codec::{Ctx, RecordError, TypedId};
use crate::review_verdict::{Carry, Relation, ReviewContext, ReviewVerdict, Verdict};

/// Facts projected from an already verified review signature and scoped
/// authority package. Cryptographic verification belongs to the caller; this
/// reducer re-checks the projected authority facts against replayed state.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub relation: crate::review_verdict::Relation,
}

/// Opaque relation from a replayed source candidate to one exact evaluation target.
///
/// Only the carry-forward replay reducer can create an externally usable value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewCarryRelation {
    /// Original signed candidate ID.
    source_candidate: TypedId,
    /// Verified relation of the evaluation target to that source.
    relation: Relation,
    target_candidate: TypedId,
    policy_scope: PolicyScope,
}

impl ReviewCarryRelation {
    pub(crate) fn from_replay(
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
    pub fn source_candidate(&self) -> &TypedId {
        &self.source_candidate
    }

    /// Returns the replayed relation for the bound target and policy scope.
    pub fn relation(&self) -> Relation {
        self.relation
    }
}

/// Inputs for evaluating journaled review state.
#[derive(Debug, Clone)]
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
pub struct ReviewAdmissionOutcome {
    /// State transition applied by a new journal entry.
    pub effect: ReviewEffect,
    /// Whether this was byte-identical redelivery of an already applied verdict.
    pub duplicate: bool,
}

/// Current evaluation of one subject/generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub fn new() -> Self {
        Self::default()
    }

    /// Admits one signature-verified review verdict in journal order.
    ///
    /// The method checks capability, exact scope, open generation/carry,
    /// authoritatively selected validity, active human review key, prior-policy
    /// account eligibility, authoritative self-review exclusions and withdrawal
    /// shape. Nothing changes when an error is returned.
    pub fn admit(
        &mut self,
        input: &ReviewAdmissionInput<'_>,
        verdict: &ReviewVerdict,
        verified: &VerifiedReview,
    ) -> Result<ReviewAdmissionOutcome, ReviewAdmissionError> {
        input
            .window
            .validate()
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
        if verdict.carry == crate::review_verdict::Carry::NoCodeChange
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
    pub fn evaluate(
        &self,
        input: &ReviewEvaluationInput<'_>,
        subject_id: &TypedId,
        generation: u64,
        assurance_evidence: &[AssuranceEvidence],
    ) -> Result<ReviewEvaluation, ReviewAdmissionError> {
        input
            .window
            .validate()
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
                all_approvals.push(crate::approval_basis::DecisionBasis {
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
        crate::approval_basis::evaluate_carried_review_basis(
            crate::approval_basis::ApprovalBasisInput {
                subject_id,
                policy_epoch: input.scope.epoch,
                threshold: 1,
                required: AssuranceLevel::Cooperative,
                decisions: &all_approvals,
                evidence: assurance_evidence,
            },
        )
        .map_err(crate::hard_authorization::approval_basis_authorization_error)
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

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-14/AT-15/AT-A-HUM: review admission
    use super::*;
    use crate::authority_event;
    use crate::config::{Profile, ProfileSet};
    use crate::hard_authorization::{
        AssuranceLevel, DecisionAttribution, PURPOSE_HOLD_BIT, PURPOSE_POLICY_BIT,
        PURPOSE_REVIEW_BIT,
    };
    use crate::id::AuthorityDomainId;
    use crate::identity_replay::{
        replay_prefix, IdentityDelta, JournalEventInput, ReplayConfig, PURPOSE_LAND,
    };
    use crate::identity_v2::{self, PRINCIPAL_SERVICE};
    use crate::policy::{Rule, Voter};
    use crate::rec_codec::{HashAlg, RecordErrorKind, SignedHeader};
    use crate::review_verdict::{Carry, Relation};
    use crate::wire::testenc as e;

    const DOMAIN: [u8; 16] = [0xd0; 16];
    const JLOG: [u8; 16] = [0x10; 16];
    const ILOG: [u8; 16] = [0x1d; 16];
    const REPO: [u8; 16] = [0x20; 16];
    const SHA384: &[u8] = b"sha384";
    const PROPOSER: u8 = 0xac;
    const VOTER1: u8 = 0xb1;
    const VOTER2: u8 = 0xb2;
    const SERVICE: u8 = 0x51;

    fn account(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    fn key(seed: u8) -> [u8; 48] {
        [seed; 48]
    }

    fn h(data: &[u8]) -> Vec<u8> {
        let mut out = [0u8; 48];
        for (index, byte) in data.iter().enumerate() {
            let slot = index % 48;
            out[slot] = out[slot]
                .wrapping_add(*byte)
                .wrapping_add((index % 251) as u8)
                .wrapping_add(1);
        }
        out.to_vec()
    }

    fn digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        (algorithm == SHA384).then(|| h(bytes))
    }

    fn key_id(_algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        if public.len() < 48 {
            return None;
        }
        let mut out = [0u8; 48];
        out.copy_from_slice(&public[..48]);
        Some(out)
    }

    fn merkle(leaves: &[&[u8]]) -> Vec<u8> {
        match leaves.len() {
            0 => h(b""),
            1 => {
                let mut input = vec![0u8];
                input.extend_from_slice(leaves[0]);
                h(&input)
            }
            n => {
                let mut split = 1usize;
                while split * 2 < n {
                    split *= 2;
                }
                let mut input = vec![1u8];
                input.extend_from_slice(&merkle(&leaves[..split]));
                input.extend_from_slice(&merkle(&leaves[split..]));
                h(&input)
            }
        }
    }

    fn typed_inner(public: &[u8]) -> Vec<u8> {
        [e::b(b"ML-DSA-87"), e::b(public)].concat()
    }

    fn typed(public: &[u8]) -> Vec<u8> {
        e::b(&typed_inner(public))
    }

    fn nested_recovery() -> Vec<u8> {
        [
            e::u(1),
            e::u(0),
            e::u(0),
            e::list(&[]),
            e::b(b""),
            e::b(b""),
        ]
        .concat()
    }

    fn nested_roster() -> Vec<u8> {
        [
            e::d(0x44),
            e::b(b"publication-origin"),
            e::u(0),
            e::u(0),
            e::u(1),
            e::list(&[]),
        ]
        .concat()
    }

    fn genesis_event() -> Vec<u8> {
        [
            authority_event::TAG.to_vec(),
            e::u(0),
            e::d(0xd0),
            e::u(0),
            e::b(b""),
            e::d(0x10),
            e::d(0x1d),
            e::b(b"pqvcs-profile-strict-v1"),
            e::b(SHA384),
            e::b(b"pqvcs-profile-strict-v1"),
            e::b(b"ML-DSA-87"),
            e::b(&[0x77; 48]),
            e::k(0x99),
            e::b(b"test-region"),
            e::b(&nested_recovery()),
            e::b(b"initial-policy"),
            e::list(&[]),
            e::b(b"publication-origin"),
            e::k(0x77),
            e::u(2),
            e::list(&[]),
            e::u(100),
            e::d(0xac),
            e::k(0x99),
            typed(&[0x99; 48]),
            e::u(0),
            e::b(&nested_roster()),
            e::u(1),
        ]
        .concat()
    }

    fn enroll_subject(
        account_seed: u8,
        lineage_seed: u8,
        key_seed: u8,
        purposes: u64,
        principal: u64,
        not_after_ms: u64,
    ) -> Vec<u8> {
        [
            identity_v2::TAG.to_vec(),
            e::sh_strict(key_seed),
            e::d(0xd0),
            e::d(0x1d),
            e::d(account_seed),
            e::d(lineage_seed),
            e::u(0),
            e::u(1),
            e::u(2),
            e::u(0),
            e::k(key_seed),
            typed(&key(key_seed)),
            e::u(principal),
            e::u(purposes),
            e::u(not_after_ms),
            e::b(b""),
            e::b(b""),
            e::list(&[]),
            vec![0],
        ]
        .concat()
    }

    fn projection_prefix(event_type: u64, seq: u64, prev: &[u8]) -> Vec<u8> {
        [
            authority_event::TAG.to_vec(),
            e::u(event_type),
            e::d(0xd0),
            e::u(seq),
            e::b(prev),
        ]
        .concat()
    }

    fn identity_event(
        seq: u64,
        prev: &[u8],
        subject: &[u8],
        leaf: &[u8],
        identity_size: u64,
        identity_root: &[u8],
    ) -> Vec<u8> {
        [
            projection_prefix(1, seq, prev),
            e::d(0x10),
            e::d(0x01),
            e::k(0x0a),
            e::b(&h(subject)),
            e::d(0),
            e::b(&[0u8; 48]),
            e::b(&[0u8; 48]),
            e::u(identity_size),
            e::b(&h(leaf)),
            e::u(identity_size),
            e::b(identity_root),
            e::b(&h(b"policy")),
            e::b(&h(b"decision")),
            e::b(&h(b"evidence")),
            e::b(&h(b"objects")),
            e::k(0x77),
            e::u(100),
        ]
        .concat()
    }

    fn header_digest(payload: &[u8]) -> Vec<u8> {
        h(&payload[..113])
    }

    struct RosterFixture {
        events: Vec<Vec<u8>>,
        subjects: Vec<Vec<u8>>,
        leaves: Vec<Vec<u8>>,
    }

    fn roster_fixture() -> RosterFixture {
        roster_fixture_with_voter1_expiry(9_000)
    }

    fn roster_fixture_with_voter1_expiry(not_after_ms: u64) -> RosterFixture {
        let specs = [
            (
                PROPOSER,
                0x11,
                PROPOSER,
                PURPOSE_LAND | PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
                identity_v2::PRINCIPAL_HUMAN,
            ),
            (
                VOTER1,
                0x21,
                VOTER1,
                PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
                identity_v2::PRINCIPAL_HUMAN,
            ),
            (
                VOTER2,
                0x22,
                VOTER2,
                PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
                identity_v2::PRINCIPAL_HUMAN,
            ),
            (
                SERVICE,
                0x31,
                SERVICE,
                PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
                PRINCIPAL_SERVICE,
            ),
        ];
        let genesis = genesis_event();
        let mut events = vec![genesis.clone()];
        let mut subjects = Vec::new();
        let mut leaves = Vec::new();
        let mut leaf_data: Vec<Vec<u8>> = Vec::new();
        let mut identity_root = h(b"");
        let mut previous = header_digest(&genesis);
        for (offset, (account_seed, lineage_seed, key_seed, purposes, principal)) in
            specs.iter().enumerate()
        {
            let subject = enroll_subject(
                *account_seed,
                *lineage_seed,
                *key_seed,
                *purposes,
                *principal,
                if *account_seed == VOTER1 {
                    not_after_ms
                } else {
                    9_000
                },
            );
            let leaf = vec![*key_seed; 13];
            let seq = u64::try_from(offset).expect("small") + 1;
            let event = identity_event(
                seq,
                &previous,
                &subject,
                &leaf,
                u64::try_from(offset).expect("small"),
                &identity_root,
            );
            previous = header_digest(&event);
            events.push(event);
            leaf_data.push(leaf.clone());
            let refs: Vec<&[u8]> = leaf_data.iter().map(Vec::as_slice).collect();
            identity_root = merkle(&refs);
            subjects.push(subject);
            leaves.push(leaf);
        }
        RosterFixture {
            events,
            subjects,
            leaves,
        }
    }

    fn prestate() -> Prestate {
        replay_fixture(&roster_fixture())
    }

    fn replay_fixture(fixture: &RosterFixture) -> Prestate {
        let inputs: Vec<JournalEventInput<'_>> = fixture
            .events
            .iter()
            .enumerate()
            .map(|(index, payload)| {
                let identity_delta = if index == 0 {
                    None
                } else {
                    Some(IdentityDelta {
                        leaf: Some(&fixture.leaves[index - 1]),
                        subject: Some(&fixture.subjects[index - 1]),
                        approval_pin: None,
                        recovery_authorization: None,
                    })
                };
                JournalEventInput {
                    payload,
                    identity_delta,
                    action: None,
                }
            })
            .collect();
        let enabled = ProfileSet::all();
        let config = ReplayConfig {
            domain: AuthorityDomainId::from_array(DOMAIN),
            journal_log: JLOG,
            identity_log: ILOG,
            enabled: &enabled,
            genesis_rootdigest: None,
        };
        let cut = u64::try_from(fixture.events.len()).expect("small");
        replay_prefix(&config, &inputs, cut, &digest, &key_id).expect("valid replay")
    }

    fn revocation_prestate() -> Prestate {
        let mut fixture = roster_fixture();
        let subject = [
            identity_v2::TAG.to_vec(),
            e::sh_strict(VOTER1),
            e::d(0xd0),
            e::d(0x1d),
            e::d(VOTER1),
            e::d(0x21),
            e::u(0),
            e::u(6),
            e::u(1),
            e::u(1),
            e::k(VOTER1),
            e::b(b""),
            e::u(0),
            e::u(0),
            e::u(0),
            e::b(b""),
            e::b(b""),
            e::list(&[]),
            vec![0],
        ]
        .concat();
        let leaf = vec![0x66; 13];
        let refs: Vec<&[u8]> = fixture.leaves.iter().map(Vec::as_slice).collect();
        let event = identity_event(
            fixture.events.len() as u64,
            &header_digest(fixture.events.last().expect("genesis")),
            &subject,
            &leaf,
            fixture.leaves.len() as u64,
            &merkle(&refs),
        );
        fixture.events.push(event);
        fixture.subjects.push(subject);
        fixture.leaves.push(leaf);
        replay_fixture(&fixture)
    }

    fn voter(seed: u8) -> Voter {
        Voter {
            account: account(seed),
            typed_pk: typed_inner(&vec![seed; 2592]),
            role: 1,
        }
    }

    fn review_policy(threshold: u64, eligible: &[[u8; 16]], assurance: AssuranceLevel) -> Policy {
        Policy {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch: 3,
            previous: vec![0x77; 48],
            proposer_account: account(PROPOSER),
            proposer_key: key(PROPOSER),
            update_threshold: 2,
            voters: vec![voter(VOTER1), voter(VOTER2)],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1_000,
            rules: vec![
                Rule::Merge {
                    pattern: b"**".to_vec(),
                    mode: 2,
                },
                Rule::Hold {
                    trigger: 2,
                    pattern: b"**".to_vec(),
                    parameter: 0,
                    threshold,
                    eligible: eligible.to_vec(),
                    assurance: assurance.as_u64(),
                    ttl_ms: 500,
                    review_required: true,
                },
            ],
        }
    }

    fn decision_requirement(
        threshold: u64,
        eligible: &[[u8; 16]],
        assurance: AssuranceLevel,
    ) -> DecisionRequirement {
        DecisionRequirement {
            threshold,
            eligible: eligible.to_vec(),
            assurance,
            purpose: DecisionPurpose::Review,
        }
    }

    fn scope() -> PolicyScope {
        PolicyScope {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch: 3,
        }
    }

    fn window() -> AcceptanceWindow {
        AcceptanceWindow {
            lower_ms: 10,
            upper_ms: 20,
        }
    }

    fn involvement() -> Involvement {
        Involvement {
            proposer_account: account(PROPOSER),
            author_account: account(PROPOSER),
            delegator_account: None,
        }
    }

    fn id(seed: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![seed; 48],
        }
    }

    fn ctx() -> Ctx {
        Ctx {
            domain: DOMAIN,
            journal: JLOG,
            repo: Some(REPO),
            target_log: REPO,
            policy_epoch: 3,
        }
    }

    fn header(seed: u8) -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![key(seed)],
            profile_offset: 0,
        }
    }

    fn verdict(seed: u8, action: Verdict) -> ReviewVerdict {
        ReviewVerdict {
            header: header(seed),
            ctx: ctx(),
            candidate: id(0xc1),
            generation: 7,
            account: account(seed),
            verdict: action,
            carry: Carry::Exact,
            involvement: 0,
            expires_ms: 30,
        }
    }

    fn verified(seed: u8) -> VerifiedReview {
        VerifiedReview {
            key: key(seed),
            role: Role::OriginalSubject,
            signer_class: SignerClass::HumanDevice,
            attribution: DecisionAttribution::Human,
            decision_id: id(seed.wrapping_add(0x40)),
        }
    }

    fn admission_input<'a>(
        prestate: &'a Prestate,
        policy: &'a Policy,
        requirement: &'a DecisionRequirement,
        active: &'a ProfileSet,
    ) -> ReviewAdmissionInput<'a> {
        ReviewAdmissionInput {
            prestate,
            policy,
            scope: scope(),
            expected_ctx: ctx(),
            requirement,
            involvement: involvement(),
            window: window(),
            active,
            capability_enabled: true,
            review_vote_validity_ms: Some(1_000),
            no_code_change_enabled: false,
            trivial_rebase_enabled: false,
            team_policy: true,
            signed_at_ms: 10,
            open_generation: 7,
            relation: Relation::Exact,
        }
    }

    fn evaluation_input<'a>(
        prestate: &'a Prestate,
        policy: &'a Policy,
        requirement: &'a DecisionRequirement,
    ) -> ReviewEvaluationInput<'a> {
        ReviewEvaluationInput {
            expected_ctx: ctx(),
            carry_relations: &[],
            no_code_change_enabled: false,
            trivial_rebase_enabled: false,
            prestate,
            policy,
            scope: scope(),
            requirement,
            involvement: involvement(),
            window: window(),
            capability_enabled: true,
        }
    }

    #[test]
    // Feature: m4-server-core, Property AT-14: veto and withdrawal are journal state
    fn approve_veto_withdraw_and_veto_history_are_journal_derived() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1), account(VOTER2)];
        let policy = review_policy(2, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(2, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut reviews = ReviewAdmission::new();

        let approve = verdict(VOTER1, Verdict::Approve);
        let approve_facts = verified(VOTER1);
        let outcome = reviews
            .admit(&input, &approve, &approve_facts)
            .expect("eligible human approval");
        assert_eq!(outcome.effect, ReviewEffect::ApproveInstalled);
        assert!(!outcome.duplicate);
        assert_eq!(
            reviews.current_verdict_id(&ctx(), &id(0xc1), 7, &account(VOTER1)),
            Some(&approve_facts.decision_id)
        );

        let duplicate = reviews
            .admit(&input, &approve, &approve_facts)
            .expect("byte-identical retry");
        assert!(duplicate.duplicate);
        assert_eq!(
            reviews.history(&ctx(), &id(0xc1), 7).map(<[_]>::len),
            Some(1)
        );

        let veto = verdict(VOTER2, Verdict::Veto);
        let veto_facts = verified(VOTER2);
        reviews
            .admit(&input, &veto, &veto_facts)
            .expect("eligible human veto");
        let evaluation_input = evaluation_input(&prestate, &policy, &requirement);
        let vetoed = reviews
            .evaluate(&evaluation_input, &id(0xc1), 7, &[])
            .expect("veto evaluation");
        assert_eq!(vetoed.status, ReviewEvaluationStatus::Vetoed);
        assert_eq!(vetoed.current_vetoes, vec![veto_facts.decision_id.clone()]);

        let withdraw = verdict(VOTER2, Verdict::Withdraw);
        let mut withdraw_facts = verified(VOTER2);
        withdraw_facts.decision_id = id(0x92);
        let outcome = reviews
            .admit(&input, &withdraw, &withdraw_facts)
            .expect("same-account withdrawal");
        assert_eq!(outcome.effect, ReviewEffect::Withdrawn);
        assert_eq!(
            reviews.current_verdict_id(&ctx(), &id(0xc1), 7, &account(VOTER2)),
            None
        );
        let pending = reviews
            .evaluate(&evaluation_input, &id(0xc1), 7, &[])
            .expect("post-withdrawal evaluation");
        assert_eq!(pending.status, ReviewEvaluationStatus::Pending);
        let history = reviews
            .history(&ctx(), &id(0xc1), 7)
            .expect("journal history");
        assert_eq!(
            history
                .iter()
                .map(|entry| entry.verdict)
                .collect::<Vec<_>>(),
            vec![Verdict::Approve, Verdict::Veto, Verdict::Withdraw]
        );
    }

    #[test]
    // Feature: m4-server-core, Property AT-15/AT-A-HUM: non-human and self review fail closed
    fn nonhuman_ineligible_involved_and_capability_fail_closed_without_mutation() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut reviews = ReviewAdmission::new();
        let approve = verdict(VOTER1, Verdict::Approve);

        let mut disabled = input.clone();
        disabled.capability_enabled = false;
        let error = reviews
            .admit(&disabled, &approve, &verified(VOTER1))
            .expect_err("companion must be enabled");
        assert!(matches!(
            error,
            ReviewAdmissionError::Codec(codec) if codec.kind == RecordErrorKind::NotEnabled
        ));

        let mut agent_facts = verified(VOTER1);
        agent_facts.signer_class = SignerClass::Agent;
        assert!(matches!(
            reviews.admit(&input, &approve, &agent_facts),
            Err(ReviewAdmissionError::Codec(codec)) if codec.kind == RecordErrorKind::NotEnabled
        ));

        let mut unknown_facts = verified(VOTER1);
        unknown_facts.attribution = DecisionAttribution::Unknown;
        assert_eq!(
            reviews.admit(&input, &approve, &unknown_facts),
            Err(ReviewAdmissionError::NonHumanDecision)
        );

        let service_verdict = verdict(SERVICE, Verdict::Approve);
        let mut service_facts = verified(SERVICE);
        service_facts.signer_class = SignerClass::Service;
        service_facts.attribution = DecisionAttribution::Service;
        assert!(matches!(
            reviews.admit(&input, &service_verdict, &service_facts),
            Err(ReviewAdmissionError::Codec(codec)) if codec.kind == RecordErrorKind::NotEnabled
        ));

        let mut wrong_role = verified(VOTER1);
        wrong_role.role = Role::Proposer;
        assert_eq!(
            reviews.admit(&input, &approve, &wrong_role),
            Err(ReviewAdmissionError::WrongDecisionRole)
        );

        let ineligible = verdict(VOTER2, Verdict::Approve);
        assert_eq!(
            reviews.admit(&input, &ineligible, &verified(VOTER2)),
            Err(ReviewAdmissionError::IneligibleReviewer)
        );
        assert_eq!(reviews.history(&ctx(), &id(0xc1), 7), None);

        let self_eligible = vec![account(PROPOSER)];
        let self_policy = review_policy(1, &self_eligible, AssuranceLevel::Cooperative);
        let self_requirement = decision_requirement(1, &self_eligible, AssuranceLevel::Cooperative);
        let self_input = admission_input(&prestate, &self_policy, &self_requirement, &active);
        let self_verdict = verdict(PROPOSER, Verdict::Approve);
        assert_eq!(
            reviews.admit(&self_input, &self_verdict, &verified(PROPOSER)),
            Err(ReviewAdmissionError::SelfReview)
        );
        assert_eq!(reviews.history(&ctx(), &id(0xc1), 7), None);
    }

    #[test]
    // Feature: m4-server-core, Property AT-14: binding, carry and validity are exact
    fn generation_carry_context_expiry_and_fd09_validity_are_exact() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut reviews = ReviewAdmission::new();
        let approve = verdict(VOTER1, Verdict::Approve);
        let facts = verified(VOTER1);

        let mut stale_input = input.clone();
        stale_input.open_generation = 6;
        assert!(matches!(
            reviews.admit(&stale_input, &approve, &facts),
            Err(ReviewAdmissionError::Codec(_))
        ));

        let mut changed_input = input.clone();
        changed_input.relation = Relation::Changed;
        assert!(matches!(
            reviews.admit(&changed_input, &approve, &facts),
            Err(ReviewAdmissionError::Codec(_))
        ));

        let mut no_validity = input.clone();
        no_validity.review_vote_validity_ms = None;
        assert_eq!(
            reviews.admit(&no_validity, &approve, &facts),
            Err(ReviewAdmissionError::ValidityUnavailable)
        );

        let mut too_long = approve.clone();
        too_long.expires_ms = 2_000;
        assert_eq!(
            reviews.admit(&input, &too_long, &facts),
            Err(ReviewAdmissionError::InvalidValidityPeriod)
        );

        let mut expired = approve.clone();
        expired.expires_ms = 19;
        assert_eq!(
            reviews.admit(&input, &expired, &facts),
            Err(ReviewAdmissionError::ExpiredVerdict)
        );

        let mut wrong_context = approve.clone();
        wrong_context.ctx.policy_epoch = 2;
        assert_eq!(
            reviews.admit(&input, &wrong_context, &facts),
            Err(ReviewAdmissionError::ScopeMismatch)
        );

        let mut carry = approve.clone();
        carry.carry = Carry::NoCodeChange;
        let mut no_code_input = input.clone();
        no_code_input.relation = Relation::NoCodeChange;
        assert_eq!(
            reviews.admit(&no_code_input, &carry, &facts),
            Err(ReviewAdmissionError::CarryNotPermitted)
        );
        no_code_input.no_code_change_enabled = true;
        reviews
            .admit(&no_code_input, &carry, &facts)
            .expect("policy-permitted NO_CODE_CHANGE carry");
        assert_eq!(
            reviews.history(&ctx(), &id(0xc1), 7).map(<[_]>::len),
            Some(1)
        );
    }

    #[test]
    // Feature: m4-server-core, Property AT-15/AT-A-HUM: quorum uses distinct eligible accounts
    fn independent_account_quorum_is_counted_by_distinct_accounts() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1), account(VOTER2)];
        let policy = review_policy(2, &eligible, AssuranceLevel::IndependentAccount);
        let requirement = decision_requirement(2, &eligible, AssuranceLevel::IndependentAccount);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut reviews = ReviewAdmission::new();

        reviews
            .admit(
                &input,
                &verdict(VOTER1, Verdict::Approve),
                &verified(VOTER1),
            )
            .expect("first approval");
        let evaluation_input = evaluation_input(&prestate, &policy, &requirement);
        let pending = reviews
            .evaluate(&evaluation_input, &id(0xc1), 7, &[])
            .expect("one approval cannot meet a two-account floor");
        assert_eq!(pending.status, ReviewEvaluationStatus::Pending);
        assert_eq!(pending.counted_accounts, vec![account(VOTER1)]);

        let mut second_facts = verified(VOTER1);
        second_facts.decision_id = id(0x91);
        reviews
            .admit(&input, &verdict(VOTER1, Verdict::Approve), &second_facts)
            .expect("same-account replacement");
        let still_pending = reviews
            .evaluate(&evaluation_input, &id(0xc1), 7, &[])
            .expect("same account is not a second account");
        assert_eq!(still_pending.status, ReviewEvaluationStatus::Pending);

        reviews
            .admit(
                &input,
                &verdict(VOTER2, Verdict::Approve),
                &verified(VOTER2),
            )
            .expect("second distinct approval");
        let approved = reviews
            .evaluate(&evaluation_input, &id(0xc1), 7, &[])
            .expect("two distinct eligible accounts");
        assert_eq!(approved.status, ReviewEvaluationStatus::Approved);
        assert_eq!(
            approved.approval_assurance,
            Some(ApprovalAssurance::IndependentAccount)
        );
        assert_eq!(
            approved.counted_accounts,
            vec![account(VOTER1), account(VOTER2)]
        );
    }

    #[test]
    // Feature: m4-server-core, Property AT-A-HUM: stronger assurance never silently downgrades
    fn stronger_assurance_fails_without_independent_evidence() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::IsolatedHuman);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::IsolatedHuman);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut reviews = ReviewAdmission::new();
        reviews
            .admit(
                &input,
                &verdict(VOTER1, Verdict::Approve),
                &verified(VOTER1),
            )
            .expect("admission is independent of later quorum evaluation");

        let error = reviews
            .evaluate(
                &evaluation_input(&prestate, &policy, &requirement),
                &id(0xc1),
                7,
                &[],
            )
            .expect_err("missing isolated evidence must fail closed");
        match error {
            ReviewAdmissionError::InsufficientAssurance {
                required,
                established,
                accounts_below_required,
            } => {
                assert_eq!(required, AssuranceLevel::IsolatedHuman);
                assert_ne!(established, ApprovalAssurance::IsolatedDeviceApproval);
                assert_eq!(accounts_below_required, vec![account(VOTER1)]);
            }
            other => panic!("unexpected error {other}"),
        }
    }

    #[test]
    // Feature: m4-server-core, Property AT-15: signed involvement is verified, not trusted away
    fn signed_nonzero_involvement_is_not_counted_and_team_policy_refuses_it() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut involved = verdict(VOTER1, Verdict::Approve);
        involved.involvement = 1;
        let facts = verified(VOTER1);

        let mut team_reviews = ReviewAdmission::new();
        assert!(matches!(
            team_reviews.admit(&input, &involved, &facts),
            Err(ReviewAdmissionError::Codec(_))
        ));
        assert_eq!(team_reviews.history(&ctx(), &id(0xc1), 7), None);

        let mut solo_input = input.clone();
        solo_input.team_policy = false;
        let mut solo_reviews = ReviewAdmission::new();
        solo_reviews
            .admit(&solo_input, &involved, &facts)
            .expect("solo policy may journal a signed involvement claim");
        let evaluation = solo_reviews
            .evaluate(
                &evaluation_input(&prestate, &policy, &requirement),
                &id(0xc1),
                7,
                &[],
            )
            .expect("non-countable involved review");
        assert_eq!(evaluation.status, ReviewEvaluationStatus::Pending);
        assert_eq!(evaluation.counted_accounts, Vec::<[u8; 16]>::new());
    }

    #[test]
    // Feature: m4-server-core, Property AT-14: withdrawal is exact and non-mutating on failure
    fn withdraw_requires_same_accounts_existing_current_verdict() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut reviews = ReviewAdmission::new();
        let withdraw = verdict(VOTER1, Verdict::Withdraw);
        let withdraw_facts = verified(VOTER1);
        assert_eq!(
            reviews.admit(&input, &withdraw, &withdraw_facts),
            Err(ReviewAdmissionError::NoExistingVerdict)
        );
        assert_eq!(reviews.history(&ctx(), &id(0xc1), 7), None);

        reviews
            .admit(
                &input,
                &verdict(VOTER1, Verdict::Approve),
                &verified(VOTER1),
            )
            .expect("approval");
        let mut distinct_withdraw_facts = verified(VOTER1);
        distinct_withdraw_facts.decision_id = id(0x93);
        reviews
            .admit(&input, &withdraw, &distinct_withdraw_facts)
            .expect("withdraw own current verdict");
        let evaluation = reviews
            .evaluate(
                &evaluation_input(&prestate, &policy, &requirement),
                &id(0xc1),
                7,
                &[],
            )
            .expect("withdrawn quorum is absent");
        assert_eq!(evaluation.status, ReviewEvaluationStatus::Pending);
        assert_eq!(evaluation.journal_entries, 2);
    }

    fn isolation_evidence(seed: u8, subject_id: TypedId) -> Vec<AssuranceEvidence> {
        use crate::approval_basis::EvidenceBinding;
        let binding = EvidenceBinding {
            decision_id: verified(seed).decision_id,
            subject_id,
            account: account(seed),
            key: key(seed),
            key_role: Role::OriginalSubject,
            policy_epoch: 3,
        };
        vec![
            AssuranceEvidence::IsolatedKeyProvisioning {
                evidence_id: id(seed.wrapping_add(0x30)),
                binding: binding.clone(),
            },
            AssuranceEvidence::TrustedConfirmation {
                evidence_id: id(seed.wrapping_add(0x20)),
                binding,
            },
        ]
    }

    #[test]
    fn signed_context_is_immutable_across_admission_evaluation_and_retries() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        for action in [Verdict::Approve, Verdict::Veto] {
            let mut reviews = ReviewAdmission::new();
            let input = admission_input(&prestate, &policy, &requirement, &active);
            let vote = verdict(VOTER1, action);
            let facts = verified(VOTER1);
            reviews.admit(&input, &vote, &facts).unwrap();
            let original = reviews.clone();
            let eval = evaluation_input(&prestate, &policy, &requirement);
            for field in 0..5 {
                let mut changed_ctx = ctx();
                let mut changed_policy = policy.clone();
                let mut changed_scope = scope();
                match field {
                    0 => {
                        changed_ctx.policy_epoch += 1;
                        changed_policy.epoch += 1;
                        changed_scope.epoch += 1;
                    }
                    1 => changed_ctx.target_log = [0x42; 16],
                    2 => changed_ctx.journal = [0x43; 16],
                    3 => {
                        changed_ctx.repo = Some([0x44; 16]);
                        changed_policy.repo = changed_ctx.repo;
                        changed_scope.repo = changed_ctx.repo;
                    }
                    _ => {
                        changed_ctx.domain = [0x45; 16];
                        changed_policy.domain = changed_ctx.domain;
                        changed_scope.domain = changed_ctx.domain;
                    }
                }
                let mut changed_eval = eval.clone();
                changed_eval.expected_ctx = changed_ctx.clone();
                changed_eval.policy = &changed_policy;
                changed_eval.scope = changed_scope;
                assert_eq!(
                    reviews.evaluate(&changed_eval, &id(0xc1), 7, &[]),
                    Err(ReviewAdmissionError::ScopeMismatch)
                );
                let mut changed_input = input.clone();
                changed_input.expected_ctx = changed_ctx.clone();
                changed_input.policy = &changed_policy;
                changed_input.scope = changed_scope;
                assert_eq!(
                    reviews.admit(&changed_input, &vote, &facts),
                    Err(ReviewAdmissionError::ScopeMismatch)
                );
                let mut changed_vote = vote.clone();
                changed_vote.ctx = changed_ctx;
                let mut changed_facts = facts.clone();
                changed_facts.decision_id = id(0x99);
                assert_eq!(
                    reviews.admit(&changed_input, &changed_vote, &changed_facts),
                    Err(ReviewAdmissionError::ScopeMismatch)
                );
            }
            assert_eq!(reviews, original);
            assert_eq!(
                reviews.history(&ctx(), &id(0xc1), 7).map(<[_]>::len),
                Some(1)
            );
            let mut other_log = ctx();
            other_log.target_log = [0x55; 16];
            assert_eq!(reviews.history(&other_log, &id(0xc1), 7), None);
            // Retries remain idempotent even when their old generation/expiry is no longer live.
            let mut retry = input.clone();
            retry.open_generation += 1;
            retry.signed_at_ms = 100;
            assert!(reviews.admit(&retry, &vote, &facts).unwrap().duplicate);
            retry.capability_enabled = false;
            assert!(
                matches!(reviews.admit(&retry, &vote, &facts), Err(ReviewAdmissionError::Codec(error)) if error.kind == RecordErrorKind::NotEnabled)
            );
            assert_eq!(reviews, original);
        }
    }

    #[test]
    fn carried_reviews_apply_to_distinct_targets_with_original_evidence_binding() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let active = ProfileSet::all();
        for (carry, relation) in [
            (Carry::NoCodeChange, Relation::NoCodeChange),
            (Carry::TrivialRebase, Relation::TrivialRebase),
        ] {
            for action in [Verdict::Approve, Verdict::Veto] {
                let policy = review_policy(1, &eligible, AssuranceLevel::IsolatedHuman);
                let requirement = decision_requirement(1, &eligible, AssuranceLevel::IsolatedHuman);
                let mut input = admission_input(&prestate, &policy, &requirement, &active);
                input.no_code_change_enabled = true;
                input.trivial_rebase_enabled = true;
                let mut vote = verdict(VOTER1, action);
                vote.carry = carry;
                let mut reviews = ReviewAdmission::new();
                reviews.admit(&input, &vote, &verified(VOTER1)).unwrap();
                let relations = [ReviewCarryRelation::from_replay(
                    vote.candidate.clone(),
                    id(0xc2),
                    scope(),
                    relation,
                )];
                let mut eval = evaluation_input(&prestate, &policy, &requirement);
                eval.carry_relations = &relations;
                eval.no_code_change_enabled = true;
                eval.trivial_rebase_enabled = true;
                let evidence = if action == Verdict::Approve {
                    isolation_evidence(VOTER1, vote.candidate.clone())
                } else {
                    vec![]
                };
                let expected = if action == Verdict::Approve {
                    ReviewEvaluationStatus::Approved
                } else {
                    ReviewEvaluationStatus::Vetoed
                };
                assert_eq!(
                    reviews
                        .evaluate(&eval, &id(0xc2), 7, &evidence)
                        .unwrap()
                        .status,
                    expected
                );
                if action == Verdict::Approve {
                    let wrong_evidence = isolation_evidence(VOTER1, id(0xc2));
                    assert!(
                        matches!(reviews.evaluate(&eval, &id(0xc2), 7, &wrong_evidence), Err(ReviewAdmissionError::Authorization(error)) if error.kind() == AuthorizationErrorKind::InvalidAssuranceEvidence)
                    );
                }
                assert_eq!(
                    reviews.evaluate(&eval, &id(0xc2), 8, &[]).unwrap().status,
                    ReviewEvaluationStatus::Pending
                );
                eval.carry_relations = &[];
                assert_eq!(
                    reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap().status,
                    ReviewEvaluationStatus::Pending
                );
                eval.carry_relations = &relations;
                eval.no_code_change_enabled = false;
                eval.trivial_rebase_enabled = false;
                assert_eq!(
                    reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap().status,
                    ReviewEvaluationStatus::Pending
                );
            }
        }
    }

    #[test]
    fn exact_carry_and_changed_relations_never_authorize_replacements() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let mut reviews = ReviewAdmission::new();
        reviews
            .admit(
                &admission_input(&prestate, &policy, &requirement, &active),
                &verdict(VOTER1, Verdict::Approve),
                &verified(VOTER1),
            )
            .unwrap();
        for relation in [
            Relation::NoCodeChange,
            Relation::TrivialRebase,
            Relation::Changed,
        ] {
            let relations = [ReviewCarryRelation::from_replay(
                id(0xc1),
                id(0xc2),
                scope(),
                relation,
            )];
            let mut eval = evaluation_input(&prestate, &policy, &requirement);
            eval.carry_relations = &relations;
            eval.no_code_change_enabled = true;
            eval.trivial_rebase_enabled = true;
            assert_eq!(
                reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap().status,
                ReviewEvaluationStatus::Pending
            );
        }
    }

    #[test]
    // Feature: m4-server-core, Property AT-14/AT-A-HUM: an expired carried approval cannot release
    fn expired_carried_approval_cannot_release_a_distinct_target() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let mut input = admission_input(&prestate, &policy, &requirement, &active);
        input.no_code_change_enabled = true;
        let mut vote = verdict(VOTER1, Verdict::Approve);
        vote.carry = Carry::NoCodeChange;
        let mut reviews = ReviewAdmission::new();
        reviews.admit(&input, &vote, &verified(VOTER1)).unwrap();

        let source = crate::carry_forward::ReplayedCandidate {
            candidate: vote.candidate.clone(),
            base: crate::merge::TreeSnapshot::new(Vec::new()).unwrap(),
            result: crate::merge::TreeSnapshot::new(Vec::new()).unwrap(),
        };
        let target = crate::carry_forward::ReplayedCandidate {
            candidate: id(0xc2),
            base: source.base.clone(),
            result: source.result.clone(),
        };
        let replayed_carry =
            crate::carry_forward::replay_carry_forward(&crate::carry_forward::CarryForwardInput {
                source: &source,
                target: &target,
                policy: &policy,
                scope: scope(),
                no_code_change_enabled: true,
                trivial_rebase_enabled: false,
            })
            .unwrap();
        let relations = [replayed_carry];
        let mut eval = evaluation_input(&prestate, &policy, &requirement);
        eval.carry_relations = &relations;
        eval.no_code_change_enabled = true;
        assert_eq!(
            reviews.evaluate(&eval, &id(0xc3), 7, &[]),
            Err(ReviewAdmissionError::CarryNotPermitted)
        );
        let wrong_scope = [ReviewCarryRelation::from_replay(
            vote.candidate.clone(),
            id(0xc2),
            PolicyScope {
                epoch: 4,
                ..scope()
            },
            Relation::NoCodeChange,
        )];
        eval.carry_relations = &wrong_scope;
        assert_eq!(
            reviews.evaluate(&eval, &id(0xc2), 7, &[]),
            Err(ReviewAdmissionError::CarryNotPermitted)
        );
        eval.carry_relations = &relations;
        eval.window = AcceptanceWindow {
            lower_ms: 20,
            upper_ms: 30,
        };
        assert_eq!(
            reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap().status,
            ReviewEvaluationStatus::Approved
        );

        eval.window.upper_ms = 31;
        let expired = reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap();
        assert_eq!(expired.status, ReviewEvaluationStatus::Pending);
        assert_eq!(expired.counted_accounts, Vec::<[u8; 16]>::new());
    }

    #[test]
    fn public_decision_evaluators_cannot_bypass_mandatory_review_gate() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let decision = DecisionWitness {
            account: account(VOTER1),
            key: key(VOTER1),
            role: Role::OriginalSubject,
            attribution: DecisionAttribution::Human,
            decision_id: verified(VOTER1).decision_id,
            subject_id: id(0xc1),
        };
        let decisions = [decision];
        let input = DecisionEvaluationInput {
            prestate: &prestate,
            policy: &policy,
            scope: scope(),
            requirement: &requirement,
            involvement: involvement(),
            window: window(),
            subject_id: id(0xc1),
            decisions: &decisions,
            assurance_evidence: &[],
        };
        assert_eq!(
            crate::hard_authorization::evaluate_human_decision_basis(input.clone())
                .unwrap_err()
                .kind(),
            AuthorizationErrorKind::UnsupportedPolicyFeature
        );
        assert_eq!(
            crate::hard_authorization::evaluate_human_decisions(input)
                .unwrap_err()
                .kind(),
            AuthorizationErrorKind::UnsupportedPolicyFeature
        );
        let active = ProfileSet::all();
        let mut reviews = ReviewAdmission::new();
        reviews
            .admit(
                &admission_input(&prestate, &policy, &requirement, &active),
                &verdict(VOTER1, Verdict::Approve),
                &verified(VOTER1),
            )
            .unwrap();
        let mut eval = evaluation_input(&prestate, &policy, &requirement);
        assert_eq!(
            reviews.evaluate(&eval, &id(0xc1), 7, &[]).unwrap().status,
            ReviewEvaluationStatus::Approved
        );
        eval.capability_enabled = false;
        assert!(
            matches!(reviews.evaluate(&eval, &id(0xc1), 7, &[]), Err(ReviewAdmissionError::Codec(error)) if error.kind == RecordErrorKind::NotEnabled)
        );
    }

    #[test]
    fn veto_expiry_must_precede_the_entire_acceptance_interval() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1), account(VOTER2)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut reviews = ReviewAdmission::new();
        reviews
            .admit(&input, &verdict(VOTER1, Verdict::Veto), &verified(VOTER1))
            .unwrap();
        let mut approve = verdict(VOTER2, Verdict::Approve);
        approve.expires_ms = 100;
        reviews.admit(&input, &approve, &verified(VOTER2)).unwrap();
        let mut eval = evaluation_input(&prestate, &policy, &requirement);
        for lower in [20, 30] {
            eval.window = AcceptanceWindow {
                lower_ms: lower,
                upper_ms: 40,
            };
            assert_eq!(
                reviews.evaluate(&eval, &id(0xc1), 7, &[]).unwrap().status,
                ReviewEvaluationStatus::Vetoed
            );
        }
        eval.window.lower_ms = 31;
        assert_eq!(
            reviews.evaluate(&eval, &id(0xc1), 7, &[]).unwrap().status,
            ReviewEvaluationStatus::Approved
        );
    }

    #[test]
    fn ordinary_hold_cannot_supply_a_mandatory_review_requirement() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let mut policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let mut ordinary = policy.rules[1].clone();
        if let Rule::Hold {
            review_required,
            eligible,
            ..
        } = &mut ordinary
        {
            *review_required = false;
            *eligible = vec![account(VOTER2)];
        }
        policy.rules.push(ordinary);
        let wrong_requirement =
            decision_requirement(1, &[account(VOTER2)], AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let mut reviews = ReviewAdmission::new();
        assert_eq!(
            reviews.admit(
                &admission_input(&prestate, &policy, &wrong_requirement, &active),
                &verdict(VOTER2, Verdict::Approve),
                &verified(VOTER2)
            ),
            Err(ReviewAdmissionError::RequirementMismatch)
        );
        assert_eq!(
            reviews.evaluate(
                &evaluation_input(&prestate, &policy, &wrong_requirement),
                &id(0xc1),
                7,
                &[]
            ),
            Err(ReviewAdmissionError::RequirementMismatch)
        );
        reviews
            .admit(
                &admission_input(&prestate, &policy, &requirement, &active),
                &verdict(VOTER1, Verdict::Approve),
                &verified(VOTER1),
            )
            .unwrap();
        assert_eq!(
            reviews
                .evaluate(
                    &evaluation_input(&prestate, &policy, &requirement),
                    &id(0xc1),
                    7,
                    &[]
                )
                .unwrap()
                .status,
            ReviewEvaluationStatus::Approved
        );
    }

    #[test]
    fn stale_authority_does_not_block_fresh_quorum_and_malformed_evidence_is_refused() {
        let prestate = prestate();
        let revoked = revocation_prestate();
        assert!(!revoked.replayed_key(&key(VOTER1)).unwrap().active);
        let eligible = vec![account(VOTER1), account(VOTER2)];
        let policy = review_policy(1, &eligible, AssuranceLevel::IsolatedHuman);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::IsolatedHuman);
        let active = ProfileSet::all();
        for action in [Verdict::Approve, Verdict::Veto] {
            let input = admission_input(&prestate, &policy, &requirement, &active);
            let mut reviews = ReviewAdmission::new();
            reviews
                .admit(&input, &verdict(VOTER1, action), &verified(VOTER1))
                .unwrap();
            reviews
                .admit(
                    &input,
                    &verdict(VOTER2, Verdict::Approve),
                    &verified(VOTER2),
                )
                .unwrap();
            let mut evidence = isolation_evidence(VOTER2, id(0xc1));
            if action == Verdict::Approve {
                evidence.extend(isolation_evidence(VOTER1, id(0xc1)));
            }
            let eval = evaluation_input(&revoked, &policy, &requirement);
            let result = reviews.evaluate(&eval, &id(0xc1), 7, &evidence).unwrap();
            assert_eq!(result.status, ReviewEvaluationStatus::Approved);
            assert_eq!(result.counted_accounts, vec![account(VOTER2)]);
            assert_eq!(reviews.history(&ctx(), &id(0xc1), 7).unwrap().len(), 2);
            let mut policy = policy.clone();
            if let Rule::Hold { eligible, .. } = &mut policy.rules[1] {
                *eligible = vec![account(VOTER2)];
            }
            let requirement =
                decision_requirement(1, &[account(VOTER2)], AssuranceLevel::IsolatedHuman);
            let mut eval = evaluation_input(&prestate, &policy, &requirement);
            assert_eq!(
                reviews
                    .evaluate(&eval, &id(0xc1), 7, &evidence)
                    .unwrap()
                    .status,
                ReviewEvaluationStatus::Approved
            );
            eval.involvement.delegator_account = Some(account(VOTER1));
            assert_eq!(
                reviews
                    .evaluate(&eval, &id(0xc1), 7, &evidence)
                    .unwrap()
                    .status,
                ReviewEvaluationStatus::Approved
            );
            if action == Verdict::Approve {
                if let AssuranceEvidence::TrustedConfirmation { binding, .. } =
                    evidence.last_mut().unwrap()
                {
                    binding.policy_epoch += 1;
                }
                assert!(
                    matches!(reviews.evaluate(&eval, &id(0xc1), 7, &evidence), Err(ReviewAdmissionError::Authorization(error)) if error.kind() == AuthorizationErrorKind::InvalidAssuranceEvidence)
                );
            }
        }
    }

    #[test]
    fn reversed_windows_fail_before_any_admission_or_evaluation_result() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let invalid = AcceptanceWindow {
            lower_ms: 25,
            upper_ms: 20,
        };
        for action in [None, Some(Verdict::Approve), Some(Verdict::Veto)] {
            let mut reviews = ReviewAdmission::new();
            let mut input = admission_input(&prestate, &policy, &requirement, &active);
            if let Some(action) = action {
                reviews
                    .admit(&input, &verdict(VOTER1, action), &verified(VOTER1))
                    .unwrap();
            }
            let before = reviews.clone();
            input.window = invalid;
            assert!(
                matches!(reviews.admit(&input, &verdict(VOTER1, Verdict::Approve), &verified(VOTER1)), Err(ReviewAdmissionError::Authorization(error)) if error.kind() == AuthorizationErrorKind::InvalidWindow)
            );
            assert_eq!(reviews, before);
            let mut eval = evaluation_input(&prestate, &policy, &requirement);
            eval.window = invalid;
            assert!(
                matches!(reviews.evaluate(&eval, &id(0xc1), 7, &[]), Err(ReviewAdmissionError::Authorization(error)) if error.kind() == AuthorizationErrorKind::InvalidWindow)
            );
        }
    }

    #[test]
    fn carried_and_target_reviews_share_quorum_and_latest_withdrawals_win() {
        let prestate = prestate();
        let eligible = vec![account(VOTER1), account(VOTER2)];
        let policy = review_policy(2, &eligible, AssuranceLevel::IndependentAccount);
        let requirement = decision_requirement(2, &eligible, AssuranceLevel::IndependentAccount);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut source = verdict(VOTER1, Verdict::Approve);
        source.carry = Carry::NoCodeChange;
        let mut carry_input = input.clone();
        carry_input.no_code_change_enabled = true;
        let mut reviews = ReviewAdmission::new();
        reviews
            .admit(&carry_input, &source, &verified(VOTER1))
            .unwrap();
        let mut target = verdict(VOTER2, Verdict::Approve);
        target.candidate = id(0xc2);
        reviews.admit(&input, &target, &verified(VOTER2)).unwrap();
        let relations = [ReviewCarryRelation::from_replay(
            id(0xc1),
            id(0xc2),
            scope(),
            Relation::NoCodeChange,
        )];
        let mut eval = evaluation_input(&prestate, &policy, &requirement);
        eval.carry_relations = &relations;
        eval.no_code_change_enabled = true;
        let result = reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap();
        assert_eq!(result.status, ReviewEvaluationStatus::Approved);
        assert_eq!(result.counted_accounts, eligible);
        // A direct target verdict supersedes the carried verdict by journal order.
        let mut replacement = source.clone();
        replacement.candidate = id(0xc2);
        replacement.carry = Carry::Exact;
        replacement.verdict = Verdict::Veto;
        let mut facts = verified(VOTER1);
        facts.decision_id = id(0x81);
        reviews.admit(&input, &replacement, &facts).unwrap();
        assert_eq!(
            reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap().status,
            ReviewEvaluationStatus::Vetoed
        );
        replacement.verdict = Verdict::Withdraw;
        facts.decision_id = id(0x82);
        reviews.admit(&input, &replacement, &facts).unwrap();
        let result = reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap();
        assert_eq!(result.status, ReviewEvaluationStatus::Pending);
        assert_eq!(result.counted_accounts, vec![account(VOTER2)]);
        assert_eq!(
            reviews.current_verdict_id(&ctx(), &id(0xc2), 7, &account(VOTER1)),
            None
        );
        // A withdrawal of the original subject also invalidates carry from it.
        let mut withdrawn = source;
        withdrawn.verdict = Verdict::Withdraw;
        facts.decision_id = id(0x83);
        reviews.admit(&carry_input, &withdrawn, &facts).unwrap();
        assert_eq!(
            reviews.evaluate(&eval, &id(0xc3), 7, &[]),
            Err(ReviewAdmissionError::CarryNotPermitted)
        );
        assert_eq!(reviews.history(&ctx(), &id(0xc1), 7).unwrap().len(), 2);
    }

    #[test]
    fn expired_signing_keys_invalidate_vetoes_and_do_not_poison_approval_quorum() {
        let prestate = replay_fixture(&roster_fixture_with_voter1_expiry(200));
        let eligible = vec![account(VOTER1), account(VOTER2)];
        let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
        let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
        let active = ProfileSet::all();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        for action in [Verdict::Veto, Verdict::Approve] {
            let mut reviews = ReviewAdmission::new();
            let mut vote = verdict(VOTER1, action);
            vote.expires_ms = 500;
            reviews.admit(&input, &vote, &verified(VOTER1)).unwrap();
            let mut fresh = verdict(VOTER2, Verdict::Approve);
            fresh.expires_ms = 500;
            reviews.admit(&input, &fresh, &verified(VOTER2)).unwrap();
            let mut eval = evaluation_input(&prestate, &policy, &requirement);
            eval.window = AcceptanceWindow {
                lower_ms: 190,
                upper_ms: 210,
            };
            let result = reviews.evaluate(&eval, &id(0xc1), 7, &[]).unwrap();
            assert_eq!(result.status, ReviewEvaluationStatus::Approved);
            assert_eq!(result.counted_accounts, vec![account(VOTER2)]);
            assert_eq!(result.journal_entries, 2);
        }
    }
}
