//! Sans-I/O hold lifecycle transitions (task 2.11).
//!
//! A hold is journal-derived state for one immutable subject and generation.
//! This reducer never treats a receipt as intrinsically authoritative: the
//! server-generated [`HoldSubject`] and [`PolicyReceipt`] shapes are checked,
//! votes must name the exact subject ID and open generation, and affirmative
//! human authority is re-evaluated through [`evaluate_human_decisions`] at the
//! exact pre-state supplied by the caller.
//!
//! There is deliberately no accept effect in this module. Successful release
//! produces [`TransitionEffect::ReenterPrepare`] for a full fresh recheck. A
//! result-1 receipt is always [`HoldError::DirectAcceptance`]. Expiry produces
//! the terminal expired receipt and can never become acceptance. A safety
//! denial (`hard deny` at re-evaluation) is terminal and cannot be vetoed or
//! released by accumulated approvals.

use std::collections::BTreeMap;
use std::fmt;

use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::approval_basis::{
    ApprovalAssurance, AssuranceEvidence, AssuranceLevel, AssuranceSatisfaction,
};
use pqvcs_server_identity::hard_authorization::{
    evaluate_human_decision_basis, AcceptanceWindow, AuthorizationError, DecisionEvaluationInput,
    DecisionPurpose, DecisionRequirement, DecisionWitness, HoldRequirement, Involvement,
    PolicyScope,
};
use pqvcs_server_identity::identity_replay::Prestate;
use pqvcs_server_ops::hold_approval::{HoldApproval, Vote};
use pqvcs_server_ops::hold_subject::HoldSubject;
use pqvcs_server_ops::policy_receipt::{DecisionTuple, PolicyReceipt, Provenance};
use pqvcs_wire::policy::Policy;

/// Terminal outcome of one hold generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum TerminalOutcome {
    /// All required release authority was established; re-enter preparation.
    Eligible,
    /// A current veto vote cancelled the hold.
    Vetoed,
    /// The hold deadline passed before release.
    Expired,
    /// The candidate changed, so this immutable subject/generation ended.
    Superseded,
    /// The proposer cancelled the uncommitted request.
    Canceled,
    /// A hard-deny safety stop was established; no vote can release it.
    SafetyDenied,
}

impl TerminalOutcome {
    /// `policyreceipt/v1` result discriminant.
    #[doc(hidden)]
    pub const fn result(self) -> u64 {
        match self {
            Self::Eligible => 3,
            Self::Vetoed | Self::SafetyDenied => 4,
            Self::Expired => 5,
            Self::Superseded => 6,
            Self::Canceled => 7,
        }
    }

    fn reason(self, subject_reason: u64) -> u64 {
        match self {
            Self::Eligible => 0,
            Self::Vetoed => 9,
            Self::Expired => 11,
            Self::Superseded => 8,
            Self::Canceled => 10,
            Self::SafetyDenied => subject_reason,
        }
    }
}

/// What a terminal hold transition does to the attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum TransitionEffect {
    /// Queue the exact unchanged subject for a complete fresh preparation and
    /// re-evaluation. This is not acceptance and moves no main head.
    ReenterPrepare,
    /// Reject the attempt for this generation.
    Reject,
}

impl TransitionEffect {
    const fn of(outcome: TerminalOutcome) -> Self {
        match outcome {
            TerminalOutcome::Eligible => Self::ReenterPrepare,
            TerminalOutcome::Vetoed
            | TerminalOutcome::Expired
            | TerminalOutcome::Superseded
            | TerminalOutcome::Canceled
            | TerminalOutcome::SafetyDenied => Self::Reject,
        }
    }
}

/// Exact lifecycle refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum HoldError {
    /// A client supplied the server-generated subject or receipt.
    ClientSupplied,
    /// The open inputs do not form one exact subject/digest/requirement binding.
    InvalidOpenBinding,
    /// A vote or receipt names another subject, context, candidate or policy.
    SubjectMismatch,
    /// A vote or receipt names another generation.
    StaleGeneration,
    /// Withdraw was offered without an existing current vote by that account.
    NoExistingVote,
    /// The voter is the proposer, the subject account or a relevant delegator.
    IneligibleVoter,
    /// A different terminal transition already exists for this generation.
    TerminalAlready {
        /// Outcome already installed.
        existing: TerminalOutcome,
        /// Outcome now requested.
        requested: TerminalOutcome,
    },
    /// A hold lifecycle receipt attempted result 1 (allow). Held subjects must
    /// re-enter prepare and can never directly accept.
    DirectAcceptance,
    /// The release interval overlaps the deadline, so expiry is indeterminate.
    TimeIndeterminate,
    /// The deadline has not yet been reached.
    NotExpired,
    /// No current veto exists to journal as a veto outcome.
    NoVeto,
    /// The cancelling account is not the proposer.
    NotCanceller,
    /// The candidate did not change, so supersession is false.
    NotSuperseded,
    /// A witness does not match the exact current approve vote it claims.
    VoteWitnessMismatch,
    /// Signed human authority failed at the exact replayed pre-state.
    Authorization(AuthorizationError),
    /// The assurance floor of a stronger protected policy is unmet. The hold
    /// remains pending; expiry, not downgrade or solo override, ends it.
    InsufficientAssurance {
        /// Assurance required by signed policy.
        required: AssuranceLevel,
        /// Strongest lower assurance established by the valid approval quorum.
        established: ApprovalAssurance,
        /// Distinct counted accounts below the required assurance level.
        accounts_below_required: Vec<[u8; 16]>,
    },
    /// A policy receipt is malformed for the lifecycle transition it claims.
    InvalidReceipt,
}

impl HoldError {
    /// Stable machine-readable refusal code.
    #[doc(hidden)]
    pub fn code(&self) -> &'static str {
        match self {
            Self::ClientSupplied => "ERR_HOLD_CLIENT_SUPPLIED",
            Self::InvalidOpenBinding => "ERR_HOLD_INVALID_OPEN_BINDING",
            Self::SubjectMismatch => "ERR_HOLD_SUBJECT_MISMATCH",
            Self::StaleGeneration => "ERR_HOLD_STALE_GENERATION",
            Self::NoExistingVote => "ERR_HOLD_NO_EXISTING_VOTE",
            Self::IneligibleVoter => "ERR_HOLD_INELIGIBLE_VOTER",
            Self::TerminalAlready { .. } => "ERR_HOLD_TERMINAL_ALREADY",
            Self::DirectAcceptance => "ERR_HOLD_DIRECT_ACCEPTANCE",
            Self::TimeIndeterminate => "ERR_HOLD_TIME_INDETERMINATE",
            Self::NotExpired => "ERR_HOLD_NOT_EXPIRED",
            Self::NoVeto => "ERR_HOLD_NO_VETO",
            Self::NotCanceller => "ERR_HOLD_NOT_CANCELLER",
            Self::NotSuperseded => "ERR_HOLD_NOT_SUPERSEDED",
            Self::VoteWitnessMismatch => "ERR_HOLD_VOTE_WITNESS_MISMATCH",
            Self::Authorization(_) => "ERR_HOLD_AUTHORIZATION",
            Self::InsufficientAssurance { .. } => "ERR_HOLD_INSUFFICIENT_ASSURANCE",
            Self::InvalidReceipt => "ERR_HOLD_INVALID_RECEIPT",
        }
    }
}

impl fmt::Display for HoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TerminalAlready {
                existing,
                requested,
            } => write!(
                f,
                "{} existing {existing:?} requested {requested:?}",
                self.code()
            ),
            Self::Authorization(error) => write!(f, "{} {error}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for HoldError {}

/// Inputs needed to open one journal-derived hold generation.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct OpenHoldInput {
    /// Server-generated hold subject.
    pub subject: HoldSubject,
    /// Typed ID of the exact encoded subject payload, supplied by the caller's
    /// pinned hash implementation.
    pub subject_id: TypedId,
    /// Raw native digest of the exact encoded subject payload.
    pub subject_digest: Vec<u8>,
    /// Conjunctive requirements produced by hard authorization.
    pub requirements: Vec<HoldRequirement>,
    /// Accounts excluded by involvement: proposer, subject author and every
    /// relevant delegator.
    pub excluded_voters: Vec<[u8; 16]>,
    /// Account allowed to cancel its own uncommitted request.
    pub proposer_account: [u8; 16],
    /// Who supplied the subject bytes.
    pub provenance: Provenance,
}

/// A successfully opened hold plus its generated opening receipt.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct OpenedHold {
    /// Open lifecycle state.
    pub lifecycle: HoldLifecycle,
    /// Generated result-2 receipt for the durable hold opening.
    pub opening_receipt: PolicyReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VoteRecord {
    vote: Vote,
    vote_id: TypedId,
}

/// A receipt-bearing terminal transition.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct TerminalRecord {
    /// Installed outcome.
    pub outcome: TerminalOutcome,
    /// Exact generated policy receipt for the transition.
    pub receipt: PolicyReceipt,
    /// Evidence-bound assurance reported for an affirmative release, when one
    /// was evaluated. This metadata is orthogonal to the receipt result.
    pub approval_assurance: Option<ApprovalAssurance>,
}

/// Output of one terminal transition.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct HoldTransition {
    /// Outcome installed or exactly redelivered.
    pub outcome: TerminalOutcome,
    /// Generated receipt to journal or return on duplicate lookup.
    pub receipt: PolicyReceipt,
    /// Attempt effect. This type intentionally has no accept variant.
    pub effect: TransitionEffect,
    /// Evidence-bound assurance reported for an affirmative release. It is
    /// absent for veto, expiry, supersession, cancellation and safety denial.
    pub approval_assurance: Option<ApprovalAssurance>,
    /// Whether this was byte-identical redelivery of an already installed outcome.
    pub duplicate: bool,
}

/// Signature-verified witness for one exact current approve vote.
///
/// Signature verification itself remains outside this sans-I/O reducer. The
/// witness must already have been bound to the exact payload whose typed ID is
/// `vote_id`; this reducer checks that the vote is current, approves the exact
/// subject and names the same account before counting it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReleaseVoteWitness {
    /// Typed ID of the exact current `holdapproval/v1` payload.
    pub vote_id: TypedId,
    /// Hard-authorization witness for that exact payload.
    pub witness: DecisionWitness,
}

/// Inputs for evaluating release at the exact final decision pre-state.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct ReleaseContext<'a> {
    /// Exact replayed journal/roster pre-state.
    pub prestate: &'a Prestate,
    /// Exact signed prior policy preimage.
    pub policy: &'a Policy,
    /// Expected policy scope/epoch.
    pub scope: PolicyScope,
    /// Involvement exclusions.
    pub involvement: Involvement,
    /// Final acceptance interval.
    pub window: AcceptanceWindow,
    /// Candidate being re-evaluated.
    pub candidate: TypedId,
    /// Signature-verified witnesses for current approve votes.
    pub witnesses: &'a [ReleaseVoteWitness],
    /// Exact authenticated assurance-evidence closure for those decisions.
    /// No entry is needed for ordinary cooperative device signatures.
    pub assurance_evidence: &'a [AssuranceEvidence],
    /// Whether the fresh hard-authorization re-evaluation found a hard deny.
    /// A hard deny is a non-vetoable safety stop.
    pub safety_denied: bool,
}

/// Classification of a lifecycle receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum ReceiptClass {
    /// Result-2 opening receipt; non-terminal.
    Opening,
    /// Terminal transition receipt.
    Terminal(TerminalOutcome),
}

/// Lifecycle state for one hold generation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct HoldLifecycle {
    subject: HoldSubject,
    subject_id: TypedId,
    subject_digest: Vec<u8>,
    requirements: Vec<HoldRequirement>,
    excluded_voters: Vec<[u8; 16]>,
    proposer_account: [u8; 16],
    votes: BTreeMap<[u8; 16], VoteRecord>,
    terminal: Option<TerminalRecord>,
}

fn weaker_assurance(left: ApprovalAssurance, right: ApprovalAssurance) -> ApprovalAssurance {
    if left.positive_rank().unwrap_or(0) <= right.positive_rank().unwrap_or(0) {
        left
    } else {
        right
    }
}

fn trigger_reason(trigger: pqvcs_server_identity::hard_authorization::HoldTrigger) -> u64 {
    use pqvcs_server_identity::hard_authorization::HoldTrigger;
    match trigger {
        HoldTrigger::MassDelete => 1,
        HoldTrigger::ProtectedPath => 2,
        HoldTrigger::CiPath => 3,
        HoldTrigger::Rewrite => 4,
        HoldTrigger::Secret => 5,
        HoldTrigger::MissingEvidence => 7,
    }
}

fn valid_id(id: &TypedId) -> bool {
    id.digest.len() == id.alg.width()
}

impl HoldLifecycle {
    /// Opens a hold after validating the server-generated exact subject binding.
    #[doc(hidden)]
    pub fn open(input: OpenHoldInput) -> Result<OpenedHold, HoldError> {
        if input.subject.admit(input.provenance).is_err() {
            return Err(HoldError::ClientSupplied);
        }
        let valid_open = input.subject.generation != 0
            && valid_id(&input.subject_id)
            && input.subject_id.digest == input.subject_digest
            && !input.requirements.is_empty();
        if !valid_open {
            return Err(HoldError::InvalidOpenBinding);
        }
        let mut lowest_reason: Option<u64> = None;
        for requirement in &input.requirements {
            let reason = trigger_reason(requirement.trigger);
            lowest_reason = Some(lowest_reason.map_or(reason, |old| old.min(reason)));
        }
        if lowest_reason != Some(input.subject.reason) {
            return Err(HoldError::InvalidOpenBinding);
        }

        let lifecycle = Self {
            subject: input.subject,
            subject_id: input.subject_id,
            subject_digest: input.subject_digest,
            requirements: input.requirements,
            excluded_voters: input.excluded_voters,
            proposer_account: input.proposer_account,
            votes: BTreeMap::new(),
            terminal: None,
        };
        let opening_receipt = lifecycle.receipt(2, lifecycle.subject.reason, Vec::new());
        Ok(OpenedHold {
            lifecycle,
            opening_receipt,
        })
    }

    /// The exact subject payload ID votes must name.
    #[doc(hidden)]
    pub const fn subject_id(&self) -> &TypedId {
        &self.subject_id
    }

    /// The installed terminal record, if this generation is closed.
    #[doc(hidden)]
    pub const fn terminal(&self) -> Option<&TerminalRecord> {
        self.terminal.as_ref()
    }

    /// Applies one already signature-admitted vote projection.
    ///
    /// Only the latest vote per account is retained. Votes are evidence for a
    /// later decision cut; they do not mutate main and do not release the hold.
    #[doc(hidden)]
    pub fn apply_vote(
        &mut self,
        approval: &HoldApproval,
        vote_id: TypedId,
    ) -> Result<(), HoldError> {
        if let Some(record) = &self.terminal {
            return Err(HoldError::TerminalAlready {
                existing: record.outcome,
                requested: TerminalOutcome::Vetoed,
            });
        }
        if approval.subject != self.subject_id || !valid_id(&vote_id) {
            return Err(HoldError::SubjectMismatch);
        }
        if approval.generation != self.subject.generation {
            return Err(HoldError::StaleGeneration);
        }
        if approval.ctx != self.subject.ctx {
            return Err(HoldError::SubjectMismatch);
        }
        approval
            .check_eligible(&self.excluded_voters)
            .map_err(|_| HoldError::IneligibleVoter)?;
        match approval.vote {
            Vote::Approve | Vote::Veto => {
                self.votes.insert(
                    approval.account,
                    VoteRecord {
                        vote: approval.vote,
                        vote_id,
                    },
                );
            }
            Vote::Withdraw => {
                let existing = self
                    .votes
                    .get(&approval.account)
                    .ok_or(HoldError::NoExistingVote)?;
                if existing.vote != Vote::Approve {
                    return Err(HoldError::NoExistingVote);
                }
                self.votes.remove(&approval.account);
            }
        }
        Ok(())
    }

    /// Installs the veto outcome when a current veto exists at the decision cut.
    #[doc(hidden)]
    pub fn decide_veto(&mut self) -> Result<HoldTransition, HoldError> {
        if !self.votes.values().any(|record| record.vote == Vote::Veto) {
            return Err(HoldError::NoVeto);
        }
        let used = self.vote_ids_for(Vote::Veto);
        self.finish(TerminalOutcome::Vetoed, used)
    }

    /// Expires the hold if the complete decision interval is at or after the
    /// deadline. An overlap is indeterminate and causes no mutation.
    #[doc(hidden)]
    pub fn expire(&mut self, window: AcceptanceWindow) -> Result<HoldTransition, HoldError> {
        if let Some(record) = &self.terminal {
            return self.repeat_or_conflict(record.clone(), TerminalOutcome::Expired);
        }
        if window.lower_ms > window.upper_ms {
            return Err(HoldError::TimeIndeterminate);
        }
        if window.lower_ms < self.subject.deadline_ms {
            if window.upper_ms >= self.subject.deadline_ms {
                return Err(HoldError::TimeIndeterminate);
            }
            return Err(HoldError::NotExpired);
        }
        self.finish(TerminalOutcome::Expired, Vec::new())
    }

    /// Cancels the proposer's own uncommitted request.
    #[doc(hidden)]
    pub fn cancel(&mut self, account: [u8; 16]) -> Result<HoldTransition, HoldError> {
        if account != self.proposer_account {
            return Err(HoldError::NotCanceller);
        }
        self.finish(TerminalOutcome::Canceled, Vec::new())
    }

    /// Supersedes this immutable subject when the candidate changed. Votes are
    /// deliberately not carried into any replacement subject or generation.
    #[doc(hidden)]
    pub fn supersede(&mut self, candidate: &TypedId) -> Result<HoldTransition, HoldError> {
        if *candidate == self.subject.candidate {
            return Err(HoldError::NotSuperseded);
        }
        self.finish(TerminalOutcome::Superseded, Vec::new())
    }

    /// Evaluates release authority and, only on success, queues the exact
    /// unchanged subject for a full fresh preparation. This method cannot emit
    /// acceptance: its successful effect is always [`TransitionEffect::ReenterPrepare`].
    #[doc(hidden)]
    pub fn release(&mut self, input: ReleaseContext<'_>) -> Result<HoldTransition, HoldError> {
        if let Some(record) = &self.terminal {
            return self.repeat_or_conflict(record.clone(), TerminalOutcome::Eligible);
        }
        self.subject
            .check_current(&input.candidate, self.subject.generation)
            .map_err(|_| HoldError::SubjectMismatch)?;
        if input.safety_denied {
            return self.finish(TerminalOutcome::SafetyDenied, Vec::new());
        }
        if input.window.lower_ms > input.window.upper_ms {
            return Err(HoldError::TimeIndeterminate);
        }
        if input.window.lower_ms >= self.subject.deadline_ms {
            return self.finish(TerminalOutcome::Expired, Vec::new());
        }
        if input.window.upper_ms >= self.subject.deadline_ms {
            return Err(HoldError::TimeIndeterminate);
        }
        if self.votes.values().any(|record| record.vote == Vote::Veto) {
            let used = self.vote_ids_for(Vote::Veto);
            return self.finish(TerminalOutcome::Vetoed, used);
        }

        let mut witnesses_by_id = BTreeMap::new();
        for release_witness in input.witnesses {
            if witnesses_by_id
                .insert(
                    release_witness.vote_id.clone(),
                    release_witness.witness.clone(),
                )
                .is_some()
            {
                return Err(HoldError::VoteWitnessMismatch);
            }
        }
        let mut decisions = Vec::new();
        let mut used_votes = Vec::new();
        for (account, record) in &self.votes {
            if record.vote != Vote::Approve {
                continue;
            }
            let Some(witness) = witnesses_by_id.get(&record.vote_id) else {
                return Err(HoldError::VoteWitnessMismatch);
            };
            if witness.account != *account {
                return Err(HoldError::VoteWitnessMismatch);
            }
            decisions.push(witness.clone());
            used_votes.push(record.vote_id.clone());
        }
        if decisions.is_empty() {
            return Err(HoldError::VoteWitnessMismatch);
        }

        let mut release_assurance = None;
        for requirement in &self.requirements {
            let decision_requirement = DecisionRequirement {
                threshold: requirement.threshold,
                eligible: requirement.eligible.clone(),
                assurance: requirement.assurance,
                purpose: DecisionPurpose::Hold,
            };
            let evaluation = evaluate_human_decision_basis(DecisionEvaluationInput {
                prestate: input.prestate,
                policy: input.policy,
                scope: input.scope,
                requirement: &decision_requirement,
                involvement: input.involvement,
                window: input.window,
                subject_id: self.subject_id.clone(),
                decisions: &decisions,
                assurance_evidence: input.assurance_evidence,
            })
            .map_err(HoldError::Authorization)?;
            if let AssuranceSatisfaction::MissingEvidence {
                required,
                established,
                accounts_below_required,
            } = evaluation.basis.satisfaction
            {
                return Err(HoldError::InsufficientAssurance {
                    required,
                    established,
                    accounts_below_required,
                });
            }
            release_assurance = Some(match release_assurance {
                Some(current) => weaker_assurance(current, evaluation.outcome.approval_assurance),
                None => evaluation.outcome.approval_assurance,
            });
        }
        used_votes.sort();
        self.finish_with_assurance(TerminalOutcome::Eligible, used_votes, release_assurance)
    }

    /// Verifies the lifecycle shape of a generated receipt for this subject.
    ///
    /// This is binding validation, not a substitute for event/package proof.
    /// Result 1 is always refused, result 2 is the opening shape, and terminal
    /// results must use their exact outcome/reason pair. If this generation is
    /// already terminal, terminal receipts must byte-for-byte equal the installed
    /// deterministic receipt.
    #[doc(hidden)]
    pub fn verify_receipt(&self, receipt: &PolicyReceipt) -> Result<ReceiptClass, HoldError> {
        if receipt.ctx != self.subject.ctx
            || receipt.request != self.subject.request
            || receipt.candidate != self.subject.candidate
            || receipt.policy != self.subject.policy
        {
            return Err(HoldError::SubjectMismatch);
        }
        if receipt.decision.generation != self.subject.generation {
            return Err(HoldError::StaleGeneration);
        }
        if receipt.decision.hold_subject != self.subject_digest {
            return Err(HoldError::SubjectMismatch);
        }
        if receipt.decision.result == 1 {
            return Err(HoldError::DirectAcceptance);
        }
        let outcome = match receipt.decision.result {
            2 if receipt.decision.reason == self.subject.reason
                && receipt.decision.used_votes.is_empty() =>
            {
                return Ok(ReceiptClass::Opening);
            }
            3 if receipt.decision.reason == 0 => TerminalOutcome::Eligible,
            4 if receipt.decision.reason == 9 => TerminalOutcome::Vetoed,
            4 if receipt.decision.reason == self.subject.reason => TerminalOutcome::SafetyDenied,
            5 if receipt.decision.reason == 11 => TerminalOutcome::Expired,
            6 if receipt.decision.reason == 8 => TerminalOutcome::Superseded,
            7 if receipt.decision.reason == 10 => TerminalOutcome::Canceled,
            _ => return Err(HoldError::InvalidReceipt),
        };
        if let Some(record) = &self.terminal {
            if record.receipt != *receipt || record.outcome != outcome {
                return Err(HoldError::InvalidReceipt);
            }
        }
        Ok(ReceiptClass::Terminal(outcome))
    }

    fn repeat_or_conflict(
        &self,
        record: TerminalRecord,
        requested: TerminalOutcome,
    ) -> Result<HoldTransition, HoldError> {
        if record.outcome == requested {
            Ok(HoldTransition {
                outcome: record.outcome,
                receipt: record.receipt,
                effect: TransitionEffect::of(record.outcome),
                approval_assurance: record.approval_assurance,
                duplicate: true,
            })
        } else {
            Err(HoldError::TerminalAlready {
                existing: record.outcome,
                requested,
            })
        }
    }

    fn finish(
        &mut self,
        outcome: TerminalOutcome,
        used_votes: Vec<TypedId>,
    ) -> Result<HoldTransition, HoldError> {
        self.finish_with_assurance(outcome, used_votes, None)
    }

    fn finish_with_assurance(
        &mut self,
        outcome: TerminalOutcome,
        used_votes: Vec<TypedId>,
        approval_assurance: Option<ApprovalAssurance>,
    ) -> Result<HoldTransition, HoldError> {
        if let Some(record) = &self.terminal {
            return self.repeat_or_conflict(record.clone(), outcome);
        }
        let receipt = self.receipt(
            outcome.result(),
            outcome.reason(self.subject.reason),
            used_votes,
        );
        let record = TerminalRecord {
            outcome,
            receipt: receipt.clone(),
            approval_assurance,
        };
        self.terminal = Some(record);
        Ok(HoldTransition {
            outcome,
            receipt,
            effect: TransitionEffect::of(outcome),
            approval_assurance,
            duplicate: false,
        })
    }

    fn receipt(&self, result: u64, reason: u64, used_votes: Vec<TypedId>) -> PolicyReceipt {
        PolicyReceipt {
            ctx: self.subject.ctx.clone(),
            request: self.subject.request,
            candidate: self.subject.candidate.clone(),
            policy: self.subject.policy.clone(),
            decision: DecisionTuple {
                result,
                reason,
                generation: self.subject.generation,
                hold_subject: self.subject_digest.clone(),
                used_votes,
            },
        }
    }

    fn vote_ids_for(&self, vote: Vote) -> Vec<TypedId> {
        let mut out: Vec<TypedId> = self
            .votes
            .values()
            .filter(|record| record.vote == vote)
            .map(|record| record.vote_id.clone())
            .collect();
        out.sort();
        out
    }
}
