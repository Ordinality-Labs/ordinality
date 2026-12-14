//! Orthogonal verifier status (AT-08, Requirement 7.5).
//!
//! Every dimension is independent. In particular, a signed time-tier
//! declaration is only a claim: it is validated for reserved or output-only
//! misuse, but it never by itself elevates the output [`TimeTier`]. Historical
//! replay is evaluated entirely from supplied evidence and rejects input that
//! says a wall clock was consulted.

use std::collections::BTreeSet;

use crate::error::{DomainError, RefusalReason};
use crate::time::TimeIntervalMs;

/// Integrity dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntegrityStatus {
    /// Integrity was not evaluated.
    NotChecked,
    /// Every checked byte and proof passed.
    Passed,
    /// Integrity verification failed.
    Failed,
}

/// Log/order dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OrderStatus {
    /// Ordering was not evaluated.
    NotChecked,
    /// Entries and proofs are in the required order.
    Ordered,
    /// An ordering, index or chaining violation was observed.
    OutOfOrder,
}

/// Authorization dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthorizationStatus {
    /// Authorization was not evaluated.
    NotChecked,
    /// Authorization policy passed.
    Authorized,
    /// Authorization policy denied the object or operation.
    Denied,
}

/// Witness-quorum dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WitnessQuorumStatus {
    /// No witness quorum is required for this object.
    NotRequired,
    /// Quorum evidence is absent or inconclusive.
    Unknown,
    /// Enough distinct witness signatures were verified.
    Met {
        /// Required witness count.
        required: u16,
        /// Verified distinct witness count.
        seen: u16,
    },
    /// Fewer than the required distinct witness signatures verified.
    NotMet {
        /// Required witness count.
        required: u16,
        /// Verified distinct witness count.
        seen: u16,
    },
}

/// Strict-witness dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StrictWitnessStatus {
    /// Strict witnessing is not required.
    NotRequired,
    /// The strict witness signature and statement verified.
    Verified,
    /// Strict witness evidence is missing.
    Missing,
    /// Strict witness evidence is present but failed verification.
    Failed,
}

/// Freshness dimension. This describes evidence supplied to the verifier;
/// the core never reads a clock to manufacture it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FreshnessStatus {
    /// Freshness was deliberately not evaluated, for example historical replay.
    NotEvaluated,
    /// Freshness evidence passed.
    Fresh,
    /// Freshness evidence showed staleness.
    Stale,
    /// Freshness is unknown.
    Unknown,
}

/// Output time tier. `WitnessLagObserved`, `Unknown` and
/// `LegacyClaimedTime` are outputs derived from evidence and are forbidden as
/// signed declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimeTier {
    /// Tier 1: operator-bounded time evidence was verified.
    OperatorBoundedTime,
    /// Output only: witness lag was observed, so time evidence is weaker.
    WitnessLagObserved,
    /// Output only: no usable time evidence exists.
    Unknown,
    /// Output only: only a legacy unauthenticated claimed time exists.
    LegacyClaimedTime,
}

/// A raw time-tier declaration carried by a signed object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimeTierDeclaration {
    /// Signed tier 1: operator-bounded time.
    OperatorBoundedTime,
    /// Reserved tier 2. It is not implemented and must be rejected.
    ReservedTier2,
    /// Invalid in a signed declaration; output-only.
    WitnessLagObserved,
    /// Invalid in a signed declaration; output-only.
    Unknown,
    /// Invalid in a signed declaration; output-only.
    LegacyClaimedTime,
}

/// The only signed time-tier declaration currently accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignedTimeTier {
    /// Signed tier 1: operator-bounded time.
    OperatorBoundedTime,
}

impl TimeTierDeclaration {
    /// Validates a declaration without elevating it. Tier 2 is reserved and
    /// rejected; output-only tiers are rejected when presented as signed input.
    pub fn validate_signed(self) -> Result<SignedTimeTier, DomainError> {
        match self {
            Self::OperatorBoundedTime => Ok(SignedTimeTier::OperatorBoundedTime),
            Self::ReservedTier2 => Err(DomainError::refused(RefusalReason::ReservedTimeTier)),
            Self::WitnessLagObserved | Self::Unknown | Self::LegacyClaimedTime => Err(
                DomainError::refused(RefusalReason::OutputOnlyTimeTierSigned),
            ),
        }
    }
}

/// Approval-assurance dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApprovalAssurance {
    /// Approvals are not required for this object.
    NotRequired,
    /// Approval evidence was evaluated but gives no assurance.
    None,
    /// One valid approval contributes assurance.
    SingleApproval,
    /// The configured approval quorum contributes assurance.
    Quorum,
    /// Approval assurance cannot be established from the evidence.
    Unknown,
}

/// Legacy-binding dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LegacyUnbound {
    /// The object is not a legacy object.
    NotLegacy,
    /// A legacy object is cryptographically bound into the new log.
    Bound,
    /// A legacy object is present without that binding.
    Unbound,
}

/// Redaction dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RedactionStatus {
    /// No part is redacted.
    NotRedacted,
    /// The object is fully redacted according to policy.
    Redacted,
    /// Some but not all covered content is redacted.
    PartiallyRedacted,
    /// Redaction state cannot be established.
    Unknown,
}

/// Independent review flags. Flags never collapse or replace the typed
/// dimensions above.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerifierFlag {
    /// A key was revoked with a suspected-compromise time covering this entry.
    SuspectedCompromise,
    /// An action depends on a flagged delegation.
    UnderFlaggedDelegation,
    /// Witness lag was observed.
    WitnessLagObserved,
    /// Only legacy claimed time exists.
    LegacyClaimedTime,
    /// A legacy object lacks a new-log binding.
    LegacyUnbound,
    /// Redaction affected what the verifier could inspect.
    RedactionPresent,
}

/// Complete orthogonal verifier output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierStatus {
    /// Integrity dimension.
    pub integrity: IntegrityStatus,
    /// Order dimension.
    pub order: OrderStatus,
    /// Authorization dimension.
    pub authorization: AuthorizationStatus,
    /// Witness quorum dimension.
    pub witness_quorum: WitnessQuorumStatus,
    /// Strict witness dimension.
    pub strict_witness: StrictWitnessStatus,
    /// Freshness dimension.
    pub freshness: FreshnessStatus,
    /// Signed/evaluated time interval evidence in milliseconds.
    pub time_interval_ms: Option<TimeIntervalMs>,
    /// Output time tier derived from evidence, never just a declaration.
    pub time_tier: TimeTier,
    /// Approval-assurance dimension.
    pub approval_assurance: ApprovalAssurance,
    /// Legacy-binding dimension.
    pub legacy_unbound: LegacyUnbound,
    /// Redaction dimension.
    pub redaction_status: RedactionStatus,
    /// Independent verifier flags.
    pub flags: BTreeSet<VerifierFlag>,
}

impl VerifierStatus {
    /// Whether the three basic verification dimensions all affirmatively pass.
    /// This helper does not collapse witness, approval, time or flag state.
    pub fn core_checks_passed(&self) -> bool {
        self.integrity == IntegrityStatus::Passed
            && self.order == OrderStatus::Ordered
            && self.authorization == AuthorizationStatus::Authorized
    }
}

/// Evidence input for constructing a [`VerifierStatus`].
///
/// The boolean names describe verified evidence supplied by the caller, not
/// wall-clock access by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationInput {
    integrity: IntegrityStatus,
    order: OrderStatus,
    authorization: AuthorizationStatus,
    witness_quorum: WitnessQuorumStatus,
    strict_witness: StrictWitnessStatus,
    freshness: FreshnessStatus,
    time_interval_ms: Option<TimeIntervalMs>,
    signed_time_tier: Option<TimeTierDeclaration>,
    operator_bounded_time_verified: bool,
    witness_lag_observed: bool,
    legacy_claimed_time_only: bool,
    approval_assurance: ApprovalAssurance,
    legacy_unbound: LegacyUnbound,
    redaction_status: RedactionStatus,
    flags: BTreeSet<VerifierFlag>,
    historical_replay: bool,
    wall_clock_consulted: bool,
}

impl VerificationInput {
    /// Starts with every dimension unknown or not checked.
    pub fn new() -> Self {
        Self {
            integrity: IntegrityStatus::NotChecked,
            order: OrderStatus::NotChecked,
            authorization: AuthorizationStatus::NotChecked,
            witness_quorum: WitnessQuorumStatus::Unknown,
            strict_witness: StrictWitnessStatus::NotRequired,
            freshness: FreshnessStatus::Unknown,
            time_interval_ms: None,
            signed_time_tier: None,
            operator_bounded_time_verified: false,
            witness_lag_observed: false,
            legacy_claimed_time_only: false,
            approval_assurance: ApprovalAssurance::Unknown,
            legacy_unbound: LegacyUnbound::NotLegacy,
            redaction_status: RedactionStatus::NotRedacted,
            flags: BTreeSet::new(),
            historical_replay: false,
            wall_clock_consulted: false,
        }
    }

    /// Sets integrity evidence.
    pub fn with_integrity(mut self, value: IntegrityStatus) -> Self {
        self.integrity = value;
        self
    }

    /// Sets ordering evidence.
    pub fn with_order(mut self, value: OrderStatus) -> Self {
        self.order = value;
        self
    }

    /// Sets authorization evidence.
    pub fn with_authorization(mut self, value: AuthorizationStatus) -> Self {
        self.authorization = value;
        self
    }

    /// Sets witness-quorum evidence.
    pub fn with_witness_quorum(mut self, value: WitnessQuorumStatus) -> Self {
        self.witness_quorum = value;
        self
    }

    /// Sets strict-witness evidence.
    pub fn with_strict_witness(mut self, value: StrictWitnessStatus) -> Self {
        self.strict_witness = value;
        self
    }

    /// Sets freshness evidence supplied from outside the core.
    pub fn with_freshness(mut self, value: FreshnessStatus) -> Self {
        self.freshness = value;
        self
    }

    /// Carries signed/evaluated time-interval evidence.
    pub fn with_time_interval_ms(mut self, value: TimeIntervalMs) -> Self {
        self.time_interval_ms = Some(value);
        self
    }

    /// Carries a signed time-tier declaration for validation.
    pub fn with_signed_time_tier(mut self, value: TimeTierDeclaration) -> Self {
        self.signed_time_tier = Some(value);
        self
    }

    /// Marks that operator-bounded time evidence actually verified.
    pub fn with_operator_bounded_time_verified(mut self, verified: bool) -> Self {
        self.operator_bounded_time_verified = verified;
        self
    }

    /// Marks that witness lag was observed.
    pub fn with_witness_lag_observed(mut self, observed: bool) -> Self {
        self.witness_lag_observed = observed;
        self
    }

    /// Marks that only a legacy claimed time exists.
    pub fn with_legacy_claimed_time_only(mut self, claimed_only: bool) -> Self {
        self.legacy_claimed_time_only = claimed_only;
        self
    }

    /// Sets approval-assurance evidence.
    pub fn with_approval_assurance(mut self, value: ApprovalAssurance) -> Self {
        self.approval_assurance = value;
        self
    }

    /// Sets legacy-binding evidence.
    pub fn with_legacy_unbound(mut self, value: LegacyUnbound) -> Self {
        self.legacy_unbound = value;
        self
    }

    /// Sets redaction evidence.
    pub fn with_redaction_status(mut self, value: RedactionStatus) -> Self {
        self.redaction_status = value;
        self
    }

    /// Adds an independent verifier flag.
    pub fn with_flag(mut self, flag: VerifierFlag) -> Self {
        self.flags.insert(flag);
        self
    }

    /// Marks this as a historical-replay evaluation.
    pub fn with_historical_replay(mut self, historical: bool) -> Self {
        self.historical_replay = historical;
        self
    }

    /// Records that the caller consulted wall time. Supplying this on a
    /// historical replay is rejected; it exists so adapters cannot silently
    /// smuggle wall-clock freshness into replay evidence.
    pub fn with_wall_clock_consulted(mut self, consulted: bool) -> Self {
        self.wall_clock_consulted = consulted;
        self
    }

    /// Evaluates the evidence into an orthogonal status.
    pub fn evaluate(self) -> Result<VerifierStatus, DomainError> {
        if self.historical_replay && self.wall_clock_consulted {
            return Err(DomainError::refused(
                RefusalReason::WallTimeOnHistoricalReplay,
            ));
        }
        if let Some(declaration) = self.signed_time_tier {
            declaration.validate_signed()?;
        }

        let time_tier = if self.operator_bounded_time_verified {
            TimeTier::OperatorBoundedTime
        } else if self.witness_lag_observed {
            TimeTier::WitnessLagObserved
        } else if self.legacy_claimed_time_only {
            TimeTier::LegacyClaimedTime
        } else {
            TimeTier::Unknown
        };

        let freshness = if self.historical_replay {
            FreshnessStatus::NotEvaluated
        } else {
            self.freshness
        };

        let mut flags = self.flags;
        if self.witness_lag_observed {
            flags.insert(VerifierFlag::WitnessLagObserved);
        }
        if self.legacy_claimed_time_only {
            flags.insert(VerifierFlag::LegacyClaimedTime);
        }
        if self.legacy_unbound == LegacyUnbound::Unbound {
            flags.insert(VerifierFlag::LegacyUnbound);
        }
        if self.redaction_status != RedactionStatus::NotRedacted {
            flags.insert(VerifierFlag::RedactionPresent);
        }

        Ok(VerifierStatus {
            integrity: self.integrity,
            order: self.order,
            authorization: self.authorization,
            witness_quorum: self.witness_quorum,
            strict_witness: self.strict_witness,
            freshness,
            time_interval_ms: self.time_interval_ms,
            time_tier,
            approval_assurance: self.approval_assurance,
            legacy_unbound: self.legacy_unbound,
            redaction_status: self.redaction_status,
            flags,
        })
    }
}

impl Default for VerificationInput {
    fn default() -> Self {
        Self::new()
    }
}
