//! Portable durable witness/intake reconciliation state codec and verifier.
//!
//! This module carries the sans-I/O canonical state types, codec, and
//! protected-write replay evaluator shared by `pqvcs-wire` (`change-proof/v2`
//! publication field 15) and `pqvcs-server-core`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use pqvcs_wire::error::StorageFailure;
use pqvcs_wire::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, HashAlg, Reader, RecordError,
    RecordErrorKind, TypedId, MAX_RECORD_BYTES,
};
use pqvcs_wire::time::TimeIntervalMs;

/// Exact local state tag, including its terminal NUL.
pub const TAG: &[u8] = b"pqvcs/witness-intake-reconciliation/v1\0";
/// Maximum encoded reconciliation state bytes.
pub const MAX_STATE_BYTES: usize = MAX_RECORD_BYTES;
/// Maximum pinned roster operators carried by one monitor client.
pub const MAX_ROSTER_OPERATORS: usize = 64;
/// Maximum retained witnessed publication heads.
pub const MAX_TRACKED_HEADS: usize = 32;
/// Maximum immutable gossip object references retained for one head.
pub const MAX_GOSSIP_EVIDENCE_PER_HEAD: usize = 128;
/// Maximum retained intake obligations, active or covered.
pub const MAX_TRACKED_OBLIGATIONS: usize = 128;
/// Maximum bytes in a pinned C2SP origin.
pub const MAX_ORIGIN_BYTES: usize = 1_024;

/// SHA-256 root width in bytes.
#[doc(hidden)]
pub const SHA256_ROOT_BYTES: usize = 32;

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn malformed(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, at)
}

fn monotone(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::MonotonicityViolation, at)
}

/// Checked increment helper.
#[doc(hidden)]
pub fn inc_u64(value: u64) -> Result<u64, ReconciliationError> {
    value
        .checked_add(1)
        .ok_or(ReconciliationError::Malformed("positionOverflow"))
}

/// Computes quorum intersection size.
#[doc(hidden)]
pub fn quorum_intersection_size(left: &BTreeSet<[u8; 16]>, right: &BTreeSet<[u8; 16]>) -> u64 {
    u64::try_from(left.intersection(right).count()).unwrap_or(u64::MAX)
}

fn put_interval(out: &mut Vec<u8>, interval: TimeIntervalMs) {
    put_u64(out, interval.start_ms());
    put_u64(out, interval.end_ms());
}

fn read_interval(r: &mut Reader<'_>) -> Result<TimeIntervalMs, RecordError> {
    let start = r.u64()?;
    let end_at = r.pos().saturating_add(7);
    let end = r.u64()?;
    if start > end {
        Err(monotone(end_at))
    } else {
        TimeIntervalMs::new(start, end).map_err(|_| monotone(end_at))
    }
}

/// Computes the checked age interval between `now` and `observed`.
#[doc(hidden)]
pub fn checked_age_interval(
    now: TimeIntervalMs,
    observed: TimeIntervalMs,
) -> Option<TimeIntervalMs> {
    let max_age = now.end_ms().checked_sub(observed.start_ms())?;
    let min_age = now.start_ms().saturating_sub(observed.end_ms());
    TimeIntervalMs::new(min_age, max_age).ok()
}

/// Classifies an age interval against `max_age_ms`.
#[doc(hidden)]
pub fn classify_age(age: TimeIntervalMs, max_age_ms: u64) -> ReconciliationClockStatus {
    if age.end_ms() <= max_age_ms {
        ReconciliationClockStatus::Affirmative
    } else if age.start_ms() > max_age_ms {
        ReconciliationClockStatus::Stale
    } else {
        ReconciliationClockStatus::Unknown
    }
}

/// Classifies the age of a point timestamp against `max_age_ms`.
#[doc(hidden)]
pub fn classify_point_age(
    now: TimeIntervalMs,
    point_ms: u64,
    max_age_ms: u64,
) -> ReconciliationClockStatus {
    if point_ms > now.end_ms() {
        return ReconciliationClockStatus::Unknown;
    }
    let Some(max_age) = now.end_ms().checked_sub(point_ms) else {
        return ReconciliationClockStatus::Unknown;
    };
    let min_age = now.start_ms().saturating_sub(point_ms);
    if max_age <= max_age_ms {
        ReconciliationClockStatus::Affirmative
    } else if min_age > max_age_ms {
        ReconciliationClockStatus::Stale
    } else {
        ReconciliationClockStatus::Unknown
    }
}

/// Independent monitor-client reconciliation configuration.
///
/// The operator list is an exact independent pin in canonical ascending order;
/// gossip merely naming an operator is never enough.  The quorum shape mirrors
/// the signer-roster invariant `1 <= q <= n`, `f < q` and `2q > n + f`, so any
/// two well-formed quorums share at least `f + 1` operators.  The client still
/// measures each intersection explicitly rather than relying on the algebra as
/// an unexamined assumption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessIntakeReconciliationPin {
    /// Private authority domain.
    pub domain: [u8; 16],
    /// Account whose independent intake tree is reconciled.
    pub account: [u8; 16],
    /// Exact isolated publication origin.
    pub origin: Vec<u8>,
    /// 48-byte digest of the independently pinned roster bytes.
    pub roster_hash: [u8; 48],
    /// Exact roster epoch.
    pub roster_epoch: u64,
    /// Roster operator IDs in ascending order.
    pub roster_operators: Vec<[u8; 16]>,
    /// Required distinct-operator quorum.
    pub quorum_q: u64,
    /// Maximum faulty operators tolerated by the roster shape.
    pub fault_f: u64,
    /// Native hash used by typed object IDs.
    pub native_hash: HashAlg,
    /// Maximum affirmative age of the complete-pair checkpoint clock.
    pub pair_max_age_ms: u64,
    /// Maximum affirmative age of the live monitor-check clock.
    pub check_max_age_ms: u64,
}

impl WitnessIntakeReconciliationPin {
    /// Validates the independent pin and its quorum shape.
    pub fn validate(&self) -> Result<(), ReconciliationError> {
        if self.origin.is_empty() || self.origin.len() > MAX_ORIGIN_BYTES {
            return Err(ReconciliationError::InvalidConfig("origin"));
        }
        if self.roster_operators.is_empty()
            || self.roster_operators.len() > MAX_ROSTER_OPERATORS
            || self
                .roster_operators
                .windows(2)
                .any(|pair| pair.first() >= pair.get(1))
        {
            return Err(ReconciliationError::InvalidConfig("rosterOperators"));
        }
        let n = u64::try_from(self.roster_operators.len())
            .map_err(|_| ReconciliationError::InvalidConfig("rosterOperators"))?;
        if self.quorum_q == 0 || self.quorum_q > n {
            return Err(ReconciliationError::InvalidConfig("quorum"));
        }
        if self.fault_f >= self.quorum_q {
            return Err(ReconciliationError::InvalidConfig("faults"));
        }
        let two_q = self
            .quorum_q
            .checked_mul(2)
            .ok_or(ReconciliationError::InvalidConfig("quorum"))?;
        let n_plus_f = n
            .checked_add(self.fault_f)
            .ok_or(ReconciliationError::InvalidConfig("faults"))?;
        if two_q <= n_plus_f {
            return Err(ReconciliationError::InvalidConfig("quorumIntersection"));
        }
        if self.pair_max_age_ms == 0 {
            return Err(ReconciliationError::InvalidConfig("pairMaxAge"));
        }
        if self.check_max_age_ms == 0 {
            return Err(ReconciliationError::InvalidConfig("checkMaxAge"));
        }
        Ok(())
    }

    /// Checks whether an operator belongs to the pinned roster.
    #[doc(hidden)]
    pub fn has_operator(&self, operator: &[u8; 16]) -> bool {
        self.roster_operators.binary_search(operator).is_ok()
    }

    /// Checks whether an operator set meets quorum.
    #[doc(hidden)]
    pub fn quorum_size(&self, operators: &BTreeSet<[u8; 16]>) -> bool {
        u64::try_from(operators.len()).unwrap_or(u64::MAX) >= self.quorum_q
    }

    /// Required quorum intersection size (`f + 1`).
    #[doc(hidden)]
    pub fn required_intersection(&self) -> u64 {
        self.fault_f.saturating_add(1)
    }
}

/// Exact witnessed complete adjacent publication pair head.
///
/// Constructing this value is the caller's attestation that the exact head,
/// adjacent positions, complete pair and witness signature were verified.
/// Incomplete reservations, lone anchors and replayed old heads must never be
/// represented as a new `WitnessedPairHead`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessedPairHead {
    /// Exact authenticated canonical publication head ID.
    pub head: TypedId,
    /// Heartbeat serial carried by the complete pair.
    pub heartbeat_serial: u64,
    /// Publication tree size after the complete pair.
    pub publication_size: u64,
    /// RFC 9162 SHA-256 publication root.
    pub publication_root: [u8; SHA256_ROOT_BYTES],
    /// SHA-256 digest of the exact unsigned covering publication note text.
    pub publication_note_digest32: [u8; 32],
    /// Native journal log size bound by the dependent checkpoint.
    pub native_size: u64,
    /// Native journal log root bound by the dependent checkpoint.
    pub native_root: TypedId,
    /// Adjacent identity anchor position.
    pub anchor_position: u64,
    /// Native payload ID at the anchor position.
    pub anchor_payload: TypedId,
    /// Dependent checkpoint position, exactly `anchor_position + 1`.
    pub dependent_position: u64,
    /// Native payload ID at the dependent position.
    pub dependent_payload: TypedId,
    /// Checkpoint time committed by the complete pair.
    pub checkpoint_ms: u64,
    /// Durable coverage watermark committed by the complete pair.
    pub covered_through_ms: u64,
}

impl WitnessedPairHead {
    /// Validates head shape against the reconciliation pin.
    #[doc(hidden)]
    pub fn validate_shape(
        &self,
        pin: &WitnessIntakeReconciliationPin,
    ) -> Result<(), ReconciliationError> {
        validate_native_id(pin, &self.head)?;
        validate_native_id(pin, &self.native_root)?;
        validate_native_id(pin, &self.anchor_payload)?;
        validate_native_id(pin, &self.dependent_payload)?;
        if self.heartbeat_serial == 0 {
            return Err(ReconciliationError::Malformed("heartbeatSerial"));
        }
        if self.dependent_position != inc_u64(self.anchor_position)? {
            return Err(ReconciliationError::Malformed("pairPositions"));
        }
        if self.publication_size != inc_u64(self.dependent_position)? {
            return Err(ReconciliationError::Malformed("publicationSize"));
        }
        if self.covered_through_ms > self.checkpoint_ms {
            return Err(ReconciliationError::Malformed("coverage"));
        }
        Ok(())
    }
}

/// Durable complete-pair clock. It is advanced only by [`PairClockObservation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairClock {
    /// Witnessed head whose complete pair supplied the clocks.
    pub head: TypedId,
    /// Tree size after the complete pair.
    pub complete_tree_size: u64,
    /// RFC 9162 root after the complete pair.
    pub complete_tree_root: [u8; SHA256_ROOT_BYTES],
    /// Coverage watermark committed by the complete pair.
    pub covered_through_ms: u64,
    /// Checkpoint time committed by the complete pair.
    pub checkpoint_ms: u64,
    /// Heartbeat serial committed by the complete pair.
    pub heartbeat_serial: u64,
    /// Next fixed idle tick after completion.
    pub next_idle_tick_ms: u64,
}

/// A caller-verified stop/monitor-ticket obligation in the pinned intake account.
///
/// The serial is the intake-tree leaf serial and is unique within the account.
/// `first_observation` is the earliest independent interval at which the exact
/// ticketed obligation was observed.  `coverage_deadline_ms` is policy metadata
/// retained for callers; reconciliation itself fails closed simply while an
/// obligation remains uncovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeObligation {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Intake account.
    pub account: [u8; 16],
    /// Exact stopped lineage.
    pub lineage: [u8; 16],
    /// Intake-tree leaf serial.
    pub serial: u64,
    /// Exact native object ID of the unsigned stop payload.
    pub stop_payload: TypedId,
    /// Exact historical issue journal head committed in the intake leaf.
    pub issue_j_head: TypedId,
    /// Exact policy governing the stop request at issue.
    pub policy: TypedId,
    /// Earliest independent observation interval.
    pub first_observation: TimeIntervalMs,
    /// Policy coverage deadline.
    pub coverage_deadline_ms: u64,
}

/// Caller-verified coverage of one intake obligation.
///
/// Construction attests that the exact obligation and publication coverage
/// evidence were verified.  The reconciler additionally requires the coverage
/// watermark to be backed by the durable complete-pair clock; gossip alone
/// cannot retire an obligation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObligationCoverage {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Intake account.
    pub account: [u8; 16],
    /// Intake-tree leaf serial.
    pub serial: u64,
    /// Witnessed pair head carrying the coverage watermark.
    pub covering_head: TypedId,
    /// Coverage watermark proven for the exact obligation.
    pub covered_through_ms: u64,
}

/// A write-enabling monitor-check quorum for one exact freshness challenge.
///
/// The caller constructs this only after independently validating every intake
/// response, including nonce, exact cut, policy, stop evidence, inclusion and
/// consistency proofs.  Operators are distinct roster operator IDs whose valid
/// responses were obtained independently; transport bundling is irrelevant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorCheckQuorum {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Intake account.
    pub account: [u8; 16],
    /// Exact publication origin.
    pub origin: Vec<u8>,
    /// Exact roster digest.
    pub roster_hash: [u8; 48],
    /// Exact roster epoch.
    pub roster_epoch: u64,
    /// Exact digest of the challenged publication note.
    pub note_digest32: [u8; 32],
    /// Exact journal head ID.
    pub j_head: TypedId,
    /// Exact journal cut size.
    pub cut_size: u64,
    /// Exact journal cut root.
    pub cut_root: TypedId,
    /// Exact governing policy ID.
    pub policy: TypedId,
    /// Independent check observation interval.
    pub interval: TimeIntervalMs,
    /// Distinct operators whose valid replies formed the quorum.
    pub operators: BTreeSet<[u8; 16]>,
}

/// Health of one independently tracked clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReconciliationClockStatus {
    /// The clock is present and affirmatively inside its configured bound.
    Affirmative,
    /// The clock is present but definitely outside its configured bound.
    Stale,
    /// Evidence is absent, future, indeterminate or insufficiently reconciled.
    Unknown,
}

/// Chain-link status of one witnessed head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuorumLinkStatus {
    /// The head does not yet have a distinct-operator quorum.
    QuorumNotMet,
    /// This is the first quorum-established head retained by the client.
    ChainRoot,
    /// Its quorum intersects the previous quorum-established head in at least `f + 1`.
    Linked,
    /// Its quorum intersection with the previous quorum is presently insufficient.
    InsufficientIntersection,
}

/// Protected-write decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProtectedWriteDecision {
    /// Every independent clock and quorum intersection is affirmative.
    Allowed,
    /// At least one dimension is stale or unknown; the write is refused.
    Refused,
}

/// Why a protected write is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProtectedWriteRefusal {
    /// No current witness quorum exists.
    NoWitnessQuorum,
    /// A newer witnessed head exists but has not yet reconciled to quorum.
    WitnessHeadReconciliationUnknown,
    /// A witness-chain or witness/intake quorum intersection is insufficient.
    QuorumIntersectionUnknown,
    /// Witness and intake-check evidence do not bind the same note or journal cut.
    WitnessCheckMismatch,
    /// The complete-pair clock is absent, future or indeterminate.
    PairClockUnknown,
    /// The complete-pair clock is definitely stale.
    PairClockStale,
    /// One or more intake obligations are not covered.
    UncoveredObligations,
    /// The live monitor-check clock is absent, future or indeterminate.
    CheckClockUnknown,
    /// The live monitor-check clock is definitely stale.
    CheckClockStale,
}

/// Complete protected-write evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedWriteEvaluation {
    /// Fail-closed write decision.
    pub decision: ProtectedWriteDecision,
    /// Independent complete-pair clock status.
    pub pair_clock: ReconciliationClockStatus,
    /// Independent obligation-clock status.
    pub obligation_clock: ReconciliationClockStatus,
    /// Independent monitor-check clock status.
    pub check_clock: ReconciliationClockStatus,
    /// Witness/intake intersection size, when both quorums exist.
    pub witness_check_intersection_size: Option<u64>,
    /// Sorted distinct refusal reasons; empty only when allowed.
    pub refusals: Vec<ProtectedWriteRefusal>,
}

impl ProtectedWriteEvaluation {
    /// Whether a protected write is allowed.
    pub const fn write_allowed(&self) -> bool {
        matches!(self.decision, ProtectedWriteDecision::Allowed)
    }
}

/// Stable reconciliation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconciliationError {
    /// Static configuration is invalid.
    InvalidConfig(&'static str),
    /// Canonical record decoding or persistent cross-field validation failed.
    Codec(RecordError),
    /// Input shape is malformed.
    Malformed(&'static str),
    /// Durable bytes, pins or exact evidence conflict.
    Conflict(&'static str),
    /// Evidence domain, account, origin, roster or epoch differs from the pin.
    ScopeMismatch,
    /// Evidence names an operator absent from the pinned roster.
    UnknownOperator,
    /// Evidence typed IDs do not use the pinned native hash and width.
    NativeIdMismatch,
    /// A different head or shape claims an existing heartbeat serial.
    ConflictingHead,
    /// Head ordering would violate publication or time monotonicity.
    NonMonotonicHead,
    /// The retained-head or gossip-evidence bound is full.
    WitnessCapacity,
    /// The pair clock did not come from a complete adjacent pair.
    IncompletePairClock,
    /// Pair-clock input names no retained witnessed head.
    UnknownWitnessedHead,
    /// Pair-clock input does not exact-match its witnessed head.
    PairClockMismatch,
    /// Obligation capacity is full.
    ObligationCapacity,
    /// No obligation exists for the supplied account/serial key.
    UnknownObligation,
    /// An obligation key already exists with different content.
    ObligationConflict,
    /// Coverage is absent or does not reach the obligation's first observation.
    InsufficientCoverage,
    /// Check evidence has fewer than q distinct roster operators.
    CheckQuorumNotMet,
    /// Check evidence conflicts at the same time interval.
    ConflictingCheck,
    /// Storage failed.
    Storage(StorageFailure),
}

impl ReconciliationError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "ERR_RECONCILIATION_CONFIG",
            Self::Codec(error) => error.kind.code(),
            Self::Malformed(_) => "ERR_RECONCILIATION_MALFORMED",
            Self::Conflict(_) => "ERR_RECONCILIATION_CONFLICT",
            Self::ScopeMismatch => "ERR_RECONCILIATION_SCOPE_MISMATCH",
            Self::UnknownOperator => "ERR_RECONCILIATION_UNKNOWN_OPERATOR",
            Self::NativeIdMismatch => "ERR_RECONCILIATION_NATIVE_ID",
            Self::ConflictingHead => "ERR_RECONCILIATION_CONFLICTING_HEAD",
            Self::NonMonotonicHead => "ERR_RECONCILIATION_NONMONOTONIC_HEAD",
            Self::WitnessCapacity => "ERR_RECONCILIATION_WITNESS_CAPACITY",
            Self::IncompletePairClock => "ERR_RECONCILIATION_INCOMPLETE_PAIR_CLOCK",
            Self::UnknownWitnessedHead => "ERR_RECONCILIATION_UNKNOWN_WITNESSED_HEAD",
            Self::PairClockMismatch => "ERR_RECONCILIATION_PAIR_CLOCK_MISMATCH",
            Self::ObligationCapacity => "ERR_RECONCILIATION_OBLIGATION_CAPACITY",
            Self::UnknownObligation => "ERR_RECONCILIATION_UNKNOWN_OBLIGATION",
            Self::ObligationConflict => "ERR_RECONCILIATION_OBLIGATION_CONFLICT",
            Self::InsufficientCoverage => "ERR_RECONCILIATION_INSUFFICIENT_COVERAGE",
            Self::CheckQuorumNotMet => "ERR_RECONCILIATION_CHECK_QUORUM",
            Self::ConflictingCheck => "ERR_RECONCILIATION_CONFLICTING_CHECK",
            Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for ReconciliationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ReconciliationError {}

impl From<RecordError> for ReconciliationError {
    fn from(error: RecordError) -> Self {
        Self::Codec(error)
    }
}

impl From<StorageFailure> for ReconciliationError {
    fn from(error: StorageFailure) -> Self {
        Self::Storage(error)
    }
}

/// Validates a typed ID against the pinned native hash.
#[doc(hidden)]
pub fn validate_native_id(
    pin: &WitnessIntakeReconciliationPin,
    id: &TypedId,
) -> Result<(), ReconciliationError> {
    if id.alg == pin.native_hash && id.digest.len() == pin.native_hash.width() {
        Ok(())
    } else {
        Err(ReconciliationError::NativeIdMismatch)
    }
}

fn validate_native_id_codec(
    pin: &WitnessIntakeReconciliationPin,
    id: &TypedId,
    at: usize,
) -> Result<(), ReconciliationError> {
    if id.alg == pin.native_hash && id.digest.len() == pin.native_hash.width() {
        Ok(())
    } else {
        Err(ReconciliationError::Codec(invalid(at)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Retained gossip evidence for one witnessed head.
#[doc(hidden)]
pub struct HeadEvidence {
    /// Witnessed head.
    pub head: WitnessedPairHead,
    /// Distinct operators.
    pub operators: BTreeSet<[u8; 16]>,
    /// Immutable evidence IDs mapped to operators.
    pub evidence: BTreeMap<TypedId, [u8; 16]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
/// Canonical key for an intake obligation.
#[doc(hidden)]
pub struct ObligationKey {
    /// Intake account.
    pub account: [u8; 16],
    /// Intake leaf serial.
    pub serial: u64,
}

impl ObligationKey {
    /// Builds a key from an obligation.
    pub const fn of(obligation: &IntakeObligation) -> Self {
        Self {
            account: obligation.account,
            serial: obligation.serial,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Stored intake obligation and optional coverage.
#[doc(hidden)]
pub struct ObligationRecord {
    /// Intake obligation.
    pub obligation: IntakeObligation,
    /// Optional coverage proof.
    pub coverage: Option<ObligationCoverage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Durable obligation coverage clock.
#[doc(hidden)]
pub struct ObligationClock {
    /// Covered-through watermark.
    pub covered_through_ms: u64,
    /// Covering head ID.
    pub covering_head: TypedId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Durable live monitor-check clock.
#[doc(hidden)]
pub struct CheckClock {
    /// Monitor-check quorum.
    pub quorum: MonitorCheckQuorum,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Canonical durable witness/intake reconciliation state.
#[doc(hidden)]
pub struct DurableState {
    /// Pinned reconciliation configuration.
    pub pin: WitnessIntakeReconciliationPin,
    /// Retained witnessed heads.
    pub heads: Vec<HeadEvidence>,
    /// Complete-pair clock.
    pub pair_clock: Option<PairClock>,
    /// Retained intake obligations.
    pub obligations: BTreeMap<ObligationKey, ObligationRecord>,
    /// Obligation coverage clock.
    pub obligation_clock: Option<ObligationClock>,
    /// Live monitor-check clock.
    pub check_clock: Option<CheckClock>,
}

fn put_fixed_32(out: &mut Vec<u8>, bytes: &[u8; 32]) -> Result<(), ReconciliationError> {
    put_b(out, bytes)?;
    Ok(())
}

fn read_fixed_32(r: &mut Reader<'_>) -> Result<[u8; 32], ReconciliationError> {
    let span = r.b()?;
    if span.bytes.len() != 32 {
        return Err(malformed(span.prefix()).into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(span.bytes);
    Ok(out)
}

fn put_operator_set(
    out: &mut Vec<u8>,
    operators: &BTreeSet<[u8; 16]>,
) -> Result<(), ReconciliationError> {
    put_n(out, operators.len())?;
    for operator in operators {
        put_b(out, operator)?;
    }
    Ok(())
}

fn read_operator_set(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<BTreeSet<[u8; 16]>, ReconciliationError> {
    let count = r.count(20)?;
    if count > MAX_ROSTER_OPERATORS {
        return Err(malformed(r.pos()).into());
    }
    let mut operators = BTreeSet::new();
    for _ in 0..count {
        let at = r.pos().saturating_add(4);
        let operator = r.d()?;
        if !pin.has_operator(&operator) || !operators.insert(operator) {
            return Err(invalid(at).into());
        }
    }
    Ok(operators)
}

fn put_head(out: &mut Vec<u8>, head: &WitnessedPairHead) -> Result<(), ReconciliationError> {
    put_id(out, &head.head)?;
    put_u64(out, head.heartbeat_serial);
    put_u64(out, head.publication_size);
    put_fixed_32(out, &head.publication_root)?;
    put_fixed_32(out, &head.publication_note_digest32)?;
    put_u64(out, head.native_size);
    put_id(out, &head.native_root)?;
    put_u64(out, head.anchor_position);
    put_id(out, &head.anchor_payload)?;
    put_u64(out, head.dependent_position);
    put_id(out, &head.dependent_payload)?;
    put_u64(out, head.checkpoint_ms);
    put_u64(out, head.covered_through_ms);
    Ok(())
}

fn read_head(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<WitnessedPairHead, ReconciliationError> {
    let head_id_at = r.pos().saturating_add(4);
    let head = r.id()?;
    validate_native_id_codec(pin, &head, head_id_at)?;
    let head = WitnessedPairHead {
        head,
        heartbeat_serial: r.u64()?,
        publication_size: r.u64()?,
        publication_root: read_fixed_32(r)?,
        publication_note_digest32: read_fixed_32(r)?,
        native_size: r.u64()?,
        native_root: r.id()?,
        anchor_position: r.u64()?,
        anchor_payload: r.id()?,
        dependent_position: r.u64()?,
        dependent_payload: r.id()?,
        checkpoint_ms: r.u64()?,
        covered_through_ms: r.u64()?,
    };
    head.validate_shape(pin).map_err(|error| match error {
        ReconciliationError::Malformed(_) => ReconciliationError::Codec(invalid(0)),
        other => other,
    })?;
    Ok(head)
}

fn put_pair_clock(out: &mut Vec<u8>, clock: &PairClock) -> Result<(), ReconciliationError> {
    put_id(out, &clock.head)?;
    put_u64(out, clock.complete_tree_size);
    put_fixed_32(out, &clock.complete_tree_root)?;
    put_u64(out, clock.covered_through_ms);
    put_u64(out, clock.checkpoint_ms);
    put_u64(out, clock.heartbeat_serial);
    put_u64(out, clock.next_idle_tick_ms);
    Ok(())
}

fn read_pair_clock(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<PairClock, ReconciliationError> {
    let head_at = r.pos().saturating_add(4);
    let head = r.id()?;
    validate_native_id_codec(pin, &head, head_at)?;
    Ok(PairClock {
        head,
        complete_tree_size: r.u64()?,
        complete_tree_root: read_fixed_32(r)?,
        covered_through_ms: r.u64()?,
        checkpoint_ms: r.u64()?,
        heartbeat_serial: r.u64()?,
        next_idle_tick_ms: r.u64()?,
    })
}

fn put_obligation(out: &mut Vec<u8>, record: &ObligationRecord) -> Result<(), ReconciliationError> {
    let obligation = &record.obligation;
    put_b(out, &obligation.account)?;
    put_b(out, &obligation.lineage)?;
    put_u64(out, obligation.serial);
    put_id(out, &obligation.stop_payload)?;
    put_id(out, &obligation.issue_j_head)?;
    put_id(out, &obligation.policy)?;
    put_interval(out, obligation.first_observation);
    put_u64(out, obligation.coverage_deadline_ms);
    match &record.coverage {
        Some(coverage) => {
            put_u64(out, 1);
            put_b(out, &coverage.account)?;
            put_u64(out, coverage.serial);
            put_id(out, &coverage.covering_head)?;
            put_u64(out, coverage.covered_through_ms);
        }
        None => put_u64(out, 0),
    }
    Ok(())
}

fn read_obligation(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<ObligationRecord, ReconciliationError> {
    let account = r.d()?;
    let lineage = r.d()?;
    let serial = r.u64()?;
    let stop_at = r.pos().saturating_add(4);
    let stop_payload = r.id()?;
    validate_native_id_codec(pin, &stop_payload, stop_at)?;
    let issue_at = r.pos().saturating_add(4);
    let issue_j_head = r.id()?;
    validate_native_id_codec(pin, &issue_j_head, issue_at)?;
    let policy_at = r.pos().saturating_add(4);
    let policy = r.id()?;
    validate_native_id_codec(pin, &policy, policy_at)?;
    let first_observation = read_interval(r)?;
    let coverage_deadline_ms = r.u64()?;
    let obligation = IntakeObligation {
        domain: pin.domain,
        account,
        lineage,
        serial,
        stop_payload,
        issue_j_head,
        policy,
        first_observation,
        coverage_deadline_ms,
    };
    validate_obligation(pin, &obligation).map_err(|error| match error {
        ReconciliationError::Malformed(_) | ReconciliationError::NativeIdMismatch => {
            ReconciliationError::Codec(invalid(0))
        }
        other => other,
    })?;
    let coverage = match r.u64_in(&[0, 1])? {
        0 => None,
        _ => {
            let coverage_account = r.d()?;
            let coverage_serial = r.u64()?;
            let covering_at = r.pos().saturating_add(4);
            let covering_head = r.id()?;
            validate_native_id_codec(pin, &covering_head, covering_at)?;
            let covered_through_ms = r.u64()?;
            Some(ObligationCoverage {
                domain: pin.domain,
                account: coverage_account,
                serial: coverage_serial,
                covering_head,
                covered_through_ms,
            })
        }
    };
    Ok(ObligationRecord {
        obligation,
        coverage,
    })
}

fn put_check(out: &mut Vec<u8>, quorum: &MonitorCheckQuorum) -> Result<(), ReconciliationError> {
    put_fixed_32(out, &quorum.note_digest32)?;
    put_id(out, &quorum.j_head)?;
    put_u64(out, quorum.cut_size);
    put_id(out, &quorum.cut_root)?;
    put_id(out, &quorum.policy)?;
    put_interval(out, quorum.interval);
    put_operator_set(out, &quorum.operators)?;
    Ok(())
}

fn read_check(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<MonitorCheckQuorum, ReconciliationError> {
    let note_digest32 = read_fixed_32(r)?;
    let j_at = r.pos().saturating_add(4);
    let j_head = r.id()?;
    validate_native_id_codec(pin, &j_head, j_at)?;
    let cut_size = r.u64()?;
    let cut_at = r.pos().saturating_add(4);
    let cut_root = r.id()?;
    validate_native_id_codec(pin, &cut_root, cut_at)?;
    let policy_at = r.pos().saturating_add(4);
    let policy = r.id()?;
    validate_native_id_codec(pin, &policy, policy_at)?;
    let interval = read_interval(r)?;
    let operators = read_operator_set(r, pin)?;
    let quorum = MonitorCheckQuorum {
        domain: pin.domain,
        account: pin.account,
        origin: pin.origin.clone(),
        roster_hash: pin.roster_hash,
        roster_epoch: pin.roster_epoch,
        note_digest32,
        j_head,
        cut_size,
        cut_root,
        policy,
        interval,
        operators,
    };
    validate_check(pin, &quorum).map_err(|error| match error {
        ReconciliationError::CheckQuorumNotMet
        | ReconciliationError::UnknownOperator
        | ReconciliationError::NativeIdMismatch => ReconciliationError::Codec(invalid(0)),
        other => other,
    })?;
    Ok(quorum)
}

/// Validates an intake obligation against the pin.
#[doc(hidden)]
pub fn validate_obligation(
    pin: &WitnessIntakeReconciliationPin,
    obligation: &IntakeObligation,
) -> Result<(), ReconciliationError> {
    if obligation.domain != pin.domain || obligation.account != pin.account {
        return Err(ReconciliationError::ScopeMismatch);
    }
    validate_native_id(pin, &obligation.stop_payload)?;
    validate_native_id(pin, &obligation.issue_j_head)?;
    validate_native_id(pin, &obligation.policy)?;
    if obligation.coverage_deadline_ms < obligation.first_observation.end_ms() {
        return Err(ReconciliationError::Malformed("coverageDeadline"));
    }
    Ok(())
}

/// Validates a monitor-check quorum against the pin.
#[doc(hidden)]
pub fn validate_check(
    pin: &WitnessIntakeReconciliationPin,
    quorum: &MonitorCheckQuorum,
) -> Result<(), ReconciliationError> {
    if quorum.domain != pin.domain
        || quorum.account != pin.account
        || quorum.origin != pin.origin
        || quorum.roster_hash != pin.roster_hash
        || quorum.roster_epoch != pin.roster_epoch
    {
        return Err(ReconciliationError::ScopeMismatch);
    }
    validate_native_id(pin, &quorum.j_head)?;
    validate_native_id(pin, &quorum.cut_root)?;
    validate_native_id(pin, &quorum.policy)?;
    if quorum
        .operators
        .iter()
        .any(|operator| !pin.has_operator(operator))
    {
        return Err(ReconciliationError::UnknownOperator);
    }
    if !pin.quorum_size(&quorum.operators) {
        return Err(ReconciliationError::CheckQuorumNotMet);
    }
    Ok(())
}

/// Checks whether a pair clock matches a witnessed head.
#[doc(hidden)]
pub fn validate_clock_matches_head(head: &WitnessedPairHead, clock: &PairClock) -> bool {
    clock.head == head.head
        && clock.complete_tree_size == head.publication_size
        && clock.complete_tree_root == head.publication_root
        && clock.covered_through_ms == head.covered_through_ms
        && clock.checkpoint_ms == head.checkpoint_ms
        && clock.heartbeat_serial == head.heartbeat_serial
}

/// Validates cross-field persistent invariants of a durable state.
#[doc(hidden)]
pub fn validate_persistent_relationships(state: &DurableState) -> Result<(), ReconciliationError> {
    let cross_field = || ReconciliationError::Codec(invalid(0));
    let mut previous: Option<&WitnessedPairHead> = None;
    let mut all_gossip_evidence = BTreeSet::new();
    for evidence in &state.heads {
        evidence
            .head
            .validate_shape(&state.pin)
            .map_err(|error| match error {
                ReconciliationError::Malformed(_) | ReconciliationError::NativeIdMismatch => {
                    cross_field()
                }
                other => other,
            })?;
        if evidence
            .operators
            .iter()
            .any(|operator| !state.pin.has_operator(operator))
        {
            return Err(cross_field());
        }
        if evidence.operators.iter().any(|operator| {
            !evidence
                .evidence
                .values()
                .any(|evidence_operator| evidence_operator == operator)
        }) {
            return Err(cross_field());
        }
        if evidence.evidence.len() > MAX_GOSSIP_EVIDENCE_PER_HEAD {
            return Err(cross_field());
        }
        for (evidence_id, operator) in &evidence.evidence {
            validate_native_id_codec(&state.pin, evidence_id, 0)?;
            if !all_gossip_evidence.insert(evidence_id) {
                return Err(cross_field());
            }
            if !evidence.operators.contains(operator) || !state.pin.has_operator(operator) {
                return Err(cross_field());
            }
        }
        if let Some(prior) = previous {
            if evidence.head.heartbeat_serial <= prior.heartbeat_serial
                || evidence.head.anchor_position <= prior.anchor_position
                || evidence.head.dependent_position <= prior.dependent_position
                || evidence.head.publication_size <= prior.publication_size
                || evidence.head.native_size < prior.native_size
                || (evidence.head.native_size == prior.native_size
                    && evidence.head.native_root != prior.native_root)
                || evidence.head.checkpoint_ms < prior.checkpoint_ms
                || evidence.head.covered_through_ms < prior.covered_through_ms
            {
                return Err(ReconciliationError::Codec(monotone(0)));
            }
        }
        previous = Some(&evidence.head);
    }
    if state.heads.len() > MAX_TRACKED_HEADS {
        return Err(cross_field());
    }

    if let Some(clock) = &state.pair_clock {
        let Some(head) = state
            .heads
            .iter()
            .find(|evidence| evidence.head.head == clock.head)
        else {
            return Err(cross_field());
        };
        if !validate_clock_matches_head(&head.head, clock) {
            return Err(cross_field());
        }
    }

    let mut maximum_coverage: Option<(u64, TypedId)> = None;
    let mut previous_key: Option<ObligationKey> = None;
    for (key, record) in &state.obligations {
        if Some(*key) == previous_key {
            return Err(cross_field());
        }
        previous_key = Some(*key);
        if *key != ObligationKey::of(&record.obligation) {
            return Err(cross_field());
        }
        validate_obligation(&state.pin, &record.obligation).map_err(|error| match error {
            ReconciliationError::Malformed(_)
            | ReconciliationError::NativeIdMismatch
            | ReconciliationError::ScopeMismatch => cross_field(),
            other => other,
        })?;
        if let Some(coverage) = &record.coverage {
            validate_native_id_codec(&state.pin, &coverage.covering_head, 0)?;
            if coverage.domain != record.obligation.domain
                || coverage.account != record.obligation.account
                || coverage.serial != record.obligation.serial
                || coverage.covered_through_ms < record.obligation.first_observation.end_ms()
                || !state
                    .heads
                    .iter()
                    .any(|evidence| evidence.head.head == coverage.covering_head)
            {
                return Err(cross_field());
            }
            let replace = maximum_coverage
                .as_ref()
                .is_none_or(|(watermark, _)| coverage.covered_through_ms > *watermark);
            if replace {
                maximum_coverage =
                    Some((coverage.covered_through_ms, coverage.covering_head.clone()));
            }
        }
    }
    if state.obligations.len() > MAX_TRACKED_OBLIGATIONS {
        return Err(cross_field());
    }
    if let Some(clock) = &state.obligation_clock {
        let backed = state.pair_clock.as_ref().is_some_and(|pair| {
            state
                .heads
                .iter()
                .find(|evidence| evidence.head.head == clock.covering_head)
                .is_some_and(|covering| {
                    pair.heartbeat_serial >= covering.head.heartbeat_serial
                        && pair.covered_through_ms >= clock.covered_through_ms
                })
        });
        if !backed {
            return Err(cross_field());
        }
    }
    match (&state.obligation_clock, maximum_coverage) {
        (None, None) => {}
        (Some(clock), Some((covered_through_ms, _)))
            if clock.covered_through_ms == covered_through_ms
                && state.obligations.values().any(|record| {
                    record.coverage.as_ref().is_some_and(|coverage| {
                        coverage.covered_through_ms == covered_through_ms
                            && coverage.covering_head == clock.covering_head
                    })
                }) => {}
        _ => return Err(cross_field()),
    }

    if let Some(check) = &state.check_clock {
        validate_check(&state.pin, &check.quorum).map_err(|error| match error {
            ReconciliationError::CheckQuorumNotMet
            | ReconciliationError::UnknownOperator
            | ReconciliationError::NativeIdMismatch
            | ReconciliationError::ScopeMismatch => cross_field(),
            other => other,
        })?;
    }
    Ok(())
}

impl DurableState {
    /// Encodes the canonical durable reconciliation state.
    pub fn encode(&self) -> Result<Vec<u8>, ReconciliationError> {
        validate_persistent_relationships(self)?;
        let mut out = Vec::from(TAG);
        put_b(&mut out, &self.pin.domain)?;
        put_b(&mut out, &self.pin.account)?;
        put_b(&mut out, &self.pin.origin)?;
        put_b(&mut out, &self.pin.roster_hash)?;
        put_u64(&mut out, self.pin.roster_epoch);
        put_n(&mut out, self.pin.roster_operators.len())?;
        for operator in &self.pin.roster_operators {
            put_b(&mut out, operator)?;
        }
        put_u64(&mut out, self.pin.quorum_q);
        put_u64(&mut out, self.pin.fault_f);
        put_b(&mut out, self.pin.native_hash.name())?;
        put_u64(&mut out, self.pin.pair_max_age_ms);
        put_u64(&mut out, self.pin.check_max_age_ms);

        put_n(&mut out, self.heads.len())?;
        for evidence in &self.heads {
            put_head(&mut out, &evidence.head)?;
            put_operator_set(&mut out, &evidence.operators)?;
            put_n(&mut out, evidence.evidence.len())?;
            for (evidence_id, operator) in &evidence.evidence {
                put_id(&mut out, evidence_id)?;
                put_b(&mut out, operator)?;
            }
        }

        match &self.pair_clock {
            Some(clock) => {
                put_u64(&mut out, 1);
                put_pair_clock(&mut out, clock)?;
            }
            None => put_u64(&mut out, 0),
        }

        put_n(&mut out, self.obligations.len())?;
        for record in self.obligations.values() {
            put_obligation(&mut out, record)?;
        }
        match &self.obligation_clock {
            Some(clock) => {
                put_u64(&mut out, 1);
                put_u64(&mut out, clock.covered_through_ms);
                put_id(&mut out, &clock.covering_head)?;
            }
            None => put_u64(&mut out, 0),
        }

        match &self.check_clock {
            Some(clock) => {
                put_u64(&mut out, 1);
                put_check(&mut out, &clock.quorum)?;
            }
            None => put_u64(&mut out, 0),
        }
        if out.len() > MAX_STATE_BYTES {
            return Err(ReconciliationError::Malformed("stateBytes"));
        }
        if Self::decode(&out)? != *self {
            return Err(ReconciliationError::Codec(invalid(0)));
        }
        Ok(out)
    }

    /// Decodes and validates canonical durable reconciliation state bytes.
    pub fn decode(input: &[u8]) -> Result<Self, ReconciliationError> {
        check_record_size(input)?;
        if input.len() > MAX_STATE_BYTES {
            return Err(malformed(0).into());
        }
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let domain = r.d()?;
        let account = r.d()?;
        let origin_span = r.b()?;
        let origin = origin_span.bytes.to_vec();
        let roster_hash = r.k()?;
        let roster_epoch = r.u64()?;
        let operator_count = r.count(20)?;
        if operator_count > MAX_ROSTER_OPERATORS {
            return Err(malformed(r.pos()).into());
        }
        let mut roster_operators = Vec::with_capacity(operator_count);
        for _ in 0..operator_count {
            roster_operators.push(r.d()?);
        }
        let quorum_q = r.u64()?;
        let fault_f = r.u64()?;
        let native_span = r.b()?;
        let native_hash =
            HashAlg::from_name(native_span.bytes).ok_or(invalid(native_span.start))?;
        let pair_max_age_ms = r.u64()?;
        let check_max_age_ms = r.u64()?;
        let pin = WitnessIntakeReconciliationPin {
            domain,
            account,
            origin,
            roster_hash,
            roster_epoch,
            roster_operators,
            quorum_q,
            fault_f,
            native_hash,
            pair_max_age_ms,
            check_max_age_ms,
        };
        pin.validate().map_err(|error| match error {
            ReconciliationError::InvalidConfig(_) => ReconciliationError::Codec(invalid(0)),
            other => other,
        })?;

        let head_count = r.count(16)?;
        if head_count > MAX_TRACKED_HEADS {
            return Err(malformed(r.pos()).into());
        }
        let mut heads = Vec::with_capacity(head_count);
        for _ in 0..head_count {
            let head = read_head(&mut r, &pin)?;
            let operators = read_operator_set(&mut r, &pin)?;
            let evidence_count = r.count(16)?;
            if evidence_count > MAX_GOSSIP_EVIDENCE_PER_HEAD {
                return Err(malformed(r.pos()).into());
            }
            let mut evidence = BTreeMap::new();
            for _ in 0..evidence_count {
                let evidence_at = r.pos().saturating_add(4);
                let evidence_id = r.id()?;
                validate_native_id_codec(&pin, &evidence_id, evidence_at)?;
                let operator = r.d()?;
                if !pin.has_operator(&operator) || evidence.insert(evidence_id, operator).is_some()
                {
                    return Err(invalid(evidence_at).into());
                }
            }
            heads.push(HeadEvidence {
                head,
                operators,
                evidence,
            });
        }

        let pair_clock = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => Some(read_pair_clock(&mut r, &pin)?),
        };

        let obligation_count = r.count(16)?;
        if obligation_count > MAX_TRACKED_OBLIGATIONS {
            return Err(malformed(r.pos()).into());
        }
        let mut obligations = BTreeMap::new();
        for _ in 0..obligation_count {
            let record = read_obligation(&mut r, &pin)?;
            let key = ObligationKey::of(&record.obligation);
            if obligations.insert(key, record).is_some() {
                return Err(invalid(0).into());
            }
        }
        let obligation_clock = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => {
                let covered_through_ms = r.u64()?;
                let covering_at = r.pos().saturating_add(4);
                let covering_head = r.id()?;
                validate_native_id_codec(&pin, &covering_head, covering_at)?;
                Some(ObligationClock {
                    covered_through_ms,
                    covering_head,
                })
            }
        };

        let check_clock = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => Some(CheckClock {
                quorum: read_check(&mut r, &pin)?,
            }),
        };
        r.finish()?;
        let state = Self {
            pin,
            heads,
            pair_clock,
            obligations,
            obligation_clock,
            check_clock,
        };
        validate_persistent_relationships(&state)?;
        Ok(state)
    }
}

/// Counts unresolved intake obligations whose coverage is still `None`.
#[doc(hidden)]
pub fn uncovered_obligation_count(
    obligations: &BTreeMap<ObligationKey, ObligationRecord>,
) -> usize {
    obligations
        .values()
        .filter(|record| record.coverage.is_none())
        .count()
}

/// Returns the indices of retained witnessed heads that meet the pinned quorum.
#[doc(hidden)]
pub fn quorum_head_indices(
    pin: &WitnessIntakeReconciliationPin,
    heads: &[HeadEvidence],
) -> Vec<usize> {
    heads
        .iter()
        .enumerate()
        .filter(|(_, evidence)| pin.quorum_size(&evidence.operators))
        .map(|(index, _)| index)
        .collect()
}

/// Evaluates the quorum chain-link status and previous-quorum intersection for `heads[index]`.
#[doc(hidden)]
pub fn link_status_and_intersection(
    pin: &WitnessIntakeReconciliationPin,
    heads: &[HeadEvidence],
    index: usize,
) -> (QuorumLinkStatus, Option<u64>) {
    let Some(evidence) = heads.get(index) else {
        return (QuorumLinkStatus::QuorumNotMet, None);
    };
    if !pin.quorum_size(&evidence.operators) {
        return (QuorumLinkStatus::QuorumNotMet, None);
    }
    let quorum_indices = quorum_head_indices(pin, heads);
    let Some(position) = quorum_indices
        .iter()
        .position(|candidate| *candidate == index)
    else {
        return (QuorumLinkStatus::QuorumNotMet, None);
    };
    if position == 0 {
        return (QuorumLinkStatus::ChainRoot, None);
    }
    let Some(previous_index) = quorum_indices.get(position.saturating_sub(1)) else {
        return (QuorumLinkStatus::QuorumNotMet, None);
    };
    let Some(previous) = heads.get(*previous_index) else {
        return (QuorumLinkStatus::QuorumNotMet, None);
    };
    let intersection = quorum_intersection_size(&previous.operators, &evidence.operators);
    if intersection >= pin.required_intersection() {
        (QuorumLinkStatus::Linked, Some(intersection))
    } else {
        (
            QuorumLinkStatus::InsufficientIntersection,
            Some(intersection),
        )
    }
}

impl DurableState {
    fn uncovered_obligation_count(&self) -> usize {
        uncovered_obligation_count(&self.obligations)
    }

    fn quorum_head_indices(&self) -> Vec<usize> {
        quorum_head_indices(&self.pin, &self.heads)
    }

    fn newest_quorum_head(&self) -> Option<(usize, &BTreeSet<[u8; 16]>)> {
        self.quorum_head_indices().last().and_then(|index| {
            self.heads
                .get(*index)
                .map(|evidence| (*index, &evidence.operators))
        })
    }

    fn link_status_and_intersection(&self, index: usize) -> (QuorumLinkStatus, Option<u64>) {
        link_status_and_intersection(&self.pin, &self.heads, index)
    }

    /// Evaluates a protected write fail-closed against the three independent clocks.
    ///
    /// No clock is allowed to substitute for another: a fresh check does not
    /// cover an obligation, a complete pair does not prove a live intake quorum,
    /// and a covered obligation does not refresh either time clock.  Unknown is
    /// refusal, never a partial grant.
    pub fn evaluate_protected_write(&self, now: TimeIntervalMs) -> ProtectedWriteEvaluation {
        let mut refusals = BTreeSet::new();
        let pair_status = match &self.pair_clock {
            Some(clock) => classify_point_age(now, clock.checkpoint_ms, self.pin.pair_max_age_ms),
            None => ReconciliationClockStatus::Unknown,
        };
        match pair_status {
            ReconciliationClockStatus::Affirmative => {}
            ReconciliationClockStatus::Stale => {
                refusals.insert(ProtectedWriteRefusal::PairClockStale);
            }
            ReconciliationClockStatus::Unknown => {
                refusals.insert(ProtectedWriteRefusal::PairClockUnknown);
            }
        }

        let obligation_status = if self.uncovered_obligation_count() == 0 {
            ReconciliationClockStatus::Affirmative
        } else {
            refusals.insert(ProtectedWriteRefusal::UncoveredObligations);
            ReconciliationClockStatus::Unknown
        };

        let check_status = match &self.check_clock {
            Some(clock) => match checked_age_interval(now, clock.quorum.interval) {
                Some(age) => classify_age(age, self.pin.check_max_age_ms),
                None => ReconciliationClockStatus::Unknown,
            },
            None => ReconciliationClockStatus::Unknown,
        };
        match check_status {
            ReconciliationClockStatus::Affirmative => {}
            ReconciliationClockStatus::Stale => {
                refusals.insert(ProtectedWriteRefusal::CheckClockStale);
            }
            ReconciliationClockStatus::Unknown => {
                refusals.insert(ProtectedWriteRefusal::CheckClockUnknown);
            }
        }

        let newest = self.newest_quorum_head();
        let Some((index, witness_operators)) = newest else {
            refusals.insert(ProtectedWriteRefusal::NoWitnessQuorum);
            return self.write_evaluation(
                pair_status,
                obligation_status,
                check_status,
                None,
                refusals,
            );
        };
        let (link_status, _) = self.link_status_and_intersection(index);
        if !matches!(
            link_status,
            QuorumLinkStatus::ChainRoot | QuorumLinkStatus::Linked
        ) {
            refusals.insert(ProtectedWriteRefusal::QuorumIntersectionUnknown);
        }
        let newest_quorum_serial = self
            .heads
            .get(index)
            .map(|evidence| evidence.head.heartbeat_serial)
            .unwrap_or(0);
        if self
            .heads
            .iter()
            .any(|evidence| evidence.head.heartbeat_serial > newest_quorum_serial)
        {
            refusals.insert(ProtectedWriteRefusal::WitnessHeadReconciliationUnknown);
        }

        let Some(witnessed) = self.heads.get(index).map(|evidence| &evidence.head) else {
            return self.write_evaluation(
                pair_status,
                obligation_status,
                check_status,
                None,
                refusals,
            );
        };
        if self
            .pair_clock
            .as_ref()
            .is_none_or(|clock| clock.head != witnessed.head)
        {
            refusals.insert(ProtectedWriteRefusal::PairClockUnknown);
        }

        let intersection = self.check_clock.as_ref().map(|check| {
            if check.quorum.note_digest32 != witnessed.publication_note_digest32
                || check.quorum.cut_size != witnessed.native_size
                || check.quorum.cut_root != witnessed.native_root
            {
                refusals.insert(ProtectedWriteRefusal::WitnessCheckMismatch);
            }
            quorum_intersection_size(witness_operators, &check.quorum.operators)
        });
        match intersection {
            Some(size) if size >= self.pin.required_intersection() => {}
            _ => {
                refusals.insert(ProtectedWriteRefusal::QuorumIntersectionUnknown);
            }
        }
        self.write_evaluation(
            pair_status,
            obligation_status,
            check_status,
            intersection,
            refusals,
        )
    }

    fn write_evaluation(
        &self,
        pair_status: ReconciliationClockStatus,
        obligation_status: ReconciliationClockStatus,
        check_status: ReconciliationClockStatus,
        intersection: Option<u64>,
        refusals: BTreeSet<ProtectedWriteRefusal>,
    ) -> ProtectedWriteEvaluation {
        let decision = if refusals.is_empty() {
            ProtectedWriteDecision::Allowed
        } else {
            ProtectedWriteDecision::Refused
        };
        ProtectedWriteEvaluation {
            decision,
            pair_clock: pair_status,
            obligation_clock: obligation_status,
            check_clock: check_status,
            witness_check_intersection_size: intersection,
            refusals: refusals.into_iter().collect(),
        }
    }
}

/// Decodes exact canonical reconciliation state bytes and replays the
/// protected-write decision at a caller-supplied logical time.
///
/// This is the sans-I/O wire semantic for publication field 15: the bytes must
/// be the canonical durable-state preimage themselves, not a producer verdict
/// or diagnostic projection.  The returned evaluation is recomputed solely
/// from those bytes.
pub fn evaluate_canonical_state_bytes(
    bytes: &[u8],
    now: TimeIntervalMs,
    expected_roster_digest: [u8; 48],
    expected_roster_epoch: u64,
) -> Result<ProtectedWriteEvaluation, ReconciliationError> {
    let state = DurableState::decode(bytes)?;
    if state.pin.roster_hash != expected_roster_digest
        || state.pin.roster_epoch != expected_roster_epoch
    {
        return Err(ReconciliationError::ScopeMismatch);
    }
    Ok(state.evaluate_protected_write(now))
}
