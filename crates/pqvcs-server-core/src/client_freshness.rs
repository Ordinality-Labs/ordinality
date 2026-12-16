//! Durable client freshness clock (M4 task 4.18).
//!
//! The clock is the client-side, sans-I/O state machine for requirement 7.6.
//! Callers remain responsible for reading the OS realtime/monotonic clocks,
//! authenticating the independent observation source, verifying quorum,
//! inclusion, consistency, the contiguous publication suffix and the signed
//! evidence for the exact canonical publication head.  This module consumes
//! only those verified facts.  It never reads a wall clock and never treats a
//! monotonic clock as UTC.
//!
//! The durable record pins the independently configured domain, publication
//! origin/roster, observation source, native hash, freshness bound and the
//! configured uncertainty ceilings.  It also persists:
//!
//! * the earliest eligible independent observation of the current exact
//!   publication head and heartbeat serial, when one has been accepted;
//! * the last evaluated age interval and freshness outcome;
//! * the realtime/monotonic continuity pin used by the client's rollback and
//!   jump check; and
//! * the monotonic publication head/serial pin.
//!
//! Re-fetching, re-signing or replaying the same head/serial is idempotent and
//! cannot refresh its age.  A newer head replaces the earliest observation
//! only when the caller supplies continuity evidence exact-bound to the stored
//! pin.  A lower serial is superseded input, while a different head at the same
//! serial is a conflict. Missing or unhealthy evidence is not eligible
//! observation input.  Authenticated newer-head evidence whose interval is
//! unbounded is not an observation either, but it still advances the exact
//! head pin with no eligible earliest observation. The evaluation dimension
//! then remains `Unknown` until eligible evidence for that head or a newer
//! exact head is recorded. `Unknown`, inconsistent and stale freshness block
//! ordinary remote writes only:
//! local saves are outside this gate and reads are only labelled with a warning.
//! Freshness is never proof that no later head exists.

use std::fmt;

use crate::error::StorageFailure;
use crate::rec_codec::{
    check_record_size, put_b, put_id, put_u64, HashAlg, Reader, RecordError, RecordErrorKind,
    TypedId, MAX_RECORD_BYTES,
};
use crate::storage::{
    read_bounded_object, BoundedReadError, BoundedReadOptions, PublishMode, PublishReceipt,
    StorageFs, StoragePath,
};
use crate::time::TimeIntervalMs;
use crate::verify::FreshnessStatus;

/// Exact local state tag, including its terminal NUL.
pub const TAG: &[u8] = b"pqvcs/client-freshness/v1\0";
/// Maximum encoded state bytes. The record is fixed-shape and far below this bound.
pub const MAX_STATE_BYTES: usize = MAX_RECORD_BYTES;
/// Maximum bytes in a pinned C2SP origin.
pub const MAX_ORIGIN_BYTES: usize = 1_024;
/// Suggested next step when write freshness is not affirmatively fresh.
pub const MONITOR_CHECK_NEXT_STEP: &str = "ord monitor check";

const SHA256_ROOT_BYTES: usize = 32;

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn malformed(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, at)
}

fn monotone(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::MonotonicityViolation, at)
}

fn inc_u64(value: u64) -> Result<u64, ClientFreshnessError> {
    value
        .checked_add(1)
        .ok_or(ClientFreshnessError::Malformed("positionOverflow"))
}

/// Independent client freshness configuration.
///
/// `source_operator` and `source_key` identify the authenticated independent
/// observation source. They are pins, not proof by themselves: the caller must
/// authenticate every observation before constructing the verified input type.
/// `max_now_width_ms` and `max_observation_width_ms` are the defensible local
/// uncertainty ceilings. Evidence wider than those ceilings is unbounded and
/// cannot establish freshness. They are independent of `delta_ms`: excessive
/// uncertainty makes the result unknown rather than making the evidence fresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFreshnessPin {
    /// Private authority domain.
    pub domain: [u8; 16],
    /// Exact isolated publication origin.
    pub origin: Vec<u8>,
    /// 48-byte digest of the independently pinned witness/monitor roster.
    pub roster_hash: [u8; 48],
    /// Pinned independent observation operator.
    pub source_operator: [u8; 16],
    /// Pinned observation source key ID.
    pub source_key: [u8; 48],
    /// Native hash used by native checkpoint payload IDs.
    pub native_hash: HashAlg,
    /// Freshness bound delta in milliseconds.
    pub delta_ms: u64,
    /// Maximum width of the trusted client now interval.
    pub max_now_width_ms: u64,
    /// Maximum width of the independent observation interval.
    pub max_observation_width_ms: u64,
}

impl ClientFreshnessPin {
    /// Validates nonzero, bounded pin shape.
    pub fn validate(&self) -> Result<(), ClientFreshnessError> {
        if self.origin.is_empty() || self.origin.len() > MAX_ORIGIN_BYTES {
            return Err(ClientFreshnessError::InvalidConfig("origin"));
        }
        if self.delta_ms == 0 {
            return Err(ClientFreshnessError::InvalidConfig("delta"));
        }
        if self.max_now_width_ms == 0 {
            return Err(ClientFreshnessError::InvalidConfig("maxNowWidth"));
        }
        if self.max_observation_width_ms == 0 {
            return Err(ClientFreshnessError::InvalidConfig("maxObservationWidth"));
        }
        Ok(())
    }
}

/// Storage object layout for one freshness clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFreshnessPaths {
    state: StoragePath,
}

impl ClientFreshnessPaths {
    /// Creates a non-root state path configuration.
    pub fn new(state: StoragePath) -> Result<Self, ClientFreshnessError> {
        if state.is_root() {
            return Err(ClientFreshnessError::InvalidConfig("paths"));
        }
        Ok(Self { state })
    }

    /// Mutable compare-and-published state object.
    pub const fn state(&self) -> &StoragePath {
        &self.state
    }
}

/// A trusted client realtime sample with its monotonic continuity evidence.
///
/// The host must construct `interval` from OS UTC/POSIX realtime plus its
/// configured uncertainty. `monotonic_ms` is only rollback/jump evidence; it is
/// never interpreted as UTC. `timebase` is an opaque host timebase token (for
/// example a stable boot-generation hash) that tells the clock whether two
/// monotonic samples belong to the same continuous timebase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientNowSample {
    /// Trusted realtime interval `N=[Nlo,Nhi]`.
    pub interval: TimeIntervalMs,
    /// Monotonic clock sample in milliseconds.
    pub monotonic_ms: u64,
    /// Opaque monotonic timebase token.
    pub timebase: [u8; 16],
}

/// Runtime continuity result after evaluating a now sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClockContinuity {
    /// No prior comparable sample exists, or the monotonic timebase changed.
    Unknown,
    /// The sample is continuous with the persisted realtime/monotonic pin.
    Continuous,
}

impl ClockContinuity {
    const fn wire(self) -> u64 {
        match self {
            Self::Unknown => 1,
            Self::Continuous => 2,
        }
    }

    fn from_wire(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Unknown),
            2 => Some(Self::Continuous),
            _ => None,
        }
    }
}

/// Caller-authenticated continuity evidence for a newer publication head.
///
/// Constructing one of these values is the caller's attestation that it verified
/// the complete contiguous publication suffix and consistency evidence. The
/// clock exact-binds that attestation to its stored pin; it does not re-verify
/// proofs here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContinuityAttestation {
    /// Complete verification from genesis. Valid only for a cold clock.
    Genesis,
    /// Complete contiguous verification from the stored head/serial.
    VerifiedSuffix {
        /// Stored heartbeat serial at the start of the verified suffix.
        prior_serial: u64,
        /// Stored exact publication head at the start of the verified suffix.
        prior_head: TypedId,
    },
}

/// Exact newest consistent publication head proven to the client.
///
/// `head` is the caller-computed native object ID of the exact canonical
/// publication head content authenticated by the independent evidence. It is
/// not an ID of one witness signature or response envelope, so refetching or
/// re-signing the same underlying head cannot manufacture a new identity.
/// Positions and payload IDs belong to the complete verified adjacent pair. The
/// publication tree root is the RFC 9162 SHA-256 root; native roots and payload
/// IDs use the pin's native hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedPublicationHead {
    /// Exact authenticated canonical publication head ID.
    pub head: TypedId,
    /// Heartbeat serial carried by the new verified pair.
    pub serial: u64,
    /// Publication tree size after the pair.
    pub publication_size: u64,
    /// RFC 9162 SHA-256 publication root.
    pub publication_root: [u8; SHA256_ROOT_BYTES],
    /// Native log size bound by the dependent checkpoint.
    pub native_size: u64,
    /// Native log root bound by the dependent checkpoint.
    pub native_root: TypedId,
    /// Adjacent identity anchor position.
    pub anchor_position: u64,
    /// Native payload ID at the anchor position.
    pub anchor_payload: TypedId,
    /// Dependent checkpoint position, exactly `anchor_position + 1`.
    pub dependent_position: u64,
    /// Native payload ID at the dependent position.
    pub dependent_payload: TypedId,
}

impl ObservedPublicationHead {
    fn same_shape(&self, other: &Self) -> bool {
        self.head == other.head
            && self.serial == other.serial
            && self.publication_size == other.publication_size
            && self.publication_root == other.publication_root
            && self.native_size == other.native_size
            && self.native_root == other.native_root
            && self.anchor_position == other.anchor_position
            && self.anchor_payload == other.anchor_payload
            && self.dependent_position == other.dependent_position
            && self.dependent_payload == other.dependent_payload
    }
}

/// One authenticated independent observation of the newest consistent head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentHeadObservation {
    /// Authority domain proven by the independent evidence.
    pub domain: [u8; 16],
    /// Exact publication origin proven by the independent evidence.
    pub origin: Vec<u8>,
    /// Exact roster digest proven by the independent evidence.
    pub roster_hash: [u8; 48],
    /// Independent operator pinned by the client.
    pub source_operator: [u8; 16],
    /// Independent source key pinned by the client.
    pub source_key: [u8; 48],
    /// Exact newest consistent head.
    pub head: ObservedPublicationHead,
    /// Authenticated independent observation interval `O=[Olo,Ohi]`.
    pub interval: TimeIntervalMs,
    /// Exact continuity attestation for progress from the stored pin.
    pub continuity: ContinuityAttestation,
}

/// Why freshness is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FreshnessUnknownReason {
    /// No eligible independent head observation is pinned.
    NoObservation,
    /// Client realtime/monotonic continuity has not been established.
    ClockContinuityUnknown,
    /// The observation is ahead of the trusted now interval.
    FutureObservation,
    /// The age interval straddles the configured freshness bound.
    IndeterminateAge,
    /// A newer exact head is authenticated, but its observation interval is unbounded.
    UnboundedNewerHead,
}

/// How a remote write/read surface is affected by one freshness evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteWriteDecision {
    freshness: FreshnessStatus,
}

impl RemoteWriteDecision {
    /// Ordinary remote writes are enabled only by affirmative freshness.
    pub const fn write_allowed(self) -> bool {
        matches!(self.freshness, FreshnessStatus::Fresh)
    }

    /// Reads remain available, but non-fresh evidence must be labelled as a warning.
    pub const fn read_warning(self) -> bool {
        !self.write_allowed()
    }

    /// Local saves are never blocked by this remote freshness gate.
    pub const fn local_save_blocked(self) -> bool {
        false
    }

    /// Suggested operator action when writes are inhibited.
    pub const fn next_step(self) -> Option<&'static str> {
        if self.write_allowed() {
            None
        } else {
            Some(MONITOR_CHECK_NEXT_STEP)
        }
    }

    /// Freshness dimension used for the decision.
    pub const fn freshness(self) -> FreshnessStatus {
        self.freshness
    }
}

/// Complete result of one freshness evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessEvaluation {
    /// Orthogonal freshness dimension.
    pub freshness: FreshnessStatus,
    /// Exact age interval `[max(0,Nlo-Ohi),Nhi-Olo]`, when computable.
    pub age_interval_ms: Option<TimeIntervalMs>,
    /// Trusted now interval used by the evaluation.
    pub now_interval_ms: TimeIntervalMs,
    /// Earliest independent observation used by the evaluation, when present.
    pub observation_interval_ms: Option<TimeIntervalMs>,
    /// Continuity established by the now sample.
    pub continuity: ClockContinuity,
    /// Why freshness is unknown, when it is unknown.
    pub unknown_reason: Option<FreshnessUnknownReason>,
    /// Remote-write consequence. Reads/local saves remain explicitly separate.
    pub write_decision: RemoteWriteDecision,
}

impl FreshnessEvaluation {
    fn new(
        freshness: FreshnessStatus,
        age_interval_ms: Option<TimeIntervalMs>,
        now_interval_ms: TimeIntervalMs,
        observation_interval_ms: Option<TimeIntervalMs>,
        continuity: ClockContinuity,
        unknown_reason: Option<FreshnessUnknownReason>,
    ) -> Self {
        Self {
            freshness,
            age_interval_ms,
            now_interval_ms,
            observation_interval_ms,
            continuity,
            unknown_reason,
            write_decision: RemoteWriteDecision { freshness },
        }
    }
}

/// Freshness evaluation persisted for restart inspection and audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedFreshnessEvaluation {
    /// Persisted freshness dimension.
    pub freshness: FreshnessStatus,
    /// Persisted age interval, when computable.
    pub age_interval_ms: Option<TimeIntervalMs>,
    /// Continuity at evaluation time.
    pub continuity: ClockContinuity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NowPin {
    interval: TimeIntervalMs,
    monotonic_ms: u64,
    timebase: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HeadPin {
    head: ObservedPublicationHead,
    earliest_observation: Option<TimeIntervalMs>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DurableState {
    pin: ClientFreshnessPin,
    now: Option<NowPin>,
    head: Option<HeadPin>,
    evaluation: Option<PersistedFreshnessEvaluation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingState {
    receipt: PublishReceipt,
    candidate: DurableState,
}

/// Outcome of one independent head observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FreshnessObservationOutcome {
    /// A head advance or first eligible observation started a new age.
    Recorded,
    /// The exact same head/serial replayed; the earliest observation is unchanged.
    Replayed,
    /// An older serial was ignored as already superseded.
    Superseded,
}

/// Result of one observation call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessObservationReport {
    /// Mutation outcome.
    pub outcome: FreshnessObservationOutcome,
    /// Earliest observation retained after the call, when one is eligible.
    pub earliest_observation: Option<TimeIntervalMs>,
}

/// Stable client-freshness failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientFreshnessError {
    /// Static configuration is invalid.
    InvalidConfig(&'static str),
    /// Canonical record decoding failed.
    Codec(RecordError),
    /// Input shape is malformed.
    Malformed(&'static str),
    /// Durable bytes or exact pins conflict.
    Conflict(&'static str),
    /// Client realtime or monotonic evidence moved backwards.
    ClockRollback,
    /// Realtime and monotonic elapsed evidence disagree as a jump/discontinuity.
    ClockJump,
    /// The now interval exceeds the configured uncertainty ceiling.
    UnboundedNow,
    /// The observation interval exceeds the configured uncertainty ceiling.
    UnboundedObservation,
    /// The observation domain, origin or roster differs from the independent pin.
    ObservationScopeMismatch,
    /// The observation source differs from the independent pin.
    ObservationSourceMismatch,
    /// A new head lacks exact verified continuity from the stored pin.
    NonContiguousHead,
    /// A newer serial does not advance the publication/native monotonic pins.
    NonMonotonicHead,
    /// A different head or shape claims the stored serial.
    ConflictingHead,
    /// Storage failed.
    Storage(StorageFailure),
}

impl ClientFreshnessError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "ERR_CLIENT_FRESHNESS_CONFIG",
            Self::Codec(error) => error.kind.code(),
            Self::Malformed(_) => "ERR_CLIENT_FRESHNESS_MALFORMED",
            Self::Conflict(_) => "ERR_CLIENT_FRESHNESS_CONFLICT",
            Self::ClockRollback => "ERR_CLIENT_FRESHNESS_CLOCK_ROLLBACK",
            Self::ClockJump => "ERR_CLIENT_FRESHNESS_CLOCK_JUMP",
            Self::UnboundedNow => "ERR_CLIENT_FRESHNESS_UNBOUNDED_NOW",
            Self::UnboundedObservation => "ERR_CLIENT_FRESHNESS_UNBOUNDED_OBSERVATION",
            Self::ObservationScopeMismatch => "ERR_CLIENT_FRESHNESS_SCOPE_MISMATCH",
            Self::ObservationSourceMismatch => "ERR_CLIENT_FRESHNESS_SOURCE_MISMATCH",
            Self::NonContiguousHead => "ERR_CLIENT_FRESHNESS_NONCONTIGUOUS_HEAD",
            Self::NonMonotonicHead => "ERR_CLIENT_FRESHNESS_NONMONOTONIC_HEAD",
            Self::ConflictingHead => "ERR_CLIENT_FRESHNESS_CONFLICTING_HEAD",
            Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for ClientFreshnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ClientFreshnessError {}

impl From<RecordError> for ClientFreshnessError {
    fn from(error: RecordError) -> Self {
        Self::Codec(error)
    }
}

impl From<StorageFailure> for ClientFreshnessError {
    fn from(error: StorageFailure) -> Self {
        Self::Storage(error)
    }
}

fn freshness_wire(status: FreshnessStatus) -> Result<u64, ClientFreshnessError> {
    match status {
        FreshnessStatus::Fresh => Ok(1),
        FreshnessStatus::Stale => Ok(2),
        FreshnessStatus::Unknown => Ok(3),
        FreshnessStatus::NotEvaluated => Err(ClientFreshnessError::Malformed("freshness")),
    }
}

fn freshness_from_wire(value: u64) -> Option<FreshnessStatus> {
    match value {
        1 => Some(FreshnessStatus::Fresh),
        2 => Some(FreshnessStatus::Stale),
        3 => Some(FreshnessStatus::Unknown),
        _ => None,
    }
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

fn validate_native_id(pin: &ClientFreshnessPin, id: &TypedId) -> bool {
    id.alg == pin.native_hash && id.digest.len() == pin.native_hash.width()
}

fn validate_head_shape(
    pin: &ClientFreshnessPin,
    head: &ObservedPublicationHead,
) -> Result<(), ClientFreshnessError> {
    if !validate_native_id(pin, &head.head)
        || !validate_native_id(pin, &head.native_root)
        || !validate_native_id(pin, &head.anchor_payload)
        || !validate_native_id(pin, &head.dependent_payload)
    {
        return Err(ClientFreshnessError::Malformed("nativeId"));
    }
    if head.dependent_position != inc_u64(head.anchor_position)? {
        return Err(ClientFreshnessError::Malformed("pairPositions"));
    }
    if head.publication_size != inc_u64(head.dependent_position)? {
        return Err(ClientFreshnessError::Malformed("publicationSize"));
    }
    Ok(())
}

fn is_monotonic_head_progress(
    stored: &ObservedPublicationHead,
    candidate: &ObservedPublicationHead,
) -> bool {
    candidate.anchor_position > stored.anchor_position
        && candidate.dependent_position > stored.dependent_position
        && candidate.publication_size > stored.publication_size
        && candidate.native_size >= stored.native_size
        && (candidate.native_size != stored.native_size
            || candidate.native_root == stored.native_root)
}

fn is_newer_monotonic_head(
    stored: &ObservedPublicationHead,
    candidate: &ObservedPublicationHead,
) -> bool {
    candidate.serial > stored.serial && is_monotonic_head_progress(stored, candidate)
}

fn continuity_matches(
    stored: &ObservedPublicationHead,
    continuity: &ContinuityAttestation,
) -> bool {
    matches!(
        continuity,
        ContinuityAttestation::VerifiedSuffix {
            prior_serial,
            prior_head,
        } if *prior_serial == stored.serial && *prior_head == stored.head
    )
}

fn checked_age_interval(now: TimeIntervalMs, observed: TimeIntervalMs) -> Option<TimeIntervalMs> {
    let max_age = now.end_ms().checked_sub(observed.start_ms())?;
    let min_age = now.start_ms().saturating_sub(observed.end_ms());
    TimeIntervalMs::new(min_age, max_age).ok()
}

fn classify_age(age: TimeIntervalMs, delta_ms: u64) -> FreshnessStatus {
    if age.end_ms() <= delta_ms {
        FreshnessStatus::Fresh
    } else if age.start_ms() > delta_ms {
        FreshnessStatus::Stale
    } else {
        FreshnessStatus::Unknown
    }
}

fn validate_persistent_relationships(state: &DurableState) -> Result<(), ClientFreshnessError> {
    let cross_field = || ClientFreshnessError::Codec(invalid(0));
    let Some(evaluation) = state.evaluation else {
        return Ok(());
    };
    if state.now.is_none() {
        return Err(cross_field());
    }
    if evaluation.continuity != ClockContinuity::Continuous
        && evaluation.freshness != FreshnessStatus::Unknown
    {
        return Err(cross_field());
    }
    if evaluation.age_interval_ms.is_some()
        && (state.head.is_none() || evaluation.continuity != ClockContinuity::Continuous)
    {
        return Err(cross_field());
    }
    if matches!(
        evaluation.freshness,
        FreshnessStatus::Fresh | FreshnessStatus::Stale
    ) && (state.head.is_none() || evaluation.age_interval_ms.is_none())
    {
        return Err(cross_field());
    }
    let (Some(now), Some(head)) = (&state.now, &state.head) else {
        return Ok(());
    };
    let computed = head
        .earliest_observation
        .and_then(|observed| checked_age_interval(now.interval, observed));
    match evaluation.age_interval_ms {
        Some(age) if computed != Some(age) => return Err(cross_field()),
        None if evaluation.continuity == ClockContinuity::Continuous && computed.is_some() => {
            return Err(cross_field());
        }
        _ => {}
    }
    if let Some(age) = evaluation.age_interval_ms {
        if classify_age(age, state.pin.delta_ms) != evaluation.freshness
            && evaluation.continuity == ClockContinuity::Continuous
        {
            return Err(cross_field());
        }
    }
    Ok(())
}

fn put_observed_head(
    out: &mut Vec<u8>,
    pin: &ClientFreshnessPin,
    head: &ObservedPublicationHead,
) -> Result<(), ClientFreshnessError> {
    validate_head_shape(pin, head)?;
    put_id(out, &head.head)?;
    put_u64(out, head.serial);
    put_u64(out, head.publication_size);
    put_b(out, &head.publication_root)?;
    put_u64(out, head.native_size);
    put_id(out, &head.native_root)?;
    put_u64(out, head.anchor_position);
    put_id(out, &head.anchor_payload)?;
    put_u64(out, head.dependent_position);
    put_id(out, &head.dependent_payload)?;
    Ok(())
}

fn read_observed_head(
    r: &mut Reader<'_>,
    pin: &ClientFreshnessPin,
) -> Result<ObservedPublicationHead, ClientFreshnessError> {
    let head_id = r.id()?;
    let serial = r.u64()?;
    let publication_size = r.u64()?;
    let root_span = r.b()?;
    if root_span.bytes.len() != SHA256_ROOT_BYTES {
        return Err(malformed(root_span.prefix()).into());
    }
    let mut publication_root = [0u8; SHA256_ROOT_BYTES];
    publication_root.copy_from_slice(root_span.bytes);
    let native_size = r.u64()?;
    let native_root = r.id()?;
    let anchor_position = r.u64()?;
    let anchor_payload = r.id()?;
    let dependent_position = r.u64()?;
    let dependent_payload = r.id()?;
    let head = ObservedPublicationHead {
        head: head_id,
        serial,
        publication_size,
        publication_root,
        native_size,
        native_root,
        anchor_position,
        anchor_payload,
        dependent_position,
        dependent_payload,
    };
    validate_head_shape(pin, &head)?;
    Ok(head)
}

impl DurableState {
    fn encode(&self) -> Result<Vec<u8>, ClientFreshnessError> {
        self.pin.validate()?;
        let mut out = Vec::from(TAG);
        put_b(&mut out, &self.pin.domain)?;
        put_b(&mut out, &self.pin.origin)?;
        put_b(&mut out, &self.pin.roster_hash)?;
        put_b(&mut out, &self.pin.source_operator)?;
        put_b(&mut out, &self.pin.source_key)?;
        put_b(&mut out, self.pin.native_hash.name())?;
        put_u64(&mut out, self.pin.delta_ms);
        put_u64(&mut out, self.pin.max_now_width_ms);
        put_u64(&mut out, self.pin.max_observation_width_ms);

        match &self.now {
            Some(now) => {
                put_u64(&mut out, 1);
                put_interval(&mut out, now.interval);
                put_u64(&mut out, now.monotonic_ms);
                put_b(&mut out, &now.timebase)?;
            }
            None => put_u64(&mut out, 0),
        }

        match &self.head {
            Some(stored) => {
                put_u64(&mut out, 1);
                put_observed_head(&mut out, &self.pin, &stored.head)?;
                match stored.earliest_observation {
                    Some(observation) => {
                        put_u64(&mut out, 1);
                        put_interval(&mut out, observation);
                    }
                    None => put_u64(&mut out, 0),
                }
            }
            None => put_u64(&mut out, 0),
        }

        match &self.evaluation {
            Some(evaluation) => {
                put_u64(&mut out, 1);
                put_u64(&mut out, freshness_wire(evaluation.freshness)?);
                put_u64(&mut out, evaluation.continuity.wire());
                match evaluation.age_interval_ms {
                    Some(age) => {
                        put_u64(&mut out, 1);
                        put_interval(&mut out, age);
                    }
                    None => put_u64(&mut out, 0),
                }
            }
            None => put_u64(&mut out, 0),
        }
        if out.len() > MAX_STATE_BYTES {
            return Err(ClientFreshnessError::Malformed("stateBytes"));
        }
        Ok(out)
    }

    fn decode(input: &[u8]) -> Result<Self, ClientFreshnessError> {
        check_record_size(input)?;
        if input.len() > MAX_STATE_BYTES {
            return Err(malformed(0).into());
        }
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let domain = r.d()?;
        let origin_span = r.b()?;
        let origin = origin_span.bytes.to_vec();
        if origin.is_empty() || origin.len() > MAX_ORIGIN_BYTES {
            return Err(invalid(origin_span.start).into());
        }
        let roster_hash = r.k()?;
        let source_operator = r.d()?;
        let source_key = r.k()?;
        let native_span = r.b()?;
        let native_hash =
            HashAlg::from_name(native_span.bytes).ok_or(invalid(native_span.start))?;
        let delta_ms = r.u64()?;
        let max_now_width_ms = r.u64()?;
        let max_observation_width_ms = r.u64()?;
        let pin = ClientFreshnessPin {
            domain,
            origin,
            roster_hash,
            source_operator,
            source_key,
            native_hash,
            delta_ms,
            max_now_width_ms,
            max_observation_width_ms,
        };
        pin.validate()?;

        let now = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => {
                let interval = read_interval(&mut r)?;
                if interval.span_ms() > max_now_width_ms {
                    return Err(invalid(r.pos().saturating_sub(1)).into());
                }
                let monotonic_ms = r.u64()?;
                let timebase = r.d()?;
                Some(NowPin {
                    interval,
                    monotonic_ms,
                    timebase,
                })
            }
        };

        let head = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => {
                let head = read_observed_head(&mut r, &pin)?;
                let earliest_observation = match r.u64_in(&[0, 1])? {
                    0 => None,
                    _ => {
                        let earliest_observation = read_interval(&mut r)?;
                        if earliest_observation.span_ms() > max_observation_width_ms {
                            return Err(invalid(r.pos().saturating_sub(1)).into());
                        }
                        Some(earliest_observation)
                    }
                };
                Some(HeadPin {
                    head,
                    earliest_observation,
                })
            }
        };

        let evaluation = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => {
                let status_at = r.pos();
                let freshness = freshness_from_wire(r.u64()?).ok_or(invalid(status_at))?;
                let continuity_at = r.pos();
                let continuity =
                    ClockContinuity::from_wire(r.u64()?).ok_or(invalid(continuity_at))?;
                let age_interval_ms = match r.u64_in(&[0, 1])? {
                    0 => None,
                    _ => Some(read_interval(&mut r)?),
                };
                Some(PersistedFreshnessEvaluation {
                    freshness,
                    age_interval_ms,
                    continuity,
                })
            }
        };
        r.finish()?;
        let state = Self {
            pin,
            now,
            head,
            evaluation,
        };
        validate_persistent_relationships(&state)?;
        Ok(state)
    }
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, ClientFreshnessError> {
    let mut options = BoundedReadOptions::new(8192, Some(MAX_STATE_BYTES));
    options.clamp_to_adapter_max = true;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(output.bytes),
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            Err(StorageFailure::NotFound.into())
        }
        Err(
            BoundedReadError::ZeroReadBound
            | BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::OffsetOverflow { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(ClientFreshnessError::Malformed("stateRead")),
        Err(BoundedReadError::Storage(error)) => Err(error.into()),
    }
}

/// Durable client freshness clock.
#[derive(Debug)]
pub struct ClientFreshnessClock<S> {
    storage: S,
    paths: ClientFreshnessPaths,
    pin: ClientFreshnessPin,
    state_head: Option<PublishReceipt>,
    pending_state: Option<PendingState>,
    now: Option<NowPin>,
    head: Option<HeadPin>,
    evaluation: Option<PersistedFreshnessEvaluation>,
}

impl<S: StorageFs> ClientFreshnessClock<S> {
    /// Bootstraps a cold clock. No observation is invented, so writes start closed.
    pub fn bootstrap(
        mut storage: S,
        paths: ClientFreshnessPaths,
        pin: ClientFreshnessPin,
    ) -> Result<Self, ClientFreshnessError> {
        pin.validate()?;
        let state = DurableState {
            pin: pin.clone(),
            now: None,
            head: None,
            evaluation: None,
        };
        let receipt = storage.publish(paths.state(), &state.encode()?, PublishMode::NoReplace)?;
        storage.sync_dir(&paths.state().parent())?;
        Ok(Self {
            storage,
            paths,
            pin,
            state_head: Some(receipt),
            pending_state: None,
            now: None,
            head: None,
            evaluation: None,
        })
    }

    /// Opens and validates the complete durable clock state.
    ///
    /// Runtime continuity always starts unknown. A later sample in the same
    /// host timebase can re-establish continuity against the persisted pin;
    /// a changed timebase needs a new baseline before freshness can be fresh.
    pub fn open(
        mut storage: S,
        paths: ClientFreshnessPaths,
        pin: ClientFreshnessPin,
    ) -> Result<Self, ClientFreshnessError> {
        pin.validate()?;
        let metadata = storage.stat(paths.state())?;
        let bytes = read_object(&mut storage, paths.state())?;
        let after_read = storage.stat(paths.state())?;
        if after_read.generation != metadata.generation || after_read.fence != metadata.fence {
            return Err(ClientFreshnessError::Conflict("stateGeneration"));
        }
        let state = DurableState::decode(&bytes)?;
        if state.pin != pin {
            return Err(ClientFreshnessError::Conflict("pin"));
        }
        storage.sync_dir(&paths.state().parent())?;
        Ok(Self {
            storage,
            paths,
            pin,
            state_head: Some(PublishReceipt {
                generation: metadata.generation,
                fence: metadata.fence,
            }),
            pending_state: None,
            now: state.now,
            head: state.head,
            evaluation: state.evaluation,
        })
    }

    /// Borrows storage mutably for deterministic fault injection.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the clock and returns its storage adapter.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Current exact publication head ID, when one is pinned.
    pub fn current_head(&self) -> Option<TypedId> {
        self.head.as_ref().map(|head| head.head.head.clone())
    }

    /// Current heartbeat serial, when one is pinned.
    pub fn current_serial(&self) -> Option<u64> {
        self.head.as_ref().map(|head| head.head.serial)
    }

    /// Complete exact head pin retained for downstream consistency reconciliation.
    pub fn current_observed_head(&self) -> Option<ObservedPublicationHead> {
        self.head.as_ref().map(|head| head.head.clone())
    }

    /// Earliest independent observation of the current exact head.
    pub fn earliest_observation(&self) -> Option<TimeIntervalMs> {
        self.head
            .as_ref()
            .and_then(|head| head.earliest_observation)
    }

    /// Last persisted freshness evaluation, when one exists.
    pub const fn persisted_evaluation(&self) -> Option<PersistedFreshnessEvaluation> {
        self.evaluation
    }

    /// Records a verified independent current-head observation.
    ///
    /// Exact replay returns [`FreshnessObservationOutcome::Replayed`] before any
    /// publication, so repeated delivery cannot refresh the earliest age. Older
    /// serials are similarly inert. Only a newer serial with exact caller-verified
    /// continuity from the current pin publishes a successor. Evidence whose
    /// observation interval exceeds the configured ceiling returns
    /// [`ClientFreshnessError::UnboundedObservation`]; if the evidence otherwise
    /// proves a newer exact head, the monotonic head pin is first advanced with
    /// no eligible earliest observation so later evaluations remain unknown.
    pub fn observe_independent_head(
        &mut self,
        observation: &IndependentHeadObservation,
    ) -> Result<FreshnessObservationReport, ClientFreshnessError> {
        self.finish_pending_state()?;
        self.validate_observation_binding(observation)?;
        if observation.interval.span_ms() > self.pin.max_observation_width_ms {
            self.retain_unbounded_newer_head(observation)?;
            return Err(ClientFreshnessError::UnboundedObservation);
        }
        validate_head_shape(&self.pin, &observation.head)?;
        if let Some(stored) = &self.head {
            if stored.head.same_shape(&observation.head) {
                if let Some(earliest) = stored.earliest_observation {
                    return Ok(FreshnessObservationReport {
                        outcome: FreshnessObservationOutcome::Replayed,
                        earliest_observation: Some(earliest),
                    });
                }
                let candidate = self.candidate(
                    self.now,
                    Some(HeadPin {
                        head: stored.head.clone(),
                        earliest_observation: Some(observation.interval),
                    }),
                    None,
                );
                self.publish_candidate(candidate)?;
                return Ok(FreshnessObservationReport {
                    outcome: FreshnessObservationOutcome::Recorded,
                    earliest_observation: Some(observation.interval),
                });
            }
            if observation.head.serial == stored.head.serial {
                return Err(ClientFreshnessError::ConflictingHead);
            }
            if observation.head.serial < stored.head.serial {
                return Ok(FreshnessObservationReport {
                    outcome: FreshnessObservationOutcome::Superseded,
                    earliest_observation: stored.earliest_observation,
                });
            }
            if !is_monotonic_head_progress(&stored.head, &observation.head) {
                return Err(ClientFreshnessError::NonMonotonicHead);
            }
            if !continuity_matches(&stored.head, &observation.continuity) {
                return Err(ClientFreshnessError::NonContiguousHead);
            }
        } else if !matches!(observation.continuity, ContinuityAttestation::Genesis) {
            return Err(ClientFreshnessError::NonContiguousHead);
        }

        let candidate = self.candidate(
            self.now,
            Some(HeadPin {
                head: observation.head.clone(),
                earliest_observation: Some(observation.interval),
            }),
            None,
        );
        self.publish_candidate(candidate)?;
        Ok(FreshnessObservationReport {
            outcome: FreshnessObservationOutcome::Recorded,
            earliest_observation: Some(observation.interval),
        })
    }

    /// Evaluates freshness for an ordinary remote write and persists the result.
    ///
    /// The first now sample in a new monotonic timebase establishes only a
    /// baseline, so the outcome is unknown. A comparable later sample can make
    /// the continuity pin continuous. Errors for rollback/jump are fail-closed
    /// and leave the durable pin unchanged.
    pub fn evaluate_remote_write(
        &mut self,
        sample: &ClientNowSample,
    ) -> Result<FreshnessEvaluation, ClientFreshnessError> {
        self.finish_pending_state()?;
        let continuity = self.check_now(sample)?;
        let evaluation = self.evaluate(sample.interval, continuity);
        let persisted = PersistedFreshnessEvaluation {
            freshness: evaluation.freshness,
            age_interval_ms: evaluation.age_interval_ms,
            continuity,
        };
        let candidate = self.candidate(
            Some(NowPin {
                interval: sample.interval,
                monotonic_ms: sample.monotonic_ms,
                timebase: sample.timebase,
            }),
            self.head.clone(),
            Some(persisted),
        );
        self.publish_candidate(candidate)?;
        Ok(evaluation)
    }

    fn validate_observation_binding(
        &self,
        observation: &IndependentHeadObservation,
    ) -> Result<(), ClientFreshnessError> {
        if observation.domain != self.pin.domain
            || observation.origin != self.pin.origin
            || observation.roster_hash != self.pin.roster_hash
        {
            return Err(ClientFreshnessError::ObservationScopeMismatch);
        }
        if observation.source_operator != self.pin.source_operator
            || observation.source_key != self.pin.source_key
        {
            return Err(ClientFreshnessError::ObservationSourceMismatch);
        }
        Ok(())
    }

    fn retain_unbounded_newer_head(
        &mut self,
        observation: &IndependentHeadObservation,
    ) -> Result<(), ClientFreshnessError> {
        if validate_head_shape(&self.pin, &observation.head).is_err() {
            return Ok(());
        }
        let advances_head = match &self.head {
            Some(stored) => {
                !stored.head.same_shape(&observation.head)
                    && is_newer_monotonic_head(&stored.head, &observation.head)
                    && continuity_matches(&stored.head, &observation.continuity)
            }
            None => false,
        };
        if !advances_head {
            return Ok(());
        }
        let evaluation = self.now.map(|_| PersistedFreshnessEvaluation {
            freshness: FreshnessStatus::Unknown,
            age_interval_ms: None,
            continuity: ClockContinuity::Unknown,
        });
        let candidate = self.candidate(
            self.now,
            Some(HeadPin {
                head: observation.head.clone(),
                earliest_observation: None,
            }),
            evaluation,
        );
        self.publish_candidate(candidate)
    }

    fn check_now(&self, sample: &ClientNowSample) -> Result<ClockContinuity, ClientFreshnessError> {
        if sample.interval.span_ms() > self.pin.max_now_width_ms {
            return Err(ClientFreshnessError::UnboundedNow);
        }
        let Some(previous) = self.now else {
            return Ok(ClockContinuity::Unknown);
        };
        if sample.interval.end_ms() < previous.interval.start_ms() {
            return Err(ClientFreshnessError::ClockRollback);
        }
        if sample.timebase != previous.timebase {
            return Ok(ClockContinuity::Unknown);
        }
        if sample.monotonic_ms < previous.monotonic_ms {
            return Err(ClientFreshnessError::ClockRollback);
        }
        let monotonic_elapsed = sample
            .monotonic_ms
            .checked_sub(previous.monotonic_ms)
            .ok_or(ClientFreshnessError::ClockRollback)?;
        let min_real_elapsed = sample
            .interval
            .start_ms()
            .saturating_sub(previous.interval.end_ms());
        let max_real_elapsed = sample
            .interval
            .end_ms()
            .checked_sub(previous.interval.start_ms())
            .ok_or(ClientFreshnessError::ClockRollback)?;
        if monotonic_elapsed < min_real_elapsed || monotonic_elapsed > max_real_elapsed {
            return Err(ClientFreshnessError::ClockJump);
        }
        Ok(ClockContinuity::Continuous)
    }

    fn evaluate(&self, now: TimeIntervalMs, continuity: ClockContinuity) -> FreshnessEvaluation {
        let observation = self.earliest_observation();
        if self.head.is_some() && observation.is_none() {
            return FreshnessEvaluation::new(
                FreshnessStatus::Unknown,
                None,
                now,
                observation,
                continuity,
                Some(FreshnessUnknownReason::UnboundedNewerHead),
            );
        }
        if let Some(observed) = observation {
            if now.end_ms() < observed.start_ms() {
                return FreshnessEvaluation::new(
                    FreshnessStatus::Unknown,
                    None,
                    now,
                    observation,
                    continuity,
                    Some(FreshnessUnknownReason::FutureObservation),
                );
            }
        }
        if continuity != ClockContinuity::Continuous {
            return FreshnessEvaluation::new(
                FreshnessStatus::Unknown,
                None,
                now,
                observation,
                continuity,
                Some(FreshnessUnknownReason::ClockContinuityUnknown),
            );
        }
        let Some(observed) = observation else {
            return FreshnessEvaluation::new(
                FreshnessStatus::Unknown,
                None,
                now,
                observation,
                continuity,
                Some(FreshnessUnknownReason::NoObservation),
            );
        };
        let Some(age) = checked_age_interval(now, observed) else {
            return FreshnessEvaluation::new(
                FreshnessStatus::Unknown,
                None,
                now,
                observation,
                continuity,
                Some(FreshnessUnknownReason::IndeterminateAge),
            );
        };
        let freshness = classify_age(age, self.pin.delta_ms);
        let unknown_reason = (freshness == FreshnessStatus::Unknown)
            .then_some(FreshnessUnknownReason::IndeterminateAge);
        FreshnessEvaluation::new(
            freshness,
            Some(age),
            now,
            observation,
            continuity,
            unknown_reason,
        )
    }

    fn candidate(
        &self,
        now: Option<NowPin>,
        head: Option<HeadPin>,
        evaluation: Option<PersistedFreshnessEvaluation>,
    ) -> DurableState {
        DurableState {
            pin: self.pin.clone(),
            now,
            head,
            evaluation,
        }
    }

    fn commit_state(&mut self, state: DurableState) {
        self.now = state.now;
        self.head = state.head;
        self.evaluation = state.evaluation;
    }

    fn finish_pending_state(&mut self) -> Result<(), ClientFreshnessError> {
        let Some(pending) = self.pending_state.clone() else {
            return Ok(());
        };
        let metadata = self.storage.stat(self.paths.state())?;
        if metadata.generation != pending.receipt.generation
            || metadata.fence != pending.receipt.fence
        {
            return Err(ClientFreshnessError::Conflict("pendingState"));
        }
        let stored = read_object(&mut self.storage, self.paths.state())?;
        if stored != pending.candidate.encode()? {
            return Err(ClientFreshnessError::Conflict("pendingState"));
        }
        self.storage.sync_dir(&self.paths.state().parent())?;
        self.state_head = Some(pending.receipt);
        self.commit_state(pending.candidate);
        self.pending_state = None;
        Ok(())
    }

    fn publish_candidate(&mut self, candidate: DurableState) -> Result<(), ClientFreshnessError> {
        if let Some(pending) = &self.pending_state {
            if pending.candidate != candidate {
                return Err(ClientFreshnessError::Conflict("pendingState"));
            }
        }
        if self.pending_state.is_some() {
            return self.finish_pending_state();
        }
        let current = self.candidate(self.now, self.head.clone(), self.evaluation);
        if self.state_head.is_some() && candidate == current {
            return Ok(());
        }
        let bytes = candidate.encode()?;
        let mode = match self.state_head {
            Some(head) => PublishMode::ReplaceExpected {
                generation: head.generation,
                fence: head.fence,
            },
            None => PublishMode::NoReplace,
        };
        let receipt = self.storage.publish(self.paths.state(), &bytes, mode)?;
        self.pending_state = Some(PendingState { receipt, candidate });
        self.finish_pending_state()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{PublishMode, PublishReceipt, StorageObjectMetadata};

    impl StorageFs for () {
        fn read_at(
            &mut self,
            _path: &StoragePath,
            _offset: u64,
            _buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn create_exclusive(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            Err(StorageFailure::AlreadyExists)
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Err(StorageFailure::Corrupted)
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    fn interval(lo: u64, hi: u64) -> TimeIntervalMs {
        TimeIntervalMs::new(lo, hi).expect("test interval")
    }

    fn id(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        }
    }

    fn pin() -> ClientFreshnessPin {
        ClientFreshnessPin {
            domain: [1; 16],
            origin: b"test-origin".to_vec(),
            roster_hash: [2; 48],
            source_operator: [3; 16],
            source_key: [4; 48],
            native_hash: HashAlg::Sha384,
            delta_ms: 100,
            max_now_width_ms: 10,
            max_observation_width_ms: 10,
        }
    }

    fn head(serial: u64, fill: u8) -> ObservedPublicationHead {
        let anchor_position = serial.saturating_mul(2);
        let dependent_position = anchor_position.saturating_add(1);
        ObservedPublicationHead {
            head: id(fill),
            serial,
            publication_size: dependent_position.saturating_add(1),
            publication_root: [fill; SHA256_ROOT_BYTES],
            native_size: serial,
            native_root: id(fill.wrapping_add(1)),
            anchor_position,
            anchor_payload: id(fill.wrapping_add(2)),
            dependent_position,
            dependent_payload: id(fill.wrapping_add(3)),
        }
    }

    fn continuity_from(head: &ObservedPublicationHead) -> ContinuityAttestation {
        ContinuityAttestation::VerifiedSuffix {
            prior_serial: head.serial,
            prior_head: head.head.clone(),
        }
    }

    #[test]
    fn durable_state_round_trips_complete_empty_and_populated_forms() {
        let pin = pin();
        let empty = DurableState {
            pin: pin.clone(),
            now: None,
            head: None,
            evaluation: None,
        };
        let encoded = empty.encode().expect("encode empty");
        assert_eq!(DurableState::decode(&encoded).expect("decode empty"), empty);

        let first = head(1, 7);
        let without_observation = DurableState {
            pin: pin.clone(),
            now: None,
            head: Some(HeadPin {
                head: head(2, 8),
                earliest_observation: None,
            }),
            evaluation: None,
        };
        let encoded = without_observation
            .encode()
            .expect("encode head without observation");
        assert_eq!(
            DurableState::decode(&encoded).expect("decode head without observation"),
            without_observation
        );

        let populated = DurableState {
            pin,
            now: Some(NowPin {
                interval: interval(100, 105),
                monotonic_ms: 50,
                timebase: [9; 16],
            }),
            head: Some(HeadPin {
                head: first,
                earliest_observation: Some(interval(90, 95)),
            }),
            evaluation: Some(PersistedFreshnessEvaluation {
                freshness: FreshnessStatus::Fresh,
                age_interval_ms: Some(interval(5, 15)),
                continuity: ClockContinuity::Continuous,
            }),
        };
        let encoded = populated.encode().expect("encode populated");
        assert_eq!(
            DurableState::decode(&encoded).expect("decode populated"),
            populated
        );
    }

    #[test]
    fn decode_rejects_a_persisted_age_that_does_not_match_now_and_observation() {
        let populated = DurableState {
            pin: pin(),
            now: Some(NowPin {
                interval: interval(100, 105),
                monotonic_ms: 50,
                timebase: [9; 16],
            }),
            head: Some(HeadPin {
                head: head(1, 7),
                earliest_observation: Some(interval(90, 95)),
            }),
            evaluation: Some(PersistedFreshnessEvaluation {
                freshness: FreshnessStatus::Fresh,
                age_interval_ms: Some(interval(5, 15)),
                continuity: ClockContinuity::Continuous,
            }),
        };
        let mut bytes = populated.encode().expect("encode populated");
        let mut needle = 5u64.to_be_bytes().to_vec();
        needle.extend_from_slice(&15u64.to_be_bytes());
        let at = bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("encoded age interval");
        let last = at.saturating_add(needle.len().saturating_sub(1));
        if let Some(byte) = bytes.get_mut(last) {
            *byte = 16;
        }
        let error = DurableState::decode(&bytes).expect_err("inconsistent persisted age");
        assert_eq!(
            error,
            ClientFreshnessError::Codec(RecordError::new(RecordErrorKind::InvalidValue, 0))
        );
    }

    #[test]
    fn decode_rejects_inverted_interval_and_same_position_pair() {
        let pin = pin();
        let state = DurableState {
            pin: pin.clone(),
            now: None,
            head: None,
            evaluation: None,
        };
        let mut bytes = state.encode().expect("encode");
        let has_now_at = bytes
            .windows(8)
            .position(|window| window == 0u64.to_be_bytes())
            .expect("presence field");
        if let Some(byte) = bytes.get_mut(has_now_at.saturating_add(7)) {
            *byte = 1;
        }
        assert!(matches!(
            DurableState::decode(&bytes),
            Err(ClientFreshnessError::Codec(_))
        ));

        let mut bad = head(1, 8);
        bad.dependent_position = bad.anchor_position;
        assert!(matches!(
            validate_head_shape(&pin, &bad),
            Err(ClientFreshnessError::Malformed("pairPositions"))
        ));
    }

    #[test]
    fn age_classification_is_exact_and_checked() {
        let pin = pin();
        let state = DurableState {
            pin: pin.clone(),
            now: None,
            head: Some(HeadPin {
                head: head(1, 1),
                earliest_observation: Some(interval(100, 110)),
            }),
            evaluation: None,
        };
        let mut clock = ClientFreshnessClock {
            storage: (),
            paths: ClientFreshnessPaths::new(StoragePath::parse(b"x").expect("path"))
                .expect("paths"),
            pin,
            state_head: None,
            pending_state: None,
            now: state.now,
            head: state.head,
            evaluation: state.evaluation,
        };

        let fresh = clock.evaluate(interval(150, 160), ClockContinuity::Continuous);
        assert_eq!(fresh.freshness, FreshnessStatus::Fresh);
        assert_eq!(fresh.age_interval_ms, Some(interval(40, 60)));
        assert!(fresh.write_decision.write_allowed());

        let equality = clock.evaluate(interval(150, 200), ClockContinuity::Continuous);
        assert_eq!(equality.age_interval_ms, Some(interval(40, 100)));
        assert_eq!(equality.freshness, FreshnessStatus::Fresh);

        let borderline = clock.evaluate(interval(200, 220), ClockContinuity::Continuous);
        assert_eq!(borderline.freshness, FreshnessStatus::Unknown);
        assert_eq!(
            borderline.unknown_reason,
            Some(FreshnessUnknownReason::IndeterminateAge)
        );
        assert!(!borderline.write_decision.write_allowed());
        assert!(borderline.write_decision.read_warning());
        assert!(!borderline.write_decision.local_save_blocked());

        clock.head.as_mut().expect("head").earliest_observation = Some(interval(100, 110));
        let stale = clock.evaluate(interval(250, 260), ClockContinuity::Continuous);
        assert_eq!(stale.freshness, FreshnessStatus::Stale);
        assert_eq!(stale.age_interval_ms, Some(interval(140, 160)));
    }

    #[test]
    fn future_observation_is_unknown_not_stale_or_fresh() {
        let pin = pin();
        let clock = ClientFreshnessClock {
            storage: (),
            paths: ClientFreshnessPaths::new(StoragePath::parse(b"x").expect("path"))
                .expect("paths"),
            pin,
            state_head: None,
            pending_state: None,
            now: None,
            head: Some(HeadPin {
                head: head(1, 1),
                earliest_observation: Some(interval(100, 110)),
            }),
            evaluation: None,
        };
        let evaluation = clock.evaluate(interval(90, 99), ClockContinuity::Continuous);
        assert_eq!(evaluation.freshness, FreshnessStatus::Unknown);
        assert_eq!(
            evaluation.unknown_reason,
            Some(FreshnessUnknownReason::FutureObservation)
        );
        assert_eq!(evaluation.age_interval_ms, None);
    }

    #[test]
    fn continuity_attestation_constructor_binds_exact_prior_pin() {
        let first = head(1, 1);
        let continuity = continuity_from(&first);
        assert!(matches!(
            continuity,
            ContinuityAttestation::VerifiedSuffix {
                prior_serial: 1,
                ..
            }
        ));
    }
}
