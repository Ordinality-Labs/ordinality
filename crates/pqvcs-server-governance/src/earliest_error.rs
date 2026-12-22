//! Earliest-error reporting and bounded diagnostic continuation (task 2.5).
//!
//! Requirement 7.7 separates two questions that are easy to accidentally
//! merge:
//!
//! 1. what is the longest exact certified prefix, and what is its earliest
//!    failure; and
//! 2. which later local facts can be inspected without letting that failure
//!    become authority.
//!
//! This module scans the native M4 frame layout `N(len)||body||N(CRC32C(body))`
//! in order. For every complete frame before the first failure it invokes the
//! caller's exact-prefix verifier. That verifier is the same admission predicate
//! used by append: it may maintain replay state and therefore is never called
//! again after invalid data. The certified prefix is advanced only after an
//! `Ok` result and is never advanced by later diagnostics.
//!
//! When approved diagnostic mode is enabled, later complete frames are examined
//! only when their position and byte range are exactly covered by one
//! caller-pinned frame count/end-offset boundary and the diagnostic oracle
//! independently verifies the frame bytes against the root or inclusion evidence
//! for that boundary. The pin is evidence input to this sans-I/O module: an
//! adapter must already have authenticated it against a checkpoint/HWM
//! commitment. This module nevertheless enforces the relational rules that
//! matter centrally: pinned count and bytes must agree over the complete pinned
//! prefix, a partial or corrupt frame ends the scan, no resynchronisation is
//! attempted, and total diagnostic bytes, events and emitted errors are bounded.
//!
//! Diagnostic checks are facts about bytes, hashes, inclusion or signatures.
//! They are always labelled [`DiagnosticStatus::DiagnosticOnly`]. They are not
//! Tier 2 replay, authority, finality, merge state or role attribution. A
//! mathematically valid signature does not authenticate the role asserted by
//! the same bytes. Positive role claims and all high-level derived state are
//! emitted only as [`DiagnosticStatus::Unavailable`]. A negative role-claim
//! rejection may be diagnostic only when the roster/commitment it uses is
//! inside the already certified prefix; evidence at or after the invalid entry
//! is not independent.

use std::fmt;

use crate::legacy_fence::crc32c;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};

/// First byte of the first frame in the approved native-A server-log layout.
pub const NATIVE_A_FIRST_FRAME_OFFSET: u64 = 16;
/// Largest body accepted in one native journal/control frame. With the 4-byte
/// length prefix and 4-byte CRC, the complete frame is exactly 1 MiB.
pub const MAX_NATIVE_FRAME_BODY_BYTES: usize = 1_048_568;

/// Exact error label used by prefix verification and diagnostic checks.
///
/// The record-grammar variants intentionally mirror [`RecordErrorKind`], so a
/// codec failure can be lifted without losing its exact refusal label. The
/// remaining variants name cross-frame and verifier facts that are not record
/// grammar failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExactErrorKind {
    /// The tag is not the expected registered tag.
    UnknownRecord,
    /// The tag is registered but its profile, capability or carrier is not enabled.
    NotEnabled,
    /// Input ends inside a fixed-size field.
    Truncated,
    /// Bytes remain after the last field.
    TrailingBytes,
    /// A count or length exceeds the remaining input or a stated bound.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// A bound identifier differs from the expected pin or nested evidence.
    ScopeMismatch,
    /// A counter or epoch moves backward or repeats.
    MonotonicityViolation,
    /// A required preimage or section is missing.
    Incomplete,
    /// A frame length is zero, over the frame cap or inconsistent with the input.
    FrameLengthInvalid,
    /// The CRC32C after a frame does not match its body.
    FrameCrcMismatch,
    /// Input ends inside a frame length, body or CRC.
    FrameTruncated,
    /// An object committed by an authenticated frame could not be read.
    ObjectUnreadable,
    /// A mathematical signature check failed.
    SignatureInvalid,
    /// A claimed signer role is inconsistent with independently anchored roster evidence.
    RoleClaimRejected,
    /// A commitment does not match the bytes or evidence it is supposed to pin.
    CommitmentMismatch,
    /// A frame boundary is invalid rather than merely unproven.
    BoundaryInvalid,
}

impl ExactErrorKind {
    /// Stable machine-readable error code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_RECORD_UNKNOWN",
            Self::NotEnabled => "ERR_RECORD_NOT_ENABLED",
            Self::Truncated => "ERR_RECORD_TRUNCATED",
            Self::TrailingBytes => "ERR_RECORD_TRAILING_BYTES",
            Self::Malformed => "ERR_RECORD_MALFORMED",
            Self::InvalidValue => "ERR_RECORD_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_RECORD_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_RECORD_MONOTONICITY",
            Self::Incomplete => "ERR_RECORD_INCOMPLETE",
            Self::FrameLengthInvalid => "ERR_PREFIX_FRAME_LENGTH_INVALID",
            Self::FrameCrcMismatch => "ERR_PREFIX_FRAME_CRC_MISMATCH",
            Self::FrameTruncated => "ERR_PREFIX_FRAME_TRUNCATED",
            Self::ObjectUnreadable => "ERR_PREFIX_OBJECT_UNREADABLE",
            Self::SignatureInvalid => "ERR_PREFIX_SIGNATURE_INVALID",
            Self::RoleClaimRejected => "ERR_PREFIX_ROLE_CLAIM_REJECTED",
            Self::CommitmentMismatch => "ERR_PREFIX_COMMITMENT_MISMATCH",
            Self::BoundaryInvalid => "ERR_PREFIX_BOUNDARY_INVALID",
        }
    }
}

/// An exact failure without uncontrolled input bytes.
///
/// `offset` is relative to the value being checked. For frame scanner errors it
/// is the absolute byte offset in the supplied stream; for nested record or
/// semantic errors it is the nested offset supplied by that verifier. `field`
/// is a stable predicate or field name, never diagnostic text copied from the
/// input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExactError {
    /// Exact refusal label.
    pub kind: ExactErrorKind,
    /// Byte offset when byte-backed, zero for state errors.
    pub offset: usize,
    /// Stable field or predicate name.
    pub field: &'static str,
}

impl ExactError {
    /// Constructs an exact error.
    pub const fn new(kind: ExactErrorKind, offset: usize, field: &'static str) -> Self {
        Self {
            kind,
            offset,
            field,
        }
    }

    /// Lifts a shared record-codec error without changing its refusal label.
    pub fn from_record(error: RecordError, field: &'static str) -> Self {
        let kind = match error.kind {
            RecordErrorKind::UnknownRecord => ExactErrorKind::UnknownRecord,
            RecordErrorKind::NotEnabled => ExactErrorKind::NotEnabled,
            RecordErrorKind::Truncated => ExactErrorKind::Truncated,
            RecordErrorKind::TrailingBytes => ExactErrorKind::TrailingBytes,
            RecordErrorKind::Malformed => ExactErrorKind::Malformed,
            RecordErrorKind::InvalidValue => ExactErrorKind::InvalidValue,
            RecordErrorKind::ScopeMismatch => ExactErrorKind::ScopeMismatch,
            RecordErrorKind::MonotonicityViolation => ExactErrorKind::MonotonicityViolation,
            RecordErrorKind::Incomplete => ExactErrorKind::Incomplete,
        };
        Self::new(kind, error.offset, field)
    }

    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for ExactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at byte {}",
            self.kind.code(),
            self.field,
            self.offset
        )
    }
}

impl std::error::Error for ExactError {}

/// Whether a failure position is authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailurePosition {
    /// The failure is in framing or stream structure, so no event position is authenticated.
    PrefixLevel,
    /// The zero-based frame position at which an authenticated failure occurred.
    Authenticated(u64),
}

/// The earliest exact-prefix failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixFailure {
    /// Authenticated position, or prefix-level when no position is authenticated.
    pub position: FailurePosition,
    /// Exact error at that position.
    pub error: ExactError,
}

impl PrefixFailure {
    fn authenticated(position: u64, error: ExactError) -> Self {
        Self {
            position: FailurePosition::Authenticated(position),
            error,
        }
    }

    fn prefix_level(error: ExactError) -> Self {
        Self {
            position: FailurePosition::PrefixLevel,
            error,
        }
    }
}

/// An exact verifier failure classified by whether its position is authenticated.
///
/// The verifier is the only component that knows whether sequence, scope and
/// hash-chain authentication had already succeeded when it found `error`. The
/// scanner must not guess: a sequence or chain failure is prefix-level even when
/// it is discovered while examining a numbered frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierFailure {
    /// The position and event chain were authenticated; the error belongs to this frame.
    Authenticated(ExactError),
    /// The position or event chain was not authenticated; the error is prefix-level.
    PrefixLevel(ExactError),
}

impl VerifierFailure {
    /// Constructs a failure at an authenticated frame position.
    pub const fn authenticated(error: ExactError) -> Self {
        Self::Authenticated(error)
    }

    /// Constructs a failure whose position or chain is not authenticated.
    pub const fn prefix_level(error: ExactError) -> Self {
        Self::PrefixLevel(error)
    }

    fn into_prefix_failure(self, position: u64) -> PrefixFailure {
        match self {
            Self::Authenticated(error) => PrefixFailure::authenticated(position, error),
            Self::PrefixLevel(error) => PrefixFailure::prefix_level(error),
        }
    }
}

/// The longest contiguous fully verified prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertifiedPrefix {
    /// Number of contiguous verified events.
    pub events: u64,
    /// Last verified zero-based position, absent for an empty prefix.
    pub last_position: Option<u64>,
    /// Absolute stream offset immediately after the verified prefix.
    pub end_offset: u64,
}

impl CertifiedPrefix {
    const fn empty(first_frame_offset: u64) -> Self {
        Self {
            events: 0,
            last_position: None,
            end_offset: first_frame_offset,
        }
    }

    fn contains_position(&self, position: u64) -> bool {
        self.last_position.is_some_and(|last| position <= last)
    }

    fn advance(&mut self, frame: &Frame<'_>) -> Result<(), ExactError> {
        self.events = self.events.checked_add(1).ok_or_else(|| {
            ExactError::new(
                ExactErrorKind::MonotonicityViolation,
                frame.start,
                "certifiedPrefix.events",
            )
        })?;
        self.last_position = Some(frame.position);
        self.end_offset = frame.end_u64();
        Ok(())
    }
}

/// A caller-authenticated frame count/end pair used as the independent
/// diagnostic boundary.
///
/// Both values must come from the same authenticated commitment. The count is
/// the number of frames covered from the first frame, and `end_offset` is the
/// absolute stream offset immediately after the last covered frame. This module
/// does not authenticate the pair itself; it enforces that the pair agrees with
/// the frames before using them for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedFrameBoundary {
    /// Number of frames covered by the pin.
    pub frame_count: u64,
    /// Absolute offset immediately after the pinned byte prefix.
    pub end_offset: u64,
}

/// Total limits for diagnostic continuation.
///
/// Equality is allowed. A zero value permits none of that dimension. Bytes are
/// complete frame bytes including length prefix and CRC; events are diagnostic
/// frames; errors are emitted `diagnostic_only` failed checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticBudget {
    /// Maximum diagnostic frame bytes.
    pub max_bytes: u64,
    /// Maximum diagnostic frames.
    pub max_events: u64,
    /// Maximum emitted diagnostic errors.
    pub max_errors: u64,
}

impl DiagnosticBudget {
    /// Constructs a total diagnostic budget.
    pub const fn new(max_bytes: u64, max_events: u64, max_errors: u64) -> Self {
        Self {
            max_bytes,
            max_events,
            max_errors,
        }
    }
}

/// Whether diagnostic continuation is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticMode {
    /// Stop immediately after the first exact-prefix failure.
    Disabled,
    /// Approved diagnostic continuation under an independent pin and total budget.
    Approved {
        /// Authenticated frame count/end boundary. Without it no later position is independent.
        pinned_boundary: Option<PinnedFrameBoundary>,
        /// Total bytes/events/errors that may be inspected or emitted.
        budget: DiagnosticBudget,
    },
}

/// Complete framed input for prefix verification.
#[derive(Debug, Clone, Copy)]
pub struct FramedPrefixInput<'a> {
    /// Complete server-log byte slice, including the native header bytes.
    pub bytes: &'a [u8],
    /// Absolute offset of the first frame; normally [`NATIVE_A_FIRST_FRAME_OFFSET`].
    pub first_frame_offset: u64,
    /// Diagnostic continuation policy.
    pub diagnostics: DiagnosticMode,
}

/// Exact-prefix admission verifier supplied by the caller.
///
/// Implementations own event decoding, scope and hash-chain authentication,
/// identity pre-state replay, certificate lifecycle checks and every other
/// semantic admission decision. CRC validation in this module is only framing
/// integrity; it is not authentication. Implementations may maintain replay
/// state. The scanner invokes this trait in frame order and stops invoking it
/// forever at the first error, which is the structural enforcement of the rule
/// that no authority or role state is derived after invalid data.
pub trait ExactPrefixVerifier {
    /// Verifies one complete frame body at `position` under the exact-prefix
    /// admission predicate. The implementation must return
    /// [`VerifierFailure::PrefixLevel`] when the position or event chain is not
    /// authenticated, and [`VerifierFailure::Authenticated`] only when that
    /// authentication succeeded and the failure belongs to the frame itself.
    fn verify_frame(&mut self, position: u64, body: &[u8]) -> Result<(), VerifierFailure>;
}

impl<F> ExactPrefixVerifier for F
where
    F: FnMut(u64, &[u8]) -> Result<(), VerifierFailure>,
{
    fn verify_frame(&mut self, position: u64, body: &[u8]) -> Result<(), VerifierFailure> {
        self(position, body)
    }
}

/// Caller-supplied local diagnostic oracle.
///
/// The oracle must not mutate certified replay state. It returns candidate
/// facts; this module decides which facts are independent enough to report.
pub trait DiagnosticOracle {
    /// Returns candidate local checks for one complete frame body.
    fn frame_checks(&mut self, position: u64, body: &[u8]) -> Vec<LocalCheck>;

    /// Verifies that this exact frame body is included at `position` in the
    /// independently authenticated root or inclusion evidence for `boundary`.
    ///
    /// Frame CRC, the pinned count/end pair and commitments carried by the same
    /// unverified bytes are not sufficient. Implementations must bind the body
    /// to evidence outside those bytes, such as the authenticated journal root
    /// or a valid inclusion proof under that root. The scanner invokes this
    /// before requesting local checks and emits no diagnostics for the frame
    /// when it returns false.
    fn verify_independent_frame_inclusion(
        &mut self,
        position: u64,
        body: &[u8],
        boundary: &PinnedFrameBoundary,
    ) -> bool;
}

/// A diagnostic oracle with no local checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoDiagnosticChecks;

impl DiagnosticOracle for NoDiagnosticChecks {
    fn frame_checks(&mut self, _position: u64, _body: &[u8]) -> Vec<LocalCheck> {
        Vec::new()
    }

    fn verify_independent_frame_inclusion(
        &mut self,
        _position: u64,
        _body: &[u8],
        _boundary: &PinnedFrameBoundary,
    ) -> bool {
        false
    }
}

/// The kind of local check reported for a later frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocalCheckKind {
    /// Reading bytes of an object committed by an authenticated frame.
    ObjectRead,
    /// Recomputing a hash or equality commitment.
    Hash,
    /// Merkle/log inclusion or positional inclusion evidence.
    Inclusion,
    /// Mathematical signature verification, with no role conclusion.
    Signature,
    /// A signer-role claim. Positive claims are never authority after invalid data.
    RoleClaim,
    /// Authorization state derived from replay.
    Authority,
    /// Finality or durability state derived from replay.
    Finality,
    /// Merge result or merge-base state derived from replay.
    MergeState,
    /// Tier-2 replay as a whole.
    Tier2Replay,
}

impl LocalCheckKind {
    /// Stable machine-readable check name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ObjectRead => "object_read",
            Self::Hash => "hash",
            Self::Inclusion => "inclusion",
            Self::Signature => "signature",
            Self::RoleClaim => "role_claim",
            Self::Authority => "authority",
            Self::Finality => "finality",
            Self::MergeState => "merge_state",
            Self::Tier2Replay => "tier2_replay",
        }
    }
}

/// Outcome of one local check before diagnostic independence filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckOutcome {
    /// The local mathematical/byte fact check passed.
    Passed,
    /// The local check failed exactly.
    Failed(ExactError),
}

/// Where the commitment needed by a local check is anchored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceAnchor {
    /// The commitment is carried by the same independently pinned frame/byte
    /// range. The scanner accepts this anchor only after the oracle's
    /// independent root or inclusion verification succeeds for that frame. This
    /// anchors bytes, object hashes and inclusion statements; it does not anchor
    /// roster state.
    SelfAuthenticated,
    /// The commitment was fully verified at this zero-based position inside
    /// the certified prefix.
    WithinCertifiedPrefix {
        /// Certified zero-based evidence position.
        position: u64,
    },
    /// The commitment depends on state at or after the first invalid entry.
    DependentAfterInvalid,
    /// No commitment was supplied.
    Missing,
}

/// One candidate check supplied by a diagnostic oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalCheck {
    /// What was checked.
    pub kind: LocalCheckKind,
    /// Observed local outcome.
    pub outcome: CheckOutcome,
    /// Where its required commitment is anchored.
    pub evidence: EvidenceAnchor,
}

/// Whether a candidate check is an independent diagnostic or unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiagnosticStatus {
    /// Independent local fact; it does not change certification or exit status.
    DiagnosticOnly,
    /// The check depends on unavailable post-failure state and cannot be reported.
    Unavailable,
}

impl DiagnosticStatus {
    /// Exact stable label required by Requirement 7.7.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DiagnosticOnly => "diagnostic_only",
            Self::Unavailable => "unavailable",
        }
    }
}

/// One filtered diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticCheck {
    /// What was checked.
    pub kind: LocalCheckKind,
    /// Diagnostic independence status.
    pub status: DiagnosticStatus,
    /// Observed outcome when `status` is `diagnostic_only`. Unavailable checks
    /// deliberately carry no pass/fail outcome.
    pub outcome: Option<CheckOutcome>,
}

/// Filtered diagnostics for one independently anchored frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameDiagnostics {
    /// Zero-based frame position.
    pub position: u64,
    /// Absolute frame start offset.
    pub start_offset: u64,
    /// Absolute offset immediately after the frame.
    pub end_offset: u64,
    /// Filtered checks in caller-supplied order.
    pub checks: Vec<DiagnosticCheck>,
}

/// Total diagnostic work emitted in a report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiagnosticUsage {
    /// Complete frame bytes inspected diagnostically.
    pub bytes: u64,
    /// Diagnostic frames inspected.
    pub events: u64,
    /// Failed checks emitted as `diagnostic_only`.
    pub errors: u64,
}

/// Why scanning stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEnd {
    /// The supplied byte slice ended exactly on a frame boundary.
    InputExhausted,
    /// Diagnostic continuation was not enabled.
    DiagnosticsDisabled,
    /// Diagnostic mode was enabled without an authenticated boundary.
    MissingPinnedBoundary,
    /// The next frame is outside the pinned position/byte prefix.
    UnauthenticatedBoundary {
        /// Absolute offset where unauthenticated bytes begin.
        offset: u64,
    },
    /// Framing or the pinned boundary itself is invalid; scanning never resynchronises.
    InvalidBoundary {
        /// Absolute offset associated with the invalid boundary.
        offset: u64,
    },
    /// The diagnostic byte budget would be exceeded by the next frame.
    BudgetBytesExceeded {
        /// Configured byte limit.
        limit: u64,
    },
    /// The diagnostic event budget would be exceeded by the next frame.
    BudgetEventsExceeded {
        /// Configured event limit.
        limit: u64,
    },
    /// The diagnostic error budget would be exceeded by the next frame.
    BudgetErrorsExceeded {
        /// Configured error limit.
        limit: u64,
    },
}

/// Complete earliest-error report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixReport {
    /// Longest contiguous fully verified prefix.
    pub certified_prefix: CertifiedPrefix,
    /// Earliest exact-prefix failure, if any.
    pub first_failure: Option<PrefixFailure>,
    /// Filtered diagnostics after the first failure.
    pub diagnostics: Vec<FrameDiagnostics>,
    /// Total diagnostic work represented in `diagnostics`.
    pub diagnostic_usage: DiagnosticUsage,
    /// Why scanning stopped.
    pub scan_end: ScanEnd,
}

impl PrefixReport {
    /// Whether exact certification passed. Diagnostics never change this result.
    pub fn certification_passed(&self) -> bool {
        self.first_failure.is_none()
    }
}

#[derive(Debug, Clone, Copy)]
struct Frame<'a> {
    position: u64,
    start: usize,
    end: usize,
    len: usize,
    body: &'a [u8],
    crc: u32,
}

impl Frame<'_> {
    fn start_u64(&self) -> u64 {
        usize_to_u64(self.start)
    }

    fn end_u64(&self) -> u64 {
        usize_to_u64(self.end)
    }

    fn len_u64(&self) -> u64 {
        usize_to_u64(self.len)
    }
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn exact_at(kind: ExactErrorKind, offset: usize, field: &'static str) -> ExactError {
    ExactError::new(kind, offset, field)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let array: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_be_bytes(array))
}

fn parse_frame_shape<'a>(
    bytes: &'a [u8],
    start: usize,
    position: u64,
) -> Result<Frame<'a>, ExactError> {
    let remaining = bytes.len().saturating_sub(start);
    if remaining < 4 {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            start,
            "frame.length",
        ));
    }
    let Some(raw_len) = read_u32(bytes, start) else {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            start,
            "frame.length",
        ));
    };
    let body_len = usize::try_from(raw_len)
        .map_err(|_| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    if body_len == 0 || body_len > MAX_NATIVE_FRAME_BODY_BYTES {
        return Err(exact_at(
            ExactErrorKind::FrameLengthInvalid,
            start,
            "frame.length",
        ));
    }
    let frame_len = body_len
        .checked_add(8)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    if frame_len > remaining {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            start,
            "frame.bodyOrCrc",
        ));
    }
    let body_start = start
        .checked_add(4)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    let body_end = body_start
        .checked_add(body_len)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    let end = body_end
        .checked_add(4)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    let Some(body) = bytes.get(body_start..body_end) else {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            start,
            "frame.body",
        ));
    };
    let Some(crc_bytes) = bytes.get(body_end..end) else {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            body_end,
            "frame.crc",
        ));
    };
    let crc_array: [u8; 4] = crc_bytes
        .try_into()
        .map_err(|_| exact_at(ExactErrorKind::FrameTruncated, body_end, "frame.crc"))?;
    Ok(Frame {
        position,
        start,
        end,
        len: frame_len,
        body,
        crc: u32::from_be_bytes(crc_array),
    })
}

/// Validates the frame CRC. This is deliberately separate from shape parsing so
/// diagnostic budgets are checked before the body is read or hashed.
fn validate_frame_crc(frame: &Frame<'_>) -> Result<(), ExactError> {
    let crc_offset = frame
        .end
        .checked_sub(4)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameTruncated, frame.end, "frame.crc"))?;
    if crc32c(frame.body) == frame.crc {
        Ok(())
    } else {
        Err(exact_at(
            ExactErrorKind::FrameCrcMismatch,
            crc_offset,
            "frame.crc",
        ))
    }
}

/// Validates that the pinned count/end pair names exactly the complete frame
/// prefix it claims to name. Only frame shape is checked here; semantic
/// certification and per-frame independent inclusion proofs happen later.
fn validate_pinned_shape(
    bytes: &[u8],
    first_frame_offset: u64,
    pin: PinnedFrameBoundary,
) -> Result<(), u64> {
    let mut offset = usize::try_from(first_frame_offset).map_err(|_| 0u64)?;
    let stream_end = usize_to_u64(bytes.len());
    if pin.end_offset < first_frame_offset {
        return Err(pin.end_offset);
    }
    if pin.end_offset > stream_end || offset > bytes.len() {
        return Err(stream_end);
    }

    let mut position = 0u64;
    while position < pin.frame_count {
        if offset >= bytes.len() {
            return Err(usize_to_u64(offset));
        }
        let frame = parse_frame_shape(bytes, offset, position).map_err(|_| usize_to_u64(offset))?;
        if frame.end_u64() > pin.end_offset {
            return Err(frame.start_u64());
        }
        offset = frame.end;
        let Some(next) = next_position(position) else {
            return Err(frame.end_u64());
        };
        position = next;
    }

    if usize_to_u64(offset) == pin.end_offset {
        Ok(())
    } else {
        Err(usize_to_u64(offset))
    }
}

fn would_exceed(current: u64, additional: u64, limit: u64) -> bool {
    additional > limit.saturating_sub(current)
}

fn certified_anchor_ok(anchor: EvidenceAnchor, certified: &CertifiedPrefix) -> bool {
    match anchor {
        EvidenceAnchor::SelfAuthenticated => true,
        EvidenceAnchor::WithinCertifiedPrefix { position } => certified.contains_position(position),
        EvidenceAnchor::DependentAfterInvalid | EvidenceAnchor::Missing => false,
    }
}

fn independent_diagnostic(check: &LocalCheck, certified: &CertifiedPrefix) -> bool {
    match check.kind {
        LocalCheckKind::ObjectRead | LocalCheckKind::Hash | LocalCheckKind::Inclusion => {
            certified_anchor_ok(check.evidence, certified)
        }
        LocalCheckKind::Signature => certified_anchor_ok(check.evidence, certified),
        LocalCheckKind::RoleClaim => {
            matches!(check.outcome, CheckOutcome::Failed(_))
                && matches!(
                    check.evidence,
                    EvidenceAnchor::WithinCertifiedPrefix { position }
                        if certified.contains_position(position)
                )
        }
        LocalCheckKind::Authority
        | LocalCheckKind::Finality
        | LocalCheckKind::MergeState
        | LocalCheckKind::Tier2Replay => false,
    }
}

fn filter_check(check: LocalCheck, certified: &CertifiedPrefix) -> DiagnosticCheck {
    if independent_diagnostic(&check, certified) {
        DiagnosticCheck {
            kind: check.kind,
            status: DiagnosticStatus::DiagnosticOnly,
            outcome: Some(check.outcome),
        }
    } else {
        DiagnosticCheck {
            kind: check.kind,
            status: DiagnosticStatus::Unavailable,
            outcome: None,
        }
    }
}

fn next_position(position: u64) -> Option<u64> {
    position.checked_add(1)
}

fn invalid_position_error(position: u64) -> ExactError {
    ExactError::new(
        ExactErrorKind::MonotonicityViolation,
        0,
        if position == u64::MAX {
            "frame.position"
        } else {
            "frame.positionSequence"
        },
    )
}

enum PrefixScanEnd {
    InputExhausted,
    InvalidBoundary { offset: u64 },
    Failed,
}

/// Scans a framed stream and produces the earliest-error report.
///
/// The exact-prefix verifier is called in ascending frame order until its first
/// error. It is not called for the invalid frame's successors. Diagnostic
/// frames are complete frames only; malformed framing never triggers a search
/// for a later plausible boundary.
pub fn scan_framed_prefix<V, D>(
    input: &FramedPrefixInput<'_>,
    verifier: &mut V,
    diagnostic_oracle: &mut D,
) -> PrefixReport
where
    V: ExactPrefixVerifier,
    D: DiagnosticOracle,
{
    let mut certified_prefix = CertifiedPrefix::empty(input.first_frame_offset);
    let mut first_failure = None;
    let mut diagnostics = Vec::new();
    let mut diagnostic_usage = DiagnosticUsage::default();
    let stream_len_u64 = usize_to_u64(input.bytes.len());

    let Ok(mut offset) = usize::try_from(input.first_frame_offset) else {
        let error = exact_at(ExactErrorKind::Malformed, 0, "firstFrameOffset.conversion");
        return PrefixReport {
            certified_prefix,
            first_failure: Some(PrefixFailure::prefix_level(error)),
            diagnostics,
            diagnostic_usage,
            scan_end: ScanEnd::InvalidBoundary { offset: 0 },
        };
    };
    if offset > input.bytes.len() {
        let error = exact_at(
            ExactErrorKind::Malformed,
            input.bytes.len(),
            "firstFrameOffset",
        );
        return PrefixReport {
            certified_prefix,
            first_failure: Some(PrefixFailure::prefix_level(error)),
            diagnostics,
            diagnostic_usage,
            scan_end: ScanEnd::InvalidBoundary {
                offset: stream_len_u64,
            },
        };
    }

    let mut position = 0u64;
    let prefix_end = loop {
        if offset == input.bytes.len() {
            break PrefixScanEnd::InputExhausted;
        }

        let frame = match parse_frame_shape(input.bytes, offset, position) {
            Ok(frame) => frame,
            Err(error) => {
                first_failure = Some(PrefixFailure::prefix_level(error));
                break PrefixScanEnd::InvalidBoundary {
                    offset: usize_to_u64(offset),
                };
            }
        };
        if let Err(error) = validate_frame_crc(&frame) {
            first_failure = Some(PrefixFailure::prefix_level(error));
            break PrefixScanEnd::InvalidBoundary {
                offset: frame.start_u64(),
            };
        }

        match verifier.verify_frame(position, frame.body) {
            Ok(()) => {
                if let Err(error) = certified_prefix.advance(&frame) {
                    first_failure = Some(PrefixFailure::authenticated(position, error));
                    break PrefixScanEnd::InvalidBoundary {
                        offset: frame.start_u64(),
                    };
                }
            }
            Err(failure) => {
                first_failure = Some(failure.into_prefix_failure(position));
                offset = frame.end;
                match next_position(position) {
                    Some(next) => position = next,
                    None => {
                        break PrefixScanEnd::InvalidBoundary {
                            offset: frame.end_u64(),
                        }
                    }
                }
                break PrefixScanEnd::Failed;
            }
        }

        offset = frame.end;
        match next_position(position) {
            Some(next) => position = next,
            None => {
                first_failure = Some(PrefixFailure::prefix_level(invalid_position_error(
                    position,
                )));
                break PrefixScanEnd::InvalidBoundary {
                    offset: frame.end_u64(),
                };
            }
        }
    };

    match prefix_end {
        PrefixScanEnd::InputExhausted => {
            return PrefixReport {
                certified_prefix,
                first_failure,
                diagnostics,
                diagnostic_usage,
                scan_end: ScanEnd::InputExhausted,
            };
        }
        PrefixScanEnd::InvalidBoundary { offset } => {
            return PrefixReport {
                certified_prefix,
                first_failure,
                diagnostics,
                diagnostic_usage,
                scan_end: ScanEnd::InvalidBoundary { offset },
            };
        }
        PrefixScanEnd::Failed => {}
    }

    if offset == input.bytes.len() {
        return PrefixReport {
            certified_prefix,
            first_failure,
            diagnostics,
            diagnostic_usage,
            scan_end: ScanEnd::InputExhausted,
        };
    }

    let scan_end = match input.diagnostics {
        DiagnosticMode::Disabled => ScanEnd::DiagnosticsDisabled,
        DiagnosticMode::Approved {
            pinned_boundary: None,
            ..
        } => ScanEnd::MissingPinnedBoundary,
        DiagnosticMode::Approved {
            pinned_boundary: Some(pin),
            budget,
        } => {
            if let Err(invalid_offset) =
                validate_pinned_shape(input.bytes, input.first_frame_offset, pin)
            {
                ScanEnd::InvalidBoundary {
                    offset: invalid_offset,
                }
            } else {
                loop {
                    if offset == input.bytes.len() {
                        break ScanEnd::InputExhausted;
                    }

                    let start64 = usize_to_u64(offset);
                    let count_covers_start = position < pin.frame_count;
                    let bytes_cover_start = start64 < pin.end_offset;
                    match (count_covers_start, bytes_cover_start) {
                        (true, true) => {}
                        (false, false) => {
                            break ScanEnd::UnauthenticatedBoundary { offset: start64 };
                        }
                        _ => {
                            break ScanEnd::InvalidBoundary { offset: start64 };
                        }
                    }

                    let frame = match parse_frame_shape(input.bytes, offset, position) {
                        Ok(frame) => frame,
                        Err(_) => {
                            break ScanEnd::InvalidBoundary { offset: start64 };
                        }
                    };

                    let count_covers = position < pin.frame_count;
                    let bytes_cover = frame.end_u64() <= pin.end_offset;
                    match (count_covers, bytes_cover) {
                        (true, true) => {}
                        (false, false) => {
                            break ScanEnd::UnauthenticatedBoundary {
                                offset: frame.start_u64(),
                            };
                        }
                        _ => {
                            break ScanEnd::InvalidBoundary {
                                offset: frame.start_u64(),
                            };
                        }
                    }

                    let frame_bytes = frame.len_u64();
                    if would_exceed(diagnostic_usage.bytes, frame_bytes, budget.max_bytes) {
                        break ScanEnd::BudgetBytesExceeded {
                            limit: budget.max_bytes,
                        };
                    }
                    if would_exceed(diagnostic_usage.events, 1, budget.max_events) {
                        break ScanEnd::BudgetEventsExceeded {
                            limit: budget.max_events,
                        };
                    }

                    if validate_frame_crc(&frame).is_err() {
                        break ScanEnd::InvalidBoundary {
                            offset: frame.start_u64(),
                        };
                    }
                    if !diagnostic_oracle
                        .verify_independent_frame_inclusion(position, frame.body, &pin)
                    {
                        break ScanEnd::UnauthenticatedBoundary {
                            offset: frame.start_u64(),
                        };
                    }

                    let checks = diagnostic_oracle.frame_checks(position, frame.body);
                    let filtered: Vec<DiagnosticCheck> = checks
                        .into_iter()
                        .map(|check| filter_check(check, &certified_prefix))
                        .collect();
                    let error_count = filtered
                        .iter()
                        .filter(|check| {
                            check.status == DiagnosticStatus::DiagnosticOnly
                                && matches!(check.outcome, Some(CheckOutcome::Failed(_)))
                        })
                        .count();
                    let error_count = u64::try_from(error_count).unwrap_or(u64::MAX);
                    if would_exceed(diagnostic_usage.errors, error_count, budget.max_errors) {
                        break ScanEnd::BudgetErrorsExceeded {
                            limit: budget.max_errors,
                        };
                    }

                    diagnostic_usage.bytes = diagnostic_usage.bytes.saturating_add(frame_bytes);
                    diagnostic_usage.events = diagnostic_usage.events.saturating_add(1);
                    diagnostic_usage.errors = diagnostic_usage.errors.saturating_add(error_count);
                    diagnostics.push(FrameDiagnostics {
                        position,
                        start_offset: frame.start_u64(),
                        end_offset: frame.end_u64(),
                        checks: filtered,
                    });

                    offset = frame.end;
                    match next_position(position) {
                        Some(next) => position = next,
                        None => {
                            break ScanEnd::InvalidBoundary {
                                offset: frame.end_u64(),
                            };
                        }
                    }
                }
            }
        }
    };

    PrefixReport {
        certified_prefix,
        first_failure,
        diagnostics,
        diagnostic_usage,
        scan_end,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Feature: m4-server-core, Property AT-C05: earliest error and bounded diagnostics

    const FIRST: u64 = NATIVE_A_FIRST_FRAME_OFFSET;

    fn frame_bytes(body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(body.len()).expect("test frame length");
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out.extend_from_slice(&crc32c(body).to_be_bytes());
        out
    }

    fn stream(bodies: &[&[u8]]) -> Vec<u8> {
        let mut out = vec![0u8; usize::try_from(FIRST).expect("header len")];
        for body in bodies {
            out.extend_from_slice(&frame_bytes(body));
        }
        out
    }

    fn input<'a>(bytes: &'a [u8], diagnostics: DiagnosticMode) -> FramedPrefixInput<'a> {
        FramedPrefixInput {
            bytes,
            first_frame_offset: FIRST,
            diagnostics,
        }
    }

    fn pin_all(bytes: &[u8], frame_count: u64) -> PinnedFrameBoundary {
        PinnedFrameBoundary {
            frame_count,
            end_offset: u64::try_from(bytes.len()).expect("stream len"),
        }
    }

    fn approved(bytes: &[u8], frame_count: u64, budget: DiagnosticBudget) -> DiagnosticMode {
        DiagnosticMode::Approved {
            pinned_boundary: Some(pin_all(bytes, frame_count)),
            budget,
        }
    }

    fn error(kind: ExactErrorKind) -> ExactError {
        ExactError::new(kind, 0, "fixture")
    }

    struct Verifier {
        fail_at: Option<u64>,
        failure: VerifierFailure,
        calls: Vec<u64>,
    }

    impl ExactPrefixVerifier for Verifier {
        fn verify_frame(&mut self, position: u64, _body: &[u8]) -> Result<(), VerifierFailure> {
            self.calls.push(position);
            if self.fail_at == Some(position) {
                Err(self.failure)
            } else {
                Ok(())
            }
        }
    }

    struct Oracle {
        by_position: std::collections::BTreeMap<u64, Vec<LocalCheck>>,
        calls: Vec<u64>,
        inclusion_calls: Vec<u64>,
        inclusion_valid: bool,
    }

    impl Default for Oracle {
        fn default() -> Self {
            Self {
                by_position: std::collections::BTreeMap::new(),
                calls: Vec::new(),
                inclusion_calls: Vec::new(),
                inclusion_valid: true,
            }
        }
    }

    impl DiagnosticOracle for Oracle {
        fn frame_checks(&mut self, position: u64, _body: &[u8]) -> Vec<LocalCheck> {
            self.calls.push(position);
            self.by_position.get(&position).cloned().unwrap_or_default()
        }

        fn verify_independent_frame_inclusion(
            &mut self,
            position: u64,
            _body: &[u8],
            _boundary: &PinnedFrameBoundary,
        ) -> bool {
            self.inclusion_calls.push(position);
            self.inclusion_valid
        }
    }

    fn make_verifier(fail_at: Option<u64>, kind: ExactErrorKind) -> Verifier {
        Verifier {
            fail_at,
            failure: VerifierFailure::authenticated(error(kind)),
            calls: Vec::new(),
        }
    }

    fn check(kind: LocalCheckKind, outcome: CheckOutcome, evidence: EvidenceAnchor) -> LocalCheck {
        LocalCheck {
            kind,
            outcome,
            evidence,
        }
    }

    fn failed(kind: ExactErrorKind) -> CheckOutcome {
        CheckOutcome::Failed(error(kind))
    }

    fn certified(position: u64) -> EvidenceAnchor {
        EvidenceAnchor::WithinCertifiedPrefix { position }
    }

    fn filtered(frame: &FrameDiagnostics, kind: LocalCheckKind) -> &DiagnosticCheck {
        frame
            .checks
            .iter()
            .find(|check| check.kind == kind)
            .expect("filtered check")
    }

    #[test]
    fn at_c05_positive_valid_prefix_certifies_all_frames() {
        let bytes = stream(&[b"genesis", b"delegation", b"land"]);
        let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
        let mut oracle = NoDiagnosticChecks;

        let report = scan_framed_prefix(
            &input(&bytes, DiagnosticMode::Disabled),
            &mut verifier,
            &mut oracle,
        );

        assert!(report.certification_passed());
        assert_eq!(report.first_failure, None);
        assert_eq!(report.certified_prefix.events, 3);
        assert_eq!(report.certified_prefix.last_position, Some(2));
        assert_eq!(
            report.certified_prefix.end_offset,
            u64::try_from(bytes.len()).expect("len")
        );
        assert_eq!(report.scan_end, ScanEnd::InputExhausted);
        assert!(report.diagnostics.is_empty());
    }

    #[test]
    fn at_c05_fixture_reports_only_independent_faults_after_first_failure() {
        let bytes = stream(&[
            b"valid early delegation",
            b"committed object unreadable",
            b"later forged issuer role claim",
            b"independently corrupt later object",
        ]);
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();
        oracle.by_position.insert(
            2,
            vec![
                check(
                    LocalCheckKind::Signature,
                    CheckOutcome::Passed,
                    certified(0),
                ),
                check(
                    LocalCheckKind::RoleClaim,
                    failed(ExactErrorKind::RoleClaimRejected),
                    certified(0),
                ),
                check(
                    LocalCheckKind::RoleClaim,
                    CheckOutcome::Passed,
                    certified(0),
                ),
                check(
                    LocalCheckKind::Authority,
                    CheckOutcome::Passed,
                    certified(0),
                ),
            ],
        );
        oracle.by_position.insert(
            3,
            vec![
                check(
                    LocalCheckKind::ObjectRead,
                    failed(ExactErrorKind::ObjectUnreadable),
                    EvidenceAnchor::SelfAuthenticated,
                ),
                check(
                    LocalCheckKind::Hash,
                    CheckOutcome::Passed,
                    EvidenceAnchor::SelfAuthenticated,
                ),
                check(
                    LocalCheckKind::MergeState,
                    failed(ExactErrorKind::ScopeMismatch),
                    EvidenceAnchor::SelfAuthenticated,
                ),
            ],
        );
        let budget = DiagnosticBudget::new(1_000_000, 8, 8);

        let report = scan_framed_prefix(
            &input(&bytes, approved(&bytes, 4, budget)),
            &mut verifier,
            &mut oracle,
        );

        assert!(!report.certification_passed());
        let failure = report.first_failure.expect("first failure");
        assert_eq!(failure.position, FailurePosition::Authenticated(1));
        assert_eq!(failure.error.kind, ExactErrorKind::ObjectUnreadable);
        assert_eq!(report.certified_prefix.events, 1);
        assert_eq!(report.certified_prefix.last_position, Some(0));
        assert_eq!(verifier.calls, vec![0, 1]);
        assert_eq!(oracle.calls, vec![2, 3]);
        assert_eq!(report.diagnostics.len(), 2);

        let forged = report
            .diagnostics
            .iter()
            .find(|frame| frame.position == 2)
            .expect("position 2 diagnostics");
        assert_eq!(
            filtered(forged, LocalCheckKind::Signature).status,
            DiagnosticStatus::DiagnosticOnly
        );
        assert_eq!(
            filtered(forged, LocalCheckKind::Signature).outcome,
            Some(CheckOutcome::Passed)
        );
        let role_claims: Vec<_> = forged
            .checks
            .iter()
            .filter(|check| check.kind == LocalCheckKind::RoleClaim)
            .collect();
        assert_eq!(role_claims.len(), 2);
        assert_eq!(role_claims[0].status, DiagnosticStatus::DiagnosticOnly);
        assert_eq!(
            role_claims[0].outcome,
            Some(failed(ExactErrorKind::RoleClaimRejected))
        );
        assert_eq!(role_claims[1].status, DiagnosticStatus::Unavailable);
        assert_eq!(role_claims[1].outcome, None);
        assert_eq!(
            filtered(forged, LocalCheckKind::Authority).status,
            DiagnosticStatus::Unavailable
        );

        let corrupt = report
            .diagnostics
            .iter()
            .find(|frame| frame.position == 3)
            .expect("position 3 diagnostics");
        assert_eq!(
            filtered(corrupt, LocalCheckKind::ObjectRead).status,
            DiagnosticStatus::DiagnosticOnly
        );
        assert_eq!(
            filtered(corrupt, LocalCheckKind::Hash).status,
            DiagnosticStatus::DiagnosticOnly
        );
        assert_eq!(
            filtered(corrupt, LocalCheckKind::MergeState).status,
            DiagnosticStatus::Unavailable
        );
        assert_eq!(report.diagnostic_usage.events, 2);
        assert_eq!(report.diagnostic_usage.errors, 2);
        assert_eq!(report.scan_end, ScanEnd::InputExhausted);
    }

    #[test]
    fn at_c05_failfast_never_calls_stateful_verifier_after_invalid_data() {
        let bytes = stream(&[b"valid", b"invalid", b"later role claim", b"later object"]);
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ScopeMismatch);
        let mut oracle = Oracle::default();

        let report = scan_framed_prefix(
            &input(&bytes, DiagnosticMode::Disabled),
            &mut verifier,
            &mut oracle,
        );

        assert_eq!(verifier.calls, vec![0, 1]);
        assert!(oracle.calls.is_empty());
        assert!(report.diagnostics.is_empty());
        assert_eq!(report.scan_end, ScanEnd::DiagnosticsDisabled);
        assert_eq!(report.certified_prefix.events, 1);
    }

    #[test]
    fn at_c05_earliest_failure_is_not_replaced_by_later_diagnostics() {
        let bytes = stream(&[b"valid", b"first invalid", b"later invalid object"]);
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ScopeMismatch);
        let mut oracle = Oracle::default();
        oracle.by_position.insert(
            2,
            vec![check(
                LocalCheckKind::ObjectRead,
                failed(ExactErrorKind::ObjectUnreadable),
                EvidenceAnchor::SelfAuthenticated,
            )],
        );

        let report = scan_framed_prefix(
            &input(
                &bytes,
                approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
            ),
            &mut verifier,
            &mut oracle,
        );

        let failure = report.first_failure.expect("failure");
        assert_eq!(failure.position, FailurePosition::Authenticated(1));
        assert_eq!(failure.error.kind, ExactErrorKind::ScopeMismatch);
        assert_eq!(report.certified_prefix.events, 1);
        assert_eq!(report.certified_prefix.last_position, Some(0));
        assert_eq!(report.diagnostic_usage.errors, 1);
    }

    #[test]
    fn at_c05_pre_auth_role_gate_rejects_positive_role_derivation_after_invalid_data() {
        let bytes = stream(&[
            b"valid enrollment",
            b"invalid object",
            b"later valid signature",
        ]);
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();
        oracle.by_position.insert(
            2,
            vec![
                check(
                    LocalCheckKind::RoleClaim,
                    CheckOutcome::Passed,
                    certified(0),
                ),
                check(LocalCheckKind::Finality, CheckOutcome::Passed, certified(0)),
            ],
        );

        let report = scan_framed_prefix(
            &input(
                &bytes,
                approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
            ),
            &mut verifier,
            &mut oracle,
        );

        let frame = report.diagnostics.first().expect("diagnostics");
        assert_eq!(
            filtered(frame, LocalCheckKind::RoleClaim).status,
            DiagnosticStatus::Unavailable
        );
        assert_eq!(filtered(frame, LocalCheckKind::RoleClaim).outcome, None);
        assert_eq!(
            filtered(frame, LocalCheckKind::Finality).status,
            DiagnosticStatus::Unavailable
        );
        assert_eq!(verifier.calls, vec![0, 1]);
    }

    #[test]
    fn at_c05_role_rejection_evidence_must_be_inside_certified_prefix() {
        let bytes = stream(&[b"valid", b"invalid", b"later forged role"]);
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();
        oracle.by_position.insert(
            2,
            vec![
                check(
                    LocalCheckKind::RoleClaim,
                    failed(ExactErrorKind::RoleClaimRejected),
                    certified(0),
                ),
                check(
                    LocalCheckKind::RoleClaim,
                    failed(ExactErrorKind::RoleClaimRejected),
                    certified(1),
                ),
                check(
                    LocalCheckKind::RoleClaim,
                    failed(ExactErrorKind::RoleClaimRejected),
                    EvidenceAnchor::SelfAuthenticated,
                ),
            ],
        );

        let report = scan_framed_prefix(
            &input(
                &bytes,
                approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
            ),
            &mut verifier,
            &mut oracle,
        );

        let frame = report.diagnostics.first().expect("diagnostics");
        let statuses: Vec<_> = frame
            .checks
            .iter()
            .map(|check| (check.status, check.outcome))
            .collect();
        assert_eq!(
            statuses,
            vec![
                (
                    DiagnosticStatus::DiagnosticOnly,
                    Some(failed(ExactErrorKind::RoleClaimRejected))
                ),
                (DiagnosticStatus::Unavailable, None),
                (DiagnosticStatus::Unavailable, None),
            ]
        );
    }

    #[test]
    fn at_c05_bad_crc_is_prefix_level_and_never_resynchronises() {
        let mut bytes = stream(&[b"valid", b"bad crc frame", b"later"]);
        let first_len = frame_bytes(b"valid").len();
        let second_start = usize::try_from(FIRST).expect("first") + first_len;
        let crc_at = second_start + 4 + b"bad crc frame".len();
        if let Some(byte) = bytes.get_mut(crc_at) {
            *byte ^= 1;
        }
        let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
        let mut oracle = NoDiagnosticChecks;

        let report = scan_framed_prefix(
            &input(&bytes, DiagnosticMode::Disabled),
            &mut verifier,
            &mut oracle,
        );

        let failure = report.first_failure.expect("failure");
        assert_eq!(failure.position, FailurePosition::PrefixLevel);
        assert_eq!(failure.error.kind, ExactErrorKind::FrameCrcMismatch);
        assert_eq!(report.certified_prefix.events, 1);
        assert_eq!(verifier.calls, vec![0]);
        assert!(matches!(report.scan_end, ScanEnd::InvalidBoundary { .. }));
    }

    #[test]
    fn at_c05_invalid_later_boundary_ends_diagnostics_without_changing_first_failure() {
        let mut bytes = stream(&[b"valid", b"invalid", b"corrupt crc"]);
        let first_two_len = frame_bytes(b"valid").len() + frame_bytes(b"invalid").len();
        let corrupt_start = usize::try_from(FIRST).expect("first") + first_two_len;
        let crc_at = corrupt_start + 4 + b"corrupt crc".len();
        if let Some(byte) = bytes.get_mut(crc_at) {
            *byte ^= 1;
        }
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();

        let report = scan_framed_prefix(
            &input(
                &bytes,
                approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
            ),
            &mut verifier,
            &mut oracle,
        );

        let failure = report.first_failure.expect("failure");
        assert_eq!(failure.position, FailurePosition::Authenticated(1));
        assert_eq!(failure.error.kind, ExactErrorKind::ObjectUnreadable);
        assert!(matches!(report.scan_end, ScanEnd::InvalidBoundary { .. }));
        assert!(report.diagnostics.is_empty());
        assert!(oracle.calls.is_empty());
    }

    #[test]
    fn at_c05_missing_unproven_and_inconsistent_boundaries_end_diagnostics() {
        let bytes = stream(&[b"valid", b"invalid", b"later"]);
        let budget = DiagnosticBudget::new(1_000, 4, 4);

        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();
        let missing = scan_framed_prefix(
            &input(
                &bytes,
                DiagnosticMode::Approved {
                    pinned_boundary: None,
                    budget,
                },
            ),
            &mut verifier,
            &mut oracle,
        );
        assert_eq!(missing.scan_end, ScanEnd::MissingPinnedBoundary);

        let frame_len = frame_bytes(b"valid").len() + frame_bytes(b"invalid").len();
        let end_before_later = FIRST + u64::try_from(frame_len).expect("len");
        let unproven_pin = DiagnosticMode::Approved {
            pinned_boundary: Some(PinnedFrameBoundary {
                frame_count: 2,
                end_offset: end_before_later,
            }),
            budget,
        };
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();
        let unproven = scan_framed_prefix(&input(&bytes, unproven_pin), &mut verifier, &mut oracle);
        assert!(matches!(
            unproven.scan_end,
            ScanEnd::UnauthenticatedBoundary { .. }
        ));

        let inconsistent_pin = DiagnosticMode::Approved {
            pinned_boundary: Some(PinnedFrameBoundary {
                frame_count: 3,
                end_offset: end_before_later,
            }),
            budget,
        };
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();
        let inconsistent =
            scan_framed_prefix(&input(&bytes, inconsistent_pin), &mut verifier, &mut oracle);
        assert!(matches!(
            inconsistent.scan_end,
            ScanEnd::InvalidBoundary { .. }
        ));
    }

    #[test]
    fn at_c05_diagnostic_budgets_are_total_and_checked_before_emission() {
        let bytes = stream(&[b"valid", b"invalid", b"later object", b"another object"]);

        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();
        let byte_limited = scan_framed_prefix(
            &input(
                &bytes,
                approved(&bytes, 4, DiagnosticBudget::new(1, 10, 10)),
            ),
            &mut verifier,
            &mut oracle,
        );
        assert_eq!(
            byte_limited.scan_end,
            ScanEnd::BudgetBytesExceeded { limit: 1 }
        );
        assert!(byte_limited.diagnostics.is_empty());

        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();
        let event_limited = scan_framed_prefix(
            &input(
                &bytes,
                approved(&bytes, 4, DiagnosticBudget::new(1_000, 0, 10)),
            ),
            &mut verifier,
            &mut oracle,
        );
        assert_eq!(
            event_limited.scan_end,
            ScanEnd::BudgetEventsExceeded { limit: 0 }
        );
        assert!(event_limited.diagnostics.is_empty());

        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();
        oracle.by_position.insert(
            2,
            vec![check(
                LocalCheckKind::ObjectRead,
                failed(ExactErrorKind::ObjectUnreadable),
                EvidenceAnchor::SelfAuthenticated,
            )],
        );
        let error_limited = scan_framed_prefix(
            &input(
                &bytes,
                approved(&bytes, 4, DiagnosticBudget::new(1_000, 10, 0)),
            ),
            &mut verifier,
            &mut oracle,
        );
        assert_eq!(
            error_limited.scan_end,
            ScanEnd::BudgetErrorsExceeded { limit: 0 }
        );
        assert!(error_limited.diagnostics.is_empty());
        assert_eq!(error_limited.diagnostic_usage.errors, 0);
    }

    #[test]
    fn at_c05_exact_error_lifts_record_error_without_losing_kind_or_offset() {
        let record = RecordError::new(RecordErrorKind::ScopeMismatch, 17);
        let exact = ExactError::from_record(record, "identityPrestate");
        assert_eq!(exact.kind, ExactErrorKind::ScopeMismatch);
        assert_eq!(exact.offset, 17);
        assert_eq!(exact.code(), "ERR_RECORD_SCOPE_MISMATCH");
    }

    #[test]
    fn at_c05_zero_length_and_truncated_frames_are_invalid_boundaries() {
        let mut zero = vec![0u8; usize::try_from(FIRST).expect("header")];
        zero.extend_from_slice(&0u32.to_be_bytes());
        zero.extend_from_slice(&crc32c(b"").to_be_bytes());
        let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
        let mut oracle = NoDiagnosticChecks;
        let report = scan_framed_prefix(
            &input(&zero, DiagnosticMode::Disabled),
            &mut verifier,
            &mut oracle,
        );
        assert_eq!(
            report.first_failure.expect("failure").error.kind,
            ExactErrorKind::FrameLengthInvalid
        );
        assert!(verifier.calls.is_empty());

        let mut truncated = vec![0u8; usize::try_from(FIRST).expect("header")];
        truncated.extend_from_slice(&9u32.to_be_bytes());
        truncated.extend_from_slice(b"abc");
        let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
        let mut oracle = NoDiagnosticChecks;
        let report = scan_framed_prefix(
            &input(&truncated, DiagnosticMode::Disabled),
            &mut verifier,
            &mut oracle,
        );
        assert_eq!(
            report.first_failure.expect("failure").error.kind,
            ExactErrorKind::FrameTruncated
        );
        assert!(verifier.calls.is_empty());

        let mut over_cap = vec![0u8; usize::try_from(FIRST).expect("header")];
        let over_cap_len = u32::try_from(MAX_NATIVE_FRAME_BODY_BYTES + 1).expect("cap len");
        over_cap.extend_from_slice(&over_cap_len.to_be_bytes());
        over_cap.extend_from_slice(&[0u8; 4]);
        let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
        let mut oracle = NoDiagnosticChecks;
        let report = scan_framed_prefix(
            &input(&over_cap, DiagnosticMode::Disabled),
            &mut verifier,
            &mut oracle,
        );
        assert_eq!(
            report.first_failure.expect("failure").error.kind,
            ExactErrorKind::FrameLengthInvalid
        );
        assert!(verifier.calls.is_empty());
    }

    #[test]
    fn at_c05_verifier_distinguishes_unauthenticated_chain_failure_position() {
        let bytes = stream(&[b"valid", b"bad previous header", b"later"]);
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ScopeMismatch);
        verifier.failure = VerifierFailure::prefix_level(error(ExactErrorKind::ScopeMismatch));
        let mut oracle = Oracle::default();

        let report = scan_framed_prefix(
            &input(
                &bytes,
                approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
            ),
            &mut verifier,
            &mut oracle,
        );

        let failure = report.first_failure.expect("failure");
        assert_eq!(failure.position, FailurePosition::PrefixLevel);
        assert_eq!(failure.error.kind, ExactErrorKind::ScopeMismatch);
        assert_eq!(verifier.calls, vec![0, 1]);
    }

    #[test]
    fn at_c05_short_invalid_length_prefix_is_length_error_not_truncation() {
        for raw_len in [
            0u32,
            u32::try_from(MAX_NATIVE_FRAME_BODY_BYTES + 1).expect("cap len"),
        ] {
            let mut bytes = vec![0u8; usize::try_from(FIRST).expect("header")];
            bytes.extend_from_slice(&raw_len.to_be_bytes());
            bytes.extend_from_slice(b"xy");
            let mut verifier = make_verifier(None, ExactErrorKind::Malformed);
            let mut oracle = NoDiagnosticChecks;

            let report = scan_framed_prefix(
                &input(&bytes, DiagnosticMode::Disabled),
                &mut verifier,
                &mut oracle,
            );

            assert_eq!(
                report.first_failure.expect("failure").error.kind,
                ExactErrorKind::FrameLengthInvalid
            );
            assert!(verifier.calls.is_empty());
        }
    }

    #[test]
    fn at_c05_pin_count_and_end_must_match_complete_pinned_prefix_before_diagnostics() {
        let full = stream(&[b"valid", b"invalid", b"the original longer frame"]);
        let short = stream(&[b"valid", b"invalid", b"short"]);
        let pin = PinnedFrameBoundary {
            frame_count: 3,
            end_offset: u64::try_from(full.len()).expect("full len"),
        };
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();

        let report = scan_framed_prefix(
            &input(
                &short,
                DiagnosticMode::Approved {
                    pinned_boundary: Some(pin),
                    budget: DiagnosticBudget::new(1_000, 4, 4),
                },
            ),
            &mut verifier,
            &mut oracle,
        );

        assert!(matches!(report.scan_end, ScanEnd::InvalidBoundary { .. }));
        assert!(report.diagnostics.is_empty());
        assert!(oracle.calls.is_empty());
        assert!(oracle.inclusion_calls.is_empty());
    }

    #[test]
    fn at_c05_self_authenticated_evidence_requires_independent_frame_inclusion() {
        let bytes = stream(&[b"valid", b"invalid", b"replacement frame"]);
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle {
            inclusion_valid: false,
            ..Oracle::default()
        };
        oracle.by_position.insert(
            2,
            vec![check(
                LocalCheckKind::ObjectRead,
                failed(ExactErrorKind::ObjectUnreadable),
                EvidenceAnchor::SelfAuthenticated,
            )],
        );

        let report = scan_framed_prefix(
            &input(
                &bytes,
                approved(&bytes, 3, DiagnosticBudget::new(1_000, 4, 4)),
            ),
            &mut verifier,
            &mut oracle,
        );

        assert!(matches!(
            report.scan_end,
            ScanEnd::UnauthenticatedBoundary { .. }
        ));
        assert!(report.diagnostics.is_empty());
        assert_eq!(oracle.inclusion_calls, vec![2]);
        assert!(oracle.calls.is_empty());
    }

    #[test]
    fn at_c05_byte_budget_is_enforced_before_crc_validation() {
        let mut bytes = stream(&[b"valid", b"invalid", b"bad crc"]);
        let first_two_len = frame_bytes(b"valid").len() + frame_bytes(b"invalid").len();
        let crc_at = usize::try_from(FIRST).expect("first") + first_two_len + 4 + b"bad crc".len();
        if let Some(byte) = bytes.get_mut(crc_at) {
            *byte ^= 1;
        }
        let mut verifier = make_verifier(Some(1), ExactErrorKind::ObjectUnreadable);
        let mut oracle = Oracle::default();

        let report = scan_framed_prefix(
            &input(&bytes, approved(&bytes, 3, DiagnosticBudget::new(1, 4, 4))),
            &mut verifier,
            &mut oracle,
        );

        assert_eq!(report.scan_end, ScanEnd::BudgetBytesExceeded { limit: 1 });
        assert!(report.diagnostics.is_empty());
        assert!(oracle.inclusion_calls.is_empty());
    }
}
