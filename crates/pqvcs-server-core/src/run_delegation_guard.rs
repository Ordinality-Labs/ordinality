//! Agent-run and delegation guard for a closed-run remote Land (task 2.13).
//!
//! This module is deliberately sans-I/O. It does not verify signatures, hash
//! payloads, replay identity state, or consume a run. Those exact pre-state
//! facts are supplied by the caller. The guard compositionally enforces the
//! parts that must not be separated:
//!
//! - the `delegation/v2` grant is ordered before the Land, unrevoked at the
//!   exact pre-state, inside its half-open validity interval, and its file,
//!   delete, byte and operation budgets plus deny rules are enforced against
//!   the server-recomputed result delta;
//! - decision verbs are refused again here even though the delegation codec
//!   already refuses them at admission;
//! - run, workload, repository, action type and path scope are checked
//!   against the server-recomputed result delta, never against a cheaper
//!   client claim alone;
//! - every actual rename endpoint is covered both by the grant and by an
//!   explicit signed-policy allow for the delegator, with hard deny winning
//!   and absence denying;
//! - the closed-run submission is signed by the enrolled delegator device,
//!   while the boundary observer was enrolled before the run and remains
//!   valid at Land;
//! - a genuine terminal (`RUN_END` from the agent or `RUN_CLOSED` from the
//!   device) is present, with no post-terminal agent operation;
//! - the Land signs exactly `[source change revision, summary blob]`; and
//! - the policy's agent E5 level is enforced. A reduced summary can establish
//!   only the final view and terminal references. It never claims undisclosed
//!   order or count.
//!
//! Signature validity, canonical object identity, policy authenticity and
//! independent-recorder qualification are outside this module. Consequently
//! the strongest observation result here is `MatchesDeviceBoundary`; this core
//! never converts a device signature into `IndependentlyObserved`.

use std::collections::BTreeSet;
use std::fmt;

use crate::action_v2::ActionV2;
use crate::agentrun::{AgentRun, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
use crate::agentrun_boundary::{verify_boundary, Evidence as BoundaryEvidence};
use crate::delegation_revocation::DelegationRevocation;
use crate::delegation_v2::{ActionType, DelegationV2, MAX_WINDOW_MS};
use crate::e5_attachment::{
    check_inputs, verify_ordered, Body, E5Summary, Mismatch, PresentedOp, Verified,
};
use crate::error::ErrorClass;
use crate::policy::{Policy, Rule};
use crate::rec_codec::{HashAlg, TypedId};
use crate::time::TimeIntervalMs;

/// Identity/v2 purpose bit for landing a change.
pub const PURPOSE_LAND_BIT: u64 = 1;
/// Policy grant effect: allow.
pub const GRANT_ALLOW: u64 = 1;
/// Policy grant effect: hard deny.
pub const GRANT_HARD_DENY: u64 = 2;
/// M2 operation type for a snapshot.
pub const OP_SNAPSHOT: u64 = 2;
/// M2 operation type for a save.
pub const OP_SAVE: u64 = 3;
/// M2 operation type for an undo.
pub const OP_UNDO: u64 = 4;
/// M2 operation type for a restore.
pub const OP_RESTORE: u64 = 5;
/// M2 operation type for an agent run start.
pub const OP_RUN_START: u64 = 6;
/// M2 operation type for undoing an agent run.
pub const OP_UNDO_RUN: u64 = 8;
/// M2 operation type for a rescue record.
pub const OP_RESCUE: u64 = 9;

/// Why the guard refused a closed-run agent Land.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuardFailureKind {
    /// An input is internally malformed or uses a non-canonical path/pattern.
    MalformedInput,
    /// The delegation is not ordered strictly before the Land.
    DelegationNotOrdered,
    /// A revocation naming this grant is ordered before the Land.
    DelegationRevoked,
    /// The acceptance interval is outside the delegation's half-open window.
    DelegationWindow,
    /// The grant contains a decision verb or does not permit Land.
    ForbiddenActionType,
    /// The actual result changes more files than the grant permits.
    DelegationFilesExceeded,
    /// The actual result deletes more files than the grant permits.
    DelegationDeletesExceeded,
    /// The actual result adds more bytes than the grant permits.
    DelegationBytesExceeded,
    /// The actual result represents more operations than the grant permits.
    DelegationOperationsExceeded,
    /// The actual result touches a path denied by the grant.
    DelegationDeniedPath,
    /// Run, workload, repository, grant or context bytes do not match.
    ScopeMismatch,
    /// The server-recomputed result delta is structurally malformed.
    ResultDeltaMalformed,
    /// No signed-policy allow covers an actual touched path.
    PolicyDefaultDeny,
    /// A signed-policy hard deny covers an actual touched path.
    PolicyHardDeny,
    /// The delegation uses `**` without an explicit signed-policy `**` allow.
    WholeRepoNotGranted,
    /// The supplied policy is malformed for grant evaluation.
    InvalidPolicy,
    /// The action carries delegation/run fields or is otherwise not the one
    /// device-submitted closed-run Land shape.
    NotDeviceSubmission,
    /// The submitting device, observer header, or terminal signer does not
    /// match the enrolled key binding required for its role.
    SignerMismatch,
    /// The submitting device or observer was not enrolled before the run.
    NotEnrolled,
    /// A required device key is inactive or does not cover the acceptance
    /// interval at Land.
    KeyNotValid,
    /// Terminal evidence is absent, has an unknown close type, or has the
    /// wrong signer for its close type.
    TerminalEvidenceInvalid,
    /// Agent operations after the observed terminal are present.
    PostTerminalOperation,
    /// The first full-evidence operation is not `RUN_START`.
    RunStartMissing,
    /// An agent operation was not signed by the granted agent key.
    AgentKeyMismatch,
    /// An operation inside the run has a type invalid for that position or signer.
    InvalidRunOperation,
    /// Required policy evidence is unknown to the verifier.
    UnknownRequiredPolicyEvidence,
    /// Required policy evidence is known but absent or unverified.
    MissingRequiredPolicyEvidence,
    /// The summary kind does not satisfy the exact signed-policy agent E5 level.
    ObservationLevelMismatch,
    /// The exact Land inputs, ordered operations or final view do not match.
    EvidenceMismatch,
    /// The device boundary does not match independently supplied evidence.
    BoundaryMismatch,
}

impl GuardFailureKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_RUN_GUARD_MALFORMED_INPUT",
            Self::DelegationNotOrdered => "ERR_RUN_GUARD_DELEGATION_NOT_ORDERED",
            Self::DelegationRevoked => "ERR_RUN_GUARD_DELEGATION_REVOKED",
            Self::DelegationWindow => "ERR_RUN_GUARD_DELEGATION_WINDOW",
            Self::ForbiddenActionType => "ERR_RUN_GUARD_FORBIDDEN_ACTION_TYPE",
            Self::DelegationFilesExceeded => "ERR_RUN_GUARD_DELEGATION_FILES_EXCEEDED",
            Self::DelegationDeletesExceeded => "ERR_RUN_GUARD_DELEGATION_DELETES_EXCEEDED",
            Self::DelegationBytesExceeded => "ERR_RUN_GUARD_DELEGATION_BYTES_EXCEEDED",
            Self::DelegationOperationsExceeded => "ERR_RUN_GUARD_DELEGATION_OPERATIONS_EXCEEDED",
            Self::DelegationDeniedPath => "ERR_RUN_GUARD_DELEGATION_DENIED_PATH",
            Self::ScopeMismatch => "ERR_RUN_GUARD_SCOPE_MISMATCH",
            Self::ResultDeltaMalformed => "ERR_RUN_GUARD_RESULT_DELTA_MALFORMED",
            Self::PolicyDefaultDeny => "ERR_RUN_GUARD_POLICY_DEFAULT_DENY",
            Self::PolicyHardDeny => "ERR_RUN_GUARD_POLICY_HARD_DENY",
            Self::WholeRepoNotGranted => "ERR_RUN_GUARD_WHOLE_REPO_NOT_GRANTED",
            Self::InvalidPolicy => "ERR_RUN_GUARD_INVALID_POLICY",
            Self::NotDeviceSubmission => "ERR_RUN_GUARD_NOT_DEVICE_SUBMISSION",
            Self::SignerMismatch => "ERR_RUN_GUARD_SIGNER_MISMATCH",
            Self::NotEnrolled => "ERR_RUN_GUARD_NOT_ENROLLED",
            Self::KeyNotValid => "ERR_RUN_GUARD_KEY_NOT_VALID",
            Self::TerminalEvidenceInvalid => "ERR_RUN_GUARD_TERMINAL_EVIDENCE_INVALID",
            Self::PostTerminalOperation => "ERR_RUN_GUARD_POST_TERMINAL_OPERATION",
            Self::RunStartMissing => "ERR_RUN_GUARD_RUN_START_MISSING",
            Self::AgentKeyMismatch => "ERR_RUN_GUARD_AGENT_KEY_MISMATCH",
            Self::InvalidRunOperation => "ERR_RUN_GUARD_INVALID_RUN_OPERATION",
            Self::UnknownRequiredPolicyEvidence => "ERR_RUN_GUARD_UNKNOWN_REQUIRED_POLICY_EVIDENCE",
            Self::MissingRequiredPolicyEvidence => "ERR_RUN_GUARD_MISSING_REQUIRED_POLICY_EVIDENCE",
            Self::ObservationLevelMismatch => "ERR_RUN_GUARD_OBSERVATION_LEVEL_MISMATCH",
            Self::EvidenceMismatch => "ERR_RUN_GUARD_EVIDENCE_MISMATCH",
            Self::BoundaryMismatch => "ERR_RUN_GUARD_BOUNDARY_MISMATCH",
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::MalformedInput
            | Self::ResultDeltaMalformed
            | Self::InvalidPolicy
            | Self::TerminalEvidenceInvalid
            | Self::RunStartMissing
            | Self::InvalidRunOperation => ErrorClass::InvalidInput,
            Self::DelegationNotOrdered
            | Self::DelegationRevoked
            | Self::DelegationWindow
            | Self::ForbiddenActionType
            | Self::NotDeviceSubmission
            | Self::SignerMismatch
            | Self::NotEnrolled
            | Self::KeyNotValid
            | Self::AgentKeyMismatch => ErrorClass::Authorization,
            Self::PolicyDefaultDeny
            | Self::PolicyHardDeny
            | Self::WholeRepoNotGranted
            | Self::UnknownRequiredPolicyEvidence
            | Self::MissingRequiredPolicyEvidence
            | Self::ObservationLevelMismatch
            | Self::DelegationDeniedPath => ErrorClass::Policy,
            Self::DelegationFilesExceeded
            | Self::DelegationDeletesExceeded
            | Self::DelegationBytesExceeded
            | Self::DelegationOperationsExceeded => ErrorClass::ResourceExhausted,
            Self::ScopeMismatch
            | Self::PostTerminalOperation
            | Self::EvidenceMismatch
            | Self::BoundaryMismatch => ErrorClass::Conflict,
        }
    }
}

/// Exact guard refusal. `position` is the relevant zero-based delta entry,
/// rule, evidence item or operation index; it is zero for scalar failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GuardFailure {
    kind: GuardFailureKind,
    position: usize,
    detail: Option<&'static str>,
}

impl GuardFailure {
    const fn new(kind: GuardFailureKind, position: usize) -> Self {
        Self {
            kind,
            position,
            detail: None,
        }
    }

    const fn detailed(kind: GuardFailureKind, position: usize, detail: &'static str) -> Self {
        Self {
            kind,
            position,
            detail: Some(detail),
        }
    }

    /// Refusal kind.
    pub const fn kind(self) -> GuardFailureKind {
        self.kind
    }

    /// Zero-based item position relevant to the refusal.
    pub const fn position(self) -> usize {
        self.position
    }

    /// Optional stable subfield name, such as an E5 mismatch or boundary field.
    pub const fn detail(self) -> Option<&'static str> {
        self.detail
    }

    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        self.kind.class()
    }
}

impl fmt::Display for GuardFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(detail) = self.detail {
            write!(f, "{} in {} at item {}", self.code(), detail, self.position)
        } else {
            write!(f, "{} at item {}", self.code(), self.position)
        }
    }
}

impl std::error::Error for GuardFailure {}

/// Object type on one side of an actual tree change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResultObjectKind {
    /// No object exists on that side.
    Absent,
    /// Regular file bytes.
    Blob,
    /// Executable file.
    Executable,
    /// Symbolic link.
    Symlink,
    /// Gitlink/submodule entry.
    Gitlink,
    /// Directory entry.
    Directory,
}

impl ResultObjectKind {
    const fn absent(self) -> bool {
        matches!(self, Self::Absent)
    }
}

/// The kind of one server-recomputed tree change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResultDeltaKind {
    /// Object added.
    Add,
    /// Existing object modified.
    Modify,
    /// Existing object deleted.
    Delete,
    /// Existing object renamed. Both endpoints are authorization subjects.
    Rename,
}

/// One entry of the server-recomputed result delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultDeltaEntry {
    /// Post-image path, or the deletion path for a delete.
    pub path: Vec<u8>,
    /// Object kind before the change.
    pub before_kind: ResultObjectKind,
    /// Object kind after the change.
    pub after_kind: ResultObjectKind,
    /// Change kind.
    pub change: ResultDeltaKind,
    /// Exact rename source. Present exactly for [`ResultDeltaKind::Rename`].
    pub rename_source: Option<Vec<u8>>,
    /// Number of bytes changed by this entry. The guard treats the sum as the
    /// actual byte accounting input for the delegation budget.
    pub bytes_changed: u64,
}

/// Actual merged result delta recomputed by the server.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResultDelta {
    /// Path entries in server reconstruction order.
    pub entries: Vec<ResultDeltaEntry>,
    /// Number of operations represented by the candidate. This is supplied by
    /// the server reconstruction; the core guard does not use a client operation
    /// count as a substitute for this value.
    pub operation_count: u64,
}

/// Exact enrollment and validity facts for a device key at the pre-state.
///
/// `key_id` is the primary typed-key identity used as the action actor or
/// delegation delegator. `signed_header_key_ids` is the exact component list
/// expected in records signed by that key. Both facts must come from the
/// exact replayed pre-state; this module never treats a matching component as
/// proof of enrollment by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKeyFacts {
    /// Primary Key_ID.
    pub key_id: [u8; 48],
    /// Exact signed-header component Key_ID list for this key.
    pub signed_header_key_ids: Vec<[u8; 48]>,
    /// Whether enrollment is ordered before the start of the observed run.
    pub enrolled_before_run: bool,
    /// Whether the key is active at the exact Land pre-state.
    pub active_at_land: bool,
    /// Key expiry (`notAfterMs`); the acceptance upper bound must be strictly
    /// below this value, matching identity replay's half-open coverage rule.
    pub not_after_ms: u64,
    /// For an observer distinct from the delegator device, whether an exact
    /// run-scoped observer authorization existed before the run. The field is
    /// ignored for the submitting delegator device itself.
    pub authorized_observer_for_run: bool,
}

/// One authenticated operation presented as run evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOpEvidence {
    /// Ordered E5 facts authenticated for this operation.
    pub op: PresentedOp,
    /// Signer Key_ID of the local operation.
    pub signer: [u8; 48],
    /// M2 operation type (`6` start, `7` agent end, `10` device close).
    pub op_type: u64,
}

/// One ordered `delegation-revocation/v1` record from the exact repository
/// pre-state. Authorization of the delegator/admin threshold is outside this
/// guard; the record here is the already authenticated ordered fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEvidence {
    /// Decoded revocation record.
    pub record: DelegationRevocation,
    /// Repository-log position of the revocation entry.
    pub position: u64,
}

/// Terminal facts from the exact run pre-state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalEvidence {
    /// Terminal close type: 7 (`RUN_END`) or 10 (`RUN_CLOSED`).
    pub close_type: u64,
    /// Signer of the terminal operation.
    pub signer: [u8; 48],
    /// Number of agent operations ordered after this terminal in the exact
    /// pre-state. Any nonzero value refuses the closed-run Land.
    pub post_terminal_agent_operations: u64,
}

/// Verification state of one evidence object required by policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RequiredEvidenceState {
    /// The exact typed object is present and verified for this candidate.
    Verified,
    /// The verifier does not know the required object or cannot establish
    /// that the bytes before it are the required object.
    Unknown,
    /// The object is known but absent, invalid or unverified.
    MissingOrUnverified,
}

/// One policy-required evidence item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequiredPolicyEvidence {
    /// Exact typed object required by policy.
    pub id: TypedId,
    /// Verification state at the exact pre-state.
    pub state: RequiredEvidenceState,
}

/// Successful guard result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardVerdict {
    /// Whether ordered count/order evidence was actually verified.
    pub order_count_verified: bool,
    /// The signed-policy agent E5 level satisfied by this submission.
    pub policy_level: u64,
    /// Canonical closed-run consumption-key preimage bytes. Atomic insertion,
    /// conflict handling and idempotent replay remain reducer duties.
    pub consumption_key_preimage: Vec<u8>,
    /// Whether the policy-required content/evidence closure was available and
    /// verified. Unknown or missing evidence refuses before this point, so a
    /// successful verdict is always `true`; the field is reported separately
    /// from order/count evidence rather than folded into one success bit.
    pub content_available: bool,
    // Private-to-crate candidate binding: admission must not reuse this verdict
    // for another decoded action or signed boundary with the same key.
    pub(crate) guarded_action: ActionV2,
    pub(crate) guarded_boundary: AgentRun,
    pub(crate) guarded_acceptance: TimeIntervalMs,
}

impl GuardVerdict {
    /// The strongest observation statement this core may report. It is always
    /// cooperative device-boundary agreement, never independent observation.
    pub const fn observation(&self) -> &'static str {
        "MatchesDeviceBoundary"
    }

    /// Whether this verdict is independent human/device observation. This
    /// edition never emits that stronger result from a cooperative boundary.
    pub const fn independent_human(&self) -> bool {
        false
    }
}

/// Inputs for one remote agent Land closed over exact pre-state facts.
pub struct GuardInput<'a> {
    /// Decoded validated delegation grant.
    pub delegation: &'a DelegationV2,
    /// Native digest bytes of the exact delegation payload (`grantID`).
    pub grant_id: &'a [u8],
    /// Repository-log position of the delegation entry.
    pub grant_position: u64,
    /// Position at which this Land would be inserted.
    pub land_position: u64,
    /// Complete ordered set of delegation revocations in the exact repository
    /// pre-state. Non-matching records are ignored; a matching record ordered
    /// before the Land revokes the grant.
    pub revocations: &'a [RevocationEvidence],
    /// Signed acceptance interval.
    pub acceptance: TimeIntervalMs,
    /// Candidate `action/v2` Land signed by the delegator device.
    pub action: &'a ActionV2,
    /// Server-recomputed actual merged result delta.
    pub actual_delta: &'a ResultDelta,
    /// Exact signed policy preimage at the pre-state.
    pub policy: &'a Policy,
    /// Delegator account used for signed-policy grant evaluation.
    pub delegator_account: [u8; 16],
    /// Key_ID derived from the delegation's agent public key.
    pub agent_key_id: [u8; 48],
    /// Enrollment facts for the submitting delegator device.
    pub submission_device: &'a DeviceKeyFacts,
    /// Enrollment facts for the observer device that signed the boundary.
    pub observer: &'a DeviceKeyFacts,
    /// Terminal facts from the exact run pre-state.
    pub terminal: TerminalEvidence,
    /// Authenticated operations in execution order. They are required for
    /// signed-records/full evidence and may be empty only at reduced level.
    pub run_ops: &'a [RunOpEvidence],
    /// Canonical E5 summary blob.
    pub summary: &'a E5Summary,
    /// Typed ID of that exact summary blob.
    pub summary_id: &'a TypedId,
    /// Native source change revision required in action input slot zero.
    pub source_revision: &'a TypedId,
    /// Device-signed kind-3 run boundary.
    pub boundary: &'a AgentRun,
    /// Typed ID of the exact boundary payload.
    pub boundary_payload_id: &'a TypedId,
    /// Complete evaluated set of policy-required evidence objects and their
    /// exact states. For full-content level an empty set means the required
    /// evidence is unknown, not that nothing was required.
    pub required_policy_evidence: &'a [RequiredPolicyEvidence],
    /// Native hash algorithm of the repository log. Every raw grant/op digest
    /// and typed ID used by this candidate must have this width/algorithm.
    pub native_hash: HashAlg,
    /// Caller-supplied native hash used for the boundary order digest.
    pub hash: &'a dyn Fn(&[u8]) -> Vec<u8>,
}

impl fmt::Debug for GuardInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardInput")
            .field("delegation", self.delegation)
            .field("grant_id", &self.grant_id)
            .field("grant_position", &self.grant_position)
            .field("land_position", &self.land_position)
            .field("revocations", &self.revocations)
            .field("acceptance", &self.acceptance)
            .field("action", self.action)
            .field("actual_delta", self.actual_delta)
            .field("policy", self.policy)
            .field("delegator_account", &self.delegator_account)
            .field("agent_key_id", &self.agent_key_id)
            .field("submission_device", self.submission_device)
            .field("observer", self.observer)
            .field("terminal", &self.terminal)
            .field("run_ops", &self.run_ops)
            .field("summary", self.summary)
            .field("summary_id", self.summary_id)
            .field("source_revision", self.source_revision)
            .field("boundary", self.boundary)
            .field("boundary_payload_id", self.boundary_payload_id)
            .field("required_policy_evidence", &self.required_policy_evidence)
            .field("native_hash", &self.native_hash)
            .finish_non_exhaustive()
    }
}

fn fail<T>(kind: GuardFailureKind, position: usize) -> Result<T, GuardFailure> {
    Err(GuardFailure::new(kind, position))
}

fn inc(value: usize) -> usize {
    value.saturating_add(1)
}

fn byte_at(bytes: &[u8], index: usize) -> Option<u8> {
    bytes.get(index).copied()
}

/// Byte-wise path segment matcher: `*` is any byte run within one segment;
/// every other byte matches itself. There are no escapes or character classes.
fn segment_glob_matches(pattern: &[u8], text: &[u8]) -> bool {
    let mut pattern_at = 0usize;
    let mut text_at = 0usize;
    let mut star: Option<(usize, usize)> = None;
    while text_at < text.len() {
        let pattern_byte = byte_at(pattern, pattern_at);
        if pattern_byte == byte_at(text, text_at) {
            pattern_at = inc(pattern_at);
            text_at = inc(text_at);
        } else if pattern_byte == Some(b'*') {
            star = Some((pattern_at, text_at));
            pattern_at = inc(pattern_at);
        } else if let Some((star_pattern, star_text)) = star {
            pattern_at = inc(star_pattern);
            let next_text = inc(star_text);
            star = Some((star_pattern, next_text));
            text_at = next_text;
        } else {
            return false;
        }
    }
    while byte_at(pattern, pattern_at) == Some(b'*') {
        pattern_at = inc(pattern_at);
    }
    pattern_at == pattern.len()
}

/// Matches the M1/M4 path grammar: a `**` segment covers zero or more whole
/// segments, `*` is segment-local, matching is case-sensitive byte comparison.
pub fn path_pattern_matches(pattern: &[u8], path: &[u8]) -> bool {
    let pattern_segments: Vec<&[u8]> = pattern.split(|byte| *byte == b'/').collect();
    let path_segments: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
    let mut pattern_at = 0usize;
    let mut path_at = 0usize;
    let mut star: Option<(usize, usize)> = None;
    while path_at < path_segments.len() {
        let pattern_segment = pattern_segments.get(pattern_at).copied();
        let path_segment = path_segments.get(path_at).copied();
        if pattern_segment == Some(b"**".as_slice()) {
            star = Some((pattern_at, path_at));
            pattern_at = inc(pattern_at);
        } else if let (Some(pattern_segment), Some(path_segment)) = (pattern_segment, path_segment)
        {
            if segment_glob_matches(pattern_segment, path_segment) {
                pattern_at = inc(pattern_at);
                path_at = inc(path_at);
            } else if let Some((star_pattern, star_path)) = star {
                pattern_at = inc(star_pattern);
                let next_path = inc(star_path);
                star = Some((star_pattern, next_path));
                path_at = next_path;
            } else {
                return false;
            }
        } else if let Some((star_pattern, star_path)) = star {
            pattern_at = inc(star_pattern);
            let next_path = inc(star_path);
            star = Some((star_pattern, next_path));
            path_at = next_path;
        } else {
            return false;
        }
    }
    while pattern_segments.get(pattern_at).copied() == Some(b"**".as_slice()) {
        pattern_at = inc(pattern_at);
    }
    pattern_at == pattern_segments.len()
}

fn device_stem_reserved(stem: &[u8]) -> bool {
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_slice(), b"CON" | b"PRN" | b"AUX" | b"NUL") {
        return true;
    }
    match upper.as_slice() {
        [b'C', b'O', b'M', digit] | [b'L', b'P', b'T', digit] => matches!(digit, b'1'..=b'9'),
        _ => false,
    }
}

fn valid_guard_segment(segment: &[u8], pattern: bool) -> bool {
    if segment.is_empty() || segment.len() > 255 || segment.ends_with(b".") {
        return false;
    }
    if segment.windows(2).any(|pair| pair == b"**") && segment != b"**" {
        return false;
    }
    if segment == b"**" {
        return pattern;
    }
    if segment.eq_ignore_ascii_case(b".git") || segment.eq_ignore_ascii_case(b".ord") {
        return false;
    }
    let byte_ok = |byte: &u8| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'.' | b'_' | b'-')
            || (pattern && matches!(byte, b'*' | b'?'))
    };
    if !segment.iter().all(byte_ok) {
        return false;
    }
    let stem = segment
        .split(|byte| *byte == b'.')
        .next()
        .unwrap_or(segment);
    !device_stem_reserved(stem)
}

/// New-M4 path or path-pattern admission grammar. Matching remains byte-wise
/// and case-sensitive, while admission rejects reserved/non-portable names.
pub fn valid_guard_path(path: &[u8], pattern: bool) -> bool {
    if path.is_empty() || path.len() > 4_096 {
        return false;
    }
    path.split(|byte| *byte == b'/')
        .all(|segment| valid_guard_segment(segment, pattern))
}

fn validate_result_delta(delta: &ResultDelta) -> Result<(), GuardFailure> {
    let mut paths = BTreeSet::new();
    let mut portable_paths = BTreeSet::new();
    for (index, entry) in delta.entries.iter().enumerate() {
        let portable = entry.path.to_ascii_lowercase();
        if !valid_guard_path(&entry.path, false)
            || !paths.insert(entry.path.as_slice())
            || !portable_paths.insert(portable)
        {
            return fail(GuardFailureKind::ResultDeltaMalformed, index);
        }
        let rename = entry.change == ResultDeltaKind::Rename;
        if rename != entry.rename_source.is_some() {
            return fail(GuardFailureKind::ResultDeltaMalformed, index);
        }
        if let Some(source) = entry.rename_source.as_ref() {
            if !valid_guard_path(source, false) || source == &entry.path {
                return fail(GuardFailureKind::ResultDeltaMalformed, index);
            }
        }
        let shape = match entry.change {
            ResultDeltaKind::Add => entry.before_kind.absent() && !entry.after_kind.absent(),
            ResultDeltaKind::Modify => !entry.before_kind.absent() && !entry.after_kind.absent(),
            ResultDeltaKind::Delete => !entry.before_kind.absent() && entry.after_kind.absent(),
            ResultDeltaKind::Rename => !entry.before_kind.absent() && !entry.after_kind.absent(),
        };
        if !shape {
            return fail(GuardFailureKind::ResultDeltaMalformed, index);
        }
    }
    Ok(())
}

fn validate_action_and_delta(action: &ActionV2, delta: &ResultDelta) -> Result<(), GuardFailure> {
    validate_result_delta(delta)?;
    for (index, path) in action.scope.paths.iter().enumerate() {
        if !valid_guard_path(path, false) {
            return fail(GuardFailureKind::MalformedInput, index);
        }
    }
    Ok(())
}

fn mismatch_detail(mismatch: Mismatch) -> &'static str {
    match mismatch {
        Mismatch::InputCount => "inputCount",
        Mismatch::SourceInput => "sourceInput",
        Mismatch::SummaryInput => "summaryInput",
        Mismatch::Count => "count",
        Mismatch::First => "first",
        Mismatch::Last => "last",
        Mismatch::Order => "order",
        Mismatch::Run => "run",
        Mismatch::Grant => "grant",
        Mismatch::Delegator => "delegator",
        Mismatch::FinalView => "finalView",
    }
}

fn map_attachment(error: crate::e5_attachment::AttachmentError) -> GuardFailure {
    GuardFailure::detailed(
        GuardFailureKind::EvidenceMismatch,
        error.index,
        mismatch_detail(error.mismatch),
    )
}

fn revocation_matches(input: &GuardInput<'_>, evidence: &RevocationEvidence) -> bool {
    let record = &evidence.record;
    evidence.position < input.land_position
        && record.grant.digest == input.grant_id
        && record.grant.algorithm.name() == input.native_hash.name()
        && record.ctx.domain == input.delegation.ctx.domain
        && record.ctx.journal == input.delegation.ctx.journal
        && record.ctx.repo == input.delegation.ctx.repo
        && record.ctx.target_log == input.delegation.ctx.target_log
}

fn check_order_and_revocation(input: &GuardInput<'_>) -> Result<(), GuardFailure> {
    if input.grant_position >= input.land_position {
        return fail(GuardFailureKind::DelegationNotOrdered, 0);
    }
    if input
        .revocations
        .iter()
        .any(|evidence| revocation_matches(input, evidence))
    {
        return fail(GuardFailureKind::DelegationRevoked, 0);
    }
    Ok(())
}

fn check_window(input: &GuardInput<'_>) -> Result<(), GuardFailure> {
    let delegation = input.delegation;
    let Some(width) = delegation.expiry_ms.checked_sub(delegation.not_before_ms) else {
        return fail(GuardFailureKind::DelegationWindow, 0);
    };
    if width == 0
        || width > MAX_WINDOW_MS
        || delegation.not_before_ms > input.acceptance.start_ms()
        || input.acceptance.end_ms() >= delegation.expiry_ms
    {
        return fail(GuardFailureKind::DelegationWindow, 0);
    }
    Ok(())
}

fn check_core_grant_features(delegation: &DelegationV2) -> Result<(), GuardFailure> {
    let scope = delegation
        .scopes
        .first()
        .ok_or_else(|| GuardFailure::new(GuardFailureKind::MalformedInput, 0))?;
    if delegation.scopes.len() != 1 {
        return fail(GuardFailureKind::MalformedInput, 0);
    }
    for (index, action) in scope.action_types.iter().enumerate() {
        if matches!(
            action,
            ActionType::Approval
                | ActionType::PermissionChange
                | ActionType::QuarantineDecision
                | ActionType::KeyChange
        ) {
            return fail(GuardFailureKind::ForbiddenActionType, index);
        }
    }
    if !scope.action_types.contains(&ActionType::Land) {
        return fail(GuardFailureKind::ForbiddenActionType, 0);
    }
    for (index, pattern) in scope.path_patterns.iter().enumerate() {
        if !valid_guard_path(pattern, true) {
            return fail(GuardFailureKind::MalformedInput, index);
        }
    }
    for (index, pattern) in delegation.deny_patterns.iter().enumerate() {
        if !valid_guard_path(pattern, true) {
            return Err(GuardFailure::detailed(
                GuardFailureKind::MalformedInput,
                index,
                "denyPattern",
            ));
        }
    }
    Ok(())
}

fn native_id_matches(id: &TypedId, native: HashAlg) -> bool {
    id.alg == native && id.digest.len() == native.width()
}

fn check_native_widths(input: &GuardInput<'_>) -> Result<(), GuardFailure> {
    let width = input.native_hash.width();
    let raw_widths_ok = input.grant_id.len() == width
        && input.boundary.grant.len() == width
        && input.boundary.start_op.len() == width
        && input.boundary.terminal_op.len() == width
        && input.boundary.order_digest.len() == width;
    let typed_ids_ok = native_id_matches(input.source_revision, input.native_hash)
        && native_id_matches(input.summary_id, input.native_hash)
        && native_id_matches(input.boundary_payload_id, input.native_hash)
        && native_id_matches(&input.summary.final_view, input.native_hash)
        && input
            .action
            .inputs
            .iter()
            .all(|id| native_id_matches(id, input.native_hash))
        && input
            .action
            .outputs
            .iter()
            .all(|id| native_id_matches(id, input.native_hash));
    let summary_widths_ok = match &input.summary.body {
        Body::Agent(agent) => {
            !agent.ops.is_empty()
                && agent.grant.len() == width
                && agent.start_op.len() == width
                && agent.terminal_op.len() == width
                && agent.ops.iter().all(|op| op.len() == width)
        }
        Body::Reduced(agent) => {
            agent.ops.is_empty()
                && agent.grant.len() == width
                && agent.start_op.len() == width
                && agent.terminal_op.len() == width
        }
        Body::Human { op_head } => op_head.len() == width,
        Body::HumanFull { op_head, ops } => {
            op_head.len() == width && ops.iter().all(|op| op.len() == width)
        }
    };
    if !raw_widths_ok || !typed_ids_ok || !summary_widths_ok {
        return fail(GuardFailureKind::MalformedInput, 0);
    }
    Ok(())
}

fn check_scope_binding(input: &GuardInput<'_>) -> Result<(), GuardFailure> {
    let delegation = input.delegation;
    let scope = delegation
        .scopes
        .first()
        .ok_or_else(|| GuardFailure::new(GuardFailureKind::MalformedInput, 0))?;
    let summary_agent = match &input.summary.body {
        Body::Agent(agent) | Body::Reduced(agent) => agent,
        Body::Human { .. } | Body::HumanFull { .. } => {
            return fail(GuardFailureKind::ObservationLevelMismatch, 0)
        }
    };
    let run_matches = {
        let agent = summary_agent;
        delegation.run_id.as_slice() == agent.run.as_slice()
            && input.boundary.run == agent.run
            && delegation.run_id.len() == 16
    };
    let grant_matches = {
        let agent = summary_agent;
        agent.grant == input.grant_id && input.boundary.grant == input.grant_id
    };
    if !run_matches
        || !grant_matches
        || scope.repo_id != delegation.ctx.repo
        || input.action.scope.repo_id != scope.repo_id
        || input.summary.repo != scope.repo_id
        || input.summary.domain != delegation.ctx.domain
        || input.boundary.ctx.domain != delegation.ctx.domain
        || input.boundary.ctx.journal != delegation.ctx.journal
        || input.boundary.ctx.repo != Some(scope.repo_id)
        || input.boundary.ctx.target_log != delegation.ctx.target_log
        || input.boundary.ctx.policy_epoch != delegation.ctx.policy_epoch
        || input.action.domain != delegation.ctx.domain
        || input.action.repo_log != delegation.ctx.target_log
        || input.action.device_or_workload != delegation.workload_id
    {
        return fail(GuardFailureKind::ScopeMismatch, 0);
    }
    if input.policy.domain != delegation.ctx.domain
        || input.policy.repo != Some(scope.repo_id)
        || input.policy.epoch != delegation.ctx.policy_epoch
    {
        return fail(GuardFailureKind::InvalidPolicy, 0);
    }
    Ok(())
}

fn explicit_whole_repo_allow(policy: &Policy, account: [u8; 16]) -> bool {
    policy.rules.iter().any(|rule| {
        matches!(
            rule,
            Rule::Grant {
                purpose: PURPOSE_LAND_BIT,
                account: grant_account,
                pattern,
                effect: GRANT_ALLOW,
            } if *grant_account == account && pattern == b"**"
        )
    })
}

fn check_policy_path(
    policy: &Policy,
    account: [u8; 16],
    path: &[u8],
) -> Result<usize, GuardFailure> {
    let mut allow = None;
    for (index, rule) in policy.rules.iter().enumerate() {
        let Rule::Grant {
            purpose,
            account: grant_account,
            pattern,
            effect,
        } = rule
        else {
            continue;
        };
        if !matches!(*effect, GRANT_ALLOW | GRANT_HARD_DENY) {
            return fail(GuardFailureKind::InvalidPolicy, index);
        }
        if *purpose != PURPOSE_LAND_BIT || *grant_account != account {
            continue;
        }
        if !valid_guard_path(pattern, true) {
            return fail(GuardFailureKind::InvalidPolicy, index);
        }
        if path_pattern_matches(pattern, path) {
            if *effect == GRANT_HARD_DENY {
                return fail(GuardFailureKind::PolicyHardDeny, index);
            }
            allow = Some(index);
        }
    }
    allow.ok_or_else(|| GuardFailure::new(GuardFailureKind::PolicyDefaultDeny, 0))
}

fn check_one_path(
    input: &GuardInput<'_>,
    scope_patterns: &[Vec<u8>],
    path: &[u8],
    entry_index: usize,
) -> Result<(), GuardFailure> {
    let covered = scope_patterns
        .iter()
        .any(|pattern| path_pattern_matches(pattern, path));
    if !covered {
        return fail(GuardFailureKind::ScopeMismatch, entry_index);
    }
    check_policy_path(input.policy, input.delegator_account, path)?;
    Ok(())
}

fn check_declared_action_paths(
    action: &ActionV2,
    scope_patterns: &[Vec<u8>],
) -> Result<(), GuardFailure> {
    for (index, path) in action.scope.paths.iter().enumerate() {
        let covered = scope_patterns
            .iter()
            .any(|pattern| path_pattern_matches(pattern, path));
        if !covered {
            return fail(GuardFailureKind::ScopeMismatch, index);
        }
    }
    Ok(())
}

fn check_paths(input: &GuardInput<'_>, delta: &ResultDelta) -> Result<(), GuardFailure> {
    let scope = input
        .delegation
        .scopes
        .first()
        .ok_or_else(|| GuardFailure::new(GuardFailureKind::MalformedInput, 0))?;
    if scope.path_patterns.iter().any(|pattern| pattern == b"**")
        && !explicit_whole_repo_allow(input.policy, input.delegator_account)
    {
        return fail(GuardFailureKind::WholeRepoNotGranted, 0);
    }
    check_declared_action_paths(input.action, scope.path_patterns.as_slice())?;
    for (entry_index, entry) in delta.entries.iter().enumerate() {
        check_one_path(input, &scope.path_patterns, &entry.path, entry_index)?;
        if let Some(source) = entry.rename_source.as_ref() {
            check_one_path(input, scope.path_patterns.as_slice(), source, entry_index)?;
        }
    }
    Ok(())
}

/// Checks the signed delegation budget and deny list against the actual
/// server-recomputed result. A zero budget field means no additional allowance
/// was specified, so that dimension is not constrained here. Every delta entry
/// counts as one changed file; a delete is both a changed file and a delete,
/// while a rename is one changed file whose two endpoints are both deny-rule
/// subjects. Budget positions are the first actual result entry that crosses
/// the signed limit.
fn check_delegation_budget(
    delegation: &DelegationV2,
    delta: &ResultDelta,
) -> Result<(), GuardFailure> {
    let mut files_changed = 0_u64;
    let mut files_deleted = 0_u64;
    let mut bytes_added = 0_u64;
    for (index, entry) in delta.entries.iter().enumerate() {
        if delegation
            .deny_patterns
            .iter()
            .any(|pattern| path_pattern_matches(pattern, &entry.path))
        {
            return Err(GuardFailure::detailed(
                GuardFailureKind::DelegationDeniedPath,
                index,
                "path",
            ));
        }
        if let Some(source) = entry.rename_source.as_ref() {
            if delegation
                .deny_patterns
                .iter()
                .any(|pattern| path_pattern_matches(pattern, source))
            {
                return Err(GuardFailure::detailed(
                    GuardFailureKind::DelegationDeniedPath,
                    index,
                    "renameSource",
                ));
            }
        }

        files_changed = files_changed
            .checked_add(1)
            .ok_or_else(|| GuardFailure::new(GuardFailureKind::ResultDeltaMalformed, index))?;
        if entry.change == ResultDeltaKind::Delete {
            files_deleted = files_deleted
                .checked_add(1)
                .ok_or_else(|| GuardFailure::new(GuardFailureKind::ResultDeltaMalformed, index))?;
        }
        bytes_added = bytes_added
            .checked_add(entry.bytes_changed)
            .ok_or_else(|| GuardFailure::new(GuardFailureKind::ResultDeltaMalformed, index))?;

        if delegation.max_files != 0 && files_changed > delegation.max_files {
            return fail(GuardFailureKind::DelegationFilesExceeded, index);
        }
        if delegation.max_deletes != 0 && files_deleted > delegation.max_deletes {
            return fail(GuardFailureKind::DelegationDeletesExceeded, index);
        }
        if delegation.max_bytes != 0 && bytes_added > delegation.max_bytes {
            return fail(GuardFailureKind::DelegationBytesExceeded, index);
        }
    }
    if delegation.max_operations != 0 && delta.operation_count > delegation.max_operations {
        return fail(GuardFailureKind::DelegationOperationsExceeded, 0);
    }
    Ok(())
}

fn check_device_shape(input: &GuardInput<'_>) -> Result<(), GuardFailure> {
    let action = input.action;
    if action.action_type != ActionType::Land.code()
        || !action.delegation.is_empty()
        || !action.run.is_empty()
    {
        return fail(GuardFailureKind::NotDeviceSubmission, 0);
    }
    if input.submission_device.key_id != input.delegation.delegator
        || action.actor_key != input.submission_device.key_id
        || action.signed_header.key_ids != input.submission_device.signed_header_key_ids
    {
        return fail(GuardFailureKind::SignerMismatch, 0);
    }
    if input.observer.key_id != input.submission_device.key_id
        && !input.observer.authorized_observer_for_run
    {
        return fail(GuardFailureKind::SignerMismatch, 0);
    }
    if input.boundary.signed_header.key_ids != input.observer.signed_header_key_ids {
        return fail(GuardFailureKind::SignerMismatch, 0);
    }
    Ok(())
}

fn check_device_validity(
    facts: &DeviceKeyFacts,
    acceptance: TimeIntervalMs,
    position: usize,
) -> Result<(), GuardFailure> {
    if !facts.enrolled_before_run {
        return fail(GuardFailureKind::NotEnrolled, position);
    }
    if !facts.active_at_land || acceptance.end_ms() >= facts.not_after_ms {
        return fail(GuardFailureKind::KeyNotValid, position);
    }
    Ok(())
}

fn check_terminal(input: &GuardInput<'_>) -> Result<(), GuardFailure> {
    let expected_signer = match input.terminal.close_type {
        TERMINAL_RUN_END => input.agent_key_id,
        TERMINAL_RUN_CLOSED => input.submission_device.key_id,
        _ => return fail(GuardFailureKind::TerminalEvidenceInvalid, 0),
    };
    if input.terminal.signer != expected_signer {
        return fail(GuardFailureKind::TerminalEvidenceInvalid, 0);
    }
    if input.terminal.post_terminal_agent_operations != 0 {
        return fail(GuardFailureKind::PostTerminalOperation, 0);
    }
    if input.terminal.close_type != input.boundary.terminal_type {
        return fail(GuardFailureKind::TerminalEvidenceInvalid, 0);
    }
    Ok(())
}

fn validate_full_ops(input: &GuardInput<'_>) -> Result<Vec<PresentedOp>, GuardFailure> {
    match input.run_ops.first() {
        Some(first) if first.op_type == OP_RUN_START && first.signer == input.agent_key_id => {}
        Some(_) => return fail(GuardFailureKind::RunStartMissing, 0),
        None => return fail(GuardFailureKind::TerminalEvidenceInvalid, 0),
    }
    let mut presented = Vec::with_capacity(input.run_ops.len());
    for (index, evidence) in input.run_ops.iter().enumerate() {
        let terminal = matches!(evidence.op_type, TERMINAL_RUN_END | TERMINAL_RUN_CLOSED);
        if terminal && index.saturating_add(1) != input.run_ops.len() {
            return fail(GuardFailureKind::PostTerminalOperation, index);
        }
        if terminal {
            if evidence.op_type != input.terminal.close_type
                || evidence.signer != input.terminal.signer
            {
                return fail(GuardFailureKind::TerminalEvidenceInvalid, index);
            }
        } else {
            if evidence.signer != input.agent_key_id {
                return fail(GuardFailureKind::AgentKeyMismatch, index);
            }
            let valid_type = if index == 0 {
                evidence.op_type == OP_RUN_START
            } else {
                matches!(
                    evidence.op_type,
                    OP_SNAPSHOT | OP_SAVE | OP_UNDO | OP_RESTORE | OP_UNDO_RUN | OP_RESCUE
                )
            };
            if !valid_type {
                return fail(GuardFailureKind::InvalidRunOperation, index);
            }
        }
        if evidence.op.id.len() != input.native_hash.width()
            || evidence.op.grant.len() != input.native_hash.width()
        {
            return fail(GuardFailureKind::MalformedInput, index);
        }
        presented.push(evidence.op.clone());
    }
    match input.run_ops.last() {
        Some(last)
            if last.op_type == input.terminal.close_type
                && matches!(last.op_type, TERMINAL_RUN_END | TERMINAL_RUN_CLOSED) => {}
        _ => {
            return fail(
                GuardFailureKind::TerminalEvidenceInvalid,
                input.run_ops.len(),
            )
        }
    }
    Ok(presented)
}

fn check_required_evidence(input: &GuardInput<'_>) -> Result<(), GuardFailure> {
    let mut ids = BTreeSet::new();
    for (index, evidence) in input.required_policy_evidence.iter().enumerate() {
        if !ids.insert(&evidence.id) {
            return fail(GuardFailureKind::MalformedInput, index);
        }
        match evidence.state {
            RequiredEvidenceState::Verified => {}
            RequiredEvidenceState::Unknown => {
                return fail(GuardFailureKind::UnknownRequiredPolicyEvidence, index)
            }
            RequiredEvidenceState::MissingOrUnverified => {
                return fail(GuardFailureKind::MissingRequiredPolicyEvidence, index)
            }
        }
    }
    Ok(())
}

fn check_reduced_boundary(input: &GuardInput<'_>) -> Result<(), GuardFailure> {
    let Body::Reduced(agent) = &input.summary.body else {
        return fail(GuardFailureKind::ObservationLevelMismatch, 0);
    };
    let checks = [
        (input.boundary.run == agent.run, "run"),
        (input.boundary.grant == agent.grant, "grantID"),
        (input.boundary.start_op == agent.start_op, "startOp"),
        (
            input.boundary.terminal_op == agent.terminal_op,
            "terminalOp",
        ),
        (
            input.boundary.terminal_type == input.terminal.close_type,
            "terminalType",
        ),
        (
            input.boundary.final_view == input.summary.final_view,
            "finalView",
        ),
        (
            agent.boundary == *input.boundary_payload_id,
            "boundaryPayload",
        ),
    ];
    for (matches, field) in checks {
        if !matches {
            return Err(GuardFailure::detailed(
                GuardFailureKind::BoundaryMismatch,
                0,
                field,
            ));
        }
    }
    Ok(())
}

/// Evaluates the complete closed-run agent Land guard.
///
/// A successful result is not independent observation and not consumption of
/// the run. The reducer must still atomically install the returned
/// consumption-key preimage and enforce same-payload idempotency/conflict.
pub fn guard_closed_agent_land(input: GuardInput<'_>) -> Result<GuardVerdict, GuardFailure> {
    check_order_and_revocation(&input)?;
    check_window(&input)?;
    check_core_grant_features(input.delegation)?;
    check_native_widths(&input)?;
    check_scope_binding(&input)?;
    validate_action_and_delta(input.action, input.actual_delta)?;
    check_delegation_budget(input.delegation, input.actual_delta)?;
    check_paths(&input, input.actual_delta)?;
    check_device_shape(&input)?;
    check_device_validity(input.submission_device, input.acceptance, 0)?;
    check_device_validity(input.observer, input.acceptance, 1)?;
    check_terminal(&input)?;
    check_required_evidence(&input)?;

    check_inputs(
        input.action.inputs.as_slice(),
        input.source_revision,
        input.summary_id,
    )
    .map_err(map_attachment)?;
    if input.action.outputs.len() != 1
        || input.action.outputs.first() != Some(&input.summary.final_view)
    {
        return Err(GuardFailure::detailed(
            GuardFailureKind::EvidenceMismatch,
            0,
            "finalView",
        ));
    }

    let order_count_verified = match (&input.summary.body, input.policy.e5_agent) {
        (Body::Agent(_), 2 | 4) => true,
        (Body::Reduced(_), 3) => false,
        _ => return fail(GuardFailureKind::ObservationLevelMismatch, 0),
    };

    if order_count_verified {
        if input.policy.e5_agent == 4 && input.required_policy_evidence.is_empty() {
            return fail(GuardFailureKind::UnknownRequiredPolicyEvidence, 0);
        }
        let presented = validate_full_ops(&input)?;
        let verified = verify_ordered(
            input.summary,
            presented.as_slice(),
            &input.summary.final_view,
            &input.delegation.delegator,
        )
        .map_err(map_attachment)?;
        if verified != Verified::OrderAndCount {
            return fail(GuardFailureKind::EvidenceMismatch, 0);
        }
        let Body::Agent(agent) = &input.summary.body else {
            return fail(GuardFailureKind::ObservationLevelMismatch, 0);
        };
        let boundary_evidence = BoundaryEvidence {
            summary: agent,
            final_view: &input.summary.final_view,
            payload_id: input.boundary_payload_id,
            ops: presented.as_slice(),
            terminal_type: input.terminal.close_type,
        };
        verify_boundary(input.boundary, &boundary_evidence, input.hash).map_err(|error| {
            GuardFailure::detailed(GuardFailureKind::BoundaryMismatch, 0, error.field)
        })?;
    } else {
        check_reduced_boundary(&input)?;
    }

    Ok(GuardVerdict {
        order_count_verified,
        policy_level: input.policy.e5_agent,
        consumption_key_preimage: input
            .boundary
            .consumption_key(input.native_hash)
            .map_err(|_| GuardFailure::new(GuardFailureKind::MalformedInput, 0))?,
        content_available: true,
        guarded_action: input.action.clone(),
        guarded_boundary: input.boundary.clone(),
        guarded_acceptance: input.acceptance,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agentrun_boundary::order_preimage;
    use crate::config::Profile;
    use crate::delegation_v2::{
        AgentKey, Ctx as DelegationCtx, DelegationScope, SignatureAlgorithm,
        SignedHeader as DelegationHeader,
    };
    use crate::rec_codec::{Ctx, HashAlg, SignedHeader};

    // Feature: m4-server-core, Property AT-16/AT-17/AT-C19: closed-run agent land guard

    const DOMAIN: [u8; 16] = [1; 16];
    const JOURNAL: [u8; 16] = [2; 16];
    const REPO: [u8; 16] = [3; 16];
    const TARGET: [u8; 16] = [4; 16];
    const ACCOUNT: [u8; 16] = [5; 16];
    const DEVICE: [u8; 48] = [7; 48];
    const AGENT: [u8; 48] = [8; 48];
    const RUN: [u8; 16] = [9; 16];

    fn typed(byte: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![byte; 48],
        }
    }

    fn bytes(byte: u8) -> Vec<u8> {
        vec![byte; 48]
    }

    fn hash(bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out.resize(48, 0);
        out.truncate(48);
        out
    }

    fn rec_header(key: [u8; 48]) -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![key],
            profile_offset: 0,
        }
    }

    fn delegation_header() -> crate::delegation_v2::SignedHeader {
        DelegationHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![DEVICE],
        }
    }

    fn device_facts() -> DeviceKeyFacts {
        DeviceKeyFacts {
            key_id: DEVICE,
            signed_header_key_ids: vec![DEVICE],
            enrolled_before_run: true,
            active_at_land: true,
            not_after_ms: 2_000,
            authorized_observer_for_run: false,
        }
    }

    fn delegation() -> DelegationV2 {
        DelegationV2 {
            signed_header: delegation_header(),
            ctx: DelegationCtx {
                domain: DOMAIN,
                journal: JOURNAL,
                repo: REPO,
                target_log: TARGET,
                policy_epoch: 7,
            },
            delegator: DEVICE,
            agent_key: AgentKey {
                algorithm: SignatureAlgorithm::MlDsa87,
                public: vec![42; 100],
            },
            workload_id: b"local:agent".to_vec(),
            run_id: RUN.to_vec(),
            scopes: vec![DelegationScope {
                repo_id: REPO,
                path_patterns: vec![b"src/**".to_vec()],
                action_types: vec![ActionType::Land],
            }],
            not_before_ms: 100,
            expiry_ms: 1_000,
            max_files: 0,
            max_deletes: 0,
            max_bytes: 0,
            max_operations: 0,
            deny_patterns: Vec::new(),
        }
    }

    fn policy() -> Policy {
        Policy {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch: 7,
            previous: vec![6; 48],
            proposer_account: [20; 16],
            proposer_key: [21; 48],
            update_threshold: 1,
            voters: Vec::new(),
            e5_human: 1,
            e5_agent: 2,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1_000,
            rules: vec![Rule::Grant {
                purpose: PURPOSE_LAND_BIT,
                account: ACCOUNT,
                pattern: b"src/**".to_vec(),
                effect: GRANT_ALLOW,
            }],
        }
    }

    fn delta_entry(path: &[u8]) -> ResultDeltaEntry {
        ResultDeltaEntry {
            path: path.to_vec(),
            before_kind: ResultObjectKind::Absent,
            after_kind: ResultObjectKind::Blob,
            change: ResultDeltaKind::Add,
            rename_source: None,
            bytes_changed: 10,
        }
    }

    fn delta() -> ResultDelta {
        ResultDelta {
            entries: vec![delta_entry(b"src/lib.rs")],
            operation_count: 3,
        }
    }

    fn op(id: u8, op_type: u64, signer: [u8; 48]) -> RunOpEvidence {
        RunOpEvidence {
            op: PresentedOp {
                id: bytes(id),
                run: RUN,
                grant: bytes(1),
                delegator: DEVICE,
            },
            signer,
            op_type,
        }
    }

    fn ops() -> Vec<RunOpEvidence> {
        vec![
            op(10, OP_RUN_START, AGENT),
            op(11, 2, AGENT),
            op(12, 2, AGENT),
            op(13, TERMINAL_RUN_END, AGENT),
        ]
    }

    fn presented_ops(ops: &[RunOpEvidence]) -> Vec<PresentedOp> {
        ops.iter().map(|evidence| evidence.op.clone()).collect()
    }

    fn summary(ops: &[RunOpEvidence], boundary_id: TypedId) -> E5Summary {
        let presented = presented_ops(ops);
        E5Summary {
            domain: DOMAIN,
            repo: REPO,
            final_view: typed(30),
            body: Body::Agent(crate::e5_attachment::AgentSummary {
                run: RUN,
                grant: bytes(1),
                start_op: presented.first().unwrap().id.clone(),
                terminal_op: presented.last().unwrap().id.clone(),
                ops: presented.iter().map(|op| op.id.clone()).collect(),
                boundary: boundary_id,
            }),
        }
    }

    fn boundary(ops: &[RunOpEvidence]) -> AgentRun {
        let presented = presented_ops(ops);
        let preimage = order_preimage(&presented).unwrap();
        AgentRun {
            signed_header: rec_header(DEVICE),
            ctx: Ctx {
                domain: DOMAIN,
                journal: JOURNAL,
                repo: Some(REPO),
                target_log: TARGET,
                policy_epoch: 7,
            },
            run: RUN,
            grant: bytes(1),
            start_op: presented.first().unwrap().id.clone(),
            terminal_op: presented.last().unwrap().id.clone(),
            terminal_type: TERMINAL_RUN_END,
            observed_count: presented.len() as u64,
            order_digest: hash(&preimage),
            final_view: typed(30),
        }
    }

    fn action(summary_id: TypedId) -> ActionV2 {
        ActionV2 {
            signed_header: rec_header(DEVICE),
            domain: DOMAIN,
            repo_log: TARGET,
            action_type: 1,
            actor_key: DEVICE,
            device_or_workload: b"local:agent".to_vec(),
            delegation: Vec::new(),
            run: Vec::new(),
            scope: crate::action_v2::Scope {
                repo_id: REPO,
                paths: vec![b"src/lib.rs".to_vec()],
            },
            base_index: 1,
            base_entry: bytes(40),
            inputs: vec![typed(50), summary_id],
            outputs: vec![typed(30)],
            intent: None,
            client_time: 500,
        }
    }

    fn revocation_record() -> DelegationRevocation {
        DelegationRevocation {
            ctx: crate::delegation_revocation::Ctx {
                domain: DOMAIN,
                journal: JOURNAL,
                repo: REPO,
                target_log: TARGET,
                policy_epoch: 7,
            },
            grant: crate::delegation_revocation::PayloadId {
                algorithm: crate::delegation_revocation::HashAlgorithm::Sha384,
                digest: bytes(1),
            },
            reason: crate::delegation_revocation::RevocationReason::Withdraw,
        }
    }

    struct Fixture {
        delegation: DelegationV2,
        policy: Policy,
        delta: ResultDelta,
        ops: Vec<RunOpEvidence>,
        summary: E5Summary,
        boundary: AgentRun,
        action: ActionV2,
        summary_id: TypedId,
        source: TypedId,
        boundary_id: TypedId,
        grant: Vec<u8>,
        device: DeviceKeyFacts,
        observer: DeviceKeyFacts,
        terminal: TerminalEvidence,
        revocations: Vec<RevocationEvidence>,
        evidence: Vec<RequiredPolicyEvidence>,
    }

    fn fixture() -> Fixture {
        let ops = ops();
        let boundary_id = typed(61);
        let summary_id = typed(60);
        let source = typed(50);
        Fixture {
            delegation: delegation(),
            policy: policy(),
            delta: delta(),
            summary: summary(&ops, boundary_id.clone()),
            boundary: boundary(&ops),
            action: action(summary_id.clone()),
            summary_id,
            source,
            boundary_id,
            grant: bytes(1),
            device: device_facts(),
            observer: device_facts(),
            terminal: TerminalEvidence {
                close_type: TERMINAL_RUN_END,
                signer: AGENT,
                post_terminal_agent_operations: 0,
            },
            revocations: Vec::new(),
            evidence: vec![RequiredPolicyEvidence {
                id: typed(70),
                state: RequiredEvidenceState::Verified,
            }],
            ops,
        }
    }

    impl Fixture {
        fn input(&self) -> GuardInput<'_> {
            GuardInput {
                delegation: &self.delegation,
                grant_id: &self.grant,
                grant_position: 2,
                land_position: 10,
                revocations: &self.revocations,
                acceptance: TimeIntervalMs::new(200, 500).unwrap(),
                action: &self.action,
                actual_delta: &self.delta,
                policy: &self.policy,
                delegator_account: ACCOUNT,
                agent_key_id: AGENT,
                submission_device: &self.device,
                observer: &self.observer,
                terminal: self.terminal,
                run_ops: &self.ops,
                summary: &self.summary,
                summary_id: &self.summary_id,
                source_revision: &self.source,
                boundary: &self.boundary,
                boundary_payload_id: &self.boundary_id,
                required_policy_evidence: &self.evidence,
                native_hash: HashAlg::Sha384,
                hash: &hash,
            }
        }

        fn failure(&self) -> GuardFailure {
            guard_closed_agent_land(self.input()).unwrap_err()
        }
    }

    fn reduced_fixture() -> Fixture {
        let mut fixture = fixture();
        fixture.policy.e5_agent = 3;
        let Body::Agent(agent) = fixture.summary.body.clone() else {
            panic!();
        };
        fixture.summary.body = Body::Reduced(crate::e5_attachment::AgentSummary {
            ops: Vec::new(),
            ..agent
        });
        fixture.ops.clear();
        fixture
    }

    #[test]
    fn positive_full_closed_run_land() {
        let fixture = fixture();
        let verdict = guard_closed_agent_land(fixture.input()).unwrap();
        assert!(verdict.order_count_verified);
        assert_eq!(verdict.policy_level, 2);
        assert!(verdict.content_available);
        assert!(!verdict.independent_human());
        assert_eq!(verdict.observation(), "MatchesDeviceBoundary");
        assert!(!verdict.consumption_key_preimage.is_empty());
    }

    #[test]
    fn positive_reduced_level_does_not_claim_order_count() {
        let fixture = reduced_fixture();
        let verdict = guard_closed_agent_land(fixture.input()).unwrap();
        assert!(!verdict.order_count_verified);
        assert_eq!(verdict.policy_level, 3);
        assert_eq!(verdict.observation(), "MatchesDeviceBoundary");
    }

    #[test]
    fn mutant_human_summary_cannot_attest_agent_run() {
        let mut fixture = fixture();
        fixture.summary.body = Body::Human { op_head: bytes(10) };
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::ObservationLevelMismatch
        );
    }

    #[test]
    fn mutant_revoked_grant_fails() {
        let mut fixture = fixture();
        let revocation = revocation_record();
        fixture.revocations = vec![RevocationEvidence {
            record: revocation,
            position: 3,
        }];
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::DelegationRevoked);
        assert_eq!(error.position(), 0);
    }

    #[test]
    fn unrelated_or_wrong_context_revocation_does_not_revoke() {
        let mut fixture = fixture();
        let mut unrelated = revocation_record();
        unrelated.grant.digest = bytes(2);
        let mut wrong_context = revocation_record();
        wrong_context.ctx.repo = [99; 16];
        fixture.revocations = vec![
            RevocationEvidence {
                record: unrelated,
                position: 3,
            },
            RevocationEvidence {
                record: wrong_context,
                position: 4,
            },
        ];
        assert!(guard_closed_agent_land(fixture.input()).is_ok());
    }

    #[test]
    fn mutant_late_grant_order_fails() {
        let fixture = fixture();
        let mut input = fixture.input();
        input.grant_position = 10;
        let error = guard_closed_agent_land(input).unwrap_err();
        assert_eq!(error.kind(), GuardFailureKind::DelegationNotOrdered);
    }

    #[test]
    fn mutant_outside_window_fails() {
        let fixture = fixture();
        let mut input = fixture.input();
        input.acceptance = TimeIntervalMs::new(1_000, 1_000).unwrap();
        let error = guard_closed_agent_land(input).unwrap_err();
        assert_eq!(error.kind(), GuardFailureKind::DelegationWindow);
    }

    #[test]
    fn mutant_decision_verb_fails_at_exact_position() {
        let mut fixture = fixture();
        fixture.delegation.scopes[0]
            .action_types
            .push(ActionType::Approval);
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::ForbiddenActionType);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn mutant_wrong_run_fails_scope() {
        let mut fixture = fixture();
        fixture.delegation.run_id = [10; 16].to_vec();
        assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
    }

    #[test]
    fn mutant_wrong_workload_fails_scope() {
        let mut fixture = fixture();
        fixture.action.device_or_workload = b"attempt:0123456789abcdef0123456789abcdef".to_vec();
        assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
    }

    #[test]
    fn mutant_out_of_scope_actual_delta_path_fails() {
        let mut fixture = fixture();
        fixture.delta.entries[0].path = b"docs/lib.rs".to_vec();
        fixture.action.scope.paths = vec![b"docs/lib.rs".to_vec()];
        assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
    }

    #[test]
    fn mutant_undeclared_out_of_scope_actual_delta_path_fails() {
        let mut fixture = fixture();
        fixture.delta.entries.push(delta_entry(b"docs/extra.rs"));
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::ScopeMismatch);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn mutant_declared_action_path_outside_delegation_fails() {
        let mut fixture = fixture();
        fixture.action.scope.paths = vec![b"docs/lib.rs".to_vec()];
        assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
    }

    #[test]
    fn actual_delta_controls_even_when_declared_paths_are_narrower() {
        let mut fixture = fixture();
        fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
        assert!(guard_closed_agent_land(fixture.input()).is_ok());
    }

    #[test]
    fn mutant_policy_hard_denies_rename_source() {
        let mut fixture = fixture();
        fixture.delta.entries[0] = ResultDeltaEntry {
            path: b"src/new.rs".to_vec(),
            before_kind: ResultObjectKind::Blob,
            after_kind: ResultObjectKind::Blob,
            change: ResultDeltaKind::Rename,
            rename_source: Some(b"src/old.rs".to_vec()),
            bytes_changed: 0,
        };
        fixture.action.scope.paths = vec![b"src/new.rs".to_vec(), b"src/old.rs".to_vec()];
        fixture.policy.rules.insert(
            0,
            Rule::Grant {
                purpose: PURPOSE_LAND_BIT,
                account: ACCOUNT,
                pattern: b"src/old.rs".to_vec(),
                effect: GRANT_HARD_DENY,
            },
        );
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::PolicyHardDeny);
    }

    #[test]
    fn mutant_whole_repo_grant_requires_explicit_policy_grant() {
        let mut fixture = fixture();
        fixture.delegation.scopes[0].path_patterns = vec![b"**".to_vec()];
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::WholeRepoNotGranted
        );
    }

    #[test]
    fn positive_explicit_whole_repo_policy_grant() {
        let mut fixture = fixture();
        fixture.delegation.scopes[0].path_patterns = vec![b"**".to_vec()];
        fixture.policy.rules[0] = Rule::Grant {
            purpose: PURPOSE_LAND_BIT,
            account: ACCOUNT,
            pattern: b"**".to_vec(),
            effect: GRANT_ALLOW,
        };
        assert!(guard_closed_agent_land(fixture.input()).is_ok());
    }

    #[test]
    fn mutant_non_delegator_submission_device_fails() {
        let mut fixture = fixture();
        fixture.device.key_id = [90; 48];
        fixture.device.signed_header_key_ids = vec![[90; 48]];
        fixture.action.actor_key = [90; 48];
        fixture.action.signed_header = rec_header([90; 48]);
        assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
    }

    #[test]
    fn mutant_action_carrying_agent_grant_run_is_not_device_submission() {
        let mut fixture = fixture();
        fixture.action.delegation = bytes(1);
        fixture.action.run = RUN.to_vec();
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::NotDeviceSubmission
        );
    }

    #[test]
    fn mutant_observer_not_prior_enrolled_fails() {
        let mut fixture = fixture();
        fixture.observer.enrolled_before_run = false;
        assert_eq!(fixture.failure().kind(), GuardFailureKind::NotEnrolled);
    }

    #[test]
    fn mutant_expired_device_key_fails() {
        let mut fixture = fixture();
        fixture.device.not_after_ms = 500;
        assert_eq!(fixture.failure().kind(), GuardFailureKind::KeyNotValid);
    }

    #[test]
    fn mutant_post_terminal_agent_write_fails() {
        let mut fixture = fixture();
        fixture.terminal.post_terminal_agent_operations = 1;
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::PostTerminalOperation
        );
    }

    #[test]
    fn mutant_device_signed_run_end_fails() {
        let mut fixture = fixture();
        fixture.terminal.signer = DEVICE;
        fixture.ops[3].signer = DEVICE;
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::TerminalEvidenceInvalid
        );
    }

    #[test]
    fn mutant_missing_terminal_fails() {
        let mut fixture = fixture();
        fixture.ops.pop();
        fixture.ops[1].op_type = 2;
        fixture.summary = summary(&fixture.ops, fixture.boundary_id.clone());
        fixture.boundary = boundary(&fixture.ops);
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::TerminalEvidenceInvalid
        );
    }

    #[test]
    fn mutant_wrong_order_digest_fails_boundary() {
        let mut fixture = fixture();
        fixture.boundary.order_digest = bytes(99);
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::BoundaryMismatch);
        assert_eq!(error.detail(), Some("orderDigest"));
    }

    #[test]
    fn mutant_wrong_e5_order_fails_exact_position() {
        let mut fixture = fixture();
        if let Body::Agent(agent) = &mut fixture.summary.body {
            agent.ops.swap(1, 2);
        }
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
        assert_eq!(error.detail(), Some("order"));
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn mutant_wrong_input_slot_fails_exact_position() {
        let mut fixture = fixture();
        fixture.action.inputs[1] = typed(99);
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
        assert_eq!(error.detail(), Some("summaryInput"));
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn mutant_extra_input_fails() {
        let mut fixture = fixture();
        fixture.action.inputs.push(typed(99));
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
        assert_eq!(error.detail(), Some("inputCount"));
    }

    #[test]
    fn mutant_unknown_required_policy_evidence_blocks_land() {
        let mut fixture = fixture();
        fixture.evidence[0].state = RequiredEvidenceState::Unknown;
        let error = fixture.failure();
        assert_eq!(
            error.kind(),
            GuardFailureKind::UnknownRequiredPolicyEvidence
        );
        assert_eq!(error.position(), 0);
    }

    #[test]
    fn mutant_full_summary_at_reduced_policy_fails() {
        let mut fixture = fixture();
        fixture.policy.e5_agent = 3;
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::ObservationLevelMismatch
        );
    }

    #[test]
    fn mutant_reduced_boundary_terminal_mismatch_fails() {
        let mut fixture = reduced_fixture();
        fixture.boundary.terminal_op = bytes(99);
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::BoundaryMismatch);
        assert_eq!(error.detail(), Some("terminalOp"));
    }

    #[test]
    fn reduced_level_does_not_verify_order_or_count() {
        let mut fixture = reduced_fixture();
        fixture.boundary.observed_count = 99;
        fixture.boundary.order_digest = bytes(99);
        assert!(guard_closed_agent_land(fixture.input()).is_ok());
    }

    #[test]
    fn positive_device_run_closed_terminal() {
        let mut fixture = fixture();
        fixture.terminal.close_type = TERMINAL_RUN_CLOSED;
        fixture.terminal.signer = DEVICE;
        fixture.ops[3].op_type = TERMINAL_RUN_CLOSED;
        fixture.ops[3].signer = DEVICE;
        fixture.boundary.terminal_type = TERMINAL_RUN_CLOSED;
        let verdict = guard_closed_agent_land(fixture.input()).unwrap();
        assert!(verdict.order_count_verified);
    }

    #[test]
    fn positive_distinct_authorized_observer() {
        let mut fixture = fixture();
        let observer_key = [22; 48];
        fixture.observer = DeviceKeyFacts {
            key_id: observer_key,
            signed_header_key_ids: vec![observer_key],
            enrolled_before_run: true,
            active_at_land: true,
            not_after_ms: 2_000,
            authorized_observer_for_run: true,
        };
        fixture.boundary.signed_header = rec_header(observer_key);
        assert!(guard_closed_agent_land(fixture.input()).is_ok());
    }

    #[test]
    fn mutant_unauthorized_alternate_observer_fails() {
        let mut fixture = fixture();
        let observer_key = [22; 48];
        fixture.observer = DeviceKeyFacts {
            key_id: observer_key,
            signed_header_key_ids: vec![observer_key],
            enrolled_before_run: true,
            active_at_land: true,
            not_after_ms: 2_000,
            authorized_observer_for_run: false,
        };
        fixture.boundary.signed_header = rec_header(observer_key);
        assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
    }

    #[test]
    fn mutant_submission_device_not_prior_enrolled_fails() {
        let mut fixture = fixture();
        fixture.device.enrolled_before_run = false;
        assert_eq!(fixture.failure().kind(), GuardFailureKind::NotEnrolled);
    }

    #[test]
    fn mutant_boundary_observer_header_fails() {
        let mut fixture = fixture();
        fixture.boundary.signed_header = rec_header([22; 48]);
        assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
    }

    #[test]
    fn mutant_agent_operation_signer_fails_exact_position() {
        let mut fixture = fixture();
        fixture.ops[1].signer = DEVICE;
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::AgentKeyMismatch);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn mutant_missing_run_start_fails() {
        let mut fixture = fixture();
        fixture.ops[0].op_type = 2;
        assert_eq!(fixture.failure().kind(), GuardFailureKind::RunStartMissing);
    }

    #[test]
    fn mutant_terminal_then_agent_write_fails_exact_position() {
        let mut fixture = fixture();
        fixture.ops.push(op(14, 2, AGENT));
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::PostTerminalOperation);
        assert_eq!(error.position(), 3);
    }

    #[test]
    fn mutant_dropped_presented_tail_fails_count_or_order() {
        let mut fixture = fixture();
        fixture.ops.remove(2);
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
        assert!(matches!(error.detail(), Some("count" | "last" | "order")));
    }

    #[test]
    fn mutant_boundary_payload_id_fails_exact_field() {
        let mut fixture = fixture();
        fixture.boundary_id = typed(99);
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::BoundaryMismatch);
        assert_eq!(error.detail(), Some("boundaryPayload"));
    }

    #[test]
    fn mutant_final_view_output_fails() {
        let mut fixture = fixture();
        fixture.action.outputs[0] = typed(99);
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
        assert_eq!(error.detail(), Some("finalView"));
    }

    #[test]
    fn mutant_malformed_deny_pattern_fails_before_agent_writes() {
        let mut fixture = fixture();
        fixture.delegation.deny_patterns = vec![b"src/embedded**x".to_vec()];
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::MalformedInput);
        assert_eq!(error.position(), 0);
        assert_eq!(error.detail(), Some("denyPattern"));
    }

    #[test]
    fn at16_positive_budgeted_grant_at_exact_limits_passes() {
        let mut fixture = fixture();
        fixture.delegation.max_files = 1;
        fixture.delegation.max_bytes = 10;
        fixture.delegation.max_operations = 3;
        fixture.delegation.deny_patterns = vec![b"src/generated/**".to_vec()];
        let verdict = guard_closed_agent_land(fixture.input()).unwrap();
        assert!(verdict.order_count_verified);
    }

    #[test]
    fn at16_mutant_file_budget_fails_at_first_excess_actual_entry() {
        let mut fixture = fixture();
        fixture.delegation.max_files = 1;
        fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::DelegationFilesExceeded);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn at16_mutant_delete_budget_fails_at_first_excess_actual_entry() {
        let mut fixture = fixture();
        fixture.delegation.max_deletes = 1;
        fixture.delta.entries = vec![
            ResultDeltaEntry {
                before_kind: ResultObjectKind::Blob,
                after_kind: ResultObjectKind::Absent,
                change: ResultDeltaKind::Delete,
                ..delta_entry(b"src/one.rs")
            },
            ResultDeltaEntry {
                before_kind: ResultObjectKind::Blob,
                after_kind: ResultObjectKind::Absent,
                change: ResultDeltaKind::Delete,
                ..delta_entry(b"src/two.rs")
            },
        ];
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::DelegationDeletesExceeded);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn at16_mutant_byte_budget_fails_at_first_excess_actual_entry() {
        let mut fixture = fixture();
        fixture.delegation.max_bytes = 15;
        fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::DelegationBytesExceeded);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn at16_mutant_operation_budget_fails_on_actual_count() {
        let mut fixture = fixture();
        fixture.delegation.max_operations = 2;
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::DelegationOperationsExceeded);
        assert_eq!(error.position(), 0);
    }

    #[test]
    fn at16_mutant_deny_pattern_matches_actual_result_path() {
        let mut fixture = fixture();
        fixture.delta.entries[0].path = b"src/generated/output.rs".to_vec();
        fixture.delegation.deny_patterns = vec![b"src/generated/**".to_vec()];
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::DelegationDeniedPath);
        assert_eq!(error.position(), 0);
        assert_eq!(error.detail(), Some("path"));
    }

    #[test]
    fn at16_mutant_deny_pattern_matches_actual_rename_source() {
        let mut fixture = fixture();
        fixture.delta.entries[0] = ResultDeltaEntry {
            path: b"src/new.rs".to_vec(),
            before_kind: ResultObjectKind::Blob,
            after_kind: ResultObjectKind::Blob,
            change: ResultDeltaKind::Rename,
            rename_source: Some(b"src/old.rs".to_vec()),
            bytes_changed: 0,
        };
        fixture.delegation.deny_patterns = vec![b"src/old.rs".to_vec()];
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::DelegationDeniedPath);
        assert_eq!(error.position(), 0);
        assert_eq!(error.detail(), Some("renameSource"));
    }

    #[test]
    fn at16_mutant_decision_verb_still_fails_with_budgeted_grant() {
        let mut fixture = fixture();
        fixture.delegation.max_files = 1;
        fixture.delegation.scopes[0].action_types = vec![ActionType::Land, ActionType::Approval];
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::ForbiddenActionType);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn at17_post_terminal_write_still_fails_with_budgeted_grant() {
        let mut fixture = fixture();
        fixture.delegation.max_files = 1;
        fixture.terminal.post_terminal_agent_operations = 1;
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::PostTerminalOperation
        );
    }

    #[test]
    fn at20_budget_uses_actual_result_not_declared_action_paths() {
        let mut fixture = fixture();
        fixture.delegation.max_files = 1;
        fixture.action.scope.paths.clear();
        fixture
            .delta
            .entries
            .push(delta_entry(b"src/undeclared.rs"));
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::DelegationFilesExceeded);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn at20_byte_accounting_overflow_is_malformed_actual_result() {
        let mut fixture = fixture();
        fixture.delegation.max_bytes = u64::MAX;
        fixture.delta.entries[0].bytes_changed = u64::MAX;
        fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::ResultDeltaMalformed);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn mutant_policy_default_denies_wrong_account() {
        let mut fixture = fixture();
        fixture.policy.rules[0] = Rule::Grant {
            purpose: PURPOSE_LAND_BIT,
            account: [99; 16],
            pattern: b"src/**".to_vec(),
            effect: GRANT_ALLOW,
        };
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::PolicyDefaultDeny
        );
    }

    #[test]
    fn mutant_wrong_repository_fails_scope() {
        let mut fixture = fixture();
        fixture.action.scope.repo_id = [99; 16];
        assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
    }

    #[test]
    fn mutant_non_land_action_fails_device_submission_shape() {
        let mut fixture = fixture();
        fixture.action.action_type = 2;
        assert_eq!(
            fixture.failure().kind(),
            GuardFailureKind::NotDeviceSubmission
        );
    }

    #[test]
    fn mutant_wrong_native_width_fails() {
        let mut fixture = fixture();
        fixture.summary_id.digest.truncate(47);
        assert_eq!(fixture.failure().kind(), GuardFailureKind::MalformedInput);
    }

    #[test]
    fn positive_full_content_policy_level() {
        let mut fixture = fixture();
        fixture.policy.e5_agent = 4;
        let verdict = guard_closed_agent_land(fixture.input()).unwrap();
        assert!(verdict.order_count_verified);
        assert!(verdict.content_available);
        assert_eq!(verdict.policy_level, 4);
    }

    #[test]
    fn mutant_unverified_required_policy_evidence_blocks_land() {
        let mut fixture = fixture();
        fixture.evidence[0].state = RequiredEvidenceState::MissingOrUnverified;
        let error = fixture.failure();
        assert_eq!(
            error.kind(),
            GuardFailureKind::MissingRequiredPolicyEvidence
        );
        assert_eq!(error.position(), 0);
    }

    #[test]
    fn mutant_malformed_actual_delta_shape_fails_exact_position() {
        let mut fixture = fixture();
        fixture.delta.entries[0].before_kind = ResultObjectKind::Blob;
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::ResultDeltaMalformed);
        assert_eq!(error.position(), 0);
    }

    #[test]
    fn later_revocation_does_not_retroactively_change_prestate() {
        let mut fixture = fixture();
        let revocation = revocation_record();
        fixture.revocations = vec![RevocationEvidence {
            record: revocation,
            position: 11,
        }];
        assert!(guard_closed_agent_land(fixture.input()).is_ok());
    }

    #[test]
    fn mutant_invalid_intermediate_operation_type_fails_exact_position() {
        let mut fixture = fixture();
        fixture.ops[1].op_type = 1;
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::InvalidRunOperation);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn mutant_duplicate_run_start_inside_run_fails() {
        let mut fixture = fixture();
        fixture.ops[1].op_type = OP_RUN_START;
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::InvalidRunOperation);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn mutant_full_content_level_without_evaluated_evidence_fails_unknown() {
        let mut fixture = fixture();
        fixture.policy.e5_agent = 4;
        fixture.evidence.clear();
        let error = fixture.failure();
        assert_eq!(
            error.kind(),
            GuardFailureKind::UnknownRequiredPolicyEvidence
        );
        assert_eq!(error.position(), 0);
    }

    #[test]
    fn mutant_boundary_context_epoch_fails_scope() {
        let mut fixture = fixture();
        fixture.boundary.ctx.policy_epoch = 8;
        assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
    }

    #[test]
    fn mutant_case_colliding_delta_paths_fail() {
        let mut fixture = fixture();
        fixture.delta.entries.push(delta_entry(b"src/LIB.rs"));
        fixture.action.scope.paths.push(b"src/LIB.rs".to_vec());
        let error = fixture.failure();
        assert_eq!(error.kind(), GuardFailureKind::ResultDeltaMalformed);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn mutant_post_terminal_agent_signed_land_fails() {
        let mut fixture = fixture();
        fixture.action.actor_key = AGENT;
        fixture.action.signed_header = rec_header(AGENT);
        assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
    }

    #[test]
    fn mutant_noncanonical_reduced_summary_list_fails() {
        let mut fixture = reduced_fixture();
        if let Body::Reduced(agent) = &mut fixture.summary.body {
            agent.ops = vec![bytes(10)];
        }
        assert_eq!(fixture.failure().kind(), GuardFailureKind::MalformedInput);
    }

    #[test]
    fn path_pattern_reference_cases() {
        assert!(path_pattern_matches(b"src/**", b"src/lib.rs"));
        assert!(path_pattern_matches(b"src/**", b"src/a/b.rs"));
        assert!(path_pattern_matches(b"src/**", b"src"));
        assert!(path_pattern_matches(b"docs/*.md", b"docs/README.md"));
        assert!(!path_pattern_matches(b"docs/*.md", b"docs/a/b.md"));
        assert!(!path_pattern_matches(b"docs/*.md", b"docs/readme.MD"));
        assert!(path_pattern_matches(b"**", b"any/path"));
        assert!(valid_guard_path(b"docs/file?.md", true));
        assert!(!valid_guard_path(b"docs/file?.md", false));
        assert!(!valid_guard_path(b"src/CON.rs", false));
        assert!(!valid_guard_path(b"src/embedded**x", true));
    }
}
