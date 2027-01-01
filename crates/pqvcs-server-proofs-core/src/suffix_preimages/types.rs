use std::collections::BTreeMap;
use std::fmt;

use crate::proof_preimage::{
    DependencyCensus, NativeHasher, PreimageItem, ProofPreimageDictionary,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_identity::authority_event::{AuthorityEvent, EventType};
use pqvcs_server_identity::endorsement::Package;
use pqvcs_wire::policy::Policy;

/// Why section 5/6 history verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoryErrorKind {
    /// Input ended inside a field.
    Truncated,
    /// Bytes remained after a field.
    TrailingBytes,
    /// A length, width, hash commitment or canonical encoding was malformed.
    Malformed,
    /// A value violated the section 5/6 grammar or journal chain.
    InvalidValue,
    /// A preimage, envelope, key or policy was bound to a different scope.
    ScopeMismatch,
    /// Sequence, index or epoch ordering was violated.
    MonotonicityViolation,
    /// A required journal row, preimage, closure or warm-start state was absent.
    Incomplete,
    /// A required hash or authorization implementation was unavailable or refused.
    NotEnabled,
    /// The supplied suffix exceeded the deterministic replay budget.
    ProofBudgetExceeded,
}

impl HistoryErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Truncated => "ERR_HISTORY_TRUNCATED",
            Self::TrailingBytes => "ERR_HISTORY_TRAILING_BYTES",
            Self::Malformed => "ERR_HISTORY_MALFORMED",
            Self::InvalidValue => "ERR_HISTORY_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_HISTORY_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_HISTORY_MONOTONICITY",
            Self::Incomplete => "ERR_HISTORY_INCOMPLETE",
            Self::NotEnabled => "ERR_HISTORY_NOT_ENABLED",
            Self::ProofBudgetExceeded => "ERR_HISTORY_PROOF_BUDGET_EXCEEDED",
        }
    }
}

/// A history refusal. `seq` is the journal occurrence when one is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryError {
    /// Refusal kind.
    pub kind: HistoryErrorKind,
    /// Stable field or relation name.
    pub field: &'static str,
    /// Byte offset in the field's local encoding, or zero for a state comparison.
    pub offset: usize,
    /// Journal sequence when known.
    pub seq: Option<u64>,
}

impl HistoryError {
    pub(super) fn new(
        kind: HistoryErrorKind,
        field: &'static str,
        offset: usize,
        seq: Option<u64>,
    ) -> Self {
        Self {
            kind,
            field,
            offset,
            seq,
        }
    }
}

impl fmt::Display for HistoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.seq {
            Some(seq) => write!(
                f,
                "{} in {} at byte {} (seq {})",
                self.kind.code(),
                self.field,
                self.offset,
                seq
            ),
            None => write!(
                f,
                "{} in {} at byte {}",
                self.kind.code(),
                self.field,
                self.offset
            ),
        }
    }
}

impl std::error::Error for HistoryError {}

pub(super) fn err(kind: HistoryErrorKind, field: &'static str, seq: Option<u64>) -> HistoryError {
    HistoryError::new(kind, field, 0, seq)
}

/// Exact policy bytes at a warm-start cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshot {
    /// Repository scope; `None` is the domain/template scope carried by genesis.
    pub repo: Option<[u8; 16]>,
    /// Exact canonical `policy/v1` payload.
    pub payload: Vec<u8>,
}

/// A caller-authenticated warm-start cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmStart {
    /// Authenticated authority domain at the cut.
    pub domain: [u8; 16],
    /// Authenticated authority journal at the cut, including seal-only starts.
    pub journal: [u8; 16],
    /// Immutable genesis policy template payload.
    pub genesis_policy_payload: Vec<u8>,
    /// Immutable genesis region.
    pub genesis_region: Vec<u8>,
    /// Already bound repository IDs and their unique target logs.
    pub bindings: BTreeMap<[u8; 16], [u8; 16]>,
    /// First sequence number present in section 5. It must be nonzero.
    pub first_seq: u64,
    /// Native hash used by the log at the cut.
    pub native_hash: HashAlg,
    /// Exact digest of the preceding journal header.
    pub prior_header_digest: Vec<u8>,
    /// Identity-tree size at the cut.
    pub identity_size: u64,
    /// Identity-tree root at the cut.
    pub identity_root: Vec<u8>,
    /// Exact policy states at the cut, unique by scope.
    pub policies: Vec<PolicySnapshot>,
}

/// Where suffix replay starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayStart {
    /// Require row zero and derive the initial state from genesis.
    Cold,
    /// Continue from a locally authenticated complete state at this cut.
    Warm(WarmStart),
}

/// Exact context in which one detached authorization package must be judged.
#[derive(Debug, Clone, Copy)]
pub struct AuthorizationContext<'a> {
    /// Authority domain.
    pub domain: &'a [u8; 16],
    /// Authority journal.
    pub journal: &'a [u8; 16],
    /// Journal sequence of the occurrence.
    pub seq: u64,
    /// Authority event type.
    pub event_type: EventType,
    /// Repository for a projected repository entry, or `None`.
    pub repo: Option<&'a [u8; 16]>,
    /// Exact subject payload bytes being authorized.
    pub subject_payload: &'a [u8],
    /// Exact subject tag including its terminal NUL.
    pub subject_tag: &'a [u8],
    /// Digest of the prior journal header.
    pub prior_header_digest: &'a [u8],
    /// Exact old policy payload bytes in force before this event.
    pub old_policy_payload: &'a [u8],
    /// Digest of those exact bytes.
    pub old_policy_digest: &'a [u8],
    /// Old policy epoch.
    pub policy_epoch: u64,
}

/// Authenticated land and journal prefix used by a seal, including at a warm cut.
#[derive(Debug, Clone)]
pub struct ReceiptPrefix {
    /// Exact adjacent land event.
    pub land_event: AuthorityEvent,
    /// Exact envelope committed by that event.
    pub land_envelope: Vec<u8>,
    /// Verified native journal prefix root through that land.
    pub prefix_root: Vec<u8>,
}

/// Caller-injected exact-position key and signature oracle.
///
/// `Some(true)` means the package signature cryptographically verifies and the
/// signer key was authorized for its role at exactly this journal pre-state.
/// `Some(false)` is a definitive refusal. `None` means the caller cannot
/// evaluate the key class, algorithm or state; it is `NotEnabled`, never a
/// permissive result.
pub trait HistoryAuthorization {
    /// Verifies one package in the exact replayed context.
    fn verify_package(&self, context: &AuthorizationContext<'_>, package: &Package)
        -> Option<bool>;

    /// Verifies the complete authorization set, including when empty.
    /// Implementations must enforce event-specific roles, distinct eligible
    /// approvers and the old-policy threshold at this exact pre-state, using
    /// the complete occurrence evidence rather than counting valid packages.
    /// Carrier-specific evidence roles (operations, signed candidates, hold
    /// subjects, artifact statements and conditional votes) must bind to the
    /// decoded subject and decision, not merely to a supplied evidence list.
    fn verify_event(
        &self,
        _context: &AuthorizationContext<'_>,
        _event: &AuthorityEvent,
        _packages: &[Package],
        _evidence: &[PreimageItem],
    ) -> Option<bool> {
        None
    }

    /// Runs the root-activation reducer with authenticated prior root state,
    /// exact inline root packages, witness and old-policy approvals. Both root
    /// signatures, predecessor/epoch and root-ledger rules must verify.
    fn verify_root_activation(
        &self,
        _context: &AuthorizationContext<'_>,
        _event: &AuthorityEvent,
        _packages: &[Package],
    ) -> Option<bool> {
        None
    }

    /// Supplies an authenticated adjacent land and its prefix root. Missing
    /// prefix facts, including a land before a warm cut, fail closed.
    fn receipt_prefix(
        &self,
        _domain: &[u8; 16],
        _journal: &[u8; 16],
        _land_seq: u64,
    ) -> Option<ReceiptPrefix> {
        None
    }

    /// Validates a complete stop disposition against the authenticated replay
    /// state, including request target, generation, causal row and signatures.
    fn verify_stop_disposition(
        &self,
        _event: &AuthorityEvent,
        _payload: &(Vec<u8>, Vec<u8>),
        _evidence: &[PreimageItem],
        _domain: &[u8; 16],
        _journal: &[u8; 16],
    ) -> Option<bool> {
        None
    }

    /// Authenticates the identity-tree state after appending this exact
    /// envelope. Identity commits fail closed when the caller cannot verify
    /// the append proof at the current pre-state.
    fn advance_identity(
        &self,
        _journal: &[u8; 16],
        _seq: u64,
        _pre_size: u64,
        _pre_root: &[u8],
        _envelope: &[u8],
    ) -> Option<(u64, Vec<u8>)> {
        None
    }
}

/// Inputs to [`verify_history`].
#[derive(Clone, Copy)]
pub struct HistoryInput<'a> {
    /// Active profiles.
    pub profiles: &'a ProfileSet,
    /// Native hash implementation.
    pub hasher: &'a dyn NativeHasher,
    /// Exact-position key/signature oracle.
    pub authorization: &'a dyn HistoryAuthorization,
    /// Cold or warm replay start.
    pub start: &'a ReplayStart,
    /// Lowest journal sequence the proof is required to cover.
    pub required_cover_seq: u64,
}

impl fmt::Debug for HistoryInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryInput")
            .field("profiles", &self.profiles)
            .field("hasher", &"<native hasher>")
            .field("authorization", &"<authorization oracle>")
            .field("start", &self.start)
            .field("required_cover_seq", &self.required_cover_seq)
            .finish()
    }
}

/// Successful verification output.
#[derive(Debug)]
pub struct VerifiedHistory {
    /// First replayed journal sequence.
    pub first_seq: u64,
    /// Last replayed journal sequence.
    pub last_seq: u64,
    /// Number of replayed rows.
    pub event_count: usize,
    /// Exact section-6 preimage dictionary.
    pub dictionary: ProofPreimageDictionary,
    /// Exact occurrence census derived from the replay.
    pub census: DependencyCensus,
    /// Final exact policy payloads by scope.
    pub final_policies: BTreeMap<Option<[u8; 16]>, Vec<u8>>,
    /// The caller-authenticated warm start consumed by this replay, or `None`
    /// for a cold replay.
    pub warm_start: Option<WarmStart>,
    /// Complete authenticated replay state at the end of the verified suffix.
    /// A later warm proof may use this value as its start only after the
    /// proof-checkpoint layer binds it to the exact native and publication
    /// roots covering this suffix.
    pub end_start: WarmStart,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct SuffixRow {
    #[doc(hidden)]
    pub seq: u64,
    #[doc(hidden)]
    pub header: Vec<u8>,
    #[doc(hidden)]
    pub event: AuthorityEvent,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct PolicyState {
    #[doc(hidden)]
    pub payload: Vec<u8>,
    #[doc(hidden)]
    pub digest: Vec<u8>,
    #[doc(hidden)]
    pub decoded: Policy,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct ReplayState {
    pub(super) native: HashAlg,
    pub(super) domain: [u8; 16],
    #[doc(hidden)]
    pub journal: [u8; 16],
    #[doc(hidden)]
    pub genesis_policy: PolicyState,
    pub(super) genesis_region: Vec<u8>,
    #[doc(hidden)]
    pub bindings: BTreeMap<[u8; 16], [u8; 16]>,
    #[doc(hidden)]
    pub identity_size: u64,
    #[doc(hidden)]
    pub identity_root: Vec<u8>,
    #[doc(hidden)]
    pub policies: BTreeMap<Option<[u8; 16]>, PolicyState>,
}
