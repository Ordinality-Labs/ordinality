//! Durable root-signing operation recovery.
//!
//! The ledger is keyed by the physical root public-key fingerprint after the
//! caller resolves driver or slot aliases. It records intent before dispatch,
//! permits at most one in-flight operation, retains exact results, and accounts
//! strict-HSS q leaves across restarts. An ambiguous dispatch is never retried
//! blindly: callers must retrieve the original result, burn the reserved leaf
//! with externally qualified monotone-counter evidence, or quarantine the key.

#![allow(missing_docs)]

#[cfg(test)]
mod tests;

use std::fmt;

use crate::error::{BackendErrorKind, StorageFailure};
use crate::floor_custody::FloorStorageFs;
use crate::id::{Digest48, SignRequestId};
use crate::rec_codec::{put_b, put_n, put_u64, Reader};
use crate::sign::{Remaining, RootKeyType, SignPurpose, VerifiedPackage};
use crate::storage::{PublishMode, PublishReceipt, StoragePath};
use crate::strict_hss_l1::HSS_L1_LEAVES;

const HEAD_TAG: &[u8] = b"pqvcs/root-operation/head/v1\0";
const INTENT_TAG: &[u8] = b"pqvcs/root-operation/intent/v1\0";
const RESULT_TAG: &[u8] = b"pqvcs/root-operation/result/v1\0";
const NO_Q: u64 = u64::MAX;

/// Recovery policy for one physical root key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootOperationPolicy {
    /// Highest-index leaves reserved for authorized successor transitions.
    pub successor_reserve: u32,
}

/// Strict-HSS leaf inventory. `remaining` excludes an active reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootQInventory {
    pub issued: u32,
    pub burned: u32,
    pub reserved: u32,
    pub remaining: u32,
    /// Unallocated leaves made unavailable by definitive token exhaustion.
    pub unavailable: u32,
}

impl RootQInventory {
    /// Required HSS-L1 conservation invariant.
    pub fn conserves_leaves(self) -> bool {
        u64::from(self.issued)
            .saturating_add(u64::from(self.burned))
            .saturating_add(u64::from(self.reserved))
            .saturating_add(u64::from(self.remaining))
            .saturating_add(u64::from(self.unavailable))
            == u64::from(HSS_L1_LEAVES)
    }
}

/// Durable signing intent produced before backend dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootOperationIntent {
    pub root: [u8; 48],
    pub request_id: SignRequestId,
    pub purpose: SignPurpose,
    pub digest48: Digest48,
    pub reserved_q: Option<u32>,
    pub old_generation: u64,
    pub old_fence: u64,
}

/// Terminal durable result for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootOperationOutcome {
    Success(Box<VerifiedPackage>),
    BackendError(BackendErrorKind),
    Exhausted,
    Burned {
        last_burned_q: u32,
        evidence_digest: [u8; 48],
    },
    Quarantined,
}

/// Result of beginning an idempotent request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeginRootOperation {
    Dispatch(Box<RootOperationIntent>),
    Complete(Box<RootOperationOutcome>),
}

/// Qualified monotone-counter evidence for burning an ambiguous leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafBurnEvidence {
    pub root: [u8; 48],
    pub request_id: SignRequestId,
    pub first_q: u32,
    /// Hardware next-leaf counter. A value strictly greater than `first_q` is
    /// required to prove that the reserved leaf was consumed or skipped.
    pub next_q: u32,
    pub evidence_digest: [u8; 48],
    pub proof: Vec<u8>,
}

/// Injected qualification of burn evidence. Core never infers qualification.
pub trait RootBurnEvidenceVerifier {
    fn verify_leaf_burn(&self, evidence: &LeafBurnEvidence) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafState {
    Reserved,
    Issued,
    Burned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LeafEntry {
    q: u32,
    state: LeafState,
    purpose: SignPurpose,
    request_id: SignRequestId,
    digest48: [u8; 48],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadState {
    Idle,
    InFlight(SignRequestId),
    Quarantined,
    Exhausted,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Head {
    sequence: u64,
    state: Option<HeadState>,
    leaves: Vec<LeafEntry>,
}

/// Exact root-operation recovery failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootOperationError {
    Storage(StorageFailure),
    MalformedStoredRecord(&'static str),
    KeyMismatch,
    LedgerInconsistent(&'static str),
    Quarantined,
    InFlightConflict,
    UnreconciledInFlight,
    ConflictingRequestId,
    NoInFlightOperation,
    NotRootPurpose,
    FinalLeafExhausted,
    SuccessorReserveExhausted,
    ReturnedQMismatch,
    InvalidResultPackage,
    StrictAdmissionRequired,
    EvidenceScopeMismatch,
    EvidenceNotMonotone,
    EvidenceUnqualified,
}

impl RootOperationError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Storage(_) => "ERR_ROOT_OPERATION_STORAGE",
            Self::MalformedStoredRecord(_) => "ERR_ROOT_OPERATION_MALFORMED",
            Self::KeyMismatch => "ERR_ROOT_OPERATION_KEY_MISMATCH",
            Self::LedgerInconsistent(_) => "ERR_ROOT_OPERATION_INCONSISTENT",
            Self::Quarantined => "ERR_ROOT_OPERATION_QUARANTINED",
            Self::InFlightConflict => "ERR_ROOT_OPERATION_IN_FLIGHT",
            Self::UnreconciledInFlight => "ERR_ROOT_OPERATION_UNRECONCILED",
            Self::ConflictingRequestId => "ERR_ROOT_OPERATION_REQUEST_CONFLICT",
            Self::NoInFlightOperation => "ERR_ROOT_OPERATION_NOT_IN_FLIGHT",
            Self::NotRootPurpose => "ERR_ROOT_OPERATION_NOT_ROOT_PURPOSE",
            Self::FinalLeafExhausted => "ERR_ROOT_OPERATION_Q_EXHAUSTED",
            Self::SuccessorReserveExhausted => "ERR_ROOT_OPERATION_SUCCESSOR_RESERVE",
            Self::ReturnedQMismatch => "ERR_ROOT_OPERATION_RETURNED_Q_MISMATCH",
            Self::InvalidResultPackage => "ERR_ROOT_OPERATION_INVALID_PACKAGE",
            Self::StrictAdmissionRequired => "ERR_STRICT_ADMISSION_REQUIRED",
            Self::EvidenceScopeMismatch => "ERR_ROOT_OPERATION_EVIDENCE_SCOPE",
            Self::EvidenceNotMonotone => "ERR_ROOT_OPERATION_EVIDENCE_MONOTONICITY",
            Self::EvidenceUnqualified => "ERR_ROOT_OPERATION_EVIDENCE_UNQUALIFIED",
        }
    }
}

impl fmt::Display for RootOperationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for RootOperationError {}
impl From<StorageFailure> for RootOperationError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

fn purpose_code(p: SignPurpose) -> u64 {
    match p {
        SignPurpose::LogKeyCertificate => 1,
        SignPurpose::WitnessConfiguration => 2,
        SignPurpose::AuthorityEraTransition => 3,
        SignPurpose::RootRevocation => 4,
        SignPurpose::ReleaseManifest => 5,
        SignPurpose::Checkpoint => 101,
        SignPurpose::LandReceipt => 102,
    }
}

fn purpose_decode(v: u64) -> Option<SignPurpose> {
    match v {
        1 => Some(SignPurpose::LogKeyCertificate),
        2 => Some(SignPurpose::WitnessConfiguration),
        3 => Some(SignPurpose::AuthorityEraTransition),
        4 => Some(SignPurpose::RootRevocation),
        5 => Some(SignPurpose::ReleaseManifest),
        101 => Some(SignPurpose::Checkpoint),
        102 => Some(SignPurpose::LandReceipt),
        _ => None,
    }
}

fn key_code(k: RootKeyType) -> u64 {
    match k {
        RootKeyType::Composite => 1,
        RootKeyType::HssL1 => 2,
    }
}

fn key_decode(v: u64) -> Option<RootKeyType> {
    match v {
        1 => Some(RootKeyType::Composite),
        2 => Some(RootKeyType::HssL1),
        _ => None,
    }
}

fn leaf_code(s: LeafState) -> u64 {
    match s {
        LeafState::Reserved => 1,
        LeafState::Issued => 2,
        LeafState::Burned => 3,
    }
}

fn leaf_decode(v: u64) -> Option<LeafState> {
    match v {
        1 => Some(LeafState::Reserved),
        2 => Some(LeafState::Issued),
        3 => Some(LeafState::Burned),
        _ => None,
    }
}

fn backend_code(k: BackendErrorKind) -> u64 {
    match k {
        BackendErrorKind::Unavailable => 1,
        BackendErrorKind::ProtocolViolation => 2,
        BackendErrorKind::CorruptedState => 3,
        BackendErrorKind::Rejected => 4,
        BackendErrorKind::CapacityExceeded => 5,
        BackendErrorKind::Unknown => 6,
    }
}

fn backend_decode(v: u64) -> Option<BackendErrorKind> {
    match v {
        1 => Some(BackendErrorKind::Unavailable),
        2 => Some(BackendErrorKind::ProtocolViolation),
        3 => Some(BackendErrorKind::CorruptedState),
        4 => Some(BackendErrorKind::Rejected),
        5 => Some(BackendErrorKind::CapacityExceeded),
        6 => Some(BackendErrorKind::Unknown),
        _ => None,
    }
}

fn root_dir(root: &[u8; 48]) -> String {
    format!("root-operations/{}", Digest48::from_array(*root).hex())
}

fn spath(text: String) -> Result<StoragePath, RootOperationError> {
    StoragePath::parse(text.as_bytes())
        .map_err(|_| RootOperationError::MalformedStoredRecord("path"))
}

fn head_path(root: &[u8; 48]) -> Result<StoragePath, RootOperationError> {
    spath(format!("{}/head.bin", root_dir(root)))
}

fn intent_path(root: &[u8; 48], id: SignRequestId) -> Result<StoragePath, RootOperationError> {
    spath(format!("{}/intents/{}.bin", root_dir(root), id.hex()))
}

fn result_path(root: &[u8; 48], id: SignRequestId) -> Result<StoragePath, RootOperationError> {
    spath(format!("{}/results/{}.bin", root_dir(root), id.hex()))
}

fn read_all<S: FloorStorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Option<(Vec<u8>, u64, crate::storage::FenceToken)>, RootOperationError> {
    use crate::storage::{read_bounded_object, BoundedReadError, BoundedReadOptions};
    let (generation, fence) = match storage.object_metadata(path) {
        Ok(metadata) => metadata,
        Err(StorageFailure::NotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut options = BoundedReadOptions::new(8192, None);
    options.stop_on_short_read = true;
    let out = match read_bounded_object(storage, path, options) {
        Ok(output) => output.bytes,
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            return Err(StorageFailure::NotFound.into());
        }
        Err(
            BoundedReadError::ZeroReadBound
            | BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::OffsetOverflow { .. },
        ) => return Err(StorageFailure::BoundsExceeded.into()),
        Err(BoundedReadError::ProtocolCountViolation { .. }) => {
            return Err(StorageFailure::Corrupted.into());
        }
        Err(BoundedReadError::Storage(error)) => return Err(error.into()),
    };
    Ok(Some((out, generation, fence)))
}

fn encode_head(
    root: &[u8; 48],
    key: RootKeyType,
    head: &Head,
) -> Result<Vec<u8>, RootOperationError> {
    let bad = || RootOperationError::MalformedStoredRecord("head");
    let mut out = Vec::new();
    out.extend_from_slice(HEAD_TAG);
    put_b(&mut out, root).map_err(|_| bad())?;
    put_u64(&mut out, key_code(key));
    let (state, request) = match head.state.unwrap_or(HeadState::Idle) {
        HeadState::Idle => (0, None),
        HeadState::InFlight(id) => (1, Some(id)),
        HeadState::Quarantined => (2, None),
        HeadState::Exhausted => (3, None),
    };
    put_u64(&mut out, state);
    match request {
        Some(id) => put_b(&mut out, id.as_bytes()).map_err(|_| bad())?,
        None => put_b(&mut out, &[]).map_err(|_| bad())?,
    }
    put_u64(&mut out, head.sequence);
    put_n(&mut out, head.leaves.len()).map_err(|_| bad())?;
    for entry in &head.leaves {
        put_u64(&mut out, u64::from(entry.q));
        put_u64(&mut out, leaf_code(entry.state));
        put_u64(&mut out, purpose_code(entry.purpose));
        put_b(&mut out, entry.request_id.as_bytes()).map_err(|_| bad())?;
        put_b(&mut out, &entry.digest48).map_err(|_| bad())?;
    }
    Ok(out)
}

fn decode_head(
    bytes: &[u8],
    root: &[u8; 48],
    key: RootKeyType,
) -> Result<Head, RootOperationError> {
    let bad = || RootOperationError::MalformedStoredRecord("head");
    let mut reader = Reader::new(bytes);
    reader.tag(HEAD_TAG).map_err(|_| bad())?;
    if reader.k().map_err(|_| bad())? != *root
        || key_decode(reader.u64().map_err(|_| bad())?) != Some(key)
    {
        return Err(RootOperationError::KeyMismatch);
    }
    let state_code = reader.u64().map_err(|_| bad())?;
    let id_bytes = reader.b().map_err(|_| bad())?;
    let request = if id_bytes.bytes.is_empty() {
        None
    } else {
        Some(SignRequestId::from_slice(id_bytes.bytes).map_err(|_| bad())?)
    };
    let state = match (state_code, request) {
        (0, None) => HeadState::Idle,
        (1, Some(id)) => HeadState::InFlight(id),
        (2, None) => HeadState::Quarantined,
        (3, None) => HeadState::Exhausted,
        _ => return Err(bad()),
    };
    let sequence = reader.u64().map_err(|_| bad())?;
    let count = reader.count(1).map_err(|_| bad())?;
    let mut leaves = Vec::new();
    for index in 0..count {
        let q64 = reader.u64().map_err(|_| bad())?;
        let q = u32::try_from(q64).map_err(|_| bad())?;
        if q != u32::try_from(index).map_err(|_| bad())? || q >= HSS_L1_LEAVES {
            return Err(RootOperationError::LedgerInconsistent("non-contiguous q"));
        }
        let state = leaf_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
        let purpose = purpose_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
        let request_bytes = reader.b_exact(16).map_err(|_| bad())?;
        let request_id = SignRequestId::from_slice(request_bytes.bytes).map_err(|_| bad())?;
        let digest_bytes = reader.b_exact(48).map_err(|_| bad())?;
        let mut digest48 = [0u8; 48];
        digest48.copy_from_slice(digest_bytes.bytes);
        leaves.push(LeafEntry {
            q,
            state,
            purpose,
            request_id,
            digest48,
        });
    }
    reader.finish().map_err(|_| bad())?;
    let reserved = leaves
        .iter()
        .filter(|entry| entry.state == LeafState::Reserved)
        .count();
    match state {
        HeadState::Idle if reserved != 0 => {
            return Err(RootOperationError::LedgerInconsistent("idle reservation"))
        }
        HeadState::InFlight(_) if key == RootKeyType::HssL1 && reserved != 1 => {
            return Err(RootOperationError::LedgerInconsistent(
                "missing reservation",
            ));
        }
        _ => {}
    }
    Ok(Head {
        sequence,
        state: Some(state),
        leaves,
    })
}

fn encode_intent(intent: &RootOperationIntent) -> Result<Vec<u8>, RootOperationError> {
    let bad = || RootOperationError::MalformedStoredRecord("intent");
    let mut out = Vec::new();
    out.extend_from_slice(INTENT_TAG);
    put_b(&mut out, &intent.root).map_err(|_| bad())?;
    put_b(&mut out, intent.request_id.as_bytes()).map_err(|_| bad())?;
    put_u64(&mut out, purpose_code(intent.purpose));
    put_b(&mut out, intent.digest48.as_bytes()).map_err(|_| bad())?;
    put_u64(&mut out, intent.reserved_q.map_or(NO_Q, u64::from));
    put_u64(&mut out, intent.old_generation);
    put_u64(&mut out, intent.old_fence);
    Ok(out)
}

fn decode_intent(bytes: &[u8]) -> Result<RootOperationIntent, RootOperationError> {
    let bad = || RootOperationError::MalformedStoredRecord("intent");
    let mut reader = Reader::new(bytes);
    reader.tag(INTENT_TAG).map_err(|_| bad())?;
    let root = reader.k().map_err(|_| bad())?;
    let request_bytes = reader.b_exact(16).map_err(|_| bad())?;
    let request_id = SignRequestId::from_slice(request_bytes.bytes).map_err(|_| bad())?;
    let purpose = purpose_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
    let digest_bytes = reader.b_exact(48).map_err(|_| bad())?;
    let digest48 = Digest48::from_slice(digest_bytes.bytes).map_err(|_| bad())?;
    let q64 = reader.u64().map_err(|_| bad())?;
    let reserved_q = if q64 == NO_Q {
        None
    } else {
        Some(u32::try_from(q64).map_err(|_| bad())?)
    };
    let old_generation = reader.u64().map_err(|_| bad())?;
    let old_fence = reader.u64().map_err(|_| bad())?;
    reader.finish().map_err(|_| bad())?;
    Ok(RootOperationIntent {
        root,
        request_id,
        purpose,
        digest48,
        reserved_q,
        old_generation,
        old_fence,
    })
}

fn encode_result(
    root: &[u8; 48],
    id: SignRequestId,
    purpose: SignPurpose,
    digest48: Digest48,
    outcome: &RootOperationOutcome,
) -> Result<Vec<u8>, RootOperationError> {
    let bad = || RootOperationError::MalformedStoredRecord("result");
    let mut out = Vec::new();
    out.extend_from_slice(RESULT_TAG);
    put_b(&mut out, root).map_err(|_| bad())?;
    put_b(&mut out, id.as_bytes()).map_err(|_| bad())?;
    put_u64(&mut out, purpose_code(purpose));
    put_b(&mut out, digest48.as_bytes()).map_err(|_| bad())?;
    match outcome {
        RootOperationOutcome::Success(package) => {
            put_u64(&mut out, 1);
            put_u64(&mut out, key_code(package.key_type()));
            put_u64(&mut out, package.one_time_index().map_or(NO_Q, u64::from));
            let (kind, count) = match package.remaining() {
                Remaining::Unlimited => (0, 0),
                Remaining::Count(count) => (1, count),
                Remaining::Unknown => (2, 0),
            };
            put_u64(&mut out, kind);
            put_u64(&mut out, count);
            put_b(&mut out, package.signature()).map_err(|_| bad())?;
            put_b(&mut out, package.verification_key()).map_err(|_| bad())?;
        }
        RootOperationOutcome::BackendError(kind) => {
            put_u64(&mut out, 2);
            put_u64(&mut out, backend_code(*kind));
        }
        RootOperationOutcome::Burned {
            last_burned_q,
            evidence_digest,
        } => {
            put_u64(&mut out, 3);
            put_u64(&mut out, u64::from(*last_burned_q));
            put_b(&mut out, evidence_digest).map_err(|_| bad())?;
        }
        RootOperationOutcome::Quarantined => put_u64(&mut out, 4),
        RootOperationOutcome::Exhausted => put_u64(&mut out, 5),
    }
    Ok(out)
}

fn decode_result(
    bytes: &[u8],
) -> Result<
    (
        [u8; 48],
        SignRequestId,
        SignPurpose,
        Digest48,
        RootOperationOutcome,
    ),
    RootOperationError,
> {
    let bad = || RootOperationError::MalformedStoredRecord("result");
    let mut reader = Reader::new(bytes);
    reader.tag(RESULT_TAG).map_err(|_| bad())?;
    let root = reader.k().map_err(|_| bad())?;
    let request_bytes = reader.b_exact(16).map_err(|_| bad())?;
    let id = SignRequestId::from_slice(request_bytes.bytes).map_err(|_| bad())?;
    let purpose = purpose_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
    let digest_bytes = reader.b_exact(48).map_err(|_| bad())?;
    let digest48 = Digest48::from_slice(digest_bytes.bytes).map_err(|_| bad())?;
    let outcome = match reader.u64().map_err(|_| bad())? {
        1 => {
            let key_type = key_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
            let q64 = reader.u64().map_err(|_| bad())?;
            let q = if q64 == NO_Q { None } else { Some(q64) };
            let remaining_kind = reader.u64().map_err(|_| bad())?;
            let remaining_count = reader.u64().map_err(|_| bad())?;
            let remaining = match remaining_kind {
                0 if remaining_count == 0 => Remaining::Unlimited,
                1 => Remaining::Count(remaining_count),
                2 if remaining_count == 0 => Remaining::Unknown,
                _ => return Err(bad()),
            };
            let signature = reader.b().map_err(|_| bad())?.bytes.to_vec();
            let verification_key = reader.b().map_err(|_| bad())?.bytes.to_vec();
            let package = VerifiedPackage::new(crate::sign::VerifiedPackageParts {
                request_id: id,
                purpose,
                digest48,
                key_type,
                signature,
                verification_key,
                one_time_index: q,
                remaining,
            })
            .map_err(|_| RootOperationError::InvalidResultPackage)?;
            RootOperationOutcome::Success(Box::new(package))
        }
        2 => RootOperationOutcome::BackendError(
            backend_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?,
        ),
        3 => {
            let last = reader.u64().map_err(|_| bad())?;
            let evidence = reader.b_exact(48).map_err(|_| bad())?;
            let mut evidence_digest = [0u8; 48];
            evidence_digest.copy_from_slice(evidence.bytes);
            RootOperationOutcome::Burned {
                last_burned_q: u32::try_from(last).map_err(|_| bad())?,
                evidence_digest,
            }
        }
        4 => RootOperationOutcome::Quarantined,
        5 => RootOperationOutcome::Exhausted,
        _ => return Err(bad()),
    };
    reader.finish().map_err(|_| bad())?;
    Ok((root, id, purpose, digest48, outcome))
}

/// Durable ledger and recovery state machine for one physical root key.
pub struct RootOperationRecovery<S> {
    storage: S,
    root: [u8; 48],
    key_type: RootKeyType,
    policy: RootOperationPolicy,
    head: Head,
    version: Option<(u64, crate::storage::FenceToken)>,
    strict_root_binding: bool,
    // A published head is visible before its parent directory is durable.
    // Retain its receipt so the next attempt can finish sync without stale CAS.
    pending_head: Option<(Head, PublishReceipt)>,
    // This live instance knows no dispatch escaped a failed reservation sync.
    pending_dispatch: Option<RootOperationIntent>,
}

impl<S> fmt::Debug for RootOperationRecovery<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootOperationRecovery")
            .field("root", &Digest48::from_array(self.root))
            .field("key_type", &self.key_type)
            .field("policy", &self.policy)
            .field("state", &self.head.state)
            .finish_non_exhaustive()
    }
}

impl<S: FloorStorageFs> RootOperationRecovery<S> {
    /// Opens the durable ledger, or an empty logical ledger when no head exists.
    pub fn open(
        storage: S,
        root: [u8; 48],
        key_type: RootKeyType,
        policy: RootOperationPolicy,
    ) -> Result<Self, RootOperationError> {
        if key_type == RootKeyType::HssL1 {
            return Err(RootOperationError::StrictAdmissionRequired);
        }
        Self::open_inner(storage, root, key_type, policy, false)
    }

    /// Opens a ledger for simulations and recovery tooling that intentionally
    /// exercise raw key types without production qualification.
    pub fn open_unqualified_for_simulation(
        storage: S,
        root: [u8; 48],
        key_type: RootKeyType,
        policy: RootOperationPolicy,
    ) -> Result<Self, RootOperationError> {
        Self::open_inner(storage, root, key_type, policy, false)
    }

    /// Opens a strict ledger after the readiness module has validated its permit.
    pub(crate) fn open_admitted(
        storage: S,
        root: [u8; 48],
        key_type: RootKeyType,
        policy: RootOperationPolicy,
    ) -> Result<Self, RootOperationError> {
        Self::open_inner(storage, root, key_type, policy, true)
    }

    fn open_inner(
        mut storage: S,
        root: [u8; 48],
        key_type: RootKeyType,
        policy: RootOperationPolicy,
        strict_root_binding: bool,
    ) -> Result<Self, RootOperationError> {
        if policy.successor_reserve > HSS_L1_LEAVES {
            return Err(RootOperationError::MalformedStoredRecord("policy"));
        }
        let path = head_path(&root)?;
        let (head, version) = match read_all(&mut storage, &path)? {
            Some((bytes, generation, fence)) => (
                decode_head(&bytes, &root, key_type)?,
                Some((generation, fence)),
            ),
            None => (Head::default(), None),
        };
        Ok(Self {
            storage,
            root,
            key_type,
            policy,
            head,
            version,
            strict_root_binding,
            pending_head: None,
            pending_dispatch: None,
        })
    }

    /// The physical root Key_ID this ledger is scoped to.
    pub const fn root(&self) -> &[u8; 48] {
        &self.root
    }

    /// Borrows the storage adapter for adapter-controlled fault injection in tests.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Returns the underlying storage adapter.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Current strict-HSS inventory, absent for composite keys.
    pub fn inventory(&self) -> Option<RootQInventory> {
        if self.key_type != RootKeyType::HssL1 {
            return None;
        }
        let mut inventory = RootQInventory {
            issued: 0,
            burned: 0,
            reserved: 0,
            remaining: 0,
            unavailable: 0,
        };
        for entry in &self.head.leaves {
            match entry.state {
                LeafState::Issued => inventory.issued = inventory.issued.saturating_add(1),
                LeafState::Burned => inventory.burned = inventory.burned.saturating_add(1),
                LeafState::Reserved => inventory.reserved = inventory.reserved.saturating_add(1),
            }
        }
        inventory.remaining = HSS_L1_LEAVES
            .saturating_sub(u32::try_from(self.head.leaves.len()).unwrap_or(HSS_L1_LEAVES));
        if self.head.state == Some(HeadState::Exhausted) {
            inventory.unavailable = inventory.remaining;
            inventory.remaining = 0;
        }
        Some(inventory)
    }

    /// The one durable in-flight request, if any.
    pub fn in_flight(&self) -> Option<SignRequestId> {
        match self.head.state.unwrap_or(HeadState::Idle) {
            HeadState::InFlight(id) => Some(id),
            _ => None,
        }
    }

    fn publish_head(&mut self, mut head: Head) -> Result<(), RootOperationError> {
        self.recover_pending_head()?;
        head.sequence = self
            .head
            .sequence
            .checked_add(1)
            .ok_or(RootOperationError::LedgerInconsistent("sequence"))?;
        head.state = Some(head.state.unwrap_or(HeadState::Idle));
        let bytes = encode_head(&self.root, self.key_type, &head)?;
        let path = head_path(&self.root)?;
        let mode = match self.version {
            None => PublishMode::NoReplace,
            Some((generation, fence)) => PublishMode::ReplaceExpected { generation, fence },
        };
        let receipt: PublishReceipt = self.storage.publish(&path, &bytes, mode)?;
        self.pending_head = Some((head, receipt));
        self.recover_pending_head()
    }

    fn recover_pending_head(&mut self) -> Result<(), RootOperationError> {
        if self.pending_head.is_some() {
            self.storage.sync_dir(&head_path(&self.root)?.parent())?;
            if let Some((head, receipt)) = self.pending_head.take() {
                self.version = Some((receipt.generation, receipt.fence));
                self.head = head;
            }
        }
        Ok(())
    }

    fn write_immutable(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), RootOperationError> {
        match self.storage.create_exclusive(path, bytes) {
            Ok(()) => {}
            Err(StorageFailure::AlreadyExists) => {
                let existing = read_all(&mut self.storage, path)?
                    .ok_or(RootOperationError::LedgerInconsistent("missing immutable"))?
                    .0;
                if existing != bytes {
                    return Err(RootOperationError::ConflictingRequestId);
                }
            }
            Err(error) => return Err(error.into()),
        }
        let parent = path.parent();
        self.storage.sync_dir(&parent)?;
        Ok(())
    }

    fn read_intent(
        &mut self,
        id: SignRequestId,
    ) -> Result<Option<RootOperationIntent>, RootOperationError> {
        let path = intent_path(&self.root, id)?;
        let Some((bytes, _, _)) = read_all(&mut self.storage, &path)? else {
            return Ok(None);
        };
        self.storage.sync_dir(&path.parent())?;
        let intent = decode_intent(&bytes)?;
        if intent.root != self.root || intent.request_id != id {
            return Err(RootOperationError::LedgerInconsistent("intent scope"));
        }
        Ok(Some(intent))
    }

    fn read_result(
        &mut self,
        id: SignRequestId,
    ) -> Result<Option<(SignPurpose, Digest48, RootOperationOutcome)>, RootOperationError> {
        let path = result_path(&self.root, id)?;
        let Some((bytes, _, _)) = read_all(&mut self.storage, &path)? else {
            return Ok(None);
        };
        self.storage.sync_dir(&path.parent())?;
        let (root, result_id, purpose, digest48, outcome) = decode_result(&bytes)?;
        if root != self.root || result_id != id {
            return Err(RootOperationError::LedgerInconsistent("result scope"));
        }
        if let RootOperationOutcome::Success(package) = &outcome {
            self.validate_package_binding(id, purpose, digest48, package)?;
        }
        Ok(Some((purpose, digest48, outcome)))
    }

    pub(crate) fn durable_outcome_for_operation(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<Option<RootOperationOutcome>, RootOperationError> {
        let Some((stored_purpose, stored_digest, outcome)) = self.read_result(request_id)? else {
            return Ok(None);
        };
        if stored_purpose != purpose || stored_digest != digest48 {
            return Err(RootOperationError::ConflictingRequestId);
        }
        Ok(Some(outcome))
    }

    /// Begins or idempotently resolves a request. `Dispatch` is returned only
    /// after intent and q reservation are durable.
    pub fn begin_operation(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<BeginRootOperation, RootOperationError> {
        self.recover_pending_head()?;
        if purpose.is_log_purpose() {
            return Err(RootOperationError::NotRootPurpose);
        }
        if let Some((stored_purpose, stored_digest, outcome)) = self.read_result(request_id)? {
            if stored_purpose != purpose || stored_digest != digest48 {
                return Err(RootOperationError::ConflictingRequestId);
            }
            if self.in_flight() == Some(request_id) {
                self.apply_stored_result(&outcome)?;
            }
            return Ok(BeginRootOperation::Complete(Box::new(outcome)));
        }
        if let Some(intent) = self.pending_dispatch.as_ref() {
            if self.in_flight() == Some(request_id) && intent.request_id == request_id {
                if intent.purpose != purpose || intent.digest48 != digest48 {
                    return Err(RootOperationError::ConflictingRequestId);
                }
                let intent = intent.clone();
                self.pending_dispatch = None;
                return Ok(BeginRootOperation::Dispatch(Box::new(intent)));
            }
        }
        match self.head.state.unwrap_or(HeadState::Idle) {
            HeadState::Quarantined => return Err(RootOperationError::Quarantined),
            HeadState::Exhausted => return Err(RootOperationError::FinalLeafExhausted),
            HeadState::InFlight(id) if id == request_id => {
                return Err(RootOperationError::UnreconciledInFlight)
            }
            HeadState::InFlight(_) => return Err(RootOperationError::InFlightConflict),
            HeadState::Idle => {}
        }
        let reserved_q = if self.key_type == RootKeyType::HssL1 {
            let q = u32::try_from(self.head.leaves.len())
                .map_err(|_| RootOperationError::FinalLeafExhausted)?;
            if q >= HSS_L1_LEAVES {
                return Err(RootOperationError::FinalLeafExhausted);
            }
            let normal_end = HSS_L1_LEAVES.saturating_sub(self.policy.successor_reserve);
            if q >= normal_end && purpose != SignPurpose::AuthorityEraTransition {
                return Err(RootOperationError::SuccessorReserveExhausted);
            }
            Some(q)
        } else {
            None
        };
        let (old_generation, old_fence) = self
            .version
            .map_or((0, 0), |(generation, fence)| (generation, fence.get()));
        let intent = RootOperationIntent {
            root: self.root,
            request_id,
            purpose,
            digest48,
            reserved_q,
            old_generation,
            old_fence,
        };
        let intent_bytes = encode_intent(&intent)?;
        let intent_path = intent_path(&self.root, request_id)?;
        if let Some((existing, _, _)) = read_all(&mut self.storage, &intent_path)? {
            let existing = decode_intent(&existing)?;
            if existing.root != intent.root
                || existing.request_id != intent.request_id
                || existing.purpose != intent.purpose
                || existing.digest48 != intent.digest48
            {
                return Err(RootOperationError::ConflictingRequestId);
            }
            // A visible immutable intent may have been created by a previous
            // attempt whose directory sync failed. Make it durable before the
            // head can acquire this fresh reservation or Dispatch can escape.
            self.storage.sync_dir(&intent_path.parent())?;
        } else {
            self.write_immutable(&intent_path, &intent_bytes)?;
        }
        let mut head = self.head.clone();
        if let Some(q) = reserved_q {
            head.leaves.push(LeafEntry {
                q,
                state: LeafState::Reserved,
                purpose,
                request_id,
                digest48: digest48.to_array(),
            });
        }
        head.state = Some(HeadState::InFlight(request_id));
        if let Err(error) = self.publish_head(head) {
            if self.pending_head.is_some() {
                self.pending_dispatch = Some(intent);
            }
            return Err(error);
        }
        Ok(BeginRootOperation::Dispatch(Box::new(intent)))
    }

    fn reserved(&self, id: SignRequestId) -> Result<LeafEntry, RootOperationError> {
        if self.in_flight() != Some(id) {
            return Err(RootOperationError::NoInFlightOperation);
        }
        if self.key_type == RootKeyType::Composite {
            return Ok(LeafEntry {
                q: 0,
                state: LeafState::Reserved,
                purpose: SignPurpose::WitnessConfiguration,
                request_id: id,
                digest48: [0u8; 48],
            });
        }
        self.head
            .leaves
            .iter()
            .rev()
            .find(|entry| entry.state == LeafState::Reserved)
            .cloned()
            .ok_or(RootOperationError::NoInFlightOperation)
    }

    fn write_result(
        &mut self,
        id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
        outcome: &RootOperationOutcome,
    ) -> Result<(), RootOperationError> {
        self.write_immutable(
            &result_path(&self.root, id)?,
            &encode_result(&self.root, id, purpose, digest48, outcome)?,
        )
    }

    fn validate_package(
        &mut self,
        id: SignRequestId,
        package: &VerifiedPackage,
    ) -> Result<LeafEntry, RootOperationError> {
        let entry = self.reserved(id)?;
        let intent = self
            .read_intent(id)?
            .ok_or(RootOperationError::NoInFlightOperation)?;
        self.validate_package_binding(id, intent.purpose, intent.digest48, package)?;
        if self.key_type == RootKeyType::HssL1
            && package.one_time_index() != Some(u64::from(entry.q))
        {
            return Err(RootOperationError::ReturnedQMismatch);
        }
        if self.key_type == RootKeyType::Composite && package.one_time_index().is_some() {
            return Err(RootOperationError::InvalidResultPackage);
        }
        Ok(entry)
    }

    // Stored results remain retryable after the active reservation is gone.
    fn validate_package_binding(
        &self,
        id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
        package: &VerifiedPackage,
    ) -> Result<(), RootOperationError> {
        if package.key_type() != self.key_type
            || package.request_id() != id
            || package.purpose() != purpose
            || package.digest48() != digest48
        {
            return Err(RootOperationError::InvalidResultPackage);
        }
        if self.strict_root_binding {
            crate::strict_hss_l1::HssL1PublicKey::decode(package.verification_key())
                .map_err(|_| RootOperationError::InvalidResultPackage)?;
            let mut preimage = Vec::new();
            let algorithm_len = u32::try_from(crate::logkeycert_v2::ROOT_ALG_HSS.len())
                .map_err(|_| RootOperationError::InvalidResultPackage)?;
            let key_len = u32::try_from(package.verification_key().len())
                .map_err(|_| RootOperationError::InvalidResultPackage)?;
            preimage.extend_from_slice(&algorithm_len.to_be_bytes());
            preimage.extend_from_slice(crate::logkeycert_v2::ROOT_ALG_HSS);
            preimage.extend_from_slice(&key_len.to_be_bytes());
            preimage.extend_from_slice(package.verification_key());
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, &preimage);
            if digest.as_ref() != self.root {
                return Err(RootOperationError::KeyMismatch);
            }
        }
        if self.key_type == RootKeyType::HssL1
            && !self.head.leaves.iter().any(|leaf| {
                leaf.request_id == id
                    && leaf.purpose == purpose
                    && leaf.digest48 == digest48.to_array()
                    && Some(u64::from(leaf.q)) == package.one_time_index()
                    && matches!(leaf.state, LeafState::Reserved | LeafState::Issued)
            })
        {
            return Err(RootOperationError::ReturnedQMismatch);
        }
        if self.key_type == RootKeyType::Composite && package.one_time_index().is_some() {
            return Err(RootOperationError::InvalidResultPackage);
        }
        Ok(())
    }

    /// Completes a verified successful dispatch. A wrong returned q leaves the
    /// operation unreconciled instead of promoting the package.
    pub fn complete_success(
        &mut self,
        id: SignRequestId,
        package: VerifiedPackage,
    ) -> Result<(), RootOperationError> {
        let entry = self.validate_package(id, &package)?;
        let purpose = package.purpose();
        let digest48 = package.digest48();
        let outcome = RootOperationOutcome::Success(Box::new(package));
        self.write_result(id, purpose, digest48, &outcome)?;
        let mut head = self.head.clone();
        if self.key_type == RootKeyType::HssL1 {
            if let Some(leaf) = head.leaves.iter_mut().find(|leaf| leaf.q == entry.q) {
                leaf.state = LeafState::Issued;
            }
        }
        head.state = Some(HeadState::Idle);
        self.publish_head(head)
    }

    /// Completes a backend failure proved not to have consumed the reserved leaf.
    pub fn complete_definitive_failure(
        &mut self,
        id: SignRequestId,
        kind: BackendErrorKind,
    ) -> Result<(), RootOperationError> {
        let entry = self.reserved(id)?;
        let intent = self
            .read_intent(id)?
            .ok_or(RootOperationError::NoInFlightOperation)?;
        let outcome = RootOperationOutcome::BackendError(kind);
        self.write_result(id, intent.purpose, intent.digest48, &outcome)?;
        let mut head = self.head.clone();
        head.leaves.retain(|leaf| leaf.q != entry.q);
        head.state = Some(HeadState::Idle);
        self.publish_head(head)
    }

    /// Records definitive token exhaustion for the entire physical root while
    /// retaining earlier successful results for idempotent replay.
    pub fn complete_exhausted(&mut self, id: SignRequestId) -> Result<(), RootOperationError> {
        let entry = self.reserved(id)?;
        let intent = self
            .read_intent(id)?
            .ok_or(RootOperationError::NoInFlightOperation)?;
        self.write_result(
            id,
            intent.purpose,
            intent.digest48,
            &RootOperationOutcome::Exhausted,
        )?;
        let mut head = self.head.clone();
        head.leaves.retain(|leaf| leaf.q != entry.q);
        head.state = Some(HeadState::Exhausted);
        self.publish_head(head)
    }

    /// Retrieves and promotes the original response after an ambiguous dispatch.
    pub fn reconcile_retrieved(
        &mut self,
        package: VerifiedPackage,
    ) -> Result<(), RootOperationError> {
        let id = self
            .in_flight()
            .ok_or(RootOperationError::NoInFlightOperation)?;
        self.complete_success(id, package)
    }

    /// Burns the ambiguous leaf and all proven skipped leaves after injected
    /// external evidence qualification.
    pub fn reconcile_burned<V: RootBurnEvidenceVerifier>(
        &mut self,
        verifier: &V,
        evidence: LeafBurnEvidence,
    ) -> Result<(), RootOperationError> {
        let id = self
            .in_flight()
            .ok_or(RootOperationError::NoInFlightOperation)?;
        let entry = self.reserved(id)?;
        if evidence.root != self.root || evidence.request_id != id || evidence.first_q != entry.q {
            return Err(RootOperationError::EvidenceScopeMismatch);
        }
        if evidence.next_q > HSS_L1_LEAVES || evidence.next_q <= evidence.first_q {
            return Err(RootOperationError::EvidenceNotMonotone);
        }
        if !verifier.verify_leaf_burn(&evidence) {
            return Err(RootOperationError::EvidenceUnqualified);
        }
        let last = evidence.next_q.saturating_sub(1);
        let outcome = RootOperationOutcome::Burned {
            last_burned_q: last,
            evidence_digest: evidence.evidence_digest,
        };
        self.write_result(
            id,
            entry.purpose,
            Digest48::from_array(entry.digest48),
            &outcome,
        )?;
        let mut head = self.head.clone();
        for leaf in &mut head.leaves {
            if leaf.q >= entry.q && leaf.q <= last {
                leaf.state = LeafState::Burned;
                leaf.digest48 = evidence.evidence_digest;
            }
        }
        let have = u32::try_from(head.leaves.len()).unwrap_or(HSS_L1_LEAVES);
        for q in have..last.saturating_add(1) {
            head.leaves.push(LeafEntry {
                q,
                state: LeafState::Burned,
                purpose: entry.purpose,
                request_id: id,
                digest48: evidence.evidence_digest,
            });
        }
        head.state = Some(HeadState::Idle);
        self.publish_head(head)
    }

    /// Permanently quarantines the physical root when ambiguity cannot be resolved.
    pub fn quarantine_inflight(&mut self) -> Result<(), RootOperationError> {
        let id = self
            .in_flight()
            .ok_or(RootOperationError::NoInFlightOperation)?;
        self.reserved(id)?;
        let intent = self
            .read_intent(id)?
            .ok_or(RootOperationError::NoInFlightOperation)?;
        self.write_result(
            id,
            intent.purpose,
            intent.digest48,
            &RootOperationOutcome::Quarantined,
        )?;
        let mut head = self.head.clone();
        head.state = Some(HeadState::Quarantined);
        self.publish_head(head)
    }

    /// Applies an already durable result when a crash occurred after the result
    /// object but before the head transition.
    pub fn recover_inflight(&mut self) -> Result<Option<RootOperationOutcome>, RootOperationError> {
        let Some(id) = self.in_flight() else {
            return Ok(None);
        };
        let Some((_, _, outcome)) = self.read_result(id)? else {
            return Ok(None);
        };
        self.apply_stored_result(&outcome)?;
        Ok(Some(outcome))
    }

    fn apply_stored_result(
        &mut self,
        outcome: &RootOperationOutcome,
    ) -> Result<(), RootOperationError> {
        let id = self
            .in_flight()
            .ok_or(RootOperationError::NoInFlightOperation)?;
        let entry = self.reserved(id)?;
        let mut head = self.head.clone();
        match outcome {
            RootOperationOutcome::Success(package) => {
                self.validate_package(id, package)?;
                if let Some(leaf) = head.leaves.iter_mut().find(|leaf| leaf.q == entry.q) {
                    leaf.state = LeafState::Issued;
                }
                head.state = Some(HeadState::Idle);
            }
            RootOperationOutcome::BackendError(_) => {
                head.leaves.retain(|leaf| leaf.q != entry.q);
                head.state = Some(HeadState::Idle);
            }
            RootOperationOutcome::Exhausted => {
                head.leaves.retain(|leaf| leaf.q != entry.q);
                head.state = Some(HeadState::Exhausted);
            }
            RootOperationOutcome::Burned {
                last_burned_q,
                evidence_digest,
            } => {
                for leaf in &mut head.leaves {
                    if leaf.q >= entry.q && leaf.q <= *last_burned_q {
                        leaf.state = LeafState::Burned;
                        leaf.digest48 = *evidence_digest;
                    }
                }
                let have = u32::try_from(head.leaves.len()).unwrap_or(HSS_L1_LEAVES);
                for q in have..last_burned_q.saturating_add(1) {
                    head.leaves.push(LeafEntry {
                        q,
                        state: LeafState::Burned,
                        purpose: entry.purpose,
                        request_id: id,
                        digest48: *evidence_digest,
                    });
                }
                head.state = Some(HeadState::Idle);
            }
            RootOperationOutcome::Quarantined => head.state = Some(HeadState::Quarantined),
        }
        self.publish_head(head)
    }
}
