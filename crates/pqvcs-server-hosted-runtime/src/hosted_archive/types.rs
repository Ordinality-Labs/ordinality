use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::OnceLock;

use crate::hosted_scope::{
    validate_proof_scope as validate_hosted_proof_scope, ProofScopeValidationError,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::RecordError;
use pqvcs_server_proofs_change::change_proof::ProofEnvelope;
use pqvcs_server_proofs_change::offline_bundle::{
    read_change_proof_bundle, ChangeProofBundleIndex, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};
use pqvcs_wire::sha384;

use super::delta::HostedArchiveDelta;
use super::package_codec::{validate_name, validate_names_sorted, validate_target};

#[doc(hidden)]
pub fn u64_len(len: usize) -> Result<u64, HostedArchiveError> {
    u64::try_from(len).map_err(|_| HostedArchiveError::ResourceLimit("byte length"))
}

pub(super) fn checked_u64_add(
    left: u64,
    right: u64,
    resource: &'static str,
) -> Result<u64, HostedArchiveError> {
    left.checked_add(right)
        .ok_or(HostedArchiveError::ResourceLimit(resource))
}

pub(super) fn decode_archive_proof_bundle(
    proof_bytes: &[u8],
) -> Result<ChangeProofBundleIndex, HostedArchiveError> {
    let mut source = SliceBundleBytes::new(proof_bytes);
    read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .map_err(|error| HostedArchiveError::ProofRefused(error.code()))
}

pub(super) fn archive_proof_scope_matches(
    envelope: &ProofEnvelope,
    input: &ProofSetInput,
) -> Result<bool, HostedArchiveError> {
    if input.target != input.scope.target {
        return Ok(false);
    }
    match validate_hosted_proof_scope(envelope, &input.scope) {
        Ok(()) => Ok(true),
        Err(ProofScopeValidationError::Mismatch) => Ok(false),
        Err(ProofScopeValidationError::MalformedInput(what)) => {
            Err(HostedArchiveError::MalformedInput(what))
        }
    }
}

/// Caller-implemented staged archive storage. Implementations may be memory,
/// filesystem or object-store adapters, but every operation must be atomic at
/// the stated boundary and must not perform network proof lookup.
pub use pqvcs_server_foundation::storage::HostedArchiveStore;

/// Closed object type in a selected proof set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArchiveObjectKind {
    /// Canonical `.ocp` proof bytes.
    Proof,
    /// Canonical policy release evidence.
    Policy,
    /// Public agent-change warrant evidence.
    Warrant,
    /// Witness/publication evidence.
    WitnessEvidence,
    /// Git mapping observation.
    GitMapping,
    /// Read-only dependency object.
    Dependency,
    /// Labeled refusal report, never success-shaped proof bytes.
    RefusalReport,
}

impl ArchiveObjectKind {
    /// Stable numeric encoding used by adapter records.
    pub const fn code(self) -> u64 {
        match self {
            Self::Proof => 1,
            Self::Policy => 2,
            Self::Warrant => 3,
            Self::WitnessEvidence => 4,
            Self::GitMapping => 5,
            Self::Dependency => 6,
            Self::RefusalReport => 7,
        }
    }

    /// Decodes a stable numeric object-kind encoding.
    pub fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::Proof,
            2 => Self::Policy,
            3 => Self::Warrant,
            4 => Self::WitnessEvidence,
            5 => Self::GitMapping,
            6 => Self::Dependency,
            7 => Self::RefusalReport,
            _ => return None,
        })
    }
}

/// One non-proof object supplied by the client for explicit retention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveObjectInput {
    /// Safe relative object name in strictly sorted order.
    pub name: String,
    /// Closed object kind.
    pub kind: ArchiveObjectKind,
    /// Enrollment evidence class disclosed for this object.
    pub class: EvidenceClass,
    /// Canonical object ID pinned by the proof or selection.
    pub object_id: [u8; 48],
    /// Exact object bytes; the ID must be their SHA-384 digest.
    pub bytes: Vec<u8>,
    /// Whether the object is inside the declared proof closure.
    pub in_declared_closure: bool,
}

/// Complete proof-set intake input. No clock or storage state is implicit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofSetInput {
    /// Exact hosted repository/target scope.
    pub scope: HostedScope,
    /// Repository target bytes disclosed in the inventory.
    pub target: Vec<u8>,
    /// Safe relative proof object name.
    pub proof_name: String,
    /// Canonical `.ocp` proof bytes.
    pub proof_bytes: Vec<u8>,
    /// Additional selected closure objects in strictly ascending name order.
    pub objects: Vec<ArchiveObjectInput>,
    /// Explicit logical evaluation time used for proof verification.
    pub evaluation_time_ms: Option<u64>,
    /// Explicit read-only object-root names needed to reproduce verification.
    pub object_roots: Vec<String>,
}

/// One disclosed archive item in the pre-upload preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivePreviewItem {
    /// Safe relative object name.
    pub name: String,
    /// Closed object kind.
    pub kind: ArchiveObjectKind,
    /// Disclosed evidence class.
    pub class: EvidenceClass,
    /// SHA-384 content identifier.
    pub object_id: [u8; 48],
    /// Exact byte length.
    pub byte_len: u64,
    /// Whether this item is inside the declared closure.
    pub in_declared_closure: bool,
}

/// Pre-upload disclosure of names, classes, IDs and content exposure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivePreview {
    /// Proof and dependency items in canonical name order.
    pub items: Vec<ArchivePreviewItem>,
    /// Aggregate object bytes that would be uploaded.
    pub aggregate_bytes: u64,
}

/// Builds the deterministic pre-upload disclosure without mutating state.
pub fn preview_proof_set(input: &ProofSetInput) -> Result<ArchivePreview, HostedArchiveError> {
    preview_proof_set_and_bundle(input).map(|(preview, _)| preview)
}

/// Builds the deterministic pre-upload disclosure and returns the decoded
/// change-proof bundle so callers can reuse it without re-decoding.
pub fn preview_proof_set_and_bundle(
    input: &ProofSetInput,
) -> Result<(ArchivePreview, ChangeProofBundleIndex), HostedArchiveError> {
    validate_target(&input.target)?;
    validate_names_sorted(input)?;
    let mut source = SliceBundleBytes::new(&input.proof_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .map_err(|error| HostedArchiveError::ProofRefused(error.code()))?;
    let closure_roots =
        pqvcs_server_proofs_change::change_proof::checked_object_closure_roots(&bundle.envelope)
            .map_err(|error| HostedArchiveError::ProofRefused(error.code_str()))?;
    let mut items = Vec::new();
    items.push(ArchivePreviewItem {
        name: input.proof_name.clone(),
        kind: ArchiveObjectKind::Proof,
        class: EvidenceClass::AcceptedProofBytes,
        object_id: sha384(&input.proof_bytes),
        byte_len: u64_len(input.proof_bytes.len())?,
        in_declared_closure: true,
    });
    for object in &input.objects {
        validate_name(&object.name)?;
        items.push(ArchivePreviewItem {
            name: object.name.clone(),
            kind: object.kind,
            class: object.class,
            object_id: object.object_id,
            byte_len: u64_len(object.bytes.len())?,
            in_declared_closure: closure_roots.contains(&object.object_id),
        });
    }
    let aggregate_bytes = items.iter().try_fold(0_u64, |total, item| {
        checked_u64_add(total, item.byte_len, "archive request bytes")
    })?;
    Ok((
        ArchivePreview {
            items,
            aggregate_bytes,
        },
        bundle,
    ))
}

/// Successful archive retention receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveReceipt {
    /// SHA-384 proof identity.
    pub proof_id: [u8; 48],
    /// M5 proof envelope digest.
    pub proof_digest: [u8; 48],
    /// Scope-local inventory revision.
    pub inventory_revision: u64,
    /// Digest of the immutable archive package.
    pub package_digest: [u8; 48],
    /// Inclusive logical expiry time pinned at intake.
    pub expires_at_ms: u64,
}

/// Retained object returned by scoped reads and exports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedObject {
    /// Safe relative object name.
    pub name: String,
    /// Closed object kind.
    pub kind: ArchiveObjectKind,
    /// Disclosed evidence class.
    pub class: EvidenceClass,
    /// SHA-384 content identifier.
    pub object_id: [u8; 48],
    /// Exact object bytes.
    pub bytes: Vec<u8>,
}

/// Complete retained proof-set projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedProofSet {
    /// Exact hosted scope.
    pub scope: HostedScope,
    /// Repository target bytes.
    pub target: Vec<u8>,
    /// SHA-384 proof identity.
    pub proof_id: [u8; 48],
    /// M5 proof envelope digest.
    pub proof_digest: [u8; 48],
    /// Intake inventory revision.
    pub inventory_revision: u64,
    /// Logical intake time.
    pub intake_time_ms: u64,
    /// Inclusive expiry time.
    pub expires_at_ms: u64,
    /// Explicit proof evaluation time.
    pub evaluation_time_ms: Option<u64>,
    /// Explicit verification object roots.
    pub object_roots: Vec<String>,
    /// Proof and dependencies in sorted name order.
    pub objects: Vec<ArchivedObject>,
}

/// Successful export receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReceipt {
    /// Frozen scope-local export inventory revision.
    pub export_revision: u64,
    /// Sorted selected proof IDs.
    pub proof_ids: Vec<[u8; 48]>,
    /// Aggregate bytes in the frozen export package.
    pub aggregate_bytes: u64,
    /// Total object descriptors in the package.
    pub object_count: usize,
    /// SHA-384 digest of the exact export bytes.
    pub export_digest: [u8; 48],
}

/// Frozen export artifact returned by a download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportArtifact {
    /// Export receipt.
    pub receipt: ExportReceipt,
    /// Canonical immutable export package bytes.
    pub bytes: Vec<u8>,
}

/// One proof set decoded from an export package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedProofSet {
    /// Exact hosted scope.
    pub scope: HostedScope,
    /// Repository target bytes.
    pub target: Vec<u8>,
    /// Proof identity.
    pub proof_id: [u8; 48],
    /// M5 proof envelope digest.
    pub proof_digest: [u8; 48],
    /// Explicit proof evaluation time.
    pub evaluation_time_ms: Option<u64>,
    /// Explicit verification object roots.
    pub object_roots: Vec<String>,
    /// Proof and dependencies in sorted name order.
    pub objects: Vec<ArchivedObject>,
}

/// Decoded immutable export inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedExport {
    /// Frozen export revision.
    pub export_revision: u64,
    /// Sorted selected proof IDs.
    pub proof_ids: Vec<[u8; 48]>,
    /// Frozen proof sets in proof-ID order.
    pub proof_sets: Vec<ExportedProofSet>,
}

/// Cancellation receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancellationReceipt {
    /// Logical cancellation time.
    pub cancelled_at_ms: u64,
    /// Inclusive end of the disclosed export/read window.
    pub export_cutoff_ms: u64,
}

/// Expiry deletion report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionReport {
    /// Proof IDs purged by this job.
    pub purged_proof_ids: Vec<[u8; 48]>,
    /// Export artifacts purged because they contained expired bytes.
    pub purged_exports: usize,
}

/// Restore report. Expired entries remain inaccessible even when present in a
/// pre-expiry backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveRestoreReport {
    /// Entries in the restored backup.
    pub restored_entries: usize,
    /// Entries already expired at the supplied logical restore time.
    pub expired_entries: usize,
    /// Deletion tombstones preserved across the restore.
    pub deletion_markers_preserved: usize,
}

/// Hosted archive error. These are malformed-input, proof, storage or resource
/// failures; service outcomes use [`HostOutcome`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedArchiveError {
    /// Input shape, safe-name, ordering or disclosure rule was violated.
    MalformedInput(&'static str),
    /// A fixed fixture/protocol budget was exceeded.
    ResourceLimit(&'static str),
    /// Canonical proof decoding or semantic verification failed.
    ProofRefused(&'static str),
    /// Proof verification was incomplete rather than accepted.
    ProofIncomplete,
    /// Canonical archive/export record decoding failed.
    Record(RecordError),
    /// Caller-supplied archive store failed.
    Store(StorageFailure),
    /// A backup cannot be restored without violating expiry ordering.
    Restore(&'static str),
}

impl HostedArchiveError {
    /// Stable machine-readable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_HOSTED_ARCHIVE_MALFORMED",
            Self::ResourceLimit(_) => "ERR_RESOURCE_LIMIT",
            Self::ProofRefused(code) => code,
            Self::ProofIncomplete => "ERR_PCC_MISSING_OBJECT",
            Self::Record(error) => error.kind.code(),
            Self::Store(failure) => failure.code(),
            Self::Restore(_) => "ERR_HOSTED_ARCHIVE_RESTORE",
        }
    }
}

impl fmt::Display for HostedArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(field) => write!(f, "malformed hosted archive input: {field}"),
            Self::ResourceLimit(resource) => write!(f, "hosted archive resource limit: {resource}"),
            Self::ProofRefused(code) => write!(f, "proof verification refused: {code}"),
            Self::ProofIncomplete => f.write_str("proof verification is incomplete"),
            Self::Record(error) => error.fmt(f),
            Self::Store(failure) => failure.fmt(f),
            Self::Restore(message) => write!(f, "hosted archive restore refused: {message}"),
        }
    }
}

impl std::error::Error for HostedArchiveError {}

impl From<RecordError> for HostedArchiveError {
    fn from(value: RecordError) -> Self {
        Self::Record(value)
    }
}

impl From<StorageFailure> for HostedArchiveError {
    fn from(value: StorageFailure) -> Self {
        Self::Store(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum EntryState {
    Pending,
    Stored,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct ArchiveEntry {
    #[doc(hidden)]
    pub input_digest: [u8; 48],
    #[doc(hidden)]
    pub package_digest: [u8; 48],
    #[doc(hidden)]
    pub package_len: u64,
    #[doc(hidden)]
    pub intake_time_ms: u64,
    #[doc(hidden)]
    pub expires_at_ms: u64,
    #[doc(hidden)]
    pub receipt: ArchiveReceipt,
    #[doc(hidden)]
    pub state: EntryState,
    /// Verified SHA-384 object closure roots pinned at intake or lazily
    /// populated on first verified read after snapshot restore. Never
    /// serialized into snapshots or package wire encodings.
    #[doc(hidden)]
    pub closure_roots: OnceLock<BTreeSet<[u8; 48]>>,
}

#[derive(Debug, Clone)]
pub(super) enum IntakeRecord {
    Completed {
        input_digest: [u8; 48],
        receipt: ArchiveReceipt,
    },
    Pending {
        input_digest: [u8; 48],
        proof_id: [u8; 48],
    },
}

#[derive(Debug, Clone)]
pub(super) struct ExportRecord {
    pub(super) input_digest: [u8; 48],
    pub(super) receipt: ExportReceipt,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CancellationState {
    pub(super) cancelled_at_ms: u64,
    pub(super) export_cutoff_ms: u64,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct DeletionMarker {
    #[doc(hidden)]
    pub expires_at_ms: u64,
    #[doc(hidden)]
    pub deleted_at_ms: u64,
}

/// Sans-I/O hosted archive reducer. Clone it to take a deterministic backup;
/// restore through [`Self::restore_from_snapshot`] rather than assignment so
/// expiry and deletion tombstones are reapplied before service resumes.
#[derive(Debug, Clone, Default)]
pub struct HostedArchiveService {
    pub(super) intakes: BTreeMap<HostedScope, BTreeMap<Vec<u8>, IntakeRecord>>,
    #[doc(hidden)]
    pub entries: BTreeMap<HostedScope, BTreeMap<[u8; 48], ArchiveEntry>>,
    pub(super) exports: BTreeMap<HostedScope, BTreeMap<Vec<u8>, ExportRecord>>,
    pub(super) pending_entries: BTreeMap<HostedScope, BTreeSet<[u8; 48]>>,
    pub(super) pending_intakes: BTreeMap<(HostedScope, [u8; 48]), BTreeSet<Vec<u8>>>,
    pub(super) expiry_index: BTreeMap<HostedScope, BTreeSet<(u64, [u8; 48])>>,
    pub(super) exports_by_proof: BTreeMap<(HostedScope, [u8; 48]), BTreeSet<Vec<u8>>>,
    pub(super) cancellations: BTreeMap<HostedScope, CancellationState>,
    #[doc(hidden)]
    pub deletion_markers: BTreeMap<(HostedScope, [u8; 48]), DeletionMarker>,
    pub(super) inventory_revisions: BTreeMap<HostedScope, u64>,
    pub(super) mutation_counts: BTreeMap<HostedScope, u64>,
    pub(super) audit: Vec<String>,
    /// Export blobs decoded from a legacy v1 snapshot, pending publication to
    /// `HostedArchiveStore` on upgrade. Never serialized into v2 snapshots.
    pub(super) legacy_v1_exports: BTreeMap<(HostedScope, [u8; 48]), Vec<u8>>,
    /// When enabled, every state mutation appends a deterministic delta into
    /// `pending_deltas` for append-only journal persistence. Never serialized.
    pub(super) capture_deltas: bool,
    /// Unconsumed deltas recorded since the last [`Self::take_deltas`] call.
    pub(super) pending_deltas: Vec<HostedArchiveDelta>,
}
