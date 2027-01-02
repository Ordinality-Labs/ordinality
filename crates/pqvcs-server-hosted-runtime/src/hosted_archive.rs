//! Staged selected proof-set retention for the M6 hosted pilot.
//!
//! This reducer is sans-I/O. Its caller supplies the authenticated caller, an
//! already enrolled scope, explicit service time and a [`HostedArchiveStore`]
//! implementation. Proof bytes are verified with the M5 canonical reader before
//! any staging call. The mutation then stages one immutable archive package,
//! synchronizes and independently rereads it, publishes it with no replacement,
//! synchronizes its parent and rereads the published inventory before returning
//! acceptance. A post-publication failure is indeterminate and must be
//! reconciled before retrying.
//!
//! Logical service time is an input on every operation. Retention expiry is
//! pinned at intake, cancellation opens only the disclosed export/read window,
//! and deletion leaves a tombstone so restores cannot resurrect expired proof
//! bytes. The reducer never signs as a client, changes proof semantics or uses
//! diagnostic JSON as proof input.

use std::cell::Cell;

use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_wire::hosted_enrollment::HostedScope;

mod deletion;
mod delta;
mod direct_encode;
mod export_ops;
mod indexes;
mod input_digest;
mod package_codec;
mod service;
mod snapshot_codec;
mod types;

pub use delta::{
    HostedArchiveDelta, LIFECYCLE_CHECKPOINT_TAG, LIFECYCLE_DELTA_TAG, MAX_AUDIT_OPERATIONS,
};
pub use input_digest::{intake_input_digest, update_n};
pub use package_codec::{
    decode_archive_package, decode_export_package, encode_archive_package, encode_export_package,
    object_closure_incomplete, verify_archive_inventory, verify_export_inventory,
};
pub use pqvcs_server_foundation::storage::HostedArchiveStore;
pub use snapshot_codec::{decode_state_snapshot, encode_state_snapshot};
use snapshot_codec::{
    snapshot_count, snapshot_decode_receipt, snapshot_encode_receipt, snapshot_request_id,
};
pub use types::{
    preview_proof_set, preview_proof_set_and_bundle, u64_len, ArchiveEntry, ArchiveObjectInput,
    ArchiveObjectKind, ArchivePreview, ArchivePreviewItem, ArchiveReceipt, ArchiveRestoreReport,
    ArchivedObject, ArchivedProofSet, CancellationReceipt, DecodedExport, DeletionMarker,
    DeletionReport, EntryState, ExportArtifact, ExportReceipt, ExportedProofSet,
    HostedArchiveError, HostedArchiveService, ProofSetInput,
};
use types::{CancellationState, ExportRecord, IntakeRecord};

/// Canonical immutable hosted archive package tag.
pub const ARCHIVE_PACKAGE_TAG: &[u8] = b"pqvcs/hosted-archive-package/v1\0";
/// Canonical immutable hosted export package tag.
pub const EXPORT_PACKAGE_TAG: &[u8] = b"pqvcs/hosted-archive-export/v1\0";
/// Input digest domain for archive intake idempotency.
#[doc(hidden)]
pub const INTAKE_INPUT_TAG: &[u8] = b"pqvcs/hosted-archive/input/v1\0";
/// Input digest domain for export idempotency.
const EXPORT_INPUT_TAG: &[u8] = b"pqvcs/hosted-export/input/v1\0";
/// Canonical persisted archive reducer snapshot tag (legacy v1 with inline payloads).
const STATE_SNAPSHOT_TAG: &[u8] = b"pqvcs/hosted-archive-state/v1\0";
/// Canonical persisted archive reducer snapshot tag (compact v2 metadata index).
pub const STATE_SNAPSHOT_V2_TAG: &[u8] = b"pqvcs/hosted-archive-state/v2\0";

thread_local! {
    static STATE_SNAPSHOT_DECODE_COUNT: Cell<u64> = const { Cell::new(0) };
    static ARCHIVE_OBJECT_DECODE_COUNT: Cell<u64> = const { Cell::new(0) };
}

/// Total number of `HostedArchiveService::decode_state_snapshot` invocations
/// on the current thread. Used by regression tests and benchmarks to verify
/// that committed retries skip snapshot decoding.
pub fn state_snapshot_decode_count() -> u64 {
    STATE_SNAPSHOT_DECODE_COUNT.with(Cell::get)
}

/// Total number of per-object archive decode invocations on the current
/// thread. Used by regression tests to verify that `create_export` splices
/// verified archive slices without per-object payload decoding.
pub fn archive_object_decode_count() -> u64 {
    ARCHIVE_OBJECT_DECODE_COUNT.with(Cell::get)
}

/// Maximum aggregate object bytes in one archive request.
pub const MAX_ARCHIVE_REQUEST_BYTES: u64 = 16_777_216;
/// Maximum object descriptors in one selected proof set, including the proof.
pub const MAX_ARCHIVE_OBJECTS_PER_PROOF: usize = 512;
/// Maximum selected proofs in one export.
pub const MAX_SELECTED_PROOFS_PER_EXPORT: usize = 32;
/// Maximum aggregate object bytes in one export.
pub const MAX_EXPORT_AGGREGATE_BYTES: u64 = 67_108_864;
/// Maximum object descriptors in one export.
pub const MAX_EXPORT_OBJECTS: usize = 2_048;
/// Maximum indeterminate archive jobs outstanding in one scope.
pub const MAX_OUTSTANDING_ARCHIVE_JOBS: usize = 4;
/// Maximum bytes in a target, object name or object-root label.
pub const MAX_ARCHIVE_NAME_BYTES: usize = 4_096;
