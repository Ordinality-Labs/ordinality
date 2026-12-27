mod transport;
mod worker;

pub use transport::{
    canonical_input_bytes, decode_archive_payload, decode_export_payload, encode_archive_payload,
    LifecycleTransportHandler,
};
pub use worker::LifecycleWorker;

use std::collections::BTreeMap;
use std::fmt;

use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_hosted_ops::hosted_operations::{AuditAction, AuditChain, AuditEvent};
use pqvcs_server_hosted_runtime::hosted_archive::{
    preview_proof_set, ArchivePreviewItem, ArchiveReceipt, CancellationReceipt, DeletionReport,
    ExportArtifact, HostedArchiveService, ProofSetInput,
};
use pqvcs_server_hosted_runtime::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted_runtime::hosted_scope::HostOutcome;
use pqvcs_server_proofs_change::change_proof::{self, sha384, ProofRecord, RecordKind};
use pqvcs_wire::hosted_enrollment::HostedScope;

use crate::control_plane_audit::ControlPlaneOperationsAudit;

pub(crate) const MAX_COMMIT_ROUNDS: usize = 8;
/// Canonical stored-result record tag.
pub(crate) const RESULT_TAG: &[u8] = b"pqvcs/hosted-lifecycle-result/v1\0";
/// State subject inside the already tenant/repository-scoped state store.
pub const ARCHIVE_STATE_SUBJECT: &[u8] = b"archive-service";

/// Durable subject storing the highest trusted service-time interval end.
pub const ARCHIVE_TIME_SUBJECT: &[u8] = b"archive-service-time";

/// Exact archive inventory supplied by the caller before acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedArchiveInventory {
    /// Sorted unique object inventory rows.
    pub objects: Vec<ArchivePreviewItem>,
    /// Exact aggregate object-byte total.
    pub aggregate_bytes: u64,
}

/// Lifecycle worker error. Reducer authorization and lifecycle facts are
/// represented as [`HostOutcome`] values rather than errors.
#[derive(Debug)]
pub enum LifecycleError {
    /// Scoped state or archive-object storage failed.
    Store(StorageFailure),
    /// Canonical input, state or result bytes were malformed.
    MalformedInput(&'static str),
    /// Reducer input or persisted state was malformed.
    Archive(pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveError),
    /// The adapter could not supply a finite trusted service-time interval.
    TimeUnavailable,
    /// The supplied trusted interval ends before a previously observed interval.
    TimeRegressed,
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "object storage failed: {error:?}"),
            Self::MalformedInput(what) => write!(f, "malformed input: {what}"),
            Self::Archive(error) => write!(f, "archive reducer failed: {error}"),
            Self::TimeUnavailable => write!(f, "trusted service time unavailable"),
            Self::TimeRegressed => write!(f, "trusted service time regressed"),
        }
    }
}

impl std::error::Error for LifecycleError {}

impl From<StorageFailure> for LifecycleError {
    fn from(error: StorageFailure) -> Self {
        Self::Store(error)
    }
}

impl From<pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveError> for LifecycleError {
    fn from(error: pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveError) -> Self {
        Self::Archive(error)
    }
}

pub(crate) fn malformed(what: &'static str) -> LifecycleError {
    LifecycleError::MalformedInput(what)
}

pub(crate) fn trusted_interval(
    time: TrustedServiceTime,
) -> Result<pqvcs_server_foundation::time::TimeIntervalMs, LifecycleError> {
    match time {
        TrustedServiceTime::Known(interval) => Ok(interval),
        TrustedServiceTime::Unknown => Err(LifecycleError::TimeUnavailable),
    }
}

pub(crate) fn logical_digest(operation: &[u8], input: &[u8]) -> [u8; 48] {
    let mut bytes = Vec::with_capacity(operation.len().saturating_add(input.len()));
    bytes.extend_from_slice(operation);
    bytes.push(0);
    bytes.extend_from_slice(input);
    change_proof::sha384(&bytes)
}

pub fn encode_archive_receipt(receipt: &ArchiveReceipt) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/archive-receipt/v1\0");
    put_b(&mut out, &receipt.proof_id).map_err(|_| malformed("archive receipt"))?;
    put_b(&mut out, &receipt.proof_digest).map_err(|_| malformed("archive receipt"))?;
    put_u64(&mut out, receipt.inventory_revision);
    put_b(&mut out, &receipt.package_digest).map_err(|_| malformed("archive receipt"))?;
    put_u64(&mut out, receipt.expires_at_ms);
    Ok(out)
}

pub(crate) fn decode_archive_receipt(bytes: &[u8]) -> Result<ArchiveReceipt, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/archive-receipt/v1\0")
        .map_err(|_| malformed("archive receipt tag"))?;
    let receipt = ArchiveReceipt {
        proof_id: reader.k().map_err(|_| malformed("archive receipt proof"))?,
        proof_digest: reader
            .k()
            .map_err(|_| malformed("archive receipt proof digest"))?,
        inventory_revision: reader
            .u64()
            .map_err(|_| malformed("archive receipt revision"))?,
        package_digest: reader
            .k()
            .map_err(|_| malformed("archive receipt package"))?,
        expires_at_ms: reader
            .u64()
            .map_err(|_| malformed("archive receipt expiry"))?,
    };
    reader
        .finish()
        .map_err(|_| malformed("archive receipt trailing bytes"))?;
    Ok(receipt)
}

pub fn encode_export_artifact(artifact: &ExportArtifact) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/export-artifact-result/v1\0");
    let receipt = &artifact.receipt;
    put_u64(&mut out, receipt.export_revision);
    put_n(&mut out, receipt.proof_ids.len()).map_err(|_| malformed("export receipt"))?;
    for proof_id in &receipt.proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("export receipt"))?;
    }
    put_u64(&mut out, receipt.aggregate_bytes);
    put_u64(
        &mut out,
        u64::try_from(receipt.object_count).map_err(|_| malformed("export receipt"))?,
    );
    put_b(&mut out, &receipt.export_digest).map_err(|_| malformed("export receipt"))?;
    put_b(&mut out, &artifact.bytes).map_err(|_| malformed("export artifact"))?;
    Ok(out)
}

pub(crate) fn decode_export_artifact(bytes: &[u8]) -> Result<ExportArtifact, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/export-artifact-result/v1\0")
        .map_err(|_| malformed("export result tag"))?;
    let export_revision = reader.u64().map_err(|_| malformed("export revision"))?;
    let proof_count = usize::try_from(reader.n().map_err(|_| malformed("export proof count"))?)
        .map_err(|_| malformed("export proof count"))?;
    let mut proof_ids = Vec::new();
    for _ in 0..proof_count {
        proof_ids.push(reader.k().map_err(|_| malformed("export proof id"))?);
    }
    let aggregate_bytes = reader
        .u64()
        .map_err(|_| malformed("export aggregate bytes"))?;
    let object_count = usize::try_from(reader.u64().map_err(|_| malformed("export object count"))?)
        .map_err(|_| malformed("export object count"))?;
    let export_digest = reader.k().map_err(|_| malformed("export digest"))?;
    let package = reader
        .b()
        .map_err(|_| malformed("export package"))?
        .bytes
        .to_vec();
    reader
        .finish()
        .map_err(|_| malformed("export trailing bytes"))?;
    Ok(ExportArtifact {
        receipt: pqvcs_server_hosted_runtime::hosted_archive::ExportReceipt {
            export_revision,
            proof_ids,
            aggregate_bytes,
            object_count,
            export_digest,
        },
        bytes: package,
    })
}

pub(crate) fn encode_export_receipt(
    receipt: &pqvcs_server_hosted_runtime::hosted_archive::ExportReceipt,
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/export-receipt-result/v1\0");
    put_u64(&mut out, receipt.export_revision);
    put_n(&mut out, receipt.proof_ids.len()).map_err(|_| malformed("export receipt"))?;
    for proof_id in &receipt.proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("export receipt"))?;
    }
    put_u64(&mut out, receipt.aggregate_bytes);
    put_u64(
        &mut out,
        u64::try_from(receipt.object_count).map_err(|_| malformed("export receipt"))?,
    );
    put_b(&mut out, &receipt.export_digest).map_err(|_| malformed("export receipt"))?;
    Ok(out)
}

pub(crate) fn decode_export_receipt(
    bytes: &[u8],
) -> Result<pqvcs_server_hosted_runtime::hosted_archive::ExportReceipt, LifecycleError> {
    if bytes.starts_with(b"pqvcs/export-artifact-result/v1\0") {
        return Ok(decode_export_artifact(bytes)?.receipt);
    }
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/export-receipt-result/v1\0")
        .map_err(|_| malformed("export receipt tag"))?;
    let export_revision = reader.u64().map_err(|_| malformed("export revision"))?;
    let proof_count = usize::try_from(reader.n().map_err(|_| malformed("export proof count"))?)
        .map_err(|_| malformed("export proof count"))?;
    let mut proof_ids = Vec::with_capacity(proof_count);
    for _ in 0..proof_count {
        proof_ids.push(reader.k().map_err(|_| malformed("export proof id"))?);
    }
    let aggregate_bytes = reader
        .u64()
        .map_err(|_| malformed("export aggregate bytes"))?;
    let object_count = usize::try_from(reader.u64().map_err(|_| malformed("export object count"))?)
        .map_err(|_| malformed("export object count"))?;
    let export_digest = reader.k().map_err(|_| malformed("export digest"))?;
    reader
        .finish()
        .map_err(|_| malformed("export receipt trailing bytes"))?;
    Ok(pqvcs_server_hosted_runtime::hosted_archive::ExportReceipt {
        export_revision,
        proof_ids,
        aggregate_bytes,
        object_count,
        export_digest,
    })
}

pub fn encode_cancel_receipt(receipt: &CancellationReceipt) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/cancel-receipt/v1\0");
    put_u64(&mut out, receipt.cancelled_at_ms);
    put_u64(&mut out, receipt.export_cutoff_ms);
    Ok(out)
}

pub(crate) fn decode_cancel_receipt(bytes: &[u8]) -> Result<CancellationReceipt, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/cancel-receipt/v1\0")
        .map_err(|_| malformed("cancellation tag"))?;
    let receipt = CancellationReceipt {
        cancelled_at_ms: reader.u64().map_err(|_| malformed("cancellation time"))?,
        export_cutoff_ms: reader.u64().map_err(|_| malformed("cancellation cutoff"))?,
    };
    reader
        .finish()
        .map_err(|_| malformed("cancellation trailing bytes"))?;
    Ok(receipt)
}

pub fn encode_deletion_report(report: &DeletionReport) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/deletion-report/v1\0");
    put_u64(
        &mut out,
        u64::try_from(report.purged_exports).map_err(|_| malformed("deletion export count"))?,
    );
    put_n(&mut out, report.purged_proof_ids.len())
        .map_err(|_| malformed("deletion proof count"))?;
    for proof_id in &report.purged_proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("deletion proof id"))?;
    }
    Ok(out)
}

pub(crate) fn decode_deletion_report(bytes: &[u8]) -> Result<DeletionReport, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/deletion-report/v1\0")
        .map_err(|_| malformed("deletion tag"))?;
    let purged_exports = usize::try_from(
        reader
            .u64()
            .map_err(|_| malformed("deletion export count"))?,
    )
    .map_err(|_| malformed("deletion export count"))?;
    let proof_count = usize::try_from(reader.n().map_err(|_| malformed("deletion proof count"))?)
        .map_err(|_| malformed("deletion proof count"))?;
    let mut proof_ids = Vec::new();
    for _ in 0..proof_count {
        proof_ids.push(reader.k().map_err(|_| malformed("deletion proof id"))?);
    }
    reader
        .finish()
        .map_err(|_| malformed("deletion trailing bytes"))?;
    Ok(DeletionReport {
        purged_proof_ids: proof_ids,
        purged_exports,
    })
}

pub(crate) fn encode_stored_outcome<T>(
    outcome: &HostOutcome<T>,
    encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
) -> Result<Vec<u8>, LifecycleError> {
    let (code, payload) = match outcome {
        HostOutcome::Accepted(value) | HostOutcome::InertRetry(value) => (
            if matches!(outcome, HostOutcome::Accepted(_)) {
                1
            } else {
                2
            },
            encode(value)?,
        ),
        HostOutcome::Conflict => (3, Vec::new()),
        HostOutcome::DenyScope => (4, Vec::new()),
        HostOutcome::Incomplete => (5, Vec::new()),
        HostOutcome::Indeterminate => (6, Vec::new()),
        HostOutcome::Unavailable => (7, Vec::new()),
        HostOutcome::RetentionExpired => (8, Vec::new()),
    };
    let mut out = Vec::new();
    out.extend_from_slice(RESULT_TAG);
    put_u64(&mut out, code);
    put_b(&mut out, &payload).map_err(|_| malformed("stored outcome"))?;
    Ok(out)
}

pub(crate) fn decode_stored_outcome<T>(
    bytes: &[u8],
    decode: &dyn Fn(&[u8]) -> Result<T, LifecycleError>,
) -> Result<HostOutcome<T>, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(RESULT_TAG)
        .map_err(|_| malformed("stored outcome tag"))?;
    let code = reader.u64().map_err(|_| malformed("stored outcome code"))?;
    let payload = reader
        .b()
        .map_err(|_| malformed("stored outcome payload"))?
        .bytes
        .to_vec();
    reader
        .finish()
        .map_err(|_| malformed("stored outcome trailing bytes"))?;
    Ok(match code {
        // A completed first effect is resolved as an inert retry on redelivery.
        1 | 2 => HostOutcome::InertRetry(decode(&payload)?),
        3 => HostOutcome::Conflict,
        4 => HostOutcome::DenyScope,
        5 => HostOutcome::Incomplete,
        6 => HostOutcome::Indeterminate,
        7 => HostOutcome::Unavailable,
        8 => HostOutcome::RetentionExpired,
        _ => return Err(malformed("stored outcome code")),
    })
}

pub(crate) fn outcome_is_definitive<T>(outcome: &HostOutcome<T>) -> bool {
    !matches!(
        outcome,
        HostOutcome::Indeterminate | HostOutcome::Unavailable
    )
}

fn proof_field(
    envelope: &change_proof::ProofEnvelope,
    kind: RecordKind,
) -> Result<&ProofRecord, LifecycleError> {
    envelope
        .record(kind)
        .ok_or(malformed("canonical proof record"))
}

fn proof_bytes(record: &ProofRecord, field: u64) -> Result<&[u8], LifecycleError> {
    record
        .bytes(field)
        .ok_or(malformed("canonical proof byte field"))
}

fn proof_id16(record: &ProofRecord, field: u64) -> Result<[u8; 16], LifecycleError> {
    let bytes = proof_bytes(record, field)?;
    bytes
        .try_into()
        .map_err(|_| malformed("canonical proof repository id"))
}

/// Validates every repository pin binding a decoded proof to the selected
/// hosted scope. This runs before staging, reservation or any other effect.
pub fn proof_matches_scope(
    envelope: &change_proof::ProofEnvelope,
    scope: &HostedScope,
) -> Result<bool, LifecycleError> {
    let header = proof_field(envelope, RecordKind::Header)?;
    let repository = proof_field(envelope, RecordKind::Repository)?;
    let publication = proof_field(envelope, RecordKind::Publication)?;
    let format = header
        .uint(4)
        .ok_or(malformed("canonical proof header format"))?;
    Ok(proof_id16(repository, 2)? == scope.repository.repository_id
        && format == scope.repository.format
        && proof_bytes(header, 5)? == scope.repository.hash_algorithm
        && proof_bytes(header, 6)? == scope.repository.signature_profile
        && proof_id16(repository, 3)? == scope.authority_journal_id
        && proof_id16(repository, 4)? == scope.target_log_id
        && proof_bytes(publication, 2)? == scope.target)
}

/// Compares the exact customer-requested inventory with the independently
/// decoded closure preview. Ordering and aggregate bytes are significant.
pub fn inventory_matches(
    input: &ProofSetInput,
    expected: &ExpectedArchiveInventory,
) -> Result<bool, LifecycleError> {
    let preview = preview_proof_set(input)?;
    Ok(preview.items == expected.objects && preview.aggregate_bytes == expected.aggregate_bytes)
}

pub(crate) type LifecycleWork<'a, S, T> =
    dyn Fn(&mut HostedArchiveService, &mut S) -> Result<HostOutcome<T>, LifecycleError> + 'a;

/// Request-scoped audit and transaction context for [`LifecycleWorker`] when
/// backed by an inline M8 [`TransactionCoordinator`].
#[derive(Debug, Clone)]
pub struct LifecycleTransactionContext {
    /// Authenticated caller identity bound into the transaction intent and
    /// scoped audit actor alias.
    pub actor: String,
    /// Exact hosted scope for the lifecycle mutation.
    pub scope: HostedScope,
    /// SHA-384 digest of the authenticated request payload.
    pub request_digest: [u8; 48],
}

pub(crate) fn lifecycle_audit_action(operation: &[u8]) -> Result<AuditAction, LifecycleError> {
    match operation {
        b"archive" => Ok(AuditAction::Archive),
        b"export" => Ok(AuditAction::Export),
        b"download" => Ok(AuditAction::Download),
        b"cancel" => Ok(AuditAction::Lifecycle),
        b"purge" => Ok(AuditAction::Purge),
        _ => Err(malformed("lifecycle audit action")),
    }
}

pub(crate) fn lifecycle_effect_digest(state: &[u8], result: &[u8]) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-lifecycle-effect/v1\0".to_vec();
    put_u64(&mut preimage, state.len() as u64);
    preimage.extend_from_slice(state);
    put_u64(&mut preimage, result.len() as u64);
    preimage.extend_from_slice(result);
    sha384(&preimage)
}

pub(crate) fn replay_lifecycle_audit_chains(
    subject: &[u8],
    binding: ControlPlaneOperationsAudit,
    payloads: &[Vec<u8>],
    expected_revision: u64,
) -> Result<BTreeMap<[u8; 48], AuditChain>, LifecycleError> {
    let _ =
        AuditChain::new(binding.scope_digest).map_err(|_| malformed("lifecycle audit scope"))?;
    let expected_subject = sha384(subject);
    let mut grouped: BTreeMap<[u8; 48], Vec<AuditEvent>> = BTreeMap::new();
    for (index, payload) in payloads.iter().enumerate() {
        let event =
            AuditEvent::decode(payload).map_err(|_| malformed("lifecycle audit replay decode"))?;
        let expected_event_revision = (index as u64) + 1;
        if event.fact().subject_digest != expected_subject {
            return Err(malformed("lifecycle audit replay subject mismatch"));
        }
        if event.fact().revision != expected_event_revision {
            return Err(malformed("lifecycle audit replay revision mismatch"));
        }
        grouped
            .entry(event.fact().scope_digest)
            .or_default()
            .push(event);
    }
    if payloads.is_empty() {
        if expected_revision != 0 {
            return Err(malformed(
                "lifecycle audit replay missing events for committed revision",
            ));
        }
        return Ok(BTreeMap::new());
    }
    if (payloads.len() as u64) != expected_revision {
        return Err(malformed(
            "lifecycle audit replay event count does not match state revision",
        ));
    }
    let mut chains = BTreeMap::new();
    for (scope_digest, events) in grouped {
        let chain =
            AuditChain::replay(&events).map_err(|_| malformed("lifecycle audit replay linkage"))?;
        if chain.scope_digest() != &scope_digest {
            return Err(malformed("lifecycle audit replay scope mismatch"));
        }
        chains.insert(scope_digest, chain);
    }
    Ok(chains)
}
