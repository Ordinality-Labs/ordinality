//! M7 archive/export lifecycle worker and canonical transport payload helpers.
//!
//! The worker is deliberately small and deterministic: authoritative reducer
//! state is loaded by scoped revision, mutated in memory, encoded as a complete
//! canonical snapshot, and committed with compare-and-swap plus a writer fence.
//! Request reservations are scoped and store the exact logical-input digest, so
//! a lost acknowledgement resolves without repeating effects while a rebound
//! request remains a conflict.

use std::fmt;

use pqvcs_hosted_store::{HostedStateStore, PendingResolution};
use pqvcs_server_core::change_proof::{self, ProofRecord, RecordKind};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_archive::{
    preview_proof_set, ArchivePreviewItem, ArchiveReceipt, CancellationReceipt, DeletionReport,
    ExportArtifact, HostedArchiveService, ProofSetInput,
};
use pqvcs_server_core::hosted_enrollment::HostedScope;
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_core::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_core::storage::FenceToken;

/// Maximum compare-and-swap rounds before a mutation is reported unavailable.
const MAX_COMMIT_ROUNDS: usize = 8;
/// Canonical stored-result record tag.
const RESULT_TAG: &[u8] = b"pqvcs/hosted-lifecycle-result/v1\0";
/// State subject inside the already tenant/repository-scoped state store.
pub const ARCHIVE_STATE_SUBJECT: &[u8] = b"archive-service";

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
    Archive(pqvcs_server_core::hosted_archive::HostedArchiveError),
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "object storage failed: {error:?}"),
            Self::MalformedInput(what) => write!(f, "malformed input: {what}"),
            Self::Archive(error) => write!(f, "archive reducer failed: {error}"),
        }
    }
}

impl std::error::Error for LifecycleError {}

impl From<StorageFailure> for LifecycleError {
    fn from(error: StorageFailure) -> Self {
        Self::Store(error)
    }
}

impl From<pqvcs_server_core::hosted_archive::HostedArchiveError> for LifecycleError {
    fn from(error: pqvcs_server_core::hosted_archive::HostedArchiveError) -> Self {
        Self::Archive(error)
    }
}

fn malformed(what: &'static str) -> LifecycleError {
    LifecycleError::MalformedInput(what)
}

fn logical_digest(operation: &[u8], input: &[u8]) -> [u8; 48] {
    let mut bytes = Vec::with_capacity(operation.len().saturating_add(input.len()));
    bytes.extend_from_slice(operation);
    bytes.push(0);
    bytes.extend_from_slice(input);
    change_proof::sha384(&bytes)
}

fn encode_archive_receipt(receipt: &ArchiveReceipt) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/archive-receipt/v1\0");
    put_b(&mut out, &receipt.proof_id).map_err(|_| malformed("archive receipt"))?;
    put_b(&mut out, &receipt.proof_digest).map_err(|_| malformed("archive receipt"))?;
    put_u64(&mut out, receipt.inventory_revision);
    put_b(&mut out, &receipt.package_digest).map_err(|_| malformed("archive receipt"))?;
    put_u64(&mut out, receipt.expires_at_ms);
    Ok(out)
}

fn decode_archive_receipt(bytes: &[u8]) -> Result<ArchiveReceipt, LifecycleError> {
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

fn encode_export_artifact(artifact: &ExportArtifact) -> Result<Vec<u8>, LifecycleError> {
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

fn decode_export_artifact(bytes: &[u8]) -> Result<ExportArtifact, LifecycleError> {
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
        receipt: pqvcs_server_core::hosted_archive::ExportReceipt {
            export_revision,
            proof_ids,
            aggregate_bytes,
            object_count,
            export_digest,
        },
        bytes: package,
    })
}

fn encode_cancel_receipt(receipt: &CancellationReceipt) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/cancel-receipt/v1\0");
    put_u64(&mut out, receipt.cancelled_at_ms);
    put_u64(&mut out, receipt.export_cutoff_ms);
    Ok(out)
}

fn decode_cancel_receipt(bytes: &[u8]) -> Result<CancellationReceipt, LifecycleError> {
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

fn encode_deletion_report(report: &DeletionReport) -> Result<Vec<u8>, LifecycleError> {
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

fn decode_deletion_report(bytes: &[u8]) -> Result<DeletionReport, LifecycleError> {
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

fn encode_stored_outcome<T>(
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

fn decode_stored_outcome<T>(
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

fn outcome_is_definitive<T>(outcome: &HostOutcome<T>) -> bool {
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

type LifecycleWork<'a, S, T> =
    dyn Fn(&mut HostedArchiveService, &mut S) -> Result<HostOutcome<T>, LifecycleError> + 'a;

/// Durable archive/export lifecycle worker over a scoped state and object store.
pub struct LifecycleWorker<S> {
    store: S,
    subject: Vec<u8>,
}

impl<S> LifecycleWorker<S>
where
    S: HostedStateStore + pqvcs_server_core::hosted_archive::HostedArchiveStore + Send + 'static,
{
    /// Creates a worker using the scoped archive reducer state subject.
    pub fn new(store: S) -> Self {
        Self {
            store,
            subject: ARCHIVE_STATE_SUBJECT.to_vec(),
        }
    }

    /// Borrows the backing store for test fault injection and inspection.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    fn load_service(
        &mut self,
    ) -> Result<
        (
            HostedArchiveService,
            Option<pqvcs_hosted_store::StateSnapshot>,
        ),
        LifecycleError,
    > {
        match self.store.load(&self.subject)? {
            Some(snapshot) => Ok((
                HostedArchiveService::decode_state_snapshot(&snapshot.bytes)?,
                Some(snapshot),
            )),
            None => Ok((HostedArchiveService::new(), None)),
        }
    }

    fn mutation<T>(
        &mut self,
        operation: &[u8],
        request_id: &HostedRequestId,
        logical_input: &[u8],
        work: &LifecycleWork<'_, S, T>,
        encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
        decode: &dyn Fn(&[u8]) -> Result<T, LifecycleError>,
    ) -> Result<HostOutcome<T>, LifecycleError> {
        let input_digest = logical_digest(operation, logical_input);
        let key_input = logical_input.to_vec();
        let mut reserved = false;
        match self.store.resolve(operation, request_id.as_bytes())? {
            PendingResolution::Absent => {
                match self.store.reserve_pending(
                    operation,
                    request_id.as_bytes(),
                    &key_input,
                    input_digest,
                ) {
                    Ok(()) => reserved = true,
                    Err(StorageFailure::AlreadyExists) => return Ok(HostOutcome::Conflict),
                    Err(error) => return Err(LifecycleError::Store(error)),
                }
            }
            PendingResolution::Completed {
                request_digest,
                result,
            } => {
                return if request_digest == input_digest {
                    decode_stored_outcome(&result, decode)
                } else {
                    Ok(HostOutcome::Conflict)
                };
            }
            PendingResolution::Pending {
                request_digest: pending_digest,
            } => {
                if pending_digest != input_digest {
                    return Ok(HostOutcome::Conflict);
                }
                // The service listener is serial. A pending row therefore denotes
                // interrupted work, and the same logical intent is resumed below.
            }
        }

        for _ in 0..MAX_COMMIT_ROUNDS {
            let (mut service, snapshot) = self.load_service()?;
            let before = service.encode_state_snapshot()?;
            let outcome = work(&mut service, &mut self.store)?;
            let after = service.encode_state_snapshot()?;
            let changed = after != before;
            if changed {
                let (revision, fence) =
                    snapshot.as_ref().map_or((0, FenceToken::new(0)), |state| {
                        (state.revision, state.fence)
                    });
                let next_fence = FenceToken::new(fence.get().saturating_add(1));
                let audit = logical_digest(b"lifecycle-audit", &after);
                match self.store.commit(
                    &self.subject,
                    revision,
                    fence,
                    next_fence,
                    &after,
                    &audit,
                    &[],
                ) {
                    Ok(_) => {}
                    Err(
                        StorageFailure::GenerationMismatch { .. }
                        | StorageFailure::FenceMismatch { .. },
                    ) => continue,
                    Err(error) => return Err(LifecycleError::Store(error)),
                }
            }
            let encoded = encode_stored_outcome(&outcome, encode)?;
            if outcome_is_definitive(&outcome)
                && (reserved
                    || matches!(
                        self.store.resolve(operation, request_id.as_bytes())?,
                        PendingResolution::Pending { .. }
                    ))
            {
                self.store.complete_pending(
                    operation,
                    request_id.as_bytes(),
                    input_digest,
                    &encoded,
                    &input_digest,
                    &[],
                )?;
            }
            return Ok(outcome);
        }
        Ok(HostOutcome::Unavailable)
    }

    /// Retains a verified proof-set closure after exact inventory and scope checks.
    pub fn retain_proof_set(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        now_ms: u64,
        scope_service: &HostedScopeService,
        expected: &ExpectedArchiveInventory,
    ) -> Result<HostOutcome<ArchiveReceipt>, LifecycleError> {
        if !scope_service.authorized(
            caller,
            &input.scope,
            pqvcs_server_core::hosted_scope::HostedOperation::WriteEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        if !inventory_matches(input, expected)? {
            return Err(malformed("archive inventory mismatch"));
        }
        let mut source =
            pqvcs_server_core::offline_bundle::SliceBundleBytes::new(&input.proof_bytes);
        let bundle = pqvcs_server_core::offline_bundle::read_change_proof_bundle(
            &mut source,
            &pqvcs_server_core::offline_bundle::OfflineBundleBudget::default(),
        )
        .map_err(|_| malformed("canonical change proof"))?;
        if !proof_matches_scope(&bundle.envelope, &input.scope)? {
            // Validate before reservation or staging; encode the input only for
            // comparison with any prior reservation of the same request id.
            let logical = canonical_input_bytes(input)?;
            return self.mutation(
                b"archive",
                request_id,
                &logical,
                &|_, _| Ok(HostOutcome::DenyScope),
                &encode_archive_receipt,
                &decode_archive_receipt,
            );
        }
        let logical = canonical_input_bytes(input)?;
        let outcome = self.mutation(
            b"archive",
            request_id,
            &logical,
            &|service, store| {
                let first = service.retain_proof_set(
                    caller,
                    request_id,
                    input,
                    now_ms,
                    scope_service,
                    store,
                )?;
                if matches!(first, HostOutcome::Indeterminate) {
                    let recovered = service.reconcile_archive(
                        caller,
                        &input.scope,
                        change_proof::sha384(&input.proof_bytes),
                        now_ms,
                        scope_service,
                        store,
                    )?;
                    if !matches!(recovered, HostOutcome::Incomplete) {
                        return Ok(recovered);
                    }
                }
                Ok(first)
            },
            &encode_archive_receipt,
            &decode_archive_receipt,
        )?;
        Ok(match outcome {
            HostOutcome::Accepted(receipt) | HostOutcome::InertRetry(receipt)
                if now_ms > receipt.expires_at_ms =>
            {
                HostOutcome::RetentionExpired
            }
            other => other,
        })
    }

    /// Creates and persists a frozen export artifact.
    pub fn create_export(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        if !scope_service.authorized(
            caller,
            scope,
            pqvcs_server_core::hosted_scope::HostedOperation::ExportEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        let logical = canonical_export_input(scope, proof_ids)?;
        self.mutation(
            b"export",
            request_id,
            &logical,
            &|service, _store| {
                let selected = proof_ids
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>();
                service
                    .create_export(caller, request_id, scope, &selected, now_ms, scope_service)
                    .map_err(LifecycleError::from)
            },
            &encode_export_artifact,
            &decode_export_artifact,
        )
    }

    /// Downloads a frozen export after re-checking the current exporter grant.
    pub fn download_export(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        export_request_id: &HostedRequestId,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        let (service, _) = self.load_service()?;
        Ok(service.download_export(caller, scope, export_request_id, now_ms, scope_service))
    }

    /// Cancels future archive/export access in the exact scope.
    pub fn cancel_exports(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<CancellationReceipt>, LifecycleError> {
        if !scope_service.authorized(
            caller,
            scope,
            pqvcs_server_core::hosted_scope::HostedOperation::ChangeRetention,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        let logical = canonical_scope_input(scope)?;
        self.mutation(
            b"cancel",
            request_id,
            &logical,
            &|service, _store| {
                service
                    .cancel_service(caller, scope, now_ms, scope_service)
                    .map_err(LifecycleError::from)
            },
            &encode_cancel_receipt,
            &decode_cancel_receipt,
        )
    }

    /// Runs the scoped deletion job and persists only non-resurrecting markers.
    pub fn run_purge(
        &mut self,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        now_ms: u64,
    ) -> Result<HostOutcome<DeletionReport>, LifecycleError> {
        let logical = canonical_scope_input(scope)?;
        self.mutation(
            b"purge",
            request_id,
            &logical,
            &|service, store| {
                service
                    .run_deletion_job(scope, now_ms, store)
                    .map(HostOutcome::Accepted)
                    .map_err(LifecycleError::from)
            },
            &encode_deletion_report,
            &decode_deletion_report,
        )
    }
}

/// Canonical bytes of archive intake input used as the scoped logical intent.
pub fn canonical_input_bytes(input: &ProofSetInput) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/lifecycle-archive-input/v1\0");
    input
        .scope
        .encode(&mut out)
        .map_err(|_| malformed("archive scope"))?;
    put_b(&mut out, &input.target).map_err(|_| malformed("archive target"))?;
    put_b(&mut out, input.proof_name.as_bytes()).map_err(|_| malformed("proof name"))?;
    put_b(&mut out, &input.proof_bytes).map_err(|_| malformed("proof bytes"))?;
    put_n(&mut out, input.objects.len()).map_err(|_| malformed("object count"))?;
    for object in &input.objects {
        put_b(&mut out, object.name.as_bytes()).map_err(|_| malformed("object name"))?;
        put_u64(&mut out, object.kind.code());
        put_u64(&mut out, object.class.code());
        put_b(&mut out, &object.object_id).map_err(|_| malformed("object id"))?;
        put_b(&mut out, &object.bytes).map_err(|_| malformed("object bytes"))?;
        put_u64(&mut out, u64::from(object.in_declared_closure));
    }
    put_u64(&mut out, u64::from(input.evaluation_time_ms.is_some()));
    put_u64(&mut out, input.evaluation_time_ms.unwrap_or(0));
    put_n(&mut out, input.object_roots.len()).map_err(|_| malformed("object roots"))?;
    for root in &input.object_roots {
        put_b(&mut out, root.as_bytes()).map_err(|_| malformed("object root"))?;
    }
    Ok(out)
}

fn canonical_export_input(
    scope: &HostedScope,
    proof_ids: &[[u8; 48]],
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = canonical_scope_input(scope)?;
    put_n(&mut out, proof_ids.len()).map_err(|_| malformed("selected proof count"))?;
    for proof_id in proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("selected proof id"))?;
    }
    Ok(out)
}

fn canonical_scope_input(scope: &HostedScope) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/lifecycle-scope-input/v1\0");
    scope.encode(&mut out).map_err(|_| malformed("scope"))?;
    Ok(out)
}

/// Encodes an archive transport payload including the exact expected inventory.
pub fn encode_archive_payload(
    input: &ProofSetInput,
    expected: &ExpectedArchiveInventory,
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = canonical_input_bytes(input)?;
    put_n(&mut out, expected.objects.len()).map_err(|_| malformed("inventory object count"))?;
    for object in &expected.objects {
        put_b(&mut out, object.name.as_bytes()).map_err(|_| malformed("inventory name"))?;
        put_u64(&mut out, object.kind.code());
        put_u64(&mut out, object.class.code());
        put_b(&mut out, &object.object_id).map_err(|_| malformed("inventory id"))?;
        put_u64(&mut out, u64::from(object.in_declared_closure));
        put_u64(&mut out, object.byte_len);
    }
    put_u64(&mut out, expected.aggregate_bytes);
    Ok(out)
}

fn reader_u64(reader: &mut Reader<'_>, what: &'static str) -> Result<u64, LifecycleError> {
    reader.u64().map_err(|_| malformed(what))
}

fn reader_count(
    reader: &mut Reader<'_>,
    maximum: usize,
    what: &'static str,
) -> Result<usize, LifecycleError> {
    let count =
        usize::try_from(reader.n().map_err(|_| malformed(what))?).map_err(|_| malformed(what))?;
    if count > maximum {
        return Err(malformed(what));
    }
    Ok(count)
}

fn reader_bytes<'a>(
    reader: &mut Reader<'a>,
    maximum: usize,
    what: &'static str,
) -> Result<&'a [u8], LifecycleError> {
    reader
        .b_max(maximum)
        .map_err(|_| malformed(what))
        .map(|span| span.bytes)
}

fn utf8(bytes: &[u8], what: &'static str) -> Result<String, LifecycleError> {
    std::str::from_utf8(bytes)
        .map_err(|_| malformed(what))
        .map(str::to_owned)
}

/// Decodes the canonical archive transport payload emitted by [`encode_archive_payload`].
pub fn decode_archive_payload(
    bytes: &[u8],
) -> Result<(ProofSetInput, ExpectedArchiveInventory), LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/lifecycle-archive-input/v1\0")
        .map_err(|_| malformed("archive payload tag"))?;
    let scope = HostedScope::decode(&mut reader).map_err(|_| malformed("archive scope"))?;
    let target = reader_bytes(&mut reader, 4096, "archive target")?.to_vec();
    let proof_name = utf8(reader_bytes(&mut reader, 1024, "proof name")?, "proof name")?;
    let proof_bytes = reader_bytes(&mut reader, 16_777_216, "proof bytes")?.to_vec();
    let object_count = reader_count(&mut reader, 2048, "archive object count")?;
    let mut objects = Vec::new();
    for _ in 0..object_count {
        let name = utf8(
            reader_bytes(&mut reader, 1024, "object name")?,
            "object name",
        )?;
        let kind_code = reader_u64(&mut reader, "object kind")?;
        let kind = pqvcs_server_core::hosted_archive::ArchiveObjectKind::from_code(kind_code)
            .ok_or(malformed("object kind"))?;
        let class_at = reader.pos();
        let class = pqvcs_server_core::hosted_enrollment::EvidenceClass::from_code(
            reader_u64(&mut reader, "object class")?,
            class_at,
        )
        .map_err(|_| malformed("object class"))?;
        let object_id: [u8; 48] = reader_bytes(&mut reader, 48, "object id")?
            .try_into()
            .map_err(|_| malformed("object id"))?;
        let bytes = reader_bytes(&mut reader, 16_777_216, "object bytes")?.to_vec();
        let closure = match reader_u64(&mut reader, "object closure flag")? {
            0 => false,
            1 => true,
            _ => return Err(malformed("object closure flag")),
        };
        objects.push(pqvcs_server_core::hosted_archive::ArchiveObjectInput {
            name,
            kind,
            class,
            object_id,
            bytes,
            in_declared_closure: closure,
        });
    }
    let evaluation_time_ms = match reader_u64(&mut reader, "evaluation time flag")? {
        0 => None,
        1 => Some(reader_u64(&mut reader, "evaluation time")?),
        _ => return Err(malformed("evaluation time flag")),
    };
    if evaluation_time_ms.is_none() {
        let zero = reader_u64(&mut reader, "evaluation time")?;
        if zero != 0 {
            return Err(malformed("evaluation time"));
        }
    }
    let root_count = reader_count(&mut reader, 512, "object roots")?;
    let mut object_roots = Vec::new();
    for _ in 0..root_count {
        object_roots.push(utf8(
            reader_bytes(&mut reader, 1024, "object root")?,
            "object root",
        )?);
    }
    let inventory_count = reader_count(&mut reader, 2048, "inventory count")?;
    let mut inventory = Vec::new();
    for _ in 0..inventory_count {
        let name = utf8(
            reader_bytes(&mut reader, 1024, "inventory name")?,
            "inventory name",
        )?;
        let kind = pqvcs_server_core::hosted_archive::ArchiveObjectKind::from_code(reader_u64(
            &mut reader,
            "inventory kind",
        )?)
        .ok_or(malformed("inventory kind"))?;
        let class_at = reader.pos();
        let class = pqvcs_server_core::hosted_enrollment::EvidenceClass::from_code(
            reader_u64(&mut reader, "inventory class")?,
            class_at,
        )
        .map_err(|_| malformed("inventory class"))?;
        let object_id: [u8; 48] = reader_bytes(&mut reader, 48, "inventory object id")?
            .try_into()
            .map_err(|_| malformed("inventory object id"))?;
        let closure = match reader_u64(&mut reader, "inventory closure flag")? {
            0 => false,
            1 => true,
            _ => return Err(malformed("inventory closure flag")),
        };
        let byte_len = reader_u64(&mut reader, "inventory byte length")?;
        inventory.push(ArchivePreviewItem {
            name,
            kind,
            class,
            object_id,
            byte_len,
            in_declared_closure: closure,
        });
    }
    let aggregate_bytes = reader_u64(&mut reader, "inventory aggregate")?;
    reader
        .finish()
        .map_err(|_| malformed("archive payload trailing bytes"))?;
    Ok((
        ProofSetInput {
            scope,
            target,
            proof_name,
            proof_bytes,
            objects,
            evaluation_time_ms,
            object_roots,
        },
        ExpectedArchiveInventory {
            objects: inventory,
            aggregate_bytes,
        },
    ))
}

fn encode_id_list(ids: &[[u8; 48]]) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    put_n(&mut out, ids.len()).map_err(|_| malformed("proof id count"))?;
    for id in ids {
        put_b(&mut out, id).map_err(|_| malformed("proof id"))?;
    }
    Ok(out)
}

/// Encodes an export transport payload.
pub fn encode_export_payload(proof_ids: &[[u8; 48]]) -> Result<Vec<u8>, LifecycleError> {
    encode_id_list(proof_ids)
}

/// Decodes an export transport payload.
pub fn decode_export_payload(bytes: &[u8]) -> Result<Vec<[u8; 48]>, LifecycleError> {
    let mut reader = Reader::new(bytes);
    let count = reader_count(&mut reader, 32, "proof id count")?;
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(reader.k().map_err(|_| malformed("proof id"))?);
    }
    reader
        .finish()
        .map_err(|_| malformed("export payload trailing bytes"))?;
    Ok(ids)
}

fn outcome_response<T>(
    request_id: Vec<u8>,
    outcome: HostOutcome<T>,
    encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
    let token = outcome.token().to_owned();
    let result = match outcome {
        HostOutcome::Accepted(ref value) | HostOutcome::InertRetry(ref value) => encode(value)
            .map_err(|error| pqvcs_hosted_net::TransportError::Rejected(error.to_string()))?,
        _ => Vec::new(),
    };
    pqvcs_hosted_net::HostedResponse::new(request_id, token, result)
}

/// Authenticated transport adapter for the durable lifecycle worker.
pub struct LifecycleTransportHandler<S> {
    worker: std::sync::Mutex<LifecycleWorker<S>>,
    scopes: std::sync::Mutex<HostedScopeService>,
    scope_map: std::collections::BTreeMap<pqvcs_hosted_net::HostedScope, HostedScope>,
    callers: std::collections::BTreeMap<String, HostedCaller>,
}

impl<S> LifecycleTransportHandler<S> {
    /// Creates an adapter with authenticated transport-identity to caller bindings.
    pub fn new(
        worker: LifecycleWorker<S>,
        scopes: HostedScopeService,
        callers: std::collections::BTreeMap<String, HostedCaller>,
    ) -> Self {
        Self {
            worker: std::sync::Mutex::new(worker),
            scopes: std::sync::Mutex::new(scopes),
            scope_map: std::collections::BTreeMap::new(),
            callers,
        }
    }

    /// Registers an exact enrolled scope for transport lookup.
    pub fn register_scope(&mut self, scope: HostedScope) -> Result<(), LifecycleError> {
        let target = String::from_utf8(scope.target.clone())
            .map_err(|_| malformed("transport target utf8"))?;
        let net = pqvcs_hosted_net::HostedScope::new(
            scope.team_id,
            scope.repository.repository_id,
            scope.authority_journal_id,
            scope.target_log_id,
            target,
        )
        .map_err(|_| malformed("transport scope"))?;
        self.scope_map.insert(net, scope);
        Ok(())
    }

    fn now_ms() -> Result<u64, pqvcs_hosted_net::TransportError> {
        let duration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| {
                pqvcs_hosted_net::TransportError::Rejected("system clock before epoch".into())
            })?;
        u64::try_from(duration.as_millis())
            .map_err(|_| pqvcs_hosted_net::TransportError::Rejected("system clock overflow".into()))
    }
}

impl<S> pqvcs_hosted_net::ServiceHandler for LifecycleTransportHandler<S>
where
    S: HostedStateStore + pqvcs_server_core::hosted_archive::HostedArchiveStore + Send + 'static,
{
    fn handle(
        &self,
        _role: pqvcs_hosted_net::PeerRole,
        _request: pqvcs_hosted_net::HostedRequest,
    ) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
        Err(pqvcs_hosted_net::TransportError::Rejected(
            "authenticated identity required".into(),
        ))
    }

    fn handle_authenticated(
        &self,
        role: pqvcs_hosted_net::PeerRole,
        identity: &str,
        request: pqvcs_hosted_net::HostedRequest,
    ) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
        let caller = *self
            .callers
            .get(identity)
            .ok_or(pqvcs_hosted_net::TransportError::ScopeDenied)?;
        let scope = self
            .scope_map
            .get(&request.scope)
            .cloned()
            .ok_or(pqvcs_hosted_net::TransportError::ScopeDenied)?;
        let request_id = HostedRequestId::new(request.request_id.clone())
            .map_err(|_| pqvcs_hosted_net::TransportError::MalformedFrame("requestID"))?;
        let now = Self::now_ms()?;
        let mut worker = self.worker.lock().map_err(|_| {
            pqvcs_hosted_net::TransportError::Rejected("worker lock poisoned".into())
        })?;
        let scopes = self.scopes.lock().map_err(|_| {
            pqvcs_hosted_net::TransportError::Rejected("scope lock poisoned".into())
        })?;
        match request.operation.as_str() {
            "archive" => {
                let (input, expected) =
                    decode_archive_payload(&request.payload).map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                if input.scope != scope {
                    return pqvcs_hosted_net::HostedResponse::new(
                        request.request_id,
                        "host-deny-scope",
                        Vec::new(),
                    );
                }
                let outcome = worker
                    .retain_proof_set(caller, &request_id, &input, now, &scopes, &expected)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_archive_receipt)
            }
            "export" => {
                let ids = decode_export_payload(&request.payload).map_err(|error| {
                    pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                })?;
                let outcome = worker
                    .create_export(caller, &request_id, &scope, &ids, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_export_artifact)
            }
            "download" => {
                let export_id = HostedRequestId::new(request.payload.clone()).map_err(|_| {
                    pqvcs_hosted_net::TransportError::MalformedFrame("export requestID")
                })?;
                let outcome = worker
                    .download_export(caller, &scope, &export_id, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_export_artifact)
            }
            "cancel" => {
                let outcome = worker
                    .cancel_exports(caller, &request_id, &scope, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_cancel_receipt)
            }
            "purge" => {
                if role != pqvcs_hosted_net::PeerRole::Operator {
                    return Err(pqvcs_hosted_net::TransportError::ScopeDenied);
                }
                let outcome = worker
                    .run_purge(&request_id, &scope, now)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_deletion_report)
            }
            _ => Err(pqvcs_hosted_net::TransportError::UnknownFrame),
        }
    }
}
