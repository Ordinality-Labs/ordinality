use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use pqvcs_hosted_store::transaction::{
    FencedTransactionStore, TransactionCoordinator, TransactionCoverage,
};
use pqvcs_hosted_store::{HostedAuditReplay, HostedStateStore, PendingResolution};
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted_ops::hosted_operations::AuditChain;
use pqvcs_server_hosted_runtime::hosted_archive::{
    ArchiveReceipt, CancellationReceipt, DeletionReport, ExportArtifact, ProofSetInput,
};
use pqvcs_server_hosted_runtime::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs_change::change_proof::{self, sha384};
use pqvcs_wire::hosted_enrollment::HostedScope;

use crate::control_plane::FencedOperationExecutor;
use crate::control_plane_audit::{
    replay_subject_audit_rows, AuditReplayError, ControlPlaneAuditState,
    ControlPlaneOperationsAudit,
};
use crate::lifecycle::transport::{canonical_export_input, canonical_scope_input};
use crate::lifecycle::{
    canonical_input_bytes, decode_archive_receipt, decode_cancel_receipt, decode_deletion_report,
    decode_export_receipt, decode_stored_outcome, encode_archive_receipt, encode_cancel_receipt,
    encode_deletion_report, encode_export_receipt, encode_stored_outcome, inventory_matches,
    logical_digest, malformed, outcome_is_definitive, proof_matches_scope, trusted_interval,
    ExpectedArchiveInventory, LifecycleError, LifecycleTransactionContext, LifecycleWork,
    ARCHIVE_STATE_SUBJECT, MAX_COMMIT_ROUNDS,
};
use crate::lifecycle_journal::{
    CachedArchiveState, CachedTimeHighWater, LifecycleReadHandle, PublishedArchiveService,
    DEFAULT_LIFECYCLE_COMPACTION_INTERVAL,
};

/// Durable archive/export lifecycle worker over a scoped state and object store.
pub struct LifecycleWorker<S> {
    pub(crate) store: S,
    pub(crate) subject: Vec<u8>,
    pub(crate) transaction_executor: RwLock<Option<Arc<dyn FencedOperationExecutor + Send + Sync>>>,
    pub(crate) operations_audit: Mutex<Option<ControlPlaneAuditState>>,
    pub(crate) pending_context: Mutex<Option<LifecycleTransactionContext>>,
    pub(crate) cached_service: Mutex<Option<CachedArchiveState>>,
    pub(crate) cached_time: Mutex<Option<CachedTimeHighWater>>,
    pub(crate) compaction_interval: u64,
    pub(crate) published_service: PublishedArchiveService,
    pub(crate) published_time: Arc<RwLock<Option<CachedTimeHighWater>>>,
    pub(crate) time_commit_lock: Arc<Mutex<()>>,
    pub(crate) published_audit_chains: Arc<RwLock<BTreeMap<[u8; 48], AuditChain>>>,
    pub(crate) legacy_write_lock: Mutex<()>,
}

impl<S> LifecycleWorker<S>
where
    S: HostedStateStore
        + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore
        + Send
        + 'static,
{
    /// Creates a worker using the scoped archive reducer state subject.
    pub fn new(store: S) -> Self {
        Self {
            store,
            subject: ARCHIVE_STATE_SUBJECT.to_vec(),
            transaction_executor: RwLock::new(None),
            operations_audit: Mutex::new(None),
            pending_context: Mutex::new(None),
            cached_service: Mutex::new(None),
            cached_time: Mutex::new(None),
            compaction_interval: DEFAULT_LIFECYCLE_COMPACTION_INTERVAL,
            published_service: Arc::new(RwLock::new(None)),
            published_time: Arc::new(RwLock::new(None)),
            time_commit_lock: Arc::new(Mutex::new(())),
            published_audit_chains: Arc::new(RwLock::new(BTreeMap::new())),
            legacy_write_lock: Mutex::new(()),
        }
    }

    /// Creates a shared read-only handle for concurrent export downloads and
    /// audit-chain snapshots backed by cloned store handles.
    pub fn read_handle(&self) -> LifecycleReadHandle<S>
    where
        S: Clone,
    {
        LifecycleReadHandle {
            store: self.store.clone(),
            subject: self.subject.clone(),
            published_service: Arc::clone(&self.published_service),
            published_time: Arc::clone(&self.published_time),
            time_commit_lock: Arc::clone(&self.time_commit_lock),
            published_audit_chains: Arc::clone(&self.published_audit_chains),
        }
    }

    /// Overrides the periodic checkpoint compaction interval (number of journal
    /// mutations between compacted checkpoint entries). Zero disables automatic
    /// periodic compaction.
    pub fn with_compaction_interval(mut self, interval: u64) -> Self {
        self.compaction_interval = interval;
        self
    }

    /// Installs the M8 fenced transaction coordinator, mandatory custody
    /// coverage, and canonical operations-audit chain onto this lifecycle
    /// worker. Every accepted lifecycle mutation then commits its reducer
    /// state, encoded outcome, and canonical `AuditEvent` in one atomic
    /// `commit_operation` transaction gated by custody coverage.
    pub fn install_transaction_coordinator<T, C>(
        &mut self,
        store: T,
        coverage: C,
        operations_audit: ControlPlaneOperationsAudit,
    ) -> Result<(), LifecycleError>
    where
        T: FencedTransactionStore + HostedAuditReplay + Send + Sync + 'static,
        C: TransactionCoverage + Send + Sync + 'static,
    {
        let coordinator = TransactionCoordinator::new(store, coverage);
        let expected_revision = self
            .store
            .load(&self.subject)?
            .map_or(0, |snapshot| snapshot.revision);
        let rows = coordinator.read_audit_payloads_after(&self.subject, 0)?;
        let replayed =
            replay_subject_audit_rows(&self.subject, operations_audit, &rows, expected_revision)
                .map_err(|err| match err {
                    AuditReplayError::Store(e) => LifecycleError::Store(e),
                    AuditReplayError::Validation(msg) => malformed(msg),
                })?;
        *self
            .transaction_executor
            .write()
            .map_err(|_| malformed("lifecycle executor lock poisoned"))? =
            Some(Arc::new(coordinator));
        *self
            .operations_audit
            .lock()
            .map_err(|_| malformed("lifecycle audit lock poisoned"))? =
            Some(ControlPlaneAuditState {
                binding: operations_audit,
                chains: replayed.chains,
                last_audit_id: replayed.last_audit_id,
                applied_revision: replayed.applied_revision,
            });
        self.publish_audit_chains();
        Ok(())
    }

    /// Sets request-scoped actor, scope, and payload digest metadata for the
    /// next transactional lifecycle mutation.
    pub fn set_transaction_context(&mut self, context: LifecycleTransactionContext) {
        if let Ok(mut guard) = self.pending_context.lock() {
            *guard = Some(context);
        }
    }

    /// Returns a snapshot of the replayed/committed canonical lifecycle audit
    /// chains keyed by scope digest.
    pub fn audit_chains(&self) -> BTreeMap<[u8; 48], AuditChain> {
        self.operations_audit
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|state| state.chains.clone()))
            .unwrap_or_default()
    }

    /// Borrows the backing store for test fault injection and inspection.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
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
        if self
            .transaction_executor
            .read()
            .is_ok_and(|guard| guard.is_some())
        {
            return self.mutation_transactional(
                operation,
                request_id,
                logical_input,
                work,
                encode,
                decode,
            );
        }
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
            self.ensure_cached_service()?;
            let (outcome, deltas, revision, fence, legacy_snapshot) = {
                let mut cached_guard = self
                    .cached_service
                    .lock()
                    .map_err(|_| malformed("lifecycle cache lock poisoned"))?;
                let cached = cached_guard.as_mut().expect("cached service hydrated");
                cached.service.clear_pending_deltas();
                let outcome = match work(&mut cached.service, &mut self.store) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        *cached_guard = None;
                        return Err(err);
                    }
                };
                let deltas = cached.service.take_deltas();
                (
                    outcome,
                    deltas,
                    cached.revision,
                    cached.fence,
                    cached.legacy_snapshot,
                )
            };
            let changed = !deltas.is_empty()
                || (legacy_snapshot
                    && matches!(
                        outcome,
                        HostOutcome::Accepted(_) | HostOutcome::Indeterminate
                    ));
            if changed {
                let after = {
                    let mut cached_guard = self
                        .cached_service
                        .lock()
                        .map_err(|_| malformed("lifecycle cache lock poisoned"))?;
                    let cached = cached_guard.as_ref().expect("cached service hydrated");
                    match cached.service.encode_state_snapshot() {
                        Ok(bytes) => bytes,
                        Err(err) => {
                            *cached_guard = None;
                            return Err(LifecycleError::from(err));
                        }
                    }
                };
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
                    Ok(committed) => {
                        if let Ok(mut guard) = self.cached_service.lock()
                            && let Some(cached) = guard.as_mut()
                        {
                            cached.revision = committed.revision;
                            cached.fence = committed.fence;
                            cached.entry_count = committed.revision;
                            cached.legacy_snapshot = true;
                        }
                        self.publish_cached_service();
                    }
                    Err(
                        StorageFailure::GenerationMismatch { .. }
                        | StorageFailure::FenceMismatch { .. },
                    ) => {
                        if let Ok(mut guard) = self.cached_service.lock() {
                            *guard = None;
                        }
                        continue;
                    }
                    Err(error) => {
                        if let Ok(mut guard) = self.cached_service.lock() {
                            *guard = None;
                        }
                        return Err(LifecycleError::Store(error));
                    }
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
            pqvcs_server_hosted_runtime::hosted_scope::HostedOperation::WriteEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        if !inventory_matches(input, expected)? {
            return Err(malformed("archive inventory mismatch"));
        }
        let mut source =
            pqvcs_server_proofs_change::offline_bundle::SliceBundleBytes::new(&input.proof_bytes);
        let bundle = pqvcs_server_proofs_change::offline_bundle::read_change_proof_bundle(
            &mut source,
            &pqvcs_server_proofs_change::offline_bundle::OfflineBundleBudget::default(),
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
                let final_outcome = if matches!(first, HostOutcome::Indeterminate) {
                    let recovered = service.reconcile_archive(
                        caller,
                        &input.scope,
                        change_proof::sha384(&input.proof_bytes),
                        now_ms,
                        scope_service,
                        store,
                    )?;
                    if !matches!(recovered, HostOutcome::Incomplete) {
                        recovered
                    } else {
                        first
                    }
                } else {
                    first
                };
                Ok(match final_outcome {
                    HostOutcome::Accepted(receipt) if now_ms > receipt.expires_at_ms => {
                        HostOutcome::RetentionExpired
                    }
                    other => other,
                })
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

    /// Retains a proof set using the start of a checked trusted service-time
    /// interval as the conservative intake time. The interval end still advances
    /// the durable high-water mark before any reservation or object storage is
    /// touched; unknown or regressing time fails closed.
    pub fn retain_proof_set_checked(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
        expected: &ExpectedArchiveInventory,
    ) -> Result<HostOutcome<ArchiveReceipt>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.retain_proof_set(
            caller,
            request_id,
            input,
            interval.start_ms(),
            scope_service,
            expected,
        )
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
            pqvcs_server_hosted_runtime::hosted_scope::HostedOperation::ExportEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        let logical = canonical_export_input(scope, proof_ids)?;
        let created_bytes: std::cell::RefCell<Option<([u8; 48], Vec<u8>)>> =
            std::cell::RefCell::new(None);
        let outcome = self.mutation(
            b"export",
            request_id,
            &logical,
            &|service, store| {
                let selected = proof_ids
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>();
                let result = service
                    .create_export(
                        caller,
                        request_id,
                        scope,
                        &selected,
                        now_ms,
                        scope_service,
                        store,
                    )
                    .map_err(LifecycleError::from)?;
                Ok(match result {
                    HostOutcome::Accepted(artifact) => {
                        *created_bytes.borrow_mut() =
                            Some((artifact.receipt.export_digest, artifact.bytes));
                        HostOutcome::Accepted(artifact.receipt)
                    }
                    HostOutcome::InertRetry(artifact) => {
                        *created_bytes.borrow_mut() =
                            Some((artifact.receipt.export_digest, artifact.bytes));
                        HostOutcome::InertRetry(artifact.receipt)
                    }
                    HostOutcome::Conflict => HostOutcome::Conflict,
                    HostOutcome::DenyScope => HostOutcome::DenyScope,
                    HostOutcome::Incomplete => HostOutcome::Incomplete,
                    HostOutcome::Indeterminate => HostOutcome::Indeterminate,
                    HostOutcome::Unavailable => HostOutcome::Unavailable,
                    HostOutcome::RetentionExpired => HostOutcome::RetentionExpired,
                })
            },
            &encode_export_receipt,
            &decode_export_receipt,
        )?;
        let mut stashed = created_bytes.into_inner();
        match outcome {
            HostOutcome::Accepted(receipt) => {
                let bytes = match stashed.take() {
                    Some((digest, bytes)) if digest == receipt.export_digest => bytes,
                    _ => match self
                        .store
                        .read_export_package(scope, &receipt.export_digest)
                    {
                        Ok(bytes) if sha384(&bytes) == receipt.export_digest => bytes,
                        Ok(_) | Err(StorageFailure::NotFound) | Err(StorageFailure::Corrupted) => {
                            return Ok(HostOutcome::Incomplete)
                        }
                        Err(err) => return Err(LifecycleError::Store(err)),
                    },
                };
                Ok(HostOutcome::Accepted(ExportArtifact { receipt, bytes }))
            }
            HostOutcome::InertRetry(receipt) => {
                let bytes = match stashed.take() {
                    Some((digest, bytes)) if digest == receipt.export_digest => bytes,
                    _ => match self
                        .store
                        .read_export_package(scope, &receipt.export_digest)
                    {
                        Ok(bytes) if sha384(&bytes) == receipt.export_digest => bytes,
                        Ok(_) | Err(StorageFailure::NotFound) | Err(StorageFailure::Corrupted) => {
                            return Ok(HostOutcome::Incomplete)
                        }
                        Err(err) => return Err(LifecycleError::Store(err)),
                    },
                };
                Ok(HostOutcome::InertRetry(ExportArtifact { receipt, bytes }))
            }
            HostOutcome::Conflict => Ok(HostOutcome::Conflict),
            HostOutcome::DenyScope => Ok(HostOutcome::DenyScope),
            HostOutcome::Incomplete => Ok(HostOutcome::Incomplete),
            HostOutcome::Indeterminate => Ok(HostOutcome::Indeterminate),
            HostOutcome::Unavailable => Ok(HostOutcome::Unavailable),
            HostOutcome::RetentionExpired => Ok(HostOutcome::RetentionExpired),
        }
    }

    /// Creates a frozen export only when the complete trusted service-time
    /// interval remains inside the export window. The reducer checks the
    /// interval end, so every millisecond in the interval is authorized before
    /// the inventory is frozen or bytes are released.
    pub fn create_export_checked(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.create_export(
            caller,
            request_id,
            scope,
            proof_ids,
            interval.end_ms(),
            scope_service,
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
        self.ensure_cached_service()?;
        let cached_guard = self
            .cached_service
            .lock()
            .map_err(|_| malformed("lifecycle cache lock poisoned"))?;
        let cached = cached_guard.as_ref().expect("cached service hydrated");
        Ok(cached.service.download_export(
            caller,
            scope,
            export_request_id,
            now_ms,
            scope_service,
            &mut self.store,
        ))
    }

    /// Downloads a frozen export only when the complete trusted service-time
    /// interval remains inside the cancellation cutoff and retention window.
    /// Unknown time fails closed before any artifact byte is released.
    pub fn download_export_checked(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        export_request_id: &HostedRequestId,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.download_export(
            caller,
            scope,
            export_request_id,
            interval.end_ms(),
            scope_service,
        )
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
            pqvcs_server_hosted_runtime::hosted_scope::HostedOperation::ChangeRetention,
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

    /// Cancels using the start of a checked trusted service-time interval as
    /// the conservative cancellation time. The durable interval high-water mark
    /// is advanced before the cancellation mutation is reserved.
    pub fn cancel_exports_checked(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<CancellationReceipt>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.cancel_exports(
            caller,
            request_id,
            scope,
            interval.start_ms(),
            scope_service,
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

    /// Runs expiry deletion with a checked trusted service-time interval.
    ///
    /// The interval start is the earliest time at which the deletion may have
    /// executed. Consequently an item whose inclusive expiry is equal to or
    /// after that start is not deleted; deletion of an item begins only when
    /// the complete interval is after its expiry. Unknown time fails closed
    /// before any copy is touched.
    pub fn run_purge_checked(
        &mut self,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        time: TrustedServiceTime,
    ) -> Result<HostOutcome<DeletionReport>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.run_purge(request_id, scope, interval.start_ms())
    }
}
