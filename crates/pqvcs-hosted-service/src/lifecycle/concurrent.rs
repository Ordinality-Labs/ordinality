//! Lock-free-across-I/O transactional and shared-reference lifecycle mutations.

use std::sync::Arc;

use pqvcs_hosted_store::transaction::{
    CommitInput, FencedResolution, FencedTransactionStore, OperationIntent, OperationRequest,
    TransactionCoordinator, TransactionCoverage, TransactionSuccess,
};
use pqvcs_hosted_store::{HostedAuditReplay, HostedStateStore, PendingResolution};
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted_ops::hosted_operations::{
    commit_scoped_mutation, AuditChain, AuditEventFact, AuditOutcome, HostedOperationsError,
    ScopedMutationFact,
};
use pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService;
use pqvcs_server_hosted_runtime::hosted_scope::{HostOutcome, HostedRequestId};
use pqvcs_server_proofs_change::change_proof::sha384;

use crate::control_plane_audit::{
    hosted_scope_digest, operations_actor_alias, replay_subject_audit_rows, AuditReplayError,
    ControlPlaneAuditState, ControlPlaneOperationsAudit,
};
use crate::lifecycle::{
    decode_stored_outcome, encode_stored_outcome, lifecycle_audit_action, lifecycle_effect_digest,
    logical_digest, malformed, outcome_is_definitive, LifecycleError, LifecycleTransactionContext,
    LifecycleWork, LifecycleWorker, MAX_COMMIT_ROUNDS,
};
use crate::lifecycle_journal::{
    advance_trusted_time_shared, encode_lifecycle_journal_head, hydrate_service_from_store,
    next_lifecycle_journal_chain_hash, CachedArchiveState, LifecycleAtomicCommitter,
};

struct WorkerSharedRefs<'a> {
    subject: &'a [u8],
    transaction_executor: &'a std::sync::RwLock<
        Option<Arc<dyn crate::control_plane::FencedOperationExecutor + Send + Sync>>,
    >,
    operations_audit: &'a std::sync::Mutex<Option<ControlPlaneAuditState>>,
    cached_service: &'a std::sync::Mutex<Option<CachedArchiveState>>,
    published_service: &'a crate::lifecycle_journal::PublishedArchiveService,
    published_audit_chains: &'a std::sync::RwLock<std::collections::BTreeMap<[u8; 48], AuditChain>>,
    compaction_interval: u64,
}

impl WorkerSharedRefs<'_> {
    fn publish_cached_service(&self) {
        let snapshot = self.cached_service.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .map(|cached| (cached.revision, Arc::new(cached.service.clone())))
        });
        if let Ok(mut guard) = self.published_service.write() {
            *guard = snapshot;
        }
    }

    fn publish_audit_chains(&self) {
        let chains = self
            .operations_audit
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|state| state.chains.clone()))
            .unwrap_or_default();
        if let Ok(mut guard) = self.published_audit_chains.write() {
            *guard = chains;
        }
    }

    fn snapshot_or_hydrate_service<S>(
        &self,
        store: &mut S,
    ) -> Result<CachedArchiveState, LifecycleError>
    where
        S: HostedStateStore + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore,
    {
        if let Some(cached) = self
            .cached_service
            .lock()
            .map_err(|_| malformed("lifecycle cache lock poisoned"))?
            .clone()
        {
            return Ok(cached);
        }
        let hydrated = hydrate_service_from_store(store, self.subject)?;
        let mut guard = self
            .cached_service
            .lock()
            .map_err(|_| malformed("lifecycle cache lock poisoned"))?;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        *guard = Some(hydrated.clone());
        drop(guard);
        self.publish_cached_service();
        Ok(hydrated)
    }

    fn invalidate_cache_if_at(&self, expected_revision: u64) {
        if let Ok(mut guard) = self.cached_service.lock()
            && guard
                .as_ref()
                .is_some_and(|cached| cached.revision == expected_revision)
        {
            *guard = None;
        }
    }

    fn reload_durable_audit_chains_with_store<S>(&self, store: &mut S) -> Result<(), LifecycleError>
    where
        S: HostedStateStore,
    {
        let Some(audit_snapshot) = self
            .operations_audit
            .lock()
            .map_err(|_| malformed("lifecycle audit lock poisoned"))?
            .as_ref()
            .map(|state| ControlPlaneAuditState {
                binding: state.binding,
                chains: state.chains.clone(),
                last_audit_id: state.last_audit_id,
                applied_revision: state.applied_revision,
            })
        else {
            return Ok(());
        };
        let expected_revision = store
            .load(self.subject)?
            .map_or(0, |snapshot| snapshot.revision);
        let executor = self
            .transaction_executor
            .read()
            .map_err(|_| malformed("lifecycle executor lock poisoned"))?
            .clone()
            .ok_or_else(|| malformed("lifecycle transaction executor absent"))?;
        let replayed = crate::control_plane_audit::reload_subject_audit_chains_incremental(
            self.subject,
            &audit_snapshot,
            &*executor,
            expected_revision,
        )
        .map_err(|err| match err {
            AuditReplayError::Store(e) => LifecycleError::Store(e),
            AuditReplayError::Validation(msg) => malformed(msg),
        })?;
        if let Ok(mut guard) = self.operations_audit.lock()
            && let Some(audit_state) = guard.as_mut()
        {
            audit_state.chains = replayed.chains;
            audit_state.last_audit_id = replayed.last_audit_id;
            audit_state.applied_revision = replayed.applied_revision;
        }
        self.publish_audit_chains();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn mutation_transactional_with_store<S, T>(
        &self,
        store: &mut S,
        context: Option<LifecycleTransactionContext>,
        operation: &[u8],
        request_id: &HostedRequestId,
        logical_input: &[u8],
        work: &LifecycleWork<'_, S, T>,
        encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
        decode: &dyn Fn(&[u8]) -> Result<T, LifecycleError>,
    ) -> Result<HostOutcome<T>, LifecycleError>
    where
        S: HostedStateStore
            + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore
            + Send
            + 'static,
    {
        let executor = self
            .transaction_executor
            .read()
            .map_err(|_| malformed("lifecycle executor lock poisoned"))?
            .clone()
            .ok_or_else(|| malformed("lifecycle transaction executor absent"))?;
        let default_scope_digest = self
            .operations_audit
            .lock()
            .map_err(|_| malformed("lifecycle audit lock poisoned"))?
            .as_ref()
            .ok_or_else(|| malformed("lifecycle operations audit absent"))?
            .binding
            .scope_digest;
        let (actor, scope_digest, request_digest) = match context {
            Some(ctx) => {
                let scope_digest = hosted_scope_digest(&ctx.scope)
                    .map_err(|_| malformed("lifecycle scope digest"))?;
                (ctx.actor, scope_digest, ctx.request_digest)
            }
            None => (
                "lifecycle-worker".to_owned(),
                default_scope_digest,
                logical_digest(operation, logical_input),
            ),
        };
        let intent = OperationIntent {
            operation: operation.to_vec(),
            request_id: request_id.as_bytes().to_vec(),
            subject: self.subject.to_vec(),
            actor: actor.as_bytes().to_vec(),
            request_digest,
        };

        let resolution = executor.resolve_operation(operation, request_id.as_bytes());
        let mut pending_fence = None;
        match resolution {
            Ok(FencedResolution::Committed {
                intent: stored,
                receipt,
            }) => {
                if stored != intent {
                    return Ok(HostOutcome::Conflict);
                }
                let cached_meta = self
                    .cached_service
                    .lock()
                    .map_err(|_| malformed("lifecycle cache lock poisoned"))?
                    .as_ref()
                    .map(|cached| (cached.revision, cached.fence));
                let (expected_revision, expected_fence) = match cached_meta {
                    Some(meta) => meta,
                    None => {
                        let snapshot = store.load(self.subject)?;
                        snapshot
                            .as_ref()
                            .map_or((0, FenceToken::new(0)), |s| (s.revision, s.fence))
                    }
                };
                let retry_request = OperationRequest {
                    intent,
                    objects: Vec::new(),
                    commit: CommitInput {
                        expected_revision,
                        expected_fence,
                        state: receipt.state_digest.to_vec(),
                        result: receipt.result.clone(),
                        audit: receipt.audit_digest.to_vec(),
                        outbox: Vec::new(),
                        quota: Vec::new(),
                        journal_entry: None,
                        journal_backfill: Vec::new(),
                    },
                };
                let success = match executor.execute(retry_request) {
                    Ok(success) => success,
                    Err(failure) => return LifecycleWorker::<S>::map_tx_outcome(failure),
                };
                let mut invalidated = false;
                if let Ok(mut guard) = self.cached_service.lock()
                    && guard.as_ref().is_some_and(|cached| {
                        cached.revision < success.receipt.revision
                            || cached.fence != success.receipt.fence
                    })
                {
                    *guard = None;
                    invalidated = true;
                }
                if invalidated {
                    self.publish_cached_service();
                }
                let local_audit_count = self
                    .operations_audit
                    .lock()
                    .ok()
                    .and_then(|guard| {
                        guard.as_ref().map(|audit| {
                            audit
                                .chains
                                .values()
                                .map(AuditChain::event_count)
                                .sum::<u64>()
                        })
                    })
                    .unwrap_or(0);
                if local_audit_count < success.receipt.revision {
                    self.reload_durable_audit_chains_with_store(store)?;
                }
                return decode_stored_outcome(&success.receipt.result, decode);
            }
            Ok(FencedResolution::Pending {
                intent: stored,
                reservation_fence,
            }) => {
                if stored != intent {
                    return Ok(HostOutcome::Conflict);
                }
                pending_fence = Some(reservation_fence);
            }
            Ok(FencedResolution::Absent) => {}
            Err(failure) => return LifecycleWorker::<S>::map_tx_outcome(failure),
        }

        let mut working = self.snapshot_or_hydrate_service(store)?;
        let expected_revision = working.revision;
        let expected_fence = working.fence;
        working.service.clear_pending_deltas();
        let outcome = match work(&mut working.service, store) {
            Ok(outcome) => outcome,
            Err(err) => {
                self.invalidate_cache_if_at(expected_revision);
                return Err(err);
            }
        };
        if !matches!(outcome, HostOutcome::Accepted(_)) {
            let mutated = !working.service.take_deltas().is_empty();
            if mutated
                || matches!(
                    outcome,
                    HostOutcome::Indeterminate | HostOutcome::Conflict | HostOutcome::Unavailable
                )
            {
                self.invalidate_cache_if_at(expected_revision);
            }
            if let Some(reservation_fence) = pending_fence
                && let Err(failure) = executor.abort_pending_operation(
                    operation,
                    request_id.as_bytes(),
                    reservation_fence,
                )
            {
                return LifecycleWorker::<S>::map_tx_outcome(failure);
            }
            return Ok(outcome);
        }

        let next_revision = match expected_revision.checked_add(1) {
            Some(rev) => rev,
            None => {
                self.invalidate_cache_if_at(expected_revision);
                return Err(malformed("lifecycle revision overflow"));
            }
        };
        let deltas = working.service.take_deltas();
        let should_compact = working.legacy_snapshot
            || (self.compaction_interval > 0
                && next_revision.saturating_sub(working.checkpoint_seq)
                    >= self.compaction_interval);
        let (raw_entry, next_checkpoint_seq, next_chain_hash) = if should_compact {
            let checkpoint = match working.service.encode_checkpoint() {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.invalidate_cache_if_at(expected_revision);
                    return Err(LifecycleError::from(err));
                }
            };
            let chain = next_lifecycle_journal_chain_hash(&[0u8; 48], &checkpoint);
            (checkpoint, next_revision, chain)
        } else {
            let delta_bytes = match HostedArchiveService::encode_deltas(&deltas) {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.invalidate_cache_if_at(expected_revision);
                    return Err(LifecycleError::from(err));
                }
            };
            let chain = next_lifecycle_journal_chain_hash(&working.chain_hash, &delta_bytes);
            (delta_bytes, working.checkpoint_seq, chain)
        };
        let journal_head =
            encode_lifecycle_journal_head(next_checkpoint_seq, next_revision, next_chain_hash);

        let encoded_result = match encode_stored_outcome(&outcome, encode) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.invalidate_cache_if_at(expected_revision);
                return Err(err);
            }
        };
        let subject_digest = sha384(self.subject);
        let state_digest = sha384(&journal_head);
        let effect_digest = lifecycle_effect_digest(&journal_head, &encoded_result);
        let action = match lifecycle_audit_action(operation) {
            Ok(action) => action,
            Err(err) => {
                self.invalidate_cache_if_at(expected_revision);
                return Err(err);
            }
        };

        let (mut scope_chain, event_time_ms) = {
            let guard = self
                .operations_audit
                .lock()
                .map_err(|_| malformed("lifecycle audit lock poisoned"))?;
            let Some(audit_state) = guard.as_ref() else {
                drop(guard);
                self.invalidate_cache_if_at(expected_revision);
                return Err(malformed("lifecycle operations audit absent"));
            };
            let chain = match audit_state.chains.get(&scope_digest) {
                Some(chain) => chain.clone(),
                None => match AuditChain::new(scope_digest) {
                    Ok(chain) => chain,
                    Err(_) => {
                        drop(guard);
                        self.invalidate_cache_if_at(expected_revision);
                        return Err(malformed("lifecycle audit scope"));
                    }
                },
            };
            (chain, audit_state.binding.event_time_ms())
        };
        let fact = AuditEventFact {
            scope_digest,
            actor_alias: operations_actor_alias(&scope_digest, &actor),
            request_digest,
            action,
            subject_digest,
            revision: next_revision,
            outcome: AuditOutcome::Accepted,
            time_ms: event_time_ms,
        };
        let mutation = ScopedMutationFact {
            subject_digest,
            revision: next_revision,
            effect_digest,
        };

        enum CommitOutcome {
            Accepted(Box<TransactionSuccess>),
            InertRetry(Box<TransactionSuccess>),
            Failed(HostedOperationsError),
        }
        let commit_outcome = {
            let mut committer = LifecycleAtomicCommitter {
                executor: &*executor,
                subject_digest,
                intent,
                expected_revision,
                expected_fence,
                state: journal_head,
                state_digest,
                journal_entry: Some(raw_entry),
                result: encoded_result,
                effect_digest,
                success: None,
                inert_retry_success: None,
            };
            let commit_result =
                commit_scoped_mutation(&mut scope_chain, &mut committer, fact, mutation);
            if let Some(inert_success) = committer.inert_retry_success.take() {
                CommitOutcome::InertRetry(Box::new(inert_success))
            } else if let Err(error) = commit_result {
                CommitOutcome::Failed(error)
            } else {
                CommitOutcome::Accepted(Box::new(
                    committer
                        .success
                        .take()
                        .expect("successful atomic lifecycle commit returns success"),
                ))
            }
        };

        match commit_outcome {
            CommitOutcome::Failed(error) => {
                self.invalidate_cache_if_at(expected_revision);
                match error {
                    HostedOperationsError::AuditConflict => Ok(HostOutcome::Conflict),
                    HostedOperationsError::AuditIndeterminate => Ok(HostOutcome::Indeterminate),
                    HostedOperationsError::AuditUnavailable
                    | HostedOperationsError::CapacityExceeded(_) => Ok(HostOutcome::Unavailable),
                    HostedOperationsError::AuditChainMismatchAfterCommit => {
                        Err(LifecycleError::Store(StorageFailure::Corrupted))
                    }
                    HostedOperationsError::InvalidInput(msg) => Err(malformed(msg)),
                    _ => Err(malformed("lifecycle atomic audit commit failure")),
                }
            }
            CommitOutcome::InertRetry(success) => {
                if let Ok(mut guard) = self.cached_service.lock() {
                    *guard = None;
                }
                self.publish_cached_service();
                self.reload_durable_audit_chains_with_store(store)?;
                decode_stored_outcome(&success.receipt.result, decode)
            }
            CommitOutcome::Accepted(success) => {
                working.revision = success.receipt.revision;
                working.fence = success.receipt.fence;
                working.checkpoint_seq = next_checkpoint_seq;
                working.entry_count = next_revision;
                working.chain_hash = next_chain_hash;
                working.legacy_snapshot = false;
                if let Ok(mut guard) = self.cached_service.lock()
                    && guard
                        .as_ref()
                        .is_none_or(|cached| cached.revision < working.revision)
                {
                    *guard = Some(working);
                }
                let mut needs_audit_reload = false;
                if let Ok(mut guard) = self.operations_audit.lock()
                    && let Some(audit_state) = guard.as_mut()
                {
                    if audit_state.applied_revision < next_revision {
                        audit_state.chains.insert(scope_digest, scope_chain);
                        audit_state.applied_revision = next_revision;
                    } else {
                        needs_audit_reload = true;
                    }
                }
                if needs_audit_reload {
                    self.reload_durable_audit_chains_with_store(store)?;
                } else {
                    self.publish_audit_chains();
                }
                self.publish_cached_service();
                Ok(outcome)
            }
        }
    }
}

impl<S> LifecycleWorker<S>
where
    S: HostedStateStore
        + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore
        + Send
        + 'static,
{
    fn shared_refs(&self) -> WorkerSharedRefs<'_> {
        WorkerSharedRefs {
            subject: &self.subject,
            transaction_executor: &self.transaction_executor,
            operations_audit: &self.operations_audit,
            cached_service: &self.cached_service,
            published_service: &self.published_service,
            published_audit_chains: &self.published_audit_chains,
            compaction_interval: self.compaction_interval,
        }
    }

    pub(super) fn mutation_transactional<T>(
        &mut self,
        operation: &[u8],
        request_id: &HostedRequestId,
        logical_input: &[u8],
        work: &LifecycleWork<'_, S, T>,
        encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
        decode: &dyn Fn(&[u8]) -> Result<T, LifecycleError>,
    ) -> Result<HostOutcome<T>, LifecycleError> {
        let context = self
            .pending_context
            .lock()
            .map_err(|_| malformed("lifecycle context lock poisoned"))?
            .take();
        let refs = WorkerSharedRefs {
            subject: &self.subject,
            transaction_executor: &self.transaction_executor,
            operations_audit: &self.operations_audit,
            cached_service: &self.cached_service,
            published_service: &self.published_service,
            published_audit_chains: &self.published_audit_chains,
            compaction_interval: self.compaction_interval,
        };
        refs.mutation_transactional_with_store(
            &mut self.store,
            context,
            operation,
            request_id,
            logical_input,
            work,
            encode,
            decode,
        )
    }
}

impl<S> LifecycleWorker<S>
where
    S: HostedStateStore
        + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore
        + Clone
        + Send
        + 'static,
{
    /// Installs the M8 fenced transaction coordinator using a cloned store
    /// handle so callers holding `&LifecycleWorker<S>` do not need an outer
    /// process-wide mutex.
    pub fn install_transaction_coordinator_shared<T, C>(
        &self,
        store: T,
        coverage: C,
        operations_audit: ControlPlaneOperationsAudit,
    ) -> Result<(), LifecycleError>
    where
        T: FencedTransactionStore + HostedAuditReplay + Send + Sync + 'static,
        C: TransactionCoverage + Send + Sync + 'static,
    {
        let coordinator = TransactionCoordinator::new(store, coverage);
        let mut store_handle = self.store.clone();
        let expected_revision = store_handle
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

    pub(super) fn advance_trusted_time_with_store(
        &self,
        store: &mut S,
        interval: pqvcs_server_foundation::time::TimeIntervalMs,
    ) -> Result<(), LifecycleError> {
        let updated = advance_trusted_time_shared(
            store,
            &self.published_time,
            &self.time_commit_lock,
            interval,
        )?;
        if let Ok(mut guard) = self.cached_time.lock() {
            *guard = Some(updated);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn mutation_shared<T>(
        &self,
        store: &mut S,
        context: LifecycleTransactionContext,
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
            return self.shared_refs().mutation_transactional_with_store(
                store,
                Some(context),
                operation,
                request_id,
                logical_input,
                work,
                encode,
                decode,
            );
        }
        let _legacy_guard = self
            .legacy_write_lock
            .lock()
            .map_err(|_| malformed("lifecycle legacy lock poisoned"))?;
        let input_digest = logical_digest(operation, logical_input);
        let key_input = logical_input.to_vec();
        let mut reserved = false;
        match store.resolve(operation, request_id.as_bytes())? {
            PendingResolution::Absent => {
                match store.reserve_pending(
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
            }
        }
        let refs = self.shared_refs();
        for _ in 0..MAX_COMMIT_ROUNDS {
            let mut working = refs.snapshot_or_hydrate_service(store)?;
            working.service.clear_pending_deltas();
            let outcome = match work(&mut working.service, store) {
                Ok(outcome) => outcome,
                Err(err) => {
                    refs.invalidate_cache_if_at(working.revision);
                    return Err(err);
                }
            };
            let deltas = working.service.take_deltas();
            let changed = !deltas.is_empty()
                || (working.legacy_snapshot
                    && matches!(
                        outcome,
                        HostOutcome::Accepted(_) | HostOutcome::Indeterminate
                    ));
            if changed {
                let after = working
                    .service
                    .encode_state_snapshot()
                    .map_err(LifecycleError::from)?;
                let next_fence = FenceToken::new(working.fence.get().saturating_add(1));
                let audit = logical_digest(b"lifecycle-audit", &after);
                match store.commit(
                    &self.subject,
                    working.revision,
                    working.fence,
                    next_fence,
                    &after,
                    &audit,
                    &[],
                ) {
                    Ok(committed) => {
                        working.revision = committed.revision;
                        working.fence = committed.fence;
                        working.entry_count = committed.revision;
                        working.legacy_snapshot = true;
                        if let Ok(mut guard) = self.cached_service.lock() {
                            *guard = Some(working);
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
                        store.resolve(operation, request_id.as_bytes())?,
                        PendingResolution::Pending { .. }
                    ))
            {
                store.complete_pending(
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
}
