//! Cached archive state, trusted-time high-water cache, and append-only lifecycle journal.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use pqvcs_hosted_store::transaction::{
    CommitInput, FencedResolution, OperationIntent, OperationRequest, TransactionDisposition,
    TransactionFailure, TransactionSuccess,
};
use pqvcs_hosted_store::HostedStateStore;
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{put_u64, Reader};
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted_ops::hosted_operations::{
    commit_scoped_mutation, AuditAtomicCommitter, AuditChain, AuditEvent, AuditEventFact,
    AuditOutcome, HostedOperationsError, ScopedMutationFact,
};
use pqvcs_server_hosted_runtime::hosted_archive::{ExportArtifact, HostedArchiveService};
use pqvcs_server_hosted_runtime::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs_change::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::HostedScope;

use crate::control_plane::FencedOperationExecutor;
use crate::control_plane_audit::{
    control_plane_operations_failure, hosted_scope_digest, operations_actor_alias,
    reload_subject_audit_chains_incremental, AuditReplayError,
};
use crate::lifecycle::{
    decode_stored_outcome, encode_stored_outcome, lifecycle_audit_action, lifecycle_effect_digest,
    logical_digest, malformed, trusted_interval, LifecycleError, LifecycleWork, LifecycleWorker,
    ARCHIVE_TIME_SUBJECT, MAX_COMMIT_ROUNDS,
};

/// Canonical fixed-size lifecycle journal head tag stored in `pqvcs_hosted_store.state`.
pub const LIFECYCLE_JOURNAL_HEAD_TAG: &[u8] = b"pqvcs/hosted-archive-journal-head/v1\0";
const LIFECYCLE_JOURNAL_CHAIN_TAG: &[u8] = b"pqvcs/hosted-archive-journal-chain/v1\0";
/// Fixed byte length of an encoded lifecycle journal head record.
pub const LIFECYCLE_JOURNAL_HEAD_BYTES: usize = LIFECYCLE_JOURNAL_HEAD_TAG.len() + 8 + 8 + 48;
/// Default number of lifecycle mutations between compacted journal checkpoints.
pub const DEFAULT_LIFECYCLE_COMPACTION_INTERVAL: u64 = 256;

#[doc(hidden)]
pub fn next_lifecycle_journal_chain_hash(prev: &[u8; 48], entry_bytes: &[u8]) -> [u8; 48] {
    let mut preimage =
        Vec::with_capacity(LIFECYCLE_JOURNAL_CHAIN_TAG.len() + 48 + 8 + entry_bytes.len());
    preimage.extend_from_slice(LIFECYCLE_JOURNAL_CHAIN_TAG);
    preimage.extend_from_slice(prev);
    put_u64(&mut preimage, entry_bytes.len() as u64);
    preimage.extend_from_slice(entry_bytes);
    sha384(&preimage)
}

#[doc(hidden)]
pub fn encode_lifecycle_journal_head(
    checkpoint_seq: u64,
    entry_count: u64,
    chain_hash: [u8; 48],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LIFECYCLE_JOURNAL_HEAD_BYTES);
    out.extend_from_slice(LIFECYCLE_JOURNAL_HEAD_TAG);
    put_u64(&mut out, checkpoint_seq);
    put_u64(&mut out, entry_count);
    out.extend_from_slice(&chain_hash);
    out
}

fn parse_lifecycle_journal_head(bytes: &[u8]) -> Result<(u64, u64, [u8; 48]), LifecycleError> {
    if bytes.len() != LIFECYCLE_JOURNAL_HEAD_BYTES {
        return Err(LifecycleError::Store(StorageFailure::Corrupted));
    }
    let mut r = Reader::new(bytes);
    r.tag(LIFECYCLE_JOURNAL_HEAD_TAG)
        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
    let checkpoint_seq = r
        .u64()
        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
    let entry_count = r
        .u64()
        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
    let remaining = bytes
        .get(r.pos()..)
        .ok_or(LifecycleError::Store(StorageFailure::Corrupted))?;
    let chain_hash: [u8; 48] = remaining
        .try_into()
        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
    Ok((checkpoint_seq, entry_count, chain_hash))
}

#[doc(hidden)]
pub struct CachedArchiveState {
    pub(super) service: HostedArchiveService,
    #[doc(hidden)]
    pub revision: u64,
    pub(super) fence: FenceToken,
    #[doc(hidden)]
    pub checkpoint_seq: u64,
    #[doc(hidden)]
    pub entry_count: u64,
    #[doc(hidden)]
    pub chain_hash: [u8; 48],
    pub(super) legacy_snapshot: bool,
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct CachedTimeHighWater {
    high_water_ms: u64,
    revision: u64,
    fence: FenceToken,
}

struct LifecycleAtomicCommitter<'a> {
    executor: &'a mut dyn FencedOperationExecutor,
    subject_digest: [u8; 48],
    intent: OperationIntent,
    expected_revision: u64,
    expected_fence: FenceToken,
    state: Vec<u8>,
    state_digest: [u8; 48],
    journal_entry: Option<Vec<u8>>,
    result: Vec<u8>,
    effect_digest: [u8; 48],
    success: Option<TransactionSuccess>,
    inert_retry_success: Option<TransactionSuccess>,
}

impl AuditAtomicCommitter for LifecycleAtomicCommitter<'_> {
    fn commit_mutation_with_audit(
        &mut self,
        mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<pqvcs_server_hosted_ops::hosted_operations::AuditCommitReceipt, HostedOperationsError>
    {
        if self.success.is_some() || self.inert_retry_success.is_some() {
            return Err(HostedOperationsError::InvalidInput(
                "duplicate atomic lifecycle commit",
            ));
        }
        if mutation.subject_digest != self.subject_digest
            || mutation.effect_digest != self.effect_digest
        {
            return Err(HostedOperationsError::InvalidInput(
                "lifecycle mutation effect binding",
            ));
        }
        let audit = audit_event.payload().to_vec();
        let expected_audit_digest = sha384(&audit);
        let tx_request = OperationRequest {
            intent: self.intent.clone(),
            objects: Vec::new(),
            commit: CommitInput {
                expected_revision: self.expected_revision,
                expected_fence: self.expected_fence,
                state: self.state.clone(),
                result: self.result.clone(),
                audit,
                outbox: Vec::new(),
                quota: Vec::new(),
                journal_entry: self.journal_entry.clone(),
                journal_backfill: Vec::new(),
            },
        };
        let success = self
            .executor
            .execute(tx_request)
            .map_err(control_plane_operations_failure)?;
        if success.disposition == TransactionDisposition::InertRetry {
            self.inert_retry_success = Some(success);
            return Err(HostedOperationsError::AuditIndeterminate);
        }
        if success.receipt.revision != mutation.revision
            || success.receipt.audit_digest != expected_audit_digest
            || success.receipt.state_digest != self.state_digest
            || success.receipt.result != self.result
        {
            return Err(HostedOperationsError::AuditChainMismatchAfterCommit);
        }
        let receipt = pqvcs_server_hosted_ops::hosted_operations::AuditCommitReceipt {
            commit_sequence: success.receipt.revision,
        };
        self.success = Some(success);
        Ok(receipt)
    }
}

pub(super) type PublishedArchiveService = Arc<RwLock<Option<(u64, Arc<HostedArchiveService>)>>>;

/// Shared read-only handle for concurrent [`LifecycleWorker`] export
/// downloads and audit-chain snapshots without acquiring the mutation mutex.
#[derive(Clone)]
pub struct LifecycleReadHandle<S> {
    pub(super) store: S,
    pub(super) subject: Vec<u8>,
    pub(super) published_service: PublishedArchiveService,
    pub(super) published_time: Arc<RwLock<Option<CachedTimeHighWater>>>,
    pub(super) time_commit_lock: Arc<Mutex<()>>,
    pub(super) published_audit_chains: Arc<RwLock<BTreeMap<[u8; 48], AuditChain>>>,
}

impl<S> LifecycleReadHandle<S>
where
    S: HostedStateStore + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore + Clone,
{
    /// Returns a snapshot of the latest published lifecycle audit chains.
    pub fn audit_chains(&self) -> BTreeMap<[u8; 48], AuditChain> {
        self.published_audit_chains
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Downloads a frozen export using a shared read snapshot of the archive
    /// service and a cloned store handle (sharing `PgHostedStore`'s internal
    /// connection pool) without blocking on in-flight lifecycle mutations.
    pub fn download_export_checked(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        export_request_id: &HostedRequestId,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        let interval = trusted_interval(time)?;
        let mut store = self.store.clone();
        advance_trusted_time_shared(
            &mut store,
            &self.published_time,
            &self.time_commit_lock,
            interval,
        )?;
        let service = self.load_or_hydrate_service(&mut store)?;
        Ok(service.download_export(
            caller,
            scope,
            export_request_id,
            interval.end_ms(),
            scope_service,
            &mut store,
        ))
    }

    fn load_or_hydrate_service(
        &self,
        store: &mut S,
    ) -> Result<Arc<HostedArchiveService>, LifecycleError> {
        if let Ok(guard) = self.published_service.read()
            && let Some((_, service)) = guard.as_ref()
        {
            return Ok(Arc::clone(service));
        }
        let hydrated = hydrate_service_from_store(store, &self.subject)?;
        let revision = hydrated.revision;
        let service = Arc::new(hydrated.service);
        if let Ok(mut guard) = self.published_service.write() {
            let should_install = guard
                .as_ref()
                .is_none_or(|(current_rev, _)| *current_rev < revision);
            if should_install {
                *guard = Some((revision, Arc::clone(&service)));
            } else if let Some((_, existing)) = guard.as_ref() {
                return Ok(Arc::clone(existing));
            }
        }
        Ok(service)
    }
}

fn hydrate_service_from_store<S>(
    store: &mut S,
    subject: &[u8],
) -> Result<CachedArchiveState, LifecycleError>
where
    S: HostedStateStore + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore,
{
    let min_sequence = match store.load(subject)? {
        Some(head) if head.bytes.starts_with(LIFECYCLE_JOURNAL_HEAD_TAG) => {
            let (checkpoint_seq, entry_count, _) = parse_lifecycle_journal_head(&head.bytes)?;
            if entry_count == 0 {
                0
            } else {
                checkpoint_seq
            }
        }
        Some(_) | None => 0,
    };
    match store.load_journal_from(subject, min_sequence)? {
        None => {
            let mut service = HostedArchiveService::new();
            service.enable_delta_capture();
            Ok(CachedArchiveState {
                service,
                revision: 0,
                fence: FenceToken::new(0),
                checkpoint_seq: 0,
                entry_count: 0,
                chain_hash: [0u8; 48],
                legacy_snapshot: false,
            })
        }
        Some(snapshot) if snapshot.head.bytes.starts_with(LIFECYCLE_JOURNAL_HEAD_TAG) => {
            let (checkpoint_seq, entry_count, expected_chain_hash) =
                parse_lifecycle_journal_head(&snapshot.head.bytes)?;
            if entry_count != snapshot.head.revision {
                return Err(LifecycleError::Store(StorageFailure::Corrupted));
            }
            if entry_count == 0 {
                if checkpoint_seq != 0
                    || expected_chain_hash != [0u8; 48]
                    || !snapshot.entries.is_empty()
                {
                    return Err(LifecycleError::Store(StorageFailure::Corrupted));
                }
                let mut service = HostedArchiveService::new();
                service.enable_delta_capture();
                return Ok(CachedArchiveState {
                    service,
                    revision: snapshot.head.revision,
                    fence: snapshot.head.fence,
                    checkpoint_seq: 0,
                    entry_count: 0,
                    chain_hash: [0u8; 48],
                    legacy_snapshot: false,
                });
            }

            let mut service;
            let mut chain_hash = [0u8; 48];
            let mut last_seq;
            let mut iter = snapshot.entries.into_iter().peekable();

            if checkpoint_seq > 0 {
                while iter.peek().is_some_and(|e| e.sequence < checkpoint_seq) {
                    iter.next();
                }
                let Some(cp_entry) = iter.next() else {
                    return Err(LifecycleError::Store(StorageFailure::Corrupted));
                };
                if cp_entry.sequence != checkpoint_seq {
                    return Err(LifecycleError::Store(StorageFailure::Corrupted));
                }
                service = HostedArchiveService::decode_checkpoint(&cp_entry.payload)
                    .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
                chain_hash = next_lifecycle_journal_chain_hash(&chain_hash, &cp_entry.payload);
                last_seq = checkpoint_seq;
            } else {
                if iter.peek().is_none() {
                    return Err(LifecycleError::Store(StorageFailure::Corrupted));
                }
                service = HostedArchiveService::new();
                last_seq = 0;
            }

            for entry in iter {
                if entry.sequence <= last_seq {
                    return Err(LifecycleError::Store(StorageFailure::Corrupted));
                }
                last_seq = entry.sequence;
                chain_hash = next_lifecycle_journal_chain_hash(&chain_hash, &entry.payload);
                let deltas = HostedArchiveService::decode_deltas(&entry.payload)
                    .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
                for delta in &deltas {
                    service
                        .apply_delta(delta)
                        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
                }
            }

            if last_seq != entry_count || chain_hash != expected_chain_hash {
                return Err(LifecycleError::Store(StorageFailure::Corrupted));
            }
            service.enable_delta_capture();
            Ok(CachedArchiveState {
                service,
                revision: snapshot.head.revision,
                fence: snapshot.head.fence,
                checkpoint_seq,
                entry_count,
                chain_hash,
                legacy_snapshot: false,
            })
        }
        Some(snapshot) => {
            if !snapshot.entries.is_empty() {
                return Err(LifecycleError::Store(StorageFailure::Corrupted));
            }
            let mut service = HostedArchiveService::decode_state_snapshot(&snapshot.head.bytes)?;
            service.migrate_legacy_exports(store)?;
            service.enable_delta_capture();
            Ok(CachedArchiveState {
                service,
                revision: snapshot.head.revision,
                fence: snapshot.head.fence,
                checkpoint_seq: 0,
                entry_count: snapshot.head.revision,
                chain_hash: [0u8; 48],
                legacy_snapshot: true,
            })
        }
    }
}

fn load_time_high_water_from_store<S: HostedStateStore>(
    store: &mut S,
) -> Result<(u64, Option<pqvcs_hosted_store::StateSnapshot>), LifecycleError> {
    match store.load(ARCHIVE_TIME_SUBJECT)? {
        Some(snapshot) => {
            let bytes: [u8; 8] = snapshot
                .bytes
                .as_slice()
                .try_into()
                .map_err(|_| malformed("service time high-water"))?;
            Ok((u64::from_be_bytes(bytes), Some(snapshot)))
        }
        None => Ok((0, None)),
    }
}

fn advance_trusted_time_shared<S: HostedStateStore>(
    store: &mut S,
    published_time: &RwLock<Option<CachedTimeHighWater>>,
    time_commit_lock: &Mutex<()>,
    interval: pqvcs_server_foundation::time::TimeIntervalMs,
) -> Result<CachedTimeHighWater, LifecycleError> {
    if let Ok(guard) = published_time.read()
        && let Some(cached) = *guard
    {
        if interval.end_ms() < cached.high_water_ms {
            return Err(LifecycleError::TimeRegressed);
        }
        if interval.end_ms() == cached.high_water_ms {
            return Ok(cached);
        }
    }
    let _commit_guard = time_commit_lock
        .lock()
        .map_err(|_| LifecycleError::Store(StorageFailure::Busy))?;
    for _ in 0..MAX_COMMIT_ROUNDS {
        let cached_opt = published_time
            .read()
            .map_err(|_| LifecycleError::Store(StorageFailure::Busy))?
            .as_ref()
            .copied();
        let (high_water, revision, fence, has_snapshot) = match cached_opt {
            Some(cached) => (cached.high_water_ms, cached.revision, cached.fence, true),
            None => {
                let (high_water, snapshot) = load_time_high_water_from_store(store)?;
                match snapshot {
                    Some(state) => {
                        let loaded = CachedTimeHighWater {
                            high_water_ms: high_water,
                            revision: state.revision,
                            fence: state.fence,
                        };
                        if let Ok(mut w) = published_time.write() {
                            *w = Some(loaded);
                        }
                        (high_water, state.revision, state.fence, true)
                    }
                    None => (0, 0, FenceToken::new(0), false),
                }
            }
        };
        if interval.end_ms() < high_water {
            return Err(LifecycleError::TimeRegressed);
        }
        let next_high_water = high_water.max(interval.end_ms());
        if next_high_water == high_water && has_snapshot {
            return Ok(CachedTimeHighWater {
                high_water_ms: high_water,
                revision,
                fence,
            });
        }
        let next_fence = FenceToken::new(fence.get().saturating_add(1));
        let bytes = next_high_water.to_be_bytes();
        let audit = logical_digest(b"lifecycle-time-audit", &bytes);
        match store.commit(
            ARCHIVE_TIME_SUBJECT,
            revision,
            fence,
            next_fence,
            &bytes,
            &audit,
            &[],
        ) {
            Ok(committed) => {
                let updated = CachedTimeHighWater {
                    high_water_ms: next_high_water,
                    revision: committed.revision,
                    fence: committed.fence,
                };
                if let Ok(mut w) = published_time.write() {
                    *w = Some(updated);
                }
                return Ok(updated);
            }
            Err(
                StorageFailure::GenerationMismatch { .. } | StorageFailure::FenceMismatch { .. },
            ) => {
                if let Ok(mut w) = published_time.write() {
                    *w = None;
                }
                continue;
            }
            Err(error) => {
                if let Ok(mut w) = published_time.write() {
                    *w = None;
                }
                return Err(LifecycleError::Store(error));
            }
        }
    }
    Err(LifecycleError::Store(StorageFailure::Busy))
}

impl<S> LifecycleWorker<S>
where
    S: HostedStateStore + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore,
{
    pub(super) fn publish_cached_service(&self) {
        if let Ok(mut guard) = self.published_service.write() {
            *guard = self
                .cached_service
                .as_ref()
                .map(|cached| (cached.revision, Arc::new(cached.service.clone())));
        }
    }

    pub(super) fn publish_audit_chains(&self) {
        if let Ok(mut guard) = self.published_audit_chains.write() {
            *guard = self
                .operations_audit
                .as_ref()
                .map(|state| state.chains.clone())
                .unwrap_or_default();
        }
    }

    #[doc(hidden)]
    pub fn hydrate_service(&mut self) -> Result<CachedArchiveState, LifecycleError> {
        hydrate_service_from_store(&mut self.store, &self.subject)
    }

    #[doc(hidden)]
    pub fn store_ref(&self) -> &S {
        &self.store
    }

    pub(super) fn ensure_cached_service(&mut self) -> Result<(), LifecycleError> {
        if self.cached_service.is_none() {
            self.cached_service = Some(self.hydrate_service()?);
            self.publish_cached_service();
        }
        Ok(())
    }

    /// Persistently advances the trusted-time high-water mark before a checked
    /// lifecycle operation. An interval ending before the durable high-water
    /// mark is a regression and fails closed before any byte is released or
    /// any purge reservation is created. Overlapping intervals are permitted;
    /// only their maximum end advances the mark.
    pub(super) fn advance_trusted_time(
        &mut self,
        interval: pqvcs_server_foundation::time::TimeIntervalMs,
    ) -> Result<(), LifecycleError> {
        let updated = advance_trusted_time_shared(
            &mut self.store,
            &self.published_time,
            &self.time_commit_lock,
            interval,
        )?;
        self.cached_time = Some(updated);
        Ok(())
    }

    fn reload_durable_audit_chains(&mut self) -> Result<(), LifecycleError> {
        let Some(audit_state) = self.operations_audit.as_ref() else {
            return Ok(());
        };
        let expected_revision = self
            .store
            .load(&self.subject)?
            .map_or(0, |snapshot| snapshot.revision);
        let executor = self
            .transaction_executor
            .as_mut()
            .ok_or_else(|| malformed("lifecycle transaction executor absent"))?;
        let replayed = reload_subject_audit_chains_incremental(
            &self.subject,
            audit_state,
            &mut **executor,
            expected_revision,
        )
        .map_err(|err| match err {
            AuditReplayError::Store(e) => LifecycleError::Store(e),
            AuditReplayError::Validation(msg) => malformed(msg),
        })?;
        if let Some(audit_state) = self.operations_audit.as_mut() {
            audit_state.chains = replayed.chains;
            audit_state.last_audit_id = replayed.last_audit_id;
            audit_state.applied_revision = replayed.applied_revision;
        }
        self.publish_audit_chains();
        Ok(())
    }

    fn map_tx_outcome<T>(error: TransactionFailure) -> Result<HostOutcome<T>, LifecycleError> {
        match error {
            TransactionFailure::Conflict(_) => Ok(HostOutcome::Conflict),
            TransactionFailure::Indeterminate => Ok(HostOutcome::Indeterminate),
            TransactionFailure::QuotaExceeded | TransactionFailure::Unavailable => {
                Ok(HostOutcome::Unavailable)
            }
            TransactionFailure::InvalidInput(message) => Err(malformed(message)),
            TransactionFailure::Corrupted => Err(LifecycleError::Store(StorageFailure::Corrupted)),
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
        let context = self.pending_context.take();
        let default_scope_digest = self
            .operations_audit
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
            subject: self.subject.clone(),
            actor: actor.as_bytes().to_vec(),
            request_digest,
        };

        let resolution = self
            .transaction_executor
            .as_mut()
            .expect("transactional executor checked")
            .resolve_operation(operation, request_id.as_bytes());
        let mut pending_fence = None;
        match resolution {
            Ok(FencedResolution::Committed {
                intent: stored,
                receipt,
            }) => {
                if stored != intent {
                    return Ok(HostOutcome::Conflict);
                }
                let (expected_revision, expected_fence) =
                    if let Some(cached) = self.cached_service.as_ref() {
                        (cached.revision, cached.fence)
                    } else {
                        let snapshot = self.store.load(&self.subject)?;
                        snapshot
                            .as_ref()
                            .map_or((0, FenceToken::new(0)), |s| (s.revision, s.fence))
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
                let success = match self
                    .transaction_executor
                    .as_mut()
                    .expect("transactional executor checked")
                    .execute(retry_request)
                {
                    Ok(success) => success,
                    Err(failure) => return Self::map_tx_outcome(failure),
                };
                if self.cached_service.as_ref().is_some_and(|cached| {
                    cached.revision < success.receipt.revision
                        || cached.fence != success.receipt.fence
                }) {
                    self.cached_service = None;
                    self.publish_cached_service();
                }
                let local_audit_count = self
                    .operations_audit
                    .as_ref()
                    .map(|audit| {
                        audit
                            .chains
                            .values()
                            .map(AuditChain::event_count)
                            .sum::<u64>()
                    })
                    .unwrap_or(0);
                if local_audit_count < success.receipt.revision {
                    self.reload_durable_audit_chains()?;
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
            Err(failure) => return Self::map_tx_outcome(failure),
        }

        self.ensure_cached_service()?;
        let outcome = {
            let cached = self
                .cached_service
                .as_mut()
                .expect("cached service hydrated");
            cached.service.clear_pending_deltas();
            match work(&mut cached.service, &mut self.store) {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.cached_service = None;
                    return Err(err);
                }
            }
        };
        if !matches!(outcome, HostOutcome::Accepted(_)) {
            let mutated = !self
                .cached_service
                .as_mut()
                .expect("cached service hydrated")
                .service
                .take_deltas()
                .is_empty();
            if mutated
                || matches!(
                    outcome,
                    HostOutcome::Indeterminate | HostOutcome::Conflict | HostOutcome::Unavailable
                )
            {
                self.cached_service = None;
            }
            if let Some(reservation_fence) = pending_fence
                && let Err(failure) = self
                    .transaction_executor
                    .as_mut()
                    .expect("transactional executor checked")
                    .abort_pending_operation(operation, request_id.as_bytes(), reservation_fence)
            {
                return Self::map_tx_outcome(failure);
            }
            return Ok(outcome);
        }

        let (
            expected_revision,
            expected_fence,
            next_revision,
            next_checkpoint_seq,
            next_chain_hash,
            journal_head,
            raw_entry,
        ) = {
            let cached = self
                .cached_service
                .as_mut()
                .expect("cached service hydrated");
            let expected_revision = cached.revision;
            let expected_fence = cached.fence;
            let next_revision = match expected_revision.checked_add(1) {
                Some(rev) => rev,
                None => {
                    self.cached_service = None;
                    return Err(malformed("lifecycle revision overflow"));
                }
            };
            let deltas = cached.service.take_deltas();
            let should_compact = cached.legacy_snapshot
                || (self.compaction_interval > 0
                    && next_revision.saturating_sub(cached.checkpoint_seq)
                        >= self.compaction_interval);
            let (raw_entry, next_checkpoint_seq, next_chain_hash) = if should_compact {
                let checkpoint = match cached.service.encode_checkpoint() {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        self.cached_service = None;
                        return Err(LifecycleError::from(err));
                    }
                };
                let chain = next_lifecycle_journal_chain_hash(&[0u8; 48], &checkpoint);
                (checkpoint, next_revision, chain)
            } else {
                let delta_bytes = match HostedArchiveService::encode_deltas(&deltas) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        self.cached_service = None;
                        return Err(LifecycleError::from(err));
                    }
                };
                let chain = next_lifecycle_journal_chain_hash(&cached.chain_hash, &delta_bytes);
                (delta_bytes, cached.checkpoint_seq, chain)
            };
            let head =
                encode_lifecycle_journal_head(next_checkpoint_seq, next_revision, next_chain_hash);
            (
                expected_revision,
                expected_fence,
                next_revision,
                next_checkpoint_seq,
                next_chain_hash,
                head,
                raw_entry,
            )
        };

        let encoded_result = match encode_stored_outcome(&outcome, encode) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.cached_service = None;
                return Err(err);
            }
        };
        let subject_digest = sha384(&self.subject);
        let state_digest = sha384(&journal_head);
        let effect_digest = lifecycle_effect_digest(&journal_head, &encoded_result);
        let action = match lifecycle_audit_action(operation) {
            Ok(action) => action,
            Err(err) => {
                self.cached_service = None;
                return Err(err);
            }
        };

        let Some(audit_state) = self.operations_audit.as_mut() else {
            self.cached_service = None;
            return Err(malformed("lifecycle operations audit absent"));
        };
        let mut scope_chain = match audit_state.chains.get(&scope_digest) {
            Some(chain) => chain.clone(),
            None => match AuditChain::new(scope_digest) {
                Ok(chain) => chain,
                Err(_) => {
                    self.cached_service = None;
                    return Err(malformed("lifecycle audit scope"));
                }
            },
        };
        let fact = AuditEventFact {
            scope_digest,
            actor_alias: operations_actor_alias(&scope_digest, &actor),
            request_digest,
            action,
            subject_digest,
            revision: next_revision,
            outcome: AuditOutcome::Accepted,
            time_ms: audit_state.binding.event_time_ms(),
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
            let executor = self
                .transaction_executor
                .as_mut()
                .expect("transactional executor checked");
            let mut committer = LifecycleAtomicCommitter {
                executor: &mut **executor,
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
                audit_state.chains.insert(scope_digest, scope_chain);
                audit_state.applied_revision = next_revision;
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
                self.cached_service = None;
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
                self.cached_service = None;
                self.publish_cached_service();
                self.reload_durable_audit_chains()?;
                decode_stored_outcome(&success.receipt.result, decode)
            }
            CommitOutcome::Accepted(success) => {
                if let Some(cached) = self.cached_service.as_mut() {
                    cached.revision = success.receipt.revision;
                    cached.fence = success.receipt.fence;
                    cached.checkpoint_seq = next_checkpoint_seq;
                    cached.entry_count = next_revision;
                    cached.chain_hash = next_chain_hash;
                    cached.legacy_snapshot = false;
                }
                self.publish_cached_service();
                self.publish_audit_chains();
                Ok(outcome)
            }
        }
    }
}
