//! Shared in-memory transactional + legacy lifecycle store with optional
//! `read_export_package` hook for deterministic lock-release and concurrency
//! tests.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use pqvcs_hosted_service::lifecycle_journal::{
    encode_lifecycle_journal_head, next_lifecycle_journal_chain_hash,
};
use pqvcs_hosted_service::ARCHIVE_STATE_SUBJECT;
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore, ImmutableObject,
    ImmutableWriteReceipt, OperationIntent, TransactionCoverage,
};
use pqvcs_hosted_store::{
    HostedAuditReplay, HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution,
    StateCommit, StateSnapshot,
};
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::{FenceToken, StoragePath};
use pqvcs_server_hosted_runtime::hosted_archive::{HostedArchiveService, HostedArchiveStore};
use pqvcs_server_proofs_change::change_proof::sha384;
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_wire::hosted_enrollment::HostedScope;

use crate::support::test_store;

type LegacyPendingMap = BTreeMap<(Vec<u8>, Vec<u8>), ([u8; 48], Option<Vec<u8>>)>;

#[derive(Default)]
struct SharedStateInner {
    state: BTreeMap<Vec<u8>, StateSnapshot>,
    journal: BTreeMap<u64, Vec<u8>>,
    audit_rows: Vec<Vec<u8>>,
    fence_seq: u64,
    pending: BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, u64)>,
    committed: BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, FencedCommitReceipt)>,
    legacy_pending: LegacyPendingMap,
    archive: SimArchiveStore,
    read_export_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[derive(Clone, Default)]
pub(crate) struct SharedReadStateStore {
    inner: Arc<Mutex<SharedStateInner>>,
}

impl fmt::Debug for SharedReadStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedReadStateStore").finish()
    }
}

impl SharedReadStateStore {
    pub(crate) fn set_read_export_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.inner.lock().unwrap().read_export_hook = hook;
    }

    pub(crate) fn tamper_export_blob(&self, scope: &HostedScope, digest: [u8; 48]) {
        let mut guard = self.inner.lock().unwrap();
        let mut bytes = guard.archive.read_export_package(scope, &digest).unwrap();
        bytes[0] ^= 0xff;
        guard.archive.delete_export_package(scope, &digest).unwrap();
        guard
            .archive
            .publish_export_no_replace(scope, &digest, &bytes)
            .unwrap();
    }

    pub(crate) fn seed_checkpoint_and_export(
        &self,
        service: &HostedArchiveService,
        scope: &HostedScope,
        export_digest: [u8; 48],
        export_bytes: Vec<u8>,
    ) {
        let checkpoint = service.encode_checkpoint().unwrap();
        let chain_hash = next_lifecycle_journal_chain_hash(&[0u8; 48], &checkpoint);
        let head = encode_lifecycle_journal_head(1, 1, chain_hash);
        let mut guard = self.inner.lock().unwrap();
        guard.fence_seq = 1;
        guard.state.insert(
            ARCHIVE_STATE_SUBJECT.to_vec(),
            StateSnapshot {
                revision: 1,
                fence: FenceToken::new(1),
                bytes: head,
            },
        );
        guard.journal.insert(1, checkpoint);
        guard
            .archive
            .publish_export_no_replace(scope, &export_digest, &export_bytes)
            .unwrap();
    }
}

impl HostedStateStore for SharedReadStateStore {
    fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        Ok(self.inner.lock().unwrap().state.get(subject).cloned())
    }

    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        self.load_journal_from(subject, 0)
    }

    fn load_journal_from(
        &mut self,
        subject: &[u8],
        min_sequence: u64,
    ) -> Result<Option<JournalSnapshot>, StorageFailure> {
        let guard = self.inner.lock().unwrap();
        let Some(head) = guard.state.get(subject).cloned() else {
            return Ok(None);
        };
        let entries = guard
            .journal
            .range(min_sequence..)
            .map(|(&sequence, payload)| JournalEntry {
                sequence,
                payload: payload.clone(),
            })
            .collect();
        Ok(Some(JournalSnapshot { head, entries }))
    }

    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let mut guard = self.inner.lock().unwrap();
        let (cur_rev, cur_fence) = guard
            .state
            .get(subject)
            .map_or((0, FenceToken::new(0)), |s| (s.revision, s.fence));
        if cur_rev != expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: cur_rev,
            });
        }
        if cur_fence != expected_fence {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: cur_fence.get(),
            });
        }
        let next_rev = cur_rev + 1;
        guard.state.insert(
            subject.to_vec(),
            StateSnapshot {
                revision: next_rev,
                fence: next_fence,
                bytes: state.to_vec(),
            },
        );
        Ok(StateCommit {
            revision: next_rev,
            fence: next_fence,
        })
    }

    fn append_journal(
        &mut self,
        _subject: &[u8],
        _expected_revision: u64,
        _expected_fence: FenceToken,
        _next_fence: FenceToken,
        _head: &[u8],
        _event: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        Err(StorageFailure::PermissionDenied)
    }

    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        let guard = self.inner.lock().unwrap();
        Ok(
            match guard
                .legacy_pending
                .get(&(operation.to_vec(), request_id.to_vec()))
            {
                None => PendingResolution::Absent,
                Some((digest, None)) => PendingResolution::Pending {
                    request_digest: *digest,
                },
                Some((digest, Some(result))) => PendingResolution::Completed {
                    request_digest: *digest,
                    result: result.clone(),
                },
            },
        )
    }

    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        _key_input: &[u8],
        request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        let mut guard = self.inner.lock().unwrap();
        let key = (operation.to_vec(), request_id.to_vec());
        if guard.legacy_pending.contains_key(&key) {
            return Err(StorageFailure::AlreadyExists);
        }
        guard.legacy_pending.insert(key, (request_digest, None));
        Ok(())
    }

    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        request_digest: [u8; 48],
        result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        let mut guard = self.inner.lock().unwrap();
        guard.legacy_pending.insert(
            (operation.to_vec(), request_id.to_vec()),
            (request_digest, Some(result.to_vec())),
        );
        Ok(())
    }
}

impl HostedArchiveStore for SharedReadStateStore {
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .stage_package(scope, id, bytes)
    }

    fn sync_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .sync_staged_package(scope, id)
    }

    fn read_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .read_staged_package(scope, id)
    }

    fn publish_package_no_replace(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .publish_package_no_replace(scope, id, bytes)
    }

    fn sync_package_parent(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .sync_package_parent(scope, id)
    }

    fn read_published_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .read_published_package(scope, id)
    }

    fn delete_package(&mut self, scope: &HostedScope, id: &[u8; 48]) -> Result<(), StorageFailure> {
        self.inner.lock().unwrap().archive.delete_package(scope, id)
    }

    fn publish_export_no_replace(
        &mut self,
        scope: &HostedScope,
        digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .publish_export_no_replace(scope, digest, bytes)
    }

    fn read_export_package(
        &mut self,
        scope: &HostedScope,
        digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        let hook = self.inner.lock().unwrap().read_export_hook.clone();
        if let Some(hook) = hook {
            hook();
        }
        self.inner
            .lock()
            .unwrap()
            .archive
            .read_export_package(scope, digest)
    }

    fn delete_export_package(
        &mut self,
        scope: &HostedScope,
        digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .delete_export_package(scope, digest)
    }
}

impl HostedAuditReplay for SharedReadStateStore {
    fn read_audit_payloads(&mut self, _subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
        Ok(self.inner.lock().unwrap().audit_rows.clone())
    }
}

impl FencedTransactionStore for SharedReadStateStore {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        let guard = self.inner.lock().unwrap();
        let key = (operation.to_vec(), request_id.to_vec());
        if let Some((intent, receipt)) = guard.committed.get(&key) {
            return Ok(FencedResolution::Committed {
                intent: intent.clone(),
                receipt: Box::new(receipt.clone()),
            });
        }
        if let Some((intent, fence)) = guard.pending.get(&key) {
            return Ok(FencedResolution::Pending {
                intent: intent.clone(),
                reservation_fence: *fence,
            });
        }
        Ok(FencedResolution::Absent)
    }

    fn reserve_operation(
        &mut self,
        intent: &OperationIntent,
        commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        let mut guard = self.inner.lock().unwrap();
        let (rev, fence) = guard
            .state
            .get(&intent.subject)
            .map_or((0, 0), |s| (s.revision, s.fence.get()));
        if rev != commit.expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: commit.expected_revision,
                actual: rev,
            });
        }
        if fence != commit.expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: commit.expected_fence.get(),
                actual: fence,
            });
        }
        guard.fence_seq += 1;
        let res_fence = guard.fence_seq;
        let key = (intent.operation.clone(), intent.request_id.clone());
        guard.pending.insert(key, (intent.clone(), res_fence));
        Ok(())
    }

    fn abort_pending_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        reservation_fence: u64,
    ) -> Result<(), StorageFailure> {
        let mut guard = self.inner.lock().unwrap();
        let key = (operation.to_vec(), request_id.to_vec());
        if let Some((_, fence)) = guard.pending.get(&key)
            && *fence == reservation_fence
        {
            guard.pending.remove(&key);
        }
        Ok(())
    }

    fn write_no_replace(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<ImmutableWriteReceipt, StorageFailure> {
        test_store::stub_write_no_replace(path, bytes)
    }

    fn delete_no_replace(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        test_store::stub_delete_no_replace(path, generation, fence)
    }

    fn commit_operation(
        &mut self,
        intent: &OperationIntent,
        _objects: &[ImmutableObject],
        commit: &CommitInput,
    ) -> Result<FencedCommitReceipt, StorageFailure> {
        let mut guard = self.inner.lock().unwrap();
        let (cur_rev, cur_fence) = guard
            .state
            .get(&intent.subject)
            .map_or((0, 0), |s| (s.revision, s.fence.get()));
        if cur_rev != commit.expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: commit.expected_revision,
                actual: cur_rev,
            });
        }
        if cur_fence != commit.expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: commit.expected_fence.get(),
                actual: cur_fence,
            });
        }
        guard.fence_seq += 1;
        let next_rev = cur_rev + 1;
        let next_fence = FenceToken::new(guard.fence_seq);
        guard.state.insert(
            intent.subject.clone(),
            StateSnapshot {
                revision: next_rev,
                fence: next_fence,
                bytes: commit.state.clone(),
            },
        );
        if let Some(entry) = &commit.journal_entry {
            guard.journal.insert(next_rev, entry.clone());
        }
        guard.audit_rows.push(commit.audit.clone());
        let receipt = FencedCommitReceipt {
            revision: next_rev,
            fence: next_fence,
            result: commit.result.clone(),
            state_digest: sha384(&commit.state),
            audit_digest: sha384(&commit.audit),
            outbox_digest: [0; 48],
            quota_digest: [0; 48],
            effect_digest: sha384(&commit.state),
        };
        let key = (intent.operation.clone(), intent.request_id.clone());
        guard.pending.remove(&key);
        guard
            .committed
            .insert(key, (intent.clone(), receipt.clone()));
        Ok(receipt)
    }
}

#[derive(Clone)]
pub(crate) struct AllowAllCoverage;

impl TransactionCoverage for AllowAllCoverage {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        Ok(true)
    }
}
