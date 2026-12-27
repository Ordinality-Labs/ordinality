//! Regression tests for composite-indexed incremental audit cursor reload and
//! fail-closed fallback across control-plane and lifecycle transactional paths.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pqvcs_hosted_net::HostedResponse;
use pqvcs_hosted_service::{
    hosted_scope_digest, ControlPlaneOperationsAudit, ControlPlaneService,
    LifecycleTransactionContext, LifecycleWorker,
};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore, ImmutableObject,
    ImmutableWriteReceipt, OperationIntent, TransactionCoverage,
};
use pqvcs_hosted_store::{
    HostedAuditReplay, HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution,
    StateCommit, StateSnapshot,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_server_error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{FenceToken, StoragePath};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted_ops::hosted_operations::AuditChain;
use pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore;
use pqvcs_server_hosted_runtime::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted_runtime::hosted_scope::HostOutcome;
use pqvcs_server_proofs_change::change_proof::sha384;
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};

use crate::support::control_plane_harness::preview;
use crate::support::exit_harness::{
    default_exit_client_grants, exit_fixture, EXIT_CANCEL_EXPORT_LONG, EXIT_NOW,
};
use crate::support::test_store::{self, expected, input, request};

const AUDIT_SCOPE_DIGEST: [u8; 48] = [0x42; 48];
const AUDIT_COMMIT_TIME_MS: u64 = 1_000;
const AUDIT_ID_STRIDE: i64 = 100;

fn unavailable() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
}

fn audit_binding() -> ControlPlaneOperationsAudit {
    ControlPlaneOperationsAudit::new(AUDIT_SCOPE_DIGEST, AUDIT_COMMIT_TIME_MS).unwrap()
}

fn chain_summary(chains: &BTreeMap<[u8; 48], AuditChain>) -> BTreeMap<[u8; 48], ([u8; 48], u64)> {
    chains
        .iter()
        .map(|(scope, chain)| (*scope, (*chain.head_digest(), chain.event_count())))
        .collect()
}

#[derive(Clone, Default)]
struct AlwaysCovered;

impl TransactionCoverage for AlwaysCovered {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        Ok(true)
    }
}

#[derive(Clone, Debug)]
enum NextIncrementalFault {
    DropFirstRow,
    NonMonotonicCursor,
    CorruptPayload,
}

type IntentKey = (Vec<u8>, Vec<u8>);
type IntentRow = (OperationIntent, Option<FencedCommitReceipt>);

#[derive(Default, Debug)]
struct CursorStoreInner {
    states: BTreeMap<Vec<u8>, (u64, u64, Vec<u8>)>,
    journal: BTreeMap<Vec<u8>, BTreeMap<u64, Vec<u8>>>,
    archive: SimArchiveStore,
    intents: BTreeMap<IntentKey, IntentRow>,
    /// Realistic non-contiguous `(subject, audit_id, payload)` rows simulating
    /// multi-tenant `BIGSERIAL` interleaving across subjects.
    audits: Vec<(Vec<u8>, i64, Vec<u8>)>,
    next_audit_id: i64,
    after_calls: Vec<(i64, usize)>,
    full_calls: usize,
    next_incremental_fault: Option<NextIncrementalFault>,
}

#[derive(Clone, Default, Debug)]
struct CursorTrackingStore {
    inner: Arc<Mutex<CursorStoreInner>>,
}

impl CursorTrackingStore {
    fn take_after_calls(&self) -> Vec<(i64, usize)> {
        std::mem::take(&mut self.inner.lock().unwrap().after_calls)
    }

    fn take_full_calls(&self) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let count = inner.full_calls;
        inner.full_calls = 0;
        count
    }

    fn set_next_incremental_fault(&self, fault: NextIncrementalFault) {
        self.inner.lock().unwrap().next_incremental_fault = Some(fault);
    }

    fn corrupt_last_durable_audit(&self) {
        let mut inner = self.inner.lock().unwrap();
        if let Some((_, _, payload)) = inner.audits.last_mut() {
            payload.clear();
            payload.extend_from_slice(b"corrupted-audit-payload");
        }
    }

    fn audit_ids(&self) -> Vec<i64> {
        self.inner
            .lock()
            .unwrap()
            .audits
            .iter()
            .map(|(_, id, _)| *id)
            .collect()
    }
}

impl HostedAuditReplay for CursorTrackingStore {
    fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        inner.full_calls += 1;
        Ok(inner
            .audits
            .iter()
            .filter(|(sub, _, _)| sub.as_slice() == subject)
            .map(|(_, _, p)| p.clone())
            .collect())
    }

    fn read_audit_payloads_after(
        &mut self,
        subject: &[u8],
        after_audit_id: i64,
    ) -> Result<Vec<(i64, Vec<u8>)>, StorageFailure> {
        if after_audit_id < 0 {
            return Err(StorageFailure::BoundsExceeded);
        }
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        let mut rows: Vec<(i64, Vec<u8>)> = inner
            .audits
            .iter()
            .filter(|(sub, id, _)| sub.as_slice() == subject && *id > after_audit_id)
            .map(|(_, id, p)| (*id, p.clone()))
            .collect();
        if let Some(fault) = inner.next_incremental_fault.take() {
            match fault {
                NextIncrementalFault::DropFirstRow => {
                    if !rows.is_empty() {
                        rows.remove(0);
                    }
                }
                NextIncrementalFault::NonMonotonicCursor => {
                    if let Some((id, _)) = rows.first_mut() {
                        *id = after_audit_id;
                    }
                }
                NextIncrementalFault::CorruptPayload => {
                    if let Some((_, payload)) = rows.last_mut() {
                        *payload = b"bad-incremental-payload".to_vec();
                    }
                }
            }
        }
        inner.after_calls.push((after_audit_id, rows.len()));
        Ok(rows)
    }
}

impl HostedStateStore for CursorTrackingStore {
    fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        let inner = self.inner.lock().map_err(|_| unavailable())?;
        Ok(inner
            .states
            .get(subject)
            .map(|(revision, fence, bytes)| StateSnapshot {
                revision: *revision,
                fence: FenceToken::new(*fence),
                bytes: bytes.clone(),
            }))
    }

    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        let (rev, fence) = inner
            .states
            .get(subject)
            .map_or((0, 0), |(r, f, _)| (*r, *f));
        if rev != expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: rev,
            });
        }
        if fence != expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: fence,
            });
        }
        let next_rev = rev + 1;
        inner.states.insert(
            subject.to_vec(),
            (next_rev, next_fence.get(), state.to_vec()),
        );
        if !audit.is_empty() {
            inner.next_audit_id += AUDIT_ID_STRIDE;
            let audit_id = inner.next_audit_id;
            inner
                .audits
                .push((subject.to_vec(), audit_id, audit.to_vec()));
        }
        Ok(StateCommit {
            revision: next_rev,
            fence: next_fence,
        })
    }

    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        self.load_journal_from(subject, 1)
    }

    fn load_journal_from(
        &mut self,
        subject: &[u8],
        min_sequence: u64,
    ) -> Result<Option<JournalSnapshot>, StorageFailure> {
        let entries = {
            let inner = self.inner.lock().map_err(|_| unavailable())?;
            inner
                .journal
                .get(subject)
                .map(|entries| {
                    entries
                        .range(min_sequence..)
                        .map(|(sequence, payload)| JournalEntry {
                            sequence: *sequence,
                            payload: payload.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok(self
            .load(subject)?
            .map(|head| JournalSnapshot { head, entries }))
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
        Err(unavailable())
    }

    fn resolve(
        &mut self,
        _operation: &[u8],
        _request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        Ok(PendingResolution::Absent)
    }

    fn reserve_pending(
        &mut self,
        _operation: &[u8],
        _request_id: &[u8],
        _subject: &[u8],
        _request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn complete_pending(
        &mut self,
        _operation: &[u8],
        _request_id: &[u8],
        _request_digest: [u8; 48],
        _result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
}

impl HostedArchiveStore for CursorTrackingStore {
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .map_err(|_| unavailable())?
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
            .map_err(|_| unavailable())?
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
            .map_err(|_| unavailable())?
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
            .map_err(|_| unavailable())?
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
            .map_err(|_| unavailable())?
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
            .map_err(|_| unavailable())?
            .archive
            .read_published_package(scope, id)
    }

    fn delete_package(&mut self, scope: &HostedScope, id: &[u8; 48]) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .map_err(|_| unavailable())?
            .archive
            .delete_package(scope, id)
    }

    fn publish_export_no_replace(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.inner
            .lock()
            .map_err(|_| unavailable())?
            .archive
            .publish_export_no_replace(scope, id, bytes)
    }

    fn read_export_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.inner
            .lock()
            .map_err(|_| unavailable())?
            .archive
            .read_export_package(scope, id)
    }

    fn delete_export_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .map_err(|_| unavailable())?
            .archive
            .delete_export_package(scope, id)
    }
}

impl FencedTransactionStore for CursorTrackingStore {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        let inner = self.inner.lock().map_err(|_| unavailable())?;
        match inner
            .intents
            .get(&(operation.to_vec(), request_id.to_vec()))
        {
            None => Ok(FencedResolution::Absent),
            Some((intent, None)) => Ok(FencedResolution::Pending {
                intent: intent.clone(),
                reservation_fence: 1,
            }),
            Some((intent, Some(receipt))) => Ok(FencedResolution::Committed {
                intent: intent.clone(),
                receipt: Box::new(receipt.clone()),
            }),
        }
    }

    fn reserve_operation(
        &mut self,
        intent: &OperationIntent,
        commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        let key = (intent.operation.clone(), intent.request_id.clone());
        if let Some((existing, _)) = inner.intents.get(&key) {
            if existing != intent {
                return Err(StorageFailure::AlreadyExists);
            }
            return Ok(());
        }
        let (rev, fence) = inner
            .states
            .get(&intent.subject)
            .map_or((0, 0), |(r, f, _)| (*r, *f));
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
        inner.intents.insert(key, (intent.clone(), None));
        Ok(())
    }

    fn abort_pending_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        _reservation_fence: u64,
    ) -> Result<(), StorageFailure> {
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        let key = (operation.to_vec(), request_id.to_vec());
        if matches!(inner.intents.get(&key), Some((_, None))) {
            inner.intents.remove(&key);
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
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        let key = (intent.operation.clone(), intent.request_id.clone());
        match inner.intents.get(&key) {
            Some((existing, None)) if existing == intent => {}
            _ => return Err(StorageFailure::AlreadyExists),
        }
        let (rev, fence) = inner
            .states
            .get(&intent.subject)
            .map_or((0, 0), |(r, f, _)| (*r, *f));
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
        let next_rev = rev + 1;
        let next_fence = fence + 1;
        inner.states.insert(
            intent.subject.clone(),
            (next_rev, next_fence, commit.state.clone()),
        );
        let subject_journal = inner.journal.entry(intent.subject.clone()).or_default();
        for (idx, entry) in commit.journal_backfill.iter().enumerate() {
            subject_journal.insert((idx as u64) + 1, entry.clone());
        }
        if let Some(entry) = commit.journal_entry.as_ref() {
            subject_journal.insert(next_rev, entry.clone());
        }
        inner.next_audit_id += AUDIT_ID_STRIDE;
        let audit_id = inner.next_audit_id;
        inner
            .audits
            .push((intent.subject.clone(), audit_id, commit.audit.clone()));
        let receipt = FencedCommitReceipt {
            revision: next_rev,
            fence: FenceToken::new(next_fence),
            state_digest: sha384(&commit.state),
            audit_digest: sha384(&commit.audit),
            outbox_digest: sha384(b"outbox"),
            quota_digest: sha384(b"quota"),
            effect_digest: sha384(b"effect"),
            result: commit.result.clone(),
        };
        inner
            .intents
            .insert(key, (intent.clone(), Some(receipt.clone())));
        Ok(receipt)
    }
}

fn enroll_scope(n: u8) -> HostedScope {
    HostedScope::new(
        [n; 16],
        HostedRepositoryIdentity::new(
            [2; 16],
            1,
            b"sha384".to_vec(),
            Profile::Strict.id().to_vec(),
        )
        .unwrap(),
        [3; 16],
        [4; 16],
        b"default".to_vec(),
    )
    .unwrap()
}

fn submit_enroll(
    svc: &ControlPlaneService<CursorTrackingStore>,
    scope: &HostedScope,
    req_id: &[u8],
) -> Result<HostedResponse, pqvcs_hosted_net::TransportError> {
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let encoded_preview = preview(&key, scope).encode_vec().unwrap();
    svc.enroll_bootstrap(
        "alice",
        req_id.to_vec(),
        &encoded_preview,
        &["alice", "bob"],
    )
}

fn open_control_plane(store: &CursorTrackingStore) -> ControlPlaneService<CursorTrackingStore> {
    let svc = ControlPlaneService::open(store.clone()).unwrap();
    svc.install_transaction_coordinator(store.clone(), AlwaysCovered, audit_binding())
        .unwrap();
    svc
}

fn known_time(ms: u64) -> TrustedServiceTime {
    TrustedServiceTime::Known(TimeIntervalMs::new(ms, ms).unwrap())
}

#[test]
fn control_plane_conflict_reload_reads_only_rows_after_cursor_and_matches_full_replay() {
    let store = CursorTrackingStore::default();
    let svc_a = open_control_plane(&store);

    // Commit rev 1 via svc_a (audit_id = 100).
    let s1 = enroll_scope(1);
    let r1 = submit_enroll(&svc_a, &s1, b"cp-req-1").unwrap();
    assert_eq!(r1.outcome, "host-accepted");

    // Open svc_b after rev 1: startup seeds last_audit_id = 100, applied_revision = 1.
    let svc_b = open_control_plane(&store);
    let _ = store.take_after_calls();
    let _ = store.take_full_calls();

    // svc_a commits rev 2 and rev 3 (audit_ids = 200, 300).
    let s2 = enroll_scope(2);
    let s3 = enroll_scope(3);
    assert_eq!(
        submit_enroll(&svc_a, &s2, b"cp-req-2").unwrap().outcome,
        "host-accepted"
    );
    assert_eq!(
        submit_enroll(&svc_a, &s3, b"cp-req-3").unwrap().outcome,
        "host-accepted"
    );
    assert_eq!(store.audit_ids(), vec![100, 200, 300]);

    // svc_b attempts a mutation with stale revision -> CAS conflict -> incremental reload.
    let s4 = enroll_scope(4);
    let conflict = submit_enroll(&svc_b, &s4, b"cp-req-4-stale").unwrap();
    assert_eq!(conflict.outcome, "host-conflict");

    // Verify svc_b requested ONLY rows after audit_id 100 and fetched exactly 2 rows,
    // with zero full-replay fallbacks.
    assert_eq!(store.take_after_calls(), vec![(100, 2)]);
    assert_eq!(store.take_full_calls(), 0);

    // Compare svc_b's incrementally advanced AuditChains against a fresh cold-start replay.
    let fresh = open_control_plane(&store);
    assert_eq!(
        chain_summary(&svc_b.audit_chains().unwrap()),
        chain_summary(&fresh.audit_chains().unwrap())
    );
    let _ = store.take_after_calls();
    let _ = store.take_full_calls();

    // svc_a commits rev 4 (audit_id = 400); svc_b hits another conflict -> requests after 300!
    assert_eq!(
        submit_enroll(&svc_a, &s4, b"cp-req-4").unwrap().outcome,
        "host-accepted"
    );
    let s5 = enroll_scope(5);
    assert_eq!(
        submit_enroll(&svc_b, &s5, b"cp-req-5-stale")
            .unwrap()
            .outcome,
        "host-conflict"
    );
    assert_eq!(store.take_after_calls(), vec![(300, 1)]);
    assert_eq!(store.take_full_calls(), 0);
    assert_eq!(
        chain_summary(&svc_b.audit_chains().unwrap()),
        chain_summary(&svc_a.audit_chains().unwrap())
    );
}

#[test]
fn control_plane_local_commits_then_conflict_skips_applied_rows_and_advances_cursor() {
    let store = CursorTrackingStore::default();
    let svc_a = open_control_plane(&store);
    let svc_b = open_control_plane(&store);
    let _ = store.take_after_calls();
    let _ = store.take_full_calls();

    // svc_a commits rev 1 and rev 2 locally (applied_revision = 2, last_audit_id = 0).
    assert_eq!(
        submit_enroll(&svc_a, &enroll_scope(11), b"loc-1")
            .unwrap()
            .outcome,
        "host-accepted"
    );
    assert_eq!(
        submit_enroll(&svc_a, &enroll_scope(12), b"loc-2")
            .unwrap()
            .outcome,
        "host-accepted"
    );

    // Sync svc_b via conflict so svc_b catches up to rev 2, then svc_b commits rev 3.
    let _ = submit_enroll(&svc_b, &enroll_scope(13), b"sync-b").unwrap();
    assert_eq!(
        submit_enroll(&svc_b, &enroll_scope(13), b"loc-3")
            .unwrap()
            .outcome,
        "host-accepted"
    );
    let _ = store.take_after_calls();
    let _ = store.take_full_calls();

    // svc_a hits a conflict: reads from cursor 0 (rows 100, 200, 300), skips rev 1 & 2,
    // applies rev 3, and advances cursor to 300 without falling back to full replay.
    assert_eq!(
        submit_enroll(&svc_a, &enroll_scope(14), b"stale-a")
            .unwrap()
            .outcome,
        "host-conflict"
    );
    assert_eq!(store.take_after_calls(), vec![(0, 3)]);
    assert_eq!(store.take_full_calls(), 0);
    assert_eq!(
        chain_summary(&svc_a.audit_chains().unwrap()),
        chain_summary(&svc_b.audit_chains().unwrap())
    );
}

#[test]
fn control_plane_anomalies_fall_back_to_full_replay_and_corrupted_audit_fails_closed() {
    let store = CursorTrackingStore::default();
    let svc_a = open_control_plane(&store);

    assert_eq!(
        submit_enroll(&svc_a, &enroll_scope(21), b"fb-1")
            .unwrap()
            .outcome,
        "host-accepted"
    );
    let svc_b = open_control_plane(&store);
    assert_eq!(
        submit_enroll(&svc_a, &enroll_scope(22), b"fb-2")
            .unwrap()
            .outcome,
        "host-accepted"
    );
    assert_eq!(
        submit_enroll(&svc_a, &enroll_scope(23), b"fb-3")
            .unwrap()
            .outcome,
        "host-accepted"
    );
    let _ = store.take_after_calls();
    let _ = store.take_full_calls();

    // 1. Inject a revision gap (drop rev 2) in incremental read -> falls back to full replay.
    store.set_next_incremental_fault(NextIncrementalFault::DropFirstRow);
    assert_eq!(
        submit_enroll(&svc_b, &enroll_scope(24), b"fb-gap")
            .unwrap()
            .outcome,
        "host-conflict"
    );
    assert_eq!(store.take_after_calls(), vec![(100, 1)]);
    assert_eq!(store.take_full_calls(), 1);
    assert_eq!(
        chain_summary(&svc_b.audit_chains().unwrap()),
        chain_summary(&svc_a.audit_chains().unwrap())
    );

    // 2. Inject a non-monotonic cursor anomaly -> falls back to full replay cleanly.
    assert_eq!(
        submit_enroll(&svc_a, &enroll_scope(25), b"fb-4")
            .unwrap()
            .outcome,
        "host-accepted"
    );
    let _ = store.take_after_calls();
    let _ = store.take_full_calls();
    store.set_next_incremental_fault(NextIncrementalFault::NonMonotonicCursor);
    assert_eq!(
        submit_enroll(&svc_b, &enroll_scope(26), b"fb-cursor")
            .unwrap()
            .outcome,
        "host-conflict"
    );
    assert_eq!(store.take_full_calls(), 1);
    assert_eq!(
        chain_summary(&svc_b.audit_chains().unwrap()),
        chain_summary(&svc_a.audit_chains().unwrap())
    );

    // 3. Corrupt durable audit log so BOTH incremental and full replay see corrupted data -> fail closed.
    assert_eq!(
        submit_enroll(&svc_a, &enroll_scope(27), b"fb-5")
            .unwrap()
            .outcome,
        "host-accepted"
    );
    store.corrupt_last_durable_audit();
    let _ = store.take_full_calls();
    // Conflict triggers restore_authoritative_state -> reload fails -> marks state_dirty.
    let _ = submit_enroll(&svc_b, &enroll_scope(28), b"fb-corrupt-1").unwrap();
    assert_eq!(store.take_full_calls(), 1);
    // Next request must fail closed when attempting to reload corrupted durable audit.
    let err = submit_enroll(&svc_b, &enroll_scope(28), b"fb-corrupt-2")
        .expect_err("corrupted durable audit must fail closed");
    assert!(!err.to_string().is_empty());
}

fn set_lifecycle_ctx(
    worker: &mut LifecycleWorker<CursorTrackingStore>,
    scope: &HostedScope,
    tag: &[u8],
) {
    worker.set_transaction_context(LifecycleTransactionContext {
        actor: "client-1".to_owned(),
        scope: scope.clone(),
        request_digest: sha384(tag),
    });
}

#[test]
fn lifecycle_inert_retry_reload_reads_only_rows_after_cursor_and_falls_back_on_anomaly() {
    let fixture = exit_fixture(50, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let store = CursorTrackingStore::default();
    let scope_digest = hosted_scope_digest(&fixture.scope).unwrap();
    let binding = ControlPlaneOperationsAudit::new(scope_digest, AUDIT_COMMIT_TIME_MS).unwrap();

    let proof_input = input(&fixture.scope);
    let expected_inv = expected(&proof_input);

    let mut worker_a = LifecycleWorker::new(store.clone());
    worker_a
        .install_transaction_coordinator(store.clone(), AlwaysCovered, binding)
        .unwrap();

    // rev 1 (audit_id = 100): archive proof set.
    set_lifecycle_ctx(&mut worker_a, &fixture.scope, b"lc-arch-1");
    let HostOutcome::Accepted(receipt) = worker_a
        .retain_proof_set_checked(
            fixture.client,
            &request("lc-arch-1"),
            &proof_input,
            known_time(EXIT_NOW),
            &fixture.scopes,
            &expected_inv,
        )
        .unwrap()
    else {
        panic!("expected archive Accepted");
    };

    // worker_b starts after rev 1 -> seeds last_audit_id = 100, applied_revision = 1.
    let mut worker_b = LifecycleWorker::new(store.clone());
    worker_b
        .install_transaction_coordinator(store.clone(), AlwaysCovered, binding)
        .unwrap();
    let _ = store.take_after_calls();
    let _ = store.take_full_calls();

    // worker_a commits rev 2 and rev 3 (exports; audit_ids = 200, 300).
    set_lifecycle_ctx(&mut worker_a, &fixture.scope, b"lc-exp-1");
    assert!(matches!(
        worker_a
            .create_export_checked(
                fixture.client,
                &request("lc-exp-1"),
                &fixture.scope,
                &[receipt.proof_id],
                known_time(EXIT_NOW + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    set_lifecycle_ctx(&mut worker_a, &fixture.scope, b"lc-exp-2");
    assert!(matches!(
        worker_a
            .create_export_checked(
                fixture.client,
                &request("lc-exp-2"),
                &fixture.scope,
                &[receipt.proof_id],
                known_time(EXIT_NOW + 2),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    // worker_b replays rev 3's committed request -> inert retry triggers reload_durable_audit_chains.
    set_lifecycle_ctx(&mut worker_b, &fixture.scope, b"lc-exp-2");
    let retry = worker_b
        .create_export_checked(
            fixture.client,
            &request("lc-exp-2"),
            &fixture.scope,
            &[receipt.proof_id],
            known_time(EXIT_NOW + 2),
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(retry, HostOutcome::InertRetry(_)));
    assert_eq!(store.take_after_calls(), vec![(200, 2)]);
    assert_eq!(store.take_full_calls(), 0);
    assert_eq!(
        chain_summary(&worker_b.audit_chains()),
        chain_summary(&worker_a.audit_chains())
    );

    // worker_a commits rev 4 (audit_id = 400); inject incremental payload corruption -> falls back to full replay.
    set_lifecycle_ctx(&mut worker_a, &fixture.scope, b"lc-exp-3");
    assert!(matches!(
        worker_a
            .create_export_checked(
                fixture.client,
                &request("lc-exp-3"),
                &fixture.scope,
                &[receipt.proof_id],
                known_time(EXIT_NOW + 3),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    let _ = store.take_after_calls();
    let _ = store.take_full_calls();

    store.set_next_incremental_fault(NextIncrementalFault::CorruptPayload);
    set_lifecycle_ctx(&mut worker_b, &fixture.scope, b"lc-exp-3");
    let retry4 = worker_b
        .create_export_checked(
            fixture.client,
            &request("lc-exp-3"),
            &fixture.scope,
            &[receipt.proof_id],
            known_time(EXIT_NOW + 3),
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(retry4, HostOutcome::InertRetry(_)));
    assert_eq!(store.take_after_calls(), vec![(600, 1)]);
    assert_eq!(store.take_full_calls(), 1);
    assert_eq!(
        chain_summary(&worker_b.audit_chains()),
        chain_summary(&worker_a.audit_chains())
    );

    // Corrupt durable audit log and commit rev 5 -> worker_b fails closed on reload.
    set_lifecycle_ctx(&mut worker_a, &fixture.scope, b"lc-exp-4");
    assert!(matches!(
        worker_a
            .create_export_checked(
                fixture.client,
                &request("lc-exp-4"),
                &fixture.scope,
                &[receipt.proof_id],
                known_time(EXIT_NOW + 4),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    store.corrupt_last_durable_audit();
    set_lifecycle_ctx(&mut worker_b, &fixture.scope, b"lc-exp-4");
    let err = worker_b
        .create_export_checked(
            fixture.client,
            &request("lc-exp-4"),
            &fixture.scope,
            &[receipt.proof_id],
            known_time(EXIT_NOW + 4),
            &fixture.scopes,
        )
        .expect_err("corrupted lifecycle durable audit must fail closed");
    assert!(!err.to_string().is_empty());
}
