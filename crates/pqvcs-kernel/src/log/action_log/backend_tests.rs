use std::io;
use std::sync::{mpsc, Arc};

use super::*;
use crate::clock::FixedClock;
use crate::crypto::KeyPair;
use crate::error::DelegationError;
use crate::log::MemoryLogStorage;
use crate::record::{
    ActionRecord, ActionScope, ActionType, DelegationRecord, DelegationScope, IdentityChange,
    IdentityRecord, Signable,
};

pub(super) const P: Profile = Profile::Default;
pub(super) const ALG: HashAlgorithm = HashAlgorithm::Sha384;
const T0: u64 = 1_000_000;

pub(super) fn config(kind: LogKind) -> LogConfig {
    LogConfig {
        log_id: b"test-log".to_vec(),
        kind,
        profile: P,
        alg: ALG,
    }
}

pub(super) fn clock() -> (Arc<FixedClock>, Box<dyn Clock>) {
    let c = Arc::new(FixedClock::new(T0));
    (c.clone(), Box::new(c))
}

pub(super) fn key() -> KeyPair {
    KeyPair::generate(P).unwrap()
}

use crate::test_helpers::identity_rec;

pub(super) fn signed<T: Signable>(rec: &T, k: &KeyPair) -> SignedRecord<T> {
    SignedRecord::sign(rec, k, P).unwrap()
}

pub(super) fn enrollment(k: &KeyPair) -> IdentityRecord {
    identity_rec(
        b"alice",
        k,
        IdentityChange::FirstDeviceEnrollment {
            public_key: k.public().clone(),
        },
    )
}

pub(super) fn addition(account: &[u8], k: &KeyPair) -> IdentityRecord {
    identity_rec(
        account,
        k,
        IdentityChange::DeviceAddition {
            public_key: k.public().clone(),
        },
    )
}

/// An identity log with two admins (threshold 2) and alice enrolled at
/// index 0 with `alice`.
pub(super) struct World {
    pub(super) identity: ActionLog<MemoryLogStorage>,
    pub(super) alice: KeyPair,
}

pub(super) fn world() -> World {
    let admins = [key(), key()];
    let policy = RecoveryPolicy::new(
        &[admins[0].public().clone(), admins[1].public().clone()],
        2,
        false,
    )
    .unwrap();
    let mut identity = ActionLog::open(
        MemoryLogStorage::new(),
        config(LogKind::Identity { policy }),
        clock().1,
    )
    .unwrap();
    let alice = key();
    let s = signed(&enrollment(&alice), &alice);
    identity
        .append(&s.payload, &s.signature, &KeyStateModel::new(), 99)
        .unwrap();
    World { identity, alice }
}

impl World {
    pub(super) fn keys(&self) -> &KeyStateModel {
        self.identity.key_state_model().unwrap()
    }

    pub(super) fn position(&self) -> u64 {
        self.identity.len()
    }
}

pub(super) fn repo() -> (ActionLog<MemoryLogStorage>, Arc<FixedClock>) {
    let (c, boxed) = clock();
    let log = ActionLog::open(MemoryLogStorage::new(), config(LogKind::Repo), boxed).unwrap();
    (log, c)
}

pub(super) fn action(actor: KeyId, delegation: Option<Vec<u8>>, paths: &[&[u8]]) -> ActionRecord {
    ActionRecord {
        action_type: ActionType::Land,
        actor,
        // An agent acts for the delegation's workload (Requirement 11.18).
        device: if delegation.is_some() {
            b"ci".to_vec()
        } else {
            b"laptop".to_vec()
        },
        agent_run: delegation.as_ref().map(|_| b"run-1".to_vec()),
        delegation,
        scope: ActionScope {
            repository: b"acme/widgets".to_vec(),
            paths: paths.iter().map(|p| p.to_vec()).collect(),
        },
        base: None,
        inputs: vec![],
        outputs: vec![],
        intent: None,
        client_time: 5,
    }
}

pub(super) fn delegation(delegator: &KeyPair, agent: &KeyPair, length: u64) -> DelegationRecord {
    DelegationRecord {
        delegator: delegator.key_id(),
        agent_public_key: agent.public().clone(),
        workload: b"ci".to_vec(),
        agent_run: b"run-1".to_vec(),
        scopes: vec![DelegationScope {
            repository: b"acme/widgets".to_vec(),
            patterns: vec![b"src/**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: T0,
        expiry: T0 + length,
    }
}

pub(super) fn append<S: LogStorage, T>(
    log: &mut ActionLog<S>,
    s: &SignedRecord<T>,
    w: &World,
) -> Result<ServerEnvelope, KernelError> {
    log.append(&s.payload, &s.signature, w.keys(), w.position())
}

pub(super) struct BatchBlock {
    pub(super) batch: usize,
    pub(super) started: mpsc::Sender<()>,
    pub(super) release: mpsc::Receiver<()>,
}

pub(super) struct ReleaseOnDrop(pub(super) mpsc::Sender<()>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// A counting storage spy that slows `append_batch` briefly so concurrent
/// writers coalesce into shared batches, and counts batch/single/get calls.
pub(super) struct CountingStorage {
    pub(super) inner: MemoryLogStorage,
    pub(super) append_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub(super) batch_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub(super) get_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub(super) max_batch_seen: Arc<std::sync::atomic::AtomicUsize>,
    delay: std::time::Duration,
    fail_on_append: Option<usize>,
    pub(super) fail_on_batch: Option<usize>,
    panic_on_batch: Option<usize>,
    pub(super) block_batch: Option<BatchBlock>,
}

impl CountingStorage {
    pub(super) fn new(delay: std::time::Duration) -> Self {
        Self {
            inner: MemoryLogStorage::new(),
            append_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            batch_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            get_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_batch_seen: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            delay,
            fail_on_append: None,
            fail_on_batch: None,
            panic_on_batch: None,
            block_batch: None,
        }
    }
}

impl LogStorage for CountingStorage {
    fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
        let call_num = self
            .append_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if self.fail_on_append == Some(call_num) {
            return Err(KernelError::Io(io::Error::other("single append failed")));
        }
        self.inner.append(stored)
    }

    fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
        let call_num = self
            .batch_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        self.max_batch_seen
            .fetch_max(entries.len(), std::sync::atomic::Ordering::SeqCst);
        if let Some(block) = &self.block_batch {
            if block.batch == call_num {
                let _ = block.started.send(());
                let _ = block.release.recv();
            }
        }
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        if self.panic_on_batch == Some(call_num) {
            panic!("simulated storage panic on batch {call_num}");
        }
        if self.fail_on_batch == Some(call_num) {
            return Err(KernelError::AppendRollbackUncertain {
                source: io::Error::other("disk write failed"),
                rollback: io::Error::other("truncate failed"),
            });
        }
        self.inner.append_batch(entries)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        self.get_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get(index)
    }

    fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
        self.inner.iter()
    }
}

#[test]
fn failed_batch_returns_error_to_all_waiters_and_preserves_state() {
    let w = world();
    let mut spy = CountingStorage::new(std::time::Duration::from_millis(0));
    spy.fail_on_batch = Some(2);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    spy.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    // First entry succeeds and holds the leader busy so the next batch
    // coalesces multiple writers.
    let mut first_rec = action(w.alice.key_id(), None, &[b"src/0"]);
    first_rec.client_time = 1;
    let first_signed = signed(&first_rec, &w.alice);

    let batch_records: Vec<_> = (0..4)
        .map(|i| {
            let mut rec = action(w.alice.key_id(), None, &[b"src/fail"]);
            rec.client_time = 10 + i;
            signed(&rec, &w.alice)
        })
        .collect();

    let results: Vec<Result<ServerEnvelope, KernelError>> = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let first = &first_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());
        let lead = scope
            .spawn(move || log.append(&first.payload, &first.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("first batch did not reach storage");
        let handles: Vec<_> = batch_records
            .iter()
            .map(|s| {
                scope.spawn(move || log.append(&s.payload, &s.signature, w.keys(), w.position()))
            })
            .collect();
        let start = std::time::Instant::now();
        loop {
            let pending = log.queue.lock().unwrap().pending.len();
            if pending == batch_records.len() {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for coalesced writers: pending={pending}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        drop(release_guard);
        lead.join().unwrap().unwrap();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    // Batch 2 failed with AppendRollbackUncertain; every entry in that
    // batch must get AppendRollbackUncertain and none of them may mutate
    // LogState.
    assert!(
        results
            .iter()
            .all(|r| matches!(r, Err(KernelError::AppendRollbackUncertain { .. }))),
        "expected every coalesced waiter to receive AppendRollbackUncertain, got {results:?}"
    );
    assert_eq!(log.len().unwrap(), 1);
}

#[test]
fn delegation_cache_populated_on_commit_and_not_on_failed_persist() {
    let w = world();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    spy.fail_on_append = Some(2);
    let get_calls = spy.get_calls.clone();
    let mut log = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();

    let agent = key();
    let d1 = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d1_env = append(&mut log, &d1, &w).unwrap();
    assert!(log.state.delegations.contains_key(&d1_env.entry_id));

    // Second append fails at storage; delegation must NOT enter cache.
    let agent2 = key();
    let d2 = signed(&delegation(&w.alice, &agent2, 1_000), &w.alice);
    let d2_id = ALG.digest(&d2.payload);
    assert!(matches!(append(&mut log, &d2, &w), Err(KernelError::Io(_))));
    assert!(!log.state.delegations.contains_key(&d2_id));

    // Delegated actions against d1 hit cache without reading storage.
    for i in 0..2u64 {
        let mut rec = action(agent.key_id(), Some(d1_env.entry_id.clone()), &[b"src/a"]);
        rec.client_time = i + 1;
        append(&mut log, &signed(&rec, &agent), &w).unwrap();
    }
    assert_eq!(
        get_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cached delegation lookup must not read storage"
    );

    // Failed batch commit on ConcurrentActionLog must also not cache delegation.
    let mut spy2 = CountingStorage::new(std::time::Duration::ZERO);
    spy2.fail_on_batch = Some(1);
    let inner = ActionLog::open(spy2, config(LogKind::Repo), clock().1).unwrap();
    let concurrent = ConcurrentActionLog::new(inner);
    let d3 = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d3_id = ALG.digest(&d3.payload);
    assert!(matches!(
        concurrent.append(&d3.payload, &d3.signature, w.keys(), w.position()),
        Err(KernelError::AppendRollbackUncertain { .. })
    ));
    assert!(!concurrent
        .read_delegation_cache()
        .unwrap()
        .contains_key(&d3_id));
    assert!(!concurrent
        .read_state()
        .unwrap()
        .delegations
        .contains_key(&d3_id));
}

#[test]
fn reopened_log_lazily_verifies_delegation_once_and_caches() {
    let w = world();
    let agent = key();
    let (mut log, _) = repo();
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d_env = append(&mut log, &d, &w).unwrap();
    let stored_del = log.get(0).unwrap();

    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    spy.inner.append(&stored_del).unwrap();
    let get_calls = spy.get_calls.clone();
    let mut reopened = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();

    // ActionLog::open replays without verifying or caching delegations.
    assert_eq!(reopened.state.delegations.len(), 0);
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    // First delegated action lazily reads and verifies the delegation once.
    let mut a1 = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/1"]);
    a1.client_time = 1;
    append(&mut reopened, &signed(&a1, &agent), &w).unwrap();
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(reopened.state.delegations.contains_key(&d_env.entry_id));

    // Second delegated action hits the cache with zero additional storage reads.
    let mut a2 = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/2"]);
    a2.client_time = 2;
    append(&mut reopened, &signed(&a2, &agent), &w).unwrap();
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn concurrent_cache_miss_fallback_for_replayed_and_in_flight_delegation() {
    let w = world();
    let agent = key();

    // Part A: Replayed log wrapped in ConcurrentActionLog has a cold cache.
    let (mut seed_log, _) = repo();
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d_env = append(&mut seed_log, &d, &w).unwrap();
    let stored_del = seed_log.get(0).unwrap();

    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    spy.inner.append(&stored_del).unwrap();
    let append_calls = spy.append_calls.clone();
    let batch_calls = spy.batch_calls.clone();
    let get_calls = spy.get_calls.clone();
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let concurrent = ConcurrentActionLog::new(inner);
    assert_eq!(concurrent.read_delegation_cache().unwrap().len(), 0);

    // First delegated action misses cache, loads and verifies via single-flight
    // off-lock, syncs mirror, and commits via append_batch.
    let mut a1 = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/1"]);
    a1.client_time = 1;
    let s1 = signed(&a1, &agent);
    concurrent
        .append(&s1.payload, &s1.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(append_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(batch_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(concurrent
        .read_delegation_cache()
        .unwrap()
        .contains_key(&d_env.entry_id));

    // Second delegated action hits the mirror cache and goes through append_batch.
    let mut a2 = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/2"]);
    a2.client_time = 2;
    let s2 = signed(&a2, &agent);
    concurrent
        .append(&s2.payload, &s2.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(append_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(batch_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Missing delegation returns DelegationError::Missing.
    let missing = signed(
        &action(agent.key_id(), Some(vec![9; 48]), &[b"src/missing"]),
        &agent,
    );
    assert!(matches!(
        concurrent.append(&missing.payload, &missing.signature, w.keys(), w.position()),
        Err(KernelError::Delegation(DelegationError::Missing))
    ));

    // Part B: Delegated action arriving while delegation commit is in-flight.
    let mut spy2 = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    spy2.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    let inner2 = ActionLog::open(spy2, config(LogKind::Repo), clock().1).unwrap();
    let concurrent2 = ConcurrentActionLog::new(inner2);
    let del2 = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let del2_id = ALG.digest(&del2.payload);
    let act2 = signed(
        &action(agent.key_id(), Some(del2_id.clone()), &[b"src/race"]),
        &agent,
    );

    std::thread::scope(|scope| {
        let log = &concurrent2;
        let w = &w;
        let del2 = &del2;
        let act2 = &act2;
        let release_guard = ReleaseOnDrop(release_tx.clone());
        let del_handle =
            scope.spawn(move || log.append(&del2.payload, &del2.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("delegation batch did not reach storage");
        let act_handle =
            scope.spawn(move || log.append(&act2.payload, &act2.signature, w.keys(), w.position()));
        // Give the delegated action thread time to hit cache miss and wait on exclusive log.
        std::thread::sleep(std::time::Duration::from_millis(10));
        drop(release_guard);
        let del_env = del_handle.join().unwrap().unwrap();
        let act_env = act_handle.join().unwrap().unwrap();
        assert_eq!(del_env.index, 0);
        assert_eq!(act_env.index, 1);
    });
}

#[test]
fn cached_delegation_enforces_revocation_at_newer_identity_position() {
    let mut w = world();
    let (repo_log, _) = repo();
    let concurrent = ConcurrentActionLog::new(repo_log);
    let agent = key();
    let pos_before = w.position();

    let del = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let del_env = concurrent
        .append(&del.payload, &del.signature, w.keys(), pos_before)
        .unwrap();
    assert!(concurrent
        .read_delegation_cache()
        .unwrap()
        .contains_key(&del_env.entry_id));

    // Valid before revocation.
    let mut a1 = action(agent.key_id(), Some(del_env.entry_id.clone()), &[b"src/1"]);
    a1.client_time = 1;
    let s1 = signed(&a1, &agent);
    concurrent
        .append(&s1.payload, &s1.signature, w.keys(), pos_before)
        .unwrap();

    // Revoke alice in the identity log.
    let revoke = identity_rec(
        b"alice",
        &w.alice,
        IdentityChange::Revocation {
            suspected_compromise: None,
        },
    );
    let rev_signed = signed(&revoke, &w.alice);
    w.identity
        .append(
            &rev_signed.payload,
            &rev_signed.signature,
            &KeyStateModel::new(),
            0,
        )
        .unwrap();
    let pos_after = w.position();

    // At the newer identity_position, cached delegation must still reject with Revoked.
    let mut a2 = action(agent.key_id(), Some(del_env.entry_id.clone()), &[b"src/2"]);
    a2.client_time = 2;
    let s2 = signed(&a2, &agent);
    assert!(matches!(
        concurrent.append(&s2.payload, &s2.signature, w.keys(), pos_after),
        Err(KernelError::KeyState {
            state: KeyState::Revoked,
            ..
        })
    ));

    // At the earlier identity_position, it is still accepted.
    concurrent
        .append(&s2.payload, &s2.signature, w.keys(), pos_before)
        .unwrap();
}

#[test]
fn mixed_group_commit_batch_rejects_outside_window_and_preserves_duplicate_precedence() {
    let w = world();
    let (c, boxed_clock) = clock();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    // Batch 1 = delegation, Batch 2 = initial delegated action, Batch 3 = lead blocker.
    spy.block_batch = Some(BatchBlock {
        batch: 3,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), boxed_clock).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let agent = key();
    let del = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();
    let did = del_env.entry_id;

    // Commit one initial delegated action while inside the window.
    let mut dup_rec = action(agent.key_id(), Some(did.clone()), &[b"src/dup"]);
    dup_rec.client_time = 10;
    let dup_signed = signed(&dup_rec, &agent);
    let dup_env = log
        .append(
            &dup_signed.payload,
            &dup_signed.signature,
            w.keys(),
            w.position(),
        )
        .unwrap();

    let mut lead_rec = action(w.alice.key_id(), None, &[b"src/lead"]);
    lead_rec.client_time = 11;
    let lead_signed = signed(&lead_rec, &w.alice);

    // Coalesced batch items: one valid direct action, one delegated action that
    // will be OutsideWindow when committed, one out-of-scope delegated action
    // (also OutsideWindow -> OutsideWindow takes precedence over NotCovered),
    // and one duplicate of dup_signed (DuplicateEntry takes precedence over OutsideWindow).
    let mut direct_rec = action(w.alice.key_id(), None, &[b"src/direct"]);
    direct_rec.client_time = 20;
    let direct_signed = signed(&direct_rec, &w.alice);

    let mut expired_rec = action(agent.key_id(), Some(did.clone()), &[b"src/expired"]);
    expired_rec.client_time = 21;
    let expired_signed = signed(&expired_rec, &agent);

    let mut expired_oob_rec = action(agent.key_id(), Some(did.clone()), &[b"docs/oob"]);
    expired_oob_rec.client_time = 22;
    let expired_oob_signed = signed(&expired_oob_rec, &agent);

    let (direct_res, expired_res, expired_oob_res, dup_res) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let lead = &lead_signed;
        let direct = &direct_signed;
        let expired = &expired_signed;
        let expired_oob = &expired_oob_signed;
        let dup = &dup_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let lead_h =
            scope.spawn(move || log.append(&lead.payload, &lead.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("lead batch did not reach storage");

        let direct_h = scope
            .spawn(move || log.append(&direct.payload, &direct.signature, w.keys(), w.position()));
        let expired_h = scope.spawn(move || {
            log.append(&expired.payload, &expired.signature, w.keys(), w.position())
        });
        let expired_oob_h = scope.spawn(move || {
            log.append(
                &expired_oob.payload,
                &expired_oob.signature,
                w.keys(),
                w.position(),
            )
        });
        let dup_h =
            scope.spawn(move || log.append(&dup.payload, &dup.signature, w.keys(), w.position()));

        let start = std::time::Instant::now();
        loop {
            let pending = log.queue.lock().unwrap().pending.len();
            if pending == 4 {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for coalesced batch items: pending={pending}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // Expire the delegation BEFORE releasing batch 3 so batch 4 observes T0 + 2000.
        c.set(T0 + 2_000);
        drop(release_guard);

        lead_h.join().unwrap().unwrap();
        (
            direct_h.join().unwrap(),
            expired_h.join().unwrap(),
            expired_oob_h.join().unwrap(),
            dup_h.join().unwrap(),
        )
    });

    let direct_env = direct_res.expect("valid direct action in mixed batch must commit");
    assert_eq!(direct_env.index, 3);
    assert!(matches!(
        expired_res,
        Err(KernelError::Delegation(DelegationError::OutsideWindow))
    ));
    assert!(matches!(
        expired_oob_res,
        Err(KernelError::Delegation(DelegationError::OutsideWindow))
    ));
    assert!(matches!(
        dup_res,
        Err(KernelError::DuplicateEntry { existing, .. }) if *existing == dup_env
    ));
    assert_eq!(log.len().unwrap(), 4);
}

#[test]
fn delegation_cache_eviction_is_deterministic_and_falls_back_to_storage() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::ZERO);
    let get_calls = spy.get_calls.clone();
    let mut log = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    log.state.delegations = DelegationCache::with_capacity(2);

    let agent = key();
    let mut ids = Vec::new();
    for i in 0..3u64 {
        let mut rec = delegation(&w.alice, &agent, 1_000 + i);
        rec.agent_run = format!("run-{i}").into_bytes();
        let env = append(&mut log, &signed(&rec, &w.alice), &w).unwrap();
        ids.push(env.entry_id);
    }

    // Capacity is 2: oldest (ids[0]) evicted, ids[1] and ids[2] retained.
    assert_eq!(log.state.delegations.len(), 2);
    assert!(!log.state.delegations.contains_key(&ids[0]));
    assert!(log.state.delegations.contains_key(&ids[1]));
    assert!(log.state.delegations.contains_key(&ids[2]));
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Action referencing evicted ids[0] falls back to storage, re-verifies, and re-caches.
    let mut a0 = action(agent.key_id(), Some(ids[0].clone()), &[b"src/0"]);
    a0.agent_run = Some(b"run-0".to_vec());
    a0.client_time = 1;
    append(&mut log, &signed(&a0, &agent), &w).unwrap();
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(log.state.delegations.contains_key(&ids[0]));
    assert!(!log.state.delegations.contains_key(&ids[1]));

    // Subsequent action referencing ids[0] hits cache again.
    let mut a0_second = action(agent.key_id(), Some(ids[0].clone()), &[b"src/0b"]);
    a0_second.agent_run = Some(b"run-0".to_vec());
    a0_second.client_time = 2;
    append(&mut log, &signed(&a0_second, &agent), &w).unwrap();
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn close_batch_rejects_wrong_profile_without_locking_log() {
    let (repo_log, _) = repo();
    let concurrent = ConcurrentActionLog::new(repo_log);
    let wrong_key = KeyPair::generate(Profile::Strict).unwrap();

    // Even while `self.state`, `self.storage`, and `self.clock` are held,
    // profile validation fails immediately without blocking on any lock.
    let _state_guard = concurrent.state.write().unwrap();
    let _storage_guard = concurrent.storage.lock().unwrap();
    let _clock_guard = concurrent.clock.lock().unwrap();
    match concurrent.close_batch(&wrong_key) {
        Err(KernelError::ProfileMismatch { expected, found }) => {
            assert_eq!(expected, Profile::Default);
            assert_eq!(found, Profile::Strict.id());
        }
        other => panic!("expected ProfileMismatch, got {other:?}"),
    }
}

#[test]
fn leader_panic_during_commit_batch_wakes_all_waiters_with_poisoned() {
    let w = world();
    let mut spy = CountingStorage::new(std::time::Duration::from_millis(0));
    spy.panic_on_batch = Some(2);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    spy.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let mut log = ConcurrentActionLog::new(inner);
    // Cap batch size at 2 so Batch 2 has 1 leader + 1 in-flight follower,
    // leaving 2 additional followers still queued in `q.pending`.
    log.max_batch_size = 2;

    let mut first_rec = action(w.alice.key_id(), None, &[b"src/0"]);
    first_rec.client_time = 1;
    let first_signed = signed(&first_rec, &w.alice);

    let queued_records: Vec<_> = (0..4)
        .map(|i| {
            let mut rec = action(w.alice.key_id(), None, &[b"src/q"]);
            rec.client_time = 10 + i;
            signed(&rec, &w.alice)
        })
        .collect();

    let (writer_outcomes, ex_outcome) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let first = &first_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let lead = scope
            .spawn(move || log.append(&first.payload, &first.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("batch 1 did not reach storage");

        let writer_handles: Vec<_> = queued_records
            .iter()
            .map(|s| {
                scope.spawn(move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                    }))
                })
            })
            .collect();

        // Wait until all 4 writers are queued in `q.pending`.
        let start = std::time::Instant::now();
        loop {
            let pending = log.queue.lock().unwrap().pending.len();
            if pending == queued_records.len() {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for pending writers: pending={pending}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // Also queue an exclusive waiter so we verify it wakes with poisoned.
        let ex_handle = scope.spawn(move || log.with_exclusive_log(|| log.len()));
        loop {
            let ex_len = log.queue.lock().unwrap().exclusive_waiters.len();
            if ex_len == 1 {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for exclusive waiter"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        drop(release_guard);
        lead.join().unwrap().unwrap();
        let outcomes: Vec<_> = writer_handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        let ex = ex_handle.join().unwrap();
        (outcomes, ex)
    });

    // Note: Batch 1 prefers exclusive_waiters next, so the exclusive waiter
    // runs cleanly first (returning Ok(1)), then hands off to Batch 2 which
    // panics. Wait: let's check both possibilities (exclusive ran before
    // panic or got poisoned). All non-panicking writers must get poisoned!
    let panicked = writer_outcomes.iter().filter(|r| r.is_err()).count();
    assert_eq!(panicked, 1, "exactly one batch leader must panic");
    let poisoned = writer_outcomes
        .iter()
        .filter(|r| {
            matches!(
                r,
                Ok(Err(KernelError::InvalidParams(
                    "concurrent action log lock poisoned"
                )))
            )
        })
        .count();
    assert_eq!(
        poisoned,
        queued_records.len() - 1,
        "every in-flight and queued follower must wake with lock_poisoned"
    );
    assert!(
        matches!(
            ex_outcome,
            Ok(1)
                | Err(KernelError::InvalidParams(
                    "concurrent action log lock poisoned"
                ))
        ),
        "unexpected exclusive outcome: {ex_outcome:?}"
    );

    // Subsequent appends must also immediately report lock_poisoned.
    let mut after_rec = action(w.alice.key_id(), None, &[b"src/after"]);
    after_rec.client_time = 999;
    let after_signed = signed(&after_rec, &w.alice);
    assert!(matches!(
        log.append(
            &after_signed.payload,
            &after_signed.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::InvalidParams(
            "concurrent action log lock poisoned"
        ))
    ));
}

#[test]
fn leader_panic_during_exclusive_log_wakes_all_waiters_with_poisoned() {
    let w = world();
    let (repo_log, _) = repo();
    let log = ConcurrentActionLog::new(repo_log);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (panic_tx, panic_rx) = mpsc::channel();

    let follower_recs: Vec<_> = (0..3)
        .map(|i| {
            let mut rec = action(w.alice.key_id(), None, &[b"src/f"]);
            rec.client_time = 50 + i;
            signed(&rec, &w.alice)
        })
        .collect();

    let (ex_panic, follower_results, queued_ex_result) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;

        let panicker = scope.spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = log.with_exclusive_log(|| -> Result<(), KernelError> {
                    let _ = entered_tx.send(());
                    let _ = panic_rx.recv();
                    panic!("simulated panic in with_exclusive_log");
                });
            }))
        });

        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("exclusive leader did not enter");

        let f_handles: Vec<_> = follower_recs
            .iter()
            .map(|s| {
                scope.spawn(move || log.append(&s.payload, &s.signature, w.keys(), w.position()))
            })
            .collect();

        let ex2 = scope.spawn(move || log.with_exclusive_log(|| log.len()));

        let start = std::time::Instant::now();
        loop {
            let (p, e) = {
                let q = log.queue.lock().unwrap();
                (q.pending.len(), q.exclusive_waiters.len())
            };
            if p == follower_recs.len() && e == 1 {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for waiters: pending={p}, exclusive={e}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        let _ = panic_tx.send(());
        let ex_panic = panicker.join().unwrap();
        let f_res: Vec<_> = f_handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ex2_res = ex2.join().unwrap();
        (ex_panic, f_res, ex2_res)
    });

    assert!(ex_panic.is_err());
    for res in follower_results {
        assert!(
            matches!(
                res,
                Err(KernelError::InvalidParams(
                    "concurrent action log lock poisoned"
                ))
            ),
            "expected lock_poisoned for follower, got {res:?}"
        );
    }
    assert!(
        matches!(
            queued_ex_result,
            Err(KernelError::InvalidParams(
                "concurrent action log lock poisoned"
            ))
        ),
        "expected lock_poisoned for exclusive waiter, got {queued_ex_result:?}"
    );
}

mod concurrency_tests;
