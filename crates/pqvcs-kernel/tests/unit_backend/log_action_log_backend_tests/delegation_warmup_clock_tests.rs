use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use super::*;
use pqvcs_kernel::crypto::PublicKey;
use pqvcs_kernel::log::authorize::{verify_stored_delegation, verify_stored_delegations_batch};
use pqvcs_kernel::record::{Payload, SignedHeader};

#[test]
fn delegation_cache_clock_eviction_promotes_read_entries_and_is_deterministic() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::ZERO);
    let get_calls = spy.get_calls.clone();
    let mut log = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    log.state.delegations = DelegationCache::with_capacity(2);

    let agent = key();
    let mut ids = Vec::new();
    for i in 0..2u64 {
        let mut rec = delegation(&w.alice, &agent, 1_000 + i);
        rec.agent_run = format!("run-{i}").into_bytes();
        let env = append(&mut log, &signed(&rec, &w.alice), &w).unwrap();
        ids.push(env.entry_id);
    }

    assert_eq!(log.state.delegations.len(), 2);
    assert!(log.state.delegations.contains_key(&ids[0]));
    assert!(log.state.delegations.contains_key(&ids[1]));
    assert_eq!(get_calls.load(Ordering::SeqCst), 0);

    // Reading ids[0] via a delegated action calls DelegationCache::get(&self)
    // and sets its reference bit without hitting storage.
    let mut a0 = action(agent.key_id(), Some(ids[0].clone()), &[b"src/0"]);
    a0.agent_run = Some(b"run-0".to_vec());
    a0.client_time = 1;
    append(&mut log, &signed(&a0, &agent), &w).unwrap();
    assert_eq!(get_calls.load(Ordering::SeqCst), 0);

    // Inserting a third delegation gives ids[0] a second chance and evicts the
    // unread ids[1] instead.
    let mut rec2 = delegation(&w.alice, &agent, 1_002);
    rec2.agent_run = b"run-2".to_vec();
    let id2 = append(&mut log, &signed(&rec2, &w.alice), &w)
        .unwrap()
        .entry_id;

    assert_eq!(log.state.delegations.len(), 2);
    assert!(log.state.delegations.contains_key(&ids[0]));
    assert!(!log.state.delegations.contains_key(&ids[1]));
    assert!(log.state.delegations.contains_key(&id2));

    // Subsequent action referencing promoted ids[0] still hits cache with zero storage reads.
    let mut a0_again = action(agent.key_id(), Some(ids[0].clone()), &[b"src/0b"]);
    a0_again.agent_run = Some(b"run-0".to_vec());
    a0_again.client_time = 2;
    append(&mut log, &signed(&a0_again, &agent), &w).unwrap();
    assert_eq!(get_calls.load(Ordering::SeqCst), 0);

    // Deterministic eviction when all entries are unread, and when all entries are read.
    let (mut det_log, _) = repo();
    det_log.state.delegations = DelegationCache::with_capacity(2);
    let mut det_ids = Vec::new();
    for i in 0..3u64 {
        let mut rec = delegation(&w.alice, &agent, 2_000 + i);
        rec.agent_run = format!("det-{i}").into_bytes();
        let env = append(&mut det_log, &signed(&rec, &w.alice), &w).unwrap();
        det_ids.push(env.entry_id);
    }
    // All unread: oldest (det_ids[0]) evicted deterministically.
    assert!(!det_log.state.delegations.contains_key(&det_ids[0]));
    assert!(det_log.state.delegations.contains_key(&det_ids[1]));
    assert!(det_log.state.delegations.contains_key(&det_ids[2]));

    // Mark both remaining entries as referenced via get(&self).
    for (idx, run) in [(1usize, b"det-1".as_slice()), (2usize, b"det-2".as_slice())] {
        let mut act = action(agent.key_id(), Some(det_ids[idx].clone()), &[b"src/det"]);
        act.agent_run = Some(run.to_vec());
        act.client_time = 10 + u64::try_from(idx).unwrap();
        append(&mut det_log, &signed(&act, &agent), &w).unwrap();
    }
    // All referenced: second-chance sweep clears both bits and evicts oldest (det_ids[1]).
    let mut rec3 = delegation(&w.alice, &agent, 2_003);
    rec3.agent_run = b"det-3".to_vec();
    let id3 = append(&mut det_log, &signed(&rec3, &w.alice), &w)
        .unwrap()
        .entry_id;
    assert!(!det_log.state.delegations.contains_key(&det_ids[1]));
    assert!(det_log.state.delegations.contains_key(&det_ids[2]));
    assert!(det_log.state.delegations.contains_key(&id3));
}

#[test]
fn verify_stored_delegations_batch_matches_single_verification_semantics() {
    let mut w = world();
    let bob = key();
    let bob_enroll = signed(
        &identity_rec(
            b"bob",
            &bob,
            IdentityChange::FirstDeviceEnrollment {
                public_key: bob.public().clone(),
            },
        ),
        &bob,
    );
    w.identity
        .append(
            &bob_enroll.payload,
            &bob_enroll.signature,
            &KeyStateModel::new(),
            0,
        )
        .unwrap();

    let unknown_delegator = key();
    let strict_delegator = KeyPair::generate(Profile::Strict).unwrap();
    let agent = key();

    // 0: valid delegation from alice
    let mut d0 = delegation(&w.alice, &agent, MAX_DELEGATION_MS);
    d0.agent_run = b"batch-0".to_vec();
    let r0 = signed(&d0, &w.alice);

    // 1: second valid delegation from alice (shares delegator key with r0)
    let mut d1 = delegation(&w.alice, &agent, MAX_DELEGATION_MS - 1);
    d1.agent_run = b"batch-1".to_vec();
    let r1 = signed(&d1, &w.alice);

    // 2: invalid signature (corrupted signature byte)
    let mut d2 = delegation(&w.alice, &agent, MAX_DELEGATION_MS);
    d2.agent_run = b"batch-bad-sig".to_vec();
    let r2_valid = signed(&d2, &w.alice);
    let mut bad_sig_bytes = r2_valid.signature.bytes().to_vec();
    if let Some(first) = bad_sig_bytes.first_mut() {
        *first ^= 0xff;
    }
    let bad_sig = Signature::new(r2_valid.signature.alg(), bad_sig_bytes);
    let r2 = SignedRecord::from_parts(r2_valid.payload, bad_sig);

    // 3: wrong profile (Profile::Strict record verified under Profile::Default)
    let mut d3 = delegation(&strict_delegator, &agent, MAX_DELEGATION_MS);
    d3.agent_run = b"batch-wrong-profile".to_vec();
    let r3 = SignedRecord::sign(&d3, &strict_delegator, Profile::Strict).unwrap();

    // 4: mismatched component key IDs (validly signed payload with wrong header component IDs)
    let mut d4 = delegation(&w.alice, &agent, MAX_DELEGATION_MS);
    d4.agent_run = b"batch-bad-comp-ids".to_vec();
    let bad_header = SignedHeader {
        profile: P,
        alg: w.alice.public().alg(),
        component_key_ids: vec![KeyId([0xaa; 48]), KeyId([0xbb; 48])],
    };
    let bad_comp_payload = Payload {
        header: bad_header,
        record: d4,
    }
    .encode()
    .unwrap();
    let bad_comp_sig = w.alice.sign(&bad_comp_payload).unwrap();
    let r4 = SignedRecord::from_parts(bad_comp_payload, bad_comp_sig);

    // 5: unknown delegator
    let mut d5 = delegation(&unknown_delegator, &agent, MAX_DELEGATION_MS);
    d5.agent_run = b"batch-unknown".to_vec();
    let r5 = signed(&d5, &unknown_delegator);

    // 6: overlong duration (exceeds MAX_DELEGATION_MS)
    let mut d6 = delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1);
    d6.agent_run = b"batch-too-long".to_vec();
    let r6 = signed(&d6, &w.alice);

    // 7: non-delegation payload (fails delegation decode)
    let non_del = signed(&action(w.alice.key_id(), None, &[b"src/x"]), &w.alice);
    let r7 = SignedRecord::from_parts(non_del.payload, non_del.signature);

    // 8: valid delegation from bob
    let mut d8 = delegation(&bob, &agent, MAX_DELEGATION_MS);
    d8.agent_run = b"batch-bob".to_vec();
    let r8 = signed(&d8, &bob);

    let records = vec![r0, r1, r2, r3, r4, r5, r6, r7, r8];

    // Wrap resolver to count how many times each KeyId is resolved during the batch.
    struct CountingResolver<'a> {
        inner: &'a dyn KeyResolver,
        strict_pk: PublicKey,
        pk_lookups: Mutex<HashMap<KeyId, usize>>,
        total_lookups: AtomicUsize,
    }
    impl KeyResolver for CountingResolver<'_> {
        fn public_key(&self, key_id: &KeyId) -> Option<PublicKey> {
            self.total_lookups.fetch_add(1, Ordering::SeqCst);
            *self.pk_lookups.lock().unwrap().entry(*key_id).or_insert(0) += 1;
            if *key_id == self.strict_pk.key_id() {
                return Some(self.strict_pk.clone());
            }
            self.inner.public_key(key_id)
        }
        fn key_state(&self, key_id: &KeyId, identity_position: u64) -> KeyState {
            if *key_id == self.strict_pk.key_id() {
                return KeyState::Valid;
            }
            self.inner.key_state(key_id, identity_position)
        }
    }

    let resolver = CountingResolver {
        inner: w.keys(),
        strict_pk: strict_delegator.public().clone(),
        pk_lookups: Mutex::new(HashMap::new()),
        total_lookups: AtomicUsize::new(0),
    };

    let batch_verified = verify_stored_delegations_batch(&records, P, &resolver, w.position());
    let batch_indices: Vec<usize> = batch_verified.iter().map(|(i, _)| *i).collect();

    let single_indices: Vec<usize> = records
        .iter()
        .enumerate()
        .filter_map(|(i, rec)| {
            verify_stored_delegation(rec, P, &resolver, w.position())
                .ok()
                .map(|_| i)
        })
        .collect();

    assert_eq!(batch_indices, vec![0, 1, 8]);
    assert_eq!(batch_indices, single_indices);

    // Check that verify_stored_delegations_batch resolved alice's key only once
    // (before the single-entry loop ran, we can verify with a fresh counter).
    let dedup_resolver = CountingResolver {
        inner: w.keys(),
        strict_pk: strict_delegator.public().clone(),
        pk_lookups: Mutex::new(HashMap::new()),
        total_lookups: AtomicUsize::new(0),
    };
    let batch_again = verify_stored_delegations_batch(&records, P, &dedup_resolver, w.position());
    assert_eq!(batch_again.len(), 3);
    let lookups = dedup_resolver.pk_lookups.lock().unwrap();
    assert_eq!(lookups.get(&w.alice.key_id()), Some(&1));
    assert_eq!(lookups.get(&bob.key_id()), Some(&1));
}
