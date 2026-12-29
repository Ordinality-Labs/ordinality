use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_kernel::crypto::PublicKey;
use pqvcs_kernel::log::KeyPresence;

use super::{
    action, append, clock, config, delegation, identity_rec, key, repo, signed, world, ActionLog,
    ConcurrentActionLog, IdentityChange, KernelError, KeyId, KeyPair, KeyResolver, KeyState,
    KeyStateModel, LogKind, MemoryLogStorage, RecoveryPolicy, SigError,
};

/// A `KeyResolver` wrapper around [`KeyStateModel`] that counts every
/// `public_key` clone while forwarding `key_presence` to `KeyStateModel` so
/// cache hits and delegated presence checks avoid cloning `PublicKey`.
struct CountingResolver<'a> {
    inner: &'a KeyStateModel,
    public_key_calls: AtomicUsize,
    key_presence_calls: AtomicUsize,
}

impl<'a> CountingResolver<'a> {
    fn new(inner: &'a KeyStateModel) -> Self {
        Self {
            inner,
            public_key_calls: AtomicUsize::new(0),
            key_presence_calls: AtomicUsize::new(0),
        }
    }

    fn public_key_calls(&self) -> usize {
        self.public_key_calls.load(Ordering::SeqCst)
    }

    fn reset(&self) {
        self.public_key_calls.store(0, Ordering::SeqCst);
        self.key_presence_calls.store(0, Ordering::SeqCst);
    }
}

impl KeyResolver for CountingResolver<'_> {
    fn public_key(&self, key_id: &KeyId) -> Option<PublicKey> {
        self.public_key_calls.fetch_add(1, Ordering::SeqCst);
        KeyResolver::public_key(self.inner, key_id)
    }

    fn key_state(&self, key_id: &KeyId, identity_position: u64) -> KeyState {
        self.inner.key_state(key_id, identity_position)
    }

    fn key_presence(&self, key_id: &KeyId) -> KeyPresence {
        self.key_presence_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.key_presence(key_id)
    }
}

/// Custom `KeyResolver` that does NOT override `key_presence`, returning either
/// `None` or a mismatched `PublicKey` to verify exact error preservation even
/// when the log's `ParsedKeyCache` already holds an entry for that `KeyId`.
struct OverrideResolver {
    returned_key: Option<PublicKey>,
    state: KeyState,
}

impl KeyResolver for OverrideResolver {
    fn public_key(&self, _key_id: &KeyId) -> Option<PublicKey> {
        self.returned_key.clone()
    }

    fn key_state(&self, _key_id: &KeyId, _identity_position: u64) -> KeyState {
        self.state
    }
}

fn enroll_signers(count: usize) -> (ActionLog<MemoryLogStorage>, Vec<KeyPair>) {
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
    let mut signers = Vec::with_capacity(count);
    for i in 0..count {
        let kp = key();
        let account = format!("signer-{i}");
        let rec = identity_rec(
            account.as_bytes(),
            &kp,
            IdentityChange::FirstDeviceEnrollment {
                public_key: kp.public().clone(),
            },
        );
        let s = signed(&rec, &kp);
        identity
            .append(&s.payload, &s.signature, &KeyStateModel::new(), 0)
            .unwrap();
        signers.push(kp);
    }
    (identity, signers)
}

#[test]
fn action_log_caches_parsed_keys_and_skips_delegator_clones() {
    let k = 3usize;
    let per_signer = 4usize;
    let (identity, signers) = enroll_signers(k);
    let model = identity.key_state_model().unwrap();
    let pos = identity.len();
    let resolver = CountingResolver::new(model);

    let (mut log, _) = repo();

    // N = K * per_signer direct appends should trigger at most K public_key clones.
    for (s_idx, signer) in signers.iter().enumerate() {
        for i in 0..per_signer {
            let path = format!("src/direct_{s_idx}_{i}.rs");
            let rec = action(signer.key_id(), None, &[path.as_bytes()]);
            let s = signed(&rec, signer);
            log.append(&s.payload, &s.signature, &resolver, pos)
                .unwrap();
        }
    }
    assert_eq!(
        resolver.public_key_calls(),
        k,
        "expected exactly K={k} public_key clones for {} direct appends",
        k * per_signer
    );

    // Appending delegations for the already-cached signers should not clone again.
    let mut delegations = Vec::with_capacity(k);
    for signer in &signers {
        let agent = key();
        let del = delegation(signer, &agent, 10_000);
        let s = signed(&del, signer);
        let env = log
            .append(&s.payload, &s.signature, &resolver, pos)
            .unwrap();
        delegations.push((env.entry_id, agent));
    }
    assert_eq!(
        resolver.public_key_calls(),
        k,
        "delegation appends for cached delegators must not trigger extra public_key clones"
    );

    // N delegated appends against cached delegations must trigger 0 public_key clones.
    resolver.reset();
    for (s_idx, (del_id, agent)) in delegations.iter().enumerate() {
        for i in 0..per_signer {
            let path = format!("src/delegated_{s_idx}_{i}.rs");
            let rec = action(agent.key_id(), Some(del_id.clone()), &[path.as_bytes()]);
            let s = signed(&rec, agent);
            log.append(&s.payload, &s.signature, &resolver, pos)
                .unwrap();
        }
    }
    assert_eq!(
        resolver.public_key_calls(),
        0,
        "cached delegated appends must not clone delegator public keys"
    );
}

#[test]
fn concurrent_action_log_caches_parsed_keys_and_skips_delegator_clones() {
    let k = 3usize;
    let per_signer = 4usize;
    let (identity, signers) = enroll_signers(k);
    let model = identity.key_state_model().unwrap();
    let pos = identity.len();
    let resolver = CountingResolver::new(model);

    let (inner, _) = repo();
    let log = ConcurrentActionLog::new(inner);

    // Concurrent direct appends from K distinct signers (one thread per signer)
    // should trigger at most K public_key clones across all N appends.
    let barrier = std::sync::Barrier::new(k);
    std::thread::scope(|scope| {
        for (s_idx, signer) in signers.iter().enumerate() {
            let b = &barrier;
            let log = &log;
            let resolver = &resolver;
            scope.spawn(move || {
                let signed_actions: Vec<_> = (0..per_signer)
                    .map(|i| {
                        let path = format!("src/concurrent_{s_idx}_{i}.rs");
                        let rec = action(signer.key_id(), None, &[path.as_bytes()]);
                        signed(&rec, signer)
                    })
                    .collect();
                b.wait();
                for s in &signed_actions {
                    log.append(&s.payload, &s.signature, resolver, pos).unwrap();
                }
            });
        }
    });
    assert_eq!(
        resolver.public_key_calls(),
        k,
        "expected at most K={k} public_key clones across {} concurrent direct appends",
        k * per_signer
    );

    // Register delegations for each signer (all delegators already cached).
    let mut delegations = Vec::with_capacity(k);
    for signer in &signers {
        let agent = key();
        let del = delegation(signer, &agent, 10_000);
        let s = signed(&del, signer);
        let env = log
            .append(&s.payload, &s.signature, &resolver, pos)
            .unwrap();
        delegations.push((env.entry_id, agent));
    }
    assert_eq!(resolver.public_key_calls(), k);

    // Concurrent delegated appends against cached delegations trigger 0 public_key clones.
    resolver.reset();
    let barrier = std::sync::Barrier::new(k);
    std::thread::scope(|scope| {
        for (s_idx, (del_id, agent)) in delegations.iter().enumerate() {
            let b = &barrier;
            let log = &log;
            let resolver = &resolver;
            scope.spawn(move || {
                let signed_actions: Vec<_> = (0..per_signer)
                    .map(|i| {
                        let path = format!("src/concurrent_del_{s_idx}_{i}.rs");
                        let rec = action(agent.key_id(), Some(del_id.clone()), &[path.as_bytes()]);
                        signed(&rec, agent)
                    })
                    .collect();
                b.wait();
                for s in &signed_actions {
                    log.append(&s.payload, &s.signature, resolver, pos).unwrap();
                }
            });
        }
    });
    assert_eq!(
        resolver.public_key_calls(),
        0,
        "concurrent cached delegated appends must not clone delegator public keys"
    );
}

#[test]
fn custom_resolver_missing_or_mismatched_key_preserved_after_cache_warm() {
    let w = world();
    let other = key();
    let agent = key();

    let (mut seq_log, _) = repo();
    let (conc_inner, _) = repo();
    let conc_log = ConcurrentActionLog::new(conc_inner);

    // Warm ParsedKeyCache with a valid direct append and cache a delegation in both logs.
    let warm_action = signed(&action(w.alice.key_id(), None, &[b"src/warm.rs"]), &w.alice);
    append(&mut seq_log, &warm_action, &w).unwrap();
    conc_log
        .append(
            &warm_action.payload,
            &warm_action.signature,
            w.keys(),
            w.position(),
        )
        .unwrap();

    let del = signed(&delegation(&w.alice, &agent, 10_000), &w.alice);
    let seq_del_id = append(&mut seq_log, &del, &w).unwrap().entry_id;
    let conc_del_id = conc_log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap()
        .entry_id;

    // 1. Resolver returning None with KeyState::Valid must still report NotYetAdded.
    let missing_valid = OverrideResolver {
        returned_key: None,
        state: KeyState::Valid,
    };
    let next_direct = signed(&action(w.alice.key_id(), None, &[b"src/m1.rs"]), &w.alice);
    let alice_id = w.alice.key_id();
    assert!(matches!(
        seq_log.append(
            &next_direct.payload,
            &next_direct.signature,
            &missing_valid,
            w.position()
        ),
        Err(KernelError::KeyState {
            key,
            state: KeyState::NotYetAdded,
        }) if key == alice_id
    ));
    assert!(matches!(
        conc_log.append(
            &next_direct.payload,
            &next_direct.signature,
            &missing_valid,
            w.position()
        ),
        Err(KernelError::KeyState {
            key,
            state: KeyState::NotYetAdded,
        }) if key == alice_id
    ));

    // 2. Resolver returning None with KeyState::Revoked must report Revoked.
    let missing_revoked = OverrideResolver {
        returned_key: None,
        state: KeyState::Revoked,
    };
    assert!(matches!(
        seq_log.append(
            &next_direct.payload,
            &next_direct.signature,
            &missing_revoked,
            w.position()
        ),
        Err(KernelError::KeyState {
            key,
            state: KeyState::Revoked,
        }) if key == alice_id
    ));
    assert!(matches!(
        conc_log.append(
            &next_direct.payload,
            &next_direct.signature,
            &missing_revoked,
            w.position()
        ),
        Err(KernelError::KeyState {
            key,
            state: KeyState::Revoked,
        }) if key == alice_id
    ));

    // 3. Resolver returning a mismatched PublicKey must report SigError::KeyIdMismatch.
    let mismatched = OverrideResolver {
        returned_key: Some(other.public().clone()),
        state: KeyState::Valid,
    };
    assert!(matches!(
        seq_log.append(
            &next_direct.payload,
            &next_direct.signature,
            &mismatched,
            w.position()
        ),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    assert!(matches!(
        conc_log.append(
            &next_direct.payload,
            &next_direct.signature,
            &mismatched,
            w.position()
        ),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));

    // 4. Cached delegated actions must also preserve missing and mismatched delegator errors.
    let seq_del_action = signed(
        &action(agent.key_id(), Some(seq_del_id), &[b"src/d1.rs"]),
        &agent,
    );
    let conc_del_action = signed(
        &action(agent.key_id(), Some(conc_del_id), &[b"src/d1.rs"]),
        &agent,
    );
    assert!(matches!(
        seq_log.append(
            &seq_del_action.payload,
            &seq_del_action.signature,
            &missing_valid,
            w.position()
        ),
        Err(KernelError::KeyState {
            key,
            state: KeyState::NotYetAdded,
        }) if key == alice_id
    ));
    assert!(matches!(
        conc_log.append(
            &conc_del_action.payload,
            &conc_del_action.signature,
            &mismatched,
            w.position()
        ),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
}
