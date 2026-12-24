use std::sync::{mpsc, Arc};

use super::*;
use crate::clock::FixedClock;
use crate::crypto::KeyPair;
use crate::encoding::DomainTag;
use crate::error::{DecodeError, DelegationError, SigError};
use crate::identity::MAX_DELEGATION_MS;
use crate::log::{FileLogStorage, MemoryLogStorage};
use crate::record::{
    ActionRecord, ActionScope, ActionType, ApproverRole, DelegationRecord, DelegationScope,
    IdentityChange, IdentityRecord, Signable,
};
use crate::store::test_dir::TestDir;

const P: Profile = Profile::Default;
const ALG: HashAlgorithm = HashAlgorithm::Sha384;
const T0: u64 = 1_000_000;

fn config(kind: LogKind) -> LogConfig {
    LogConfig {
        log_id: b"test-log".to_vec(),
        kind,
        profile: P,
        alg: ALG,
    }
}

fn clock() -> (Arc<FixedClock>, Box<dyn Clock>) {
    let c = Arc::new(FixedClock::new(T0));
    (c.clone(), Box::new(c))
}

fn key() -> KeyPair {
    KeyPair::generate(P).unwrap()
}

use crate::test_helpers::{approval, identity_rec};

fn signed<T: Signable>(rec: &T, k: &KeyPair) -> SignedRecord<T> {
    SignedRecord::sign(rec, k, P).unwrap()
}

fn enrollment(k: &KeyPair) -> IdentityRecord {
    identity_rec(
        b"alice",
        k,
        IdentityChange::FirstDeviceEnrollment {
            public_key: k.public().clone(),
        },
    )
}

fn addition(account: &[u8], k: &KeyPair) -> IdentityRecord {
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
struct World {
    identity: ActionLog<MemoryLogStorage>,
    alice: KeyPair,
    admins: [KeyPair; 2],
}

fn world() -> World {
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
    World {
        identity,
        alice,
        admins,
    }
}

impl World {
    fn keys(&self) -> &KeyStateModel {
        self.identity.key_state_model().unwrap()
    }

    fn position(&self) -> u64 {
        self.identity.len()
    }
}

fn repo() -> (ActionLog<MemoryLogStorage>, Arc<FixedClock>) {
    let (c, boxed) = clock();
    let log = ActionLog::open(MemoryLogStorage::new(), config(LogKind::Repo), boxed).unwrap();
    (log, c)
}

fn action(actor: KeyId, delegation: Option<Vec<u8>>, paths: &[&[u8]]) -> ActionRecord {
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

fn delegation(delegator: &KeyPair, agent: &KeyPair, length: u64) -> DelegationRecord {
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

/// Length, root and every envelope, to show a rejected append changed nothing.
fn snapshot<S: LogStorage>(log: &ActionLog<S>) -> (u64, Vec<u8>, Vec<StoredEntry>) {
    let entries = (0..log.len()).map(|i| log.get(i).unwrap()).collect();
    (log.len(), log.root().unwrap(), entries)
}

fn append<S: LogStorage, T>(
    log: &mut ActionLog<S>,
    s: &SignedRecord<T>,
    w: &World,
) -> Result<ServerEnvelope, KernelError> {
    log.append(&s.payload, &s.signature, w.keys(), w.position())
}

#[test]
fn envelopes_link_and_the_first_previous_hash_is_zero() {
    let w = world();
    let (mut log, c) = repo();
    let a = signed(&action(w.alice.key_id(), None, &[b"src/a"]), &w.alice);
    let e0 = append(&mut log, &a, &w).unwrap();
    assert_eq!(e0.index, 0);
    assert_eq!(e0.prev_entry_hash, vec![0; 48]);
    assert_eq!(e0.entry_id, ALG.digest(&a.payload));
    assert_eq!(e0.sig_hash, ALG.digest(a.signature.bytes()));
    assert_eq!(e0.server_time, T0);
    assert_eq!(e0.identity_position, 1);
    assert_eq!(e0.merge_record, None);

    c.advance(7);
    let mut second = action(w.alice.key_id(), None, &[b"src/b"]);
    second.client_time = 6;
    let b = signed(&second, &w.alice);
    let e1 = append(&mut log, &b, &w).unwrap();
    assert_eq!(e1.index, 1);
    assert_eq!(e1.prev_entry_hash, ALG.digest(&e0.encode().unwrap()));
    assert_eq!(e1.server_time, T0 + 7);

    // Storage holds the envelope, payload and signature; the tree has the envelopes.
    let stored = log.get(1).unwrap();
    assert_eq!(stored.envelope, e1.encode().unwrap());
    assert_eq!(stored.payload, b.payload);
    assert_eq!(stored.signature, b.signature);
    let mut tree = MerkleTree::new(ALG);
    tree.push(&e0.encode().unwrap());
    tree.push(&e1.encode().unwrap());
    assert_eq!(log.root().unwrap(), tree.root(2).unwrap());
    assert_eq!(log.index_of(&e1.entry_id), Some(1));
    assert_eq!(log.envelope(0).unwrap(), e0);
}

#[test]
fn sha512_logs_use_sha512_throughout() {
    let w = world();
    let mut cfg = config(LogKind::Repo);
    cfg.alg = HashAlgorithm::Sha512;
    let mut log = ActionLog::open(MemoryLogStorage::new(), cfg, clock().1).unwrap();
    let a = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
    let e = append(&mut log, &a, &w).unwrap();
    assert_eq!(e.prev_entry_hash, vec![0; 64]);
    assert_eq!(e.entry_id, HashAlgorithm::Sha512.digest(&a.payload));
    assert_eq!(e.sig_hash.len(), 64);
}

#[test]
fn each_log_kind_rejects_the_other_kinds_records() {
    let mut w = world();
    let (mut log, _) = repo();
    fn unknown(tag: &'static str) -> impl Fn(Result<ServerEnvelope, KernelError>) -> bool {
        move |r| matches!(r, Err(KernelError::Decode(DecodeError::UnknownRecord { tag: t })) if t == tag.as_bytes())
    }
    let bob = key();
    let id_rec = signed(&addition(b"alice", &bob), &w.alice);
    let appr = signed(&approval(&[1; 48], ApproverRole::OrgAdmin), &w.admins[0]);
    assert!(unknown("pqvcs/identity/v1")(append(&mut log, &id_rec, &w)));
    assert!(unknown("pqvcs/approval/v1")(append(&mut log, &appr, &w)));
    assert!(log.is_empty());

    let act = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
    let del = signed(&delegation(&w.alice, &bob, 10), &w.alice);
    let before = snapshot(&w.identity);
    let keys = KeyStateModel::new();
    let r = w.identity.append(&act.payload, &act.signature, &keys, 0);
    assert!(unknown("pqvcs/action/v1")(r));
    let r = w.identity.append(&del.payload, &del.signature, &keys, 0);
    assert!(unknown("pqvcs/delegation/v1")(r));
    assert_eq!(snapshot(&w.identity), before);

    // Record types neither kind accepts.
    let mut blob = crate::encoding::Encoder::new(DomainTag::BLOB);
    blob.bytes(b"x");
    let blob = blob.finish().unwrap();
    assert!(unknown("pqvcs/blob/v1")(log.append(
        &blob,
        &act.signature,
        &keys,
        0
    )));
    assert!(unknown("pqvcs/blob/v1")(w.identity.append(
        &blob,
        &act.signature,
        &keys,
        0
    )));
}

#[test]
fn a_first_device_enrollment_signed_by_its_new_key_is_accepted() {
    let w = world();
    let e = w.identity.envelope(0).unwrap();
    assert_eq!(e.identity_position, 0, "an identity log's own length");
    let m = w.keys();
    assert_eq!(m.state(&w.alice.key_id(), 0), KeyState::NotYetAdded);
    assert_eq!(m.state(&w.alice.key_id(), 1), KeyState::Valid);
    assert_eq!(
        KeyResolver::public_key(m, &w.alice.key_id()).as_ref(),
        Some(w.alice.public())
    );
}

#[test]
fn identity_records_are_authorized_by_the_key_state_rules() {
    let mut w = world();
    let keys = KeyStateModel::new();
    // A second enrollment into alice's account, self-signed: rejected (11.14).
    let mallory = key();
    let s = signed(&enrollment(&mallory), &mallory);
    let before = snapshot(&w.identity);
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Policy(_))
    ));
    assert_eq!(snapshot(&w.identity), before);
    let model_before = w.keys().clone();

    // A device addition signed by alice's valid key: accepted.
    let phone = key();
    let s = signed(&addition(b"alice", &phone), &w.alice);
    let e = w
        .identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
    assert_eq!(e.identity_position, 1);
    assert_ne!(w.keys(), &model_before);
    assert_eq!(w.keys().state(&phone.key_id(), 2), KeyState::Valid);

    // Self-signed by the new key: needs two admin approvals of its Entry_ID.
    let laptop = key();
    let s = signed(&addition(b"alice", &laptop), &laptop);
    let id = ALG.digest(&s.payload);
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Policy(_))
    ));
    let a0 = signed(&approval(&id, ApproverRole::OrgAdmin), &w.admins[0]);
    w.identity
        .append(&a0.payload, &a0.signature, &keys, 0)
        .unwrap();
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Policy(_))
    ));
    let a1 = signed(&approval(&id, ApproverRole::OrgAdmin), &w.admins[1]);
    w.identity
        .append(&a1.payload, &a1.signature, &keys, 0)
        .unwrap();
    w.identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();

    // A record signed by a key the log can't name.
    let stranger = key();
    let s = signed(&addition(b"alice", &key()), &stranger);
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    // A forged signature: alice's header, another key's signature.
    let target = key();
    let honest = signed(&addition(b"alice", &target), &w.alice);
    let forged = stranger.sign(&honest.payload).unwrap();
    assert!(matches!(
        w.identity.append(&honest.payload, &forged, &keys, 0),
        Err(KernelError::Signature(_))
    ));
}

#[test]
fn approvals_must_come_from_the_role_they_claim() {
    let mut w = world();
    let keys = KeyStateModel::new();
    let before = snapshot(&w.identity);
    // An org-admin approval by a non-admin device.
    let s = signed(&approval(&[9; 48], ApproverRole::OrgAdmin), &w.alice);
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Policy(_))
    ));
    // An account-device approval by an admin key that isn't a device.
    let s = signed(
        &approval(&[9; 48], ApproverRole::AccountDevice),
        &w.admins[0],
    );
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::KeyState {
            state: KeyState::NotYetAdded,
            ..
        })
    ));
    // An approval by an unknown key.
    let s = signed(&approval(&[9; 48], ApproverRole::OrgAdmin), &key());
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    assert_eq!(snapshot(&w.identity), before);
    // Each role from a key that holds it.
    let s = signed(&approval(&[9; 48], ApproverRole::AccountDevice), &w.alice);
    w.identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
    let s = signed(&approval(&[9; 48], ApproverRole::OrgAdmin), &w.admins[1]);
    w.identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
}

#[test]
fn duplicates_carry_the_existing_envelope() {
    let w = world();
    let (mut log, c) = repo();
    let rec = action(w.alice.key_id(), None, &[]);
    let first = signed(&rec, &w.alice);
    let env = append(&mut log, &first, &w).unwrap();
    c.advance(1);
    // A fresh signature of the same payload has the same Entry_ID.
    let again = signed(&rec, &w.alice);
    assert_ne!(again.signature, first.signature);
    let before = snapshot(&log);
    match append(&mut log, &again, &w) {
        Err(KernelError::DuplicateEntry { entry_id, existing }) => {
            assert_eq!(entry_id, hex::encode(&env.entry_id));
            assert_eq!(*existing, env);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(snapshot(&log), before);
}

#[test]
fn profile_signature_and_key_state_are_checked() {
    let w = world();
    let (mut log, _) = repo();
    let before = snapshot(&log);
    // A Strict_Profile entry in a Default_Profile log.
    let strict = KeyPair::generate(Profile::Strict).unwrap();
    let s = SignedRecord::sign(
        &action(strict.key_id(), None, &[]),
        &strict,
        Profile::Strict,
    )
    .unwrap();
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::ProfileMismatch { expected: P, .. })
    ));
    // A changed signature byte.
    let mut s = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
    let mut bytes = s.signature.bytes().to_vec();
    bytes[10] ^= 1;
    s.signature = Signature::new(s.signature.alg(), bytes);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::Signature(_))
    ));
    // A key that isn't valid yet at the Identity_Position.
    let s = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
    assert!(matches!(
        log.append(&s.payload, &s.signature, w.keys(), 0),
        Err(KernelError::KeyState {
            state: KeyState::NotYetAdded,
            ..
        })
    ));
    // A key nobody added.
    let stranger = key();
    let s = signed(&action(stranger.key_id(), None, &[]), &stranger);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::KeyState { .. })
    ));
    // An actor Key_ID that isn't the signer's.
    let s = signed(&action(stranger.key_id(), None, &[]), &w.alice);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::KeyState { .. })
    ));
    let s = signed(&action(w.alice.key_id(), None, &[]), &stranger);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    assert_eq!(snapshot(&log), before);
}

#[test]
fn agent_actions_need_a_covering_earlier_delegation() {
    let mut w = world();
    let (mut log, c) = repo();
    let agent = key();
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d_env = append(&mut log, &d, &w).unwrap();
    let did = d_env.entry_id.clone();
    let act = |paths: &[&[u8]], delegation: &[u8]| {
        action(agent.key_id(), Some(delegation.to_vec()), paths)
    };

    // Covered: accepted.
    append(&mut log, &signed(&act(&[b"src/a.rs"], &did), &agent), &w).unwrap();
    let before = snapshot(&log);
    fn err(
        log: &mut ActionLog<MemoryLogStorage>,
        s: SignedRecord<ActionRecord>,
        w: &World,
    ) -> KernelError {
        append(log, &s, w).unwrap_err()
    }
    // Missing delegation.
    assert!(matches!(
        err(&mut log, signed(&act(&[b"src/b"], &[7; 48]), &agent), &w),
        KernelError::Delegation(DelegationError::Missing)
    ));
    // An earlier entry that isn't a delegation.
    let not_a_delegation = log.envelope(1).unwrap().entry_id;
    assert!(matches!(
        err(
            &mut log,
            signed(&act(&[b"src/b"], &not_a_delegation), &agent),
            &w
        ),
        KernelError::Delegation(DelegationError::Missing)
    ));
    // Paths outside the scope.
    assert!(matches!(
        err(&mut log, signed(&act(&[b"docs/x"], &did), &agent), &w),
        KernelError::Delegation(DelegationError::NotCovered { reason: "paths" })
    ));
    // Another agent run, or another workload, under the same delegation.
    let mut other_run = act(&[b"src/b"], &did);
    other_run.agent_run = Some(b"run-2".to_vec());
    assert!(matches!(
        err(&mut log, signed(&other_run, &agent), &w),
        KernelError::Delegation(DelegationError::NotCovered {
            reason: "agent run"
        })
    ));
    let mut other_workload = act(&[b"src/b"], &did);
    other_workload.device = b"laptop".to_vec();
    assert!(matches!(
        err(&mut log, signed(&other_workload, &agent), &w),
        KernelError::Delegation(DelegationError::NotCovered { reason: "workload" })
    ));
    // Another agent key, signing for itself.
    let other = key();
    let s = signed(
        &action(other.key_id(), Some(did.clone()), &[b"src/c"]),
        &other,
    );
    assert!(matches!(
        err(&mut log, s, &w),
        KernelError::Delegation(DelegationError::NotCovered {
            reason: "agent key"
        })
    ));
    // The delegated agent's Key_ID, signed by another key.
    assert!(matches!(
        err(&mut log, signed(&act(&[b"src/d"], &did), &other), &w),
        KernelError::Signature(SigError::KeyIdMismatch)
    ));
    // After the window.
    c.advance(1_001);
    assert!(matches!(
        err(&mut log, signed(&act(&[b"src/e"], &did), &agent), &w),
        KernelError::Delegation(DelegationError::OutsideWindow)
    ));
    c.set(T0 + 500);
    assert_eq!(snapshot(&log), before);

    // The delegator's key revoked before the Identity_Position.
    let revoke = identity_rec(
        b"alice",
        &w.alice,
        IdentityChange::Revocation {
            suspected_compromise: None,
        },
    );
    let s = signed(&revoke, &w.alice);
    w.identity
        .append(&s.payload, &s.signature, &KeyStateModel::new(), 0)
        .unwrap();
    assert!(matches!(
        err(&mut log, signed(&act(&[b"src/f"], &did), &agent), &w),
        KernelError::KeyState {
            state: KeyState::Revoked,
            ..
        }
    ));
    // At an Identity_Position before the revocation it is still covered.
    let s = signed(&act(&[b"src/f"], &did), &agent);
    log.append(&s.payload, &s.signature, w.keys(), 1).unwrap();
}

#[test]
fn delegations_need_a_valid_delegator_and_at_most_seven_days() {
    let w = world();
    let (mut log, _) = repo();
    let agent = key();
    let stranger = key();
    let s = signed(&delegation(&stranger, &agent, 10), &stranger);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::KeyState { .. })
    ));
    let s = signed(
        &delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1),
        &w.alice,
    );
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::Delegation(DelegationError::TooLong))
    ));
    assert!(log.is_empty());
    let s = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    append(&mut log, &s, &w).unwrap();
}

#[test]
fn reopening_a_file_log_rebuilds_its_state() {
    let dir = TestDir::new("action-log");
    let path = dir.path().join("repo.log");
    let w = world();
    let agent = key();
    let (envelopes, root, dup) = {
        let (storage, _) = FileLogStorage::open(&path).unwrap();
        let mut log = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
        let d = signed(&delegation(&w.alice, &agent, 100), &w.alice);
        let d_env = append(&mut log, &d, &w).unwrap();
        let a = signed(
            &action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/x"]),
            &agent,
        );
        let a_env = append(&mut log, &a, &w).unwrap();
        (vec![d_env, a_env], log.root().unwrap(), a)
    };
    let (storage, _) = FileLogStorage::open(&path).unwrap();
    let mut log = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log.root().unwrap(), root);
    for (i, e) in envelopes.iter().enumerate() {
        assert_eq!(&log.envelope(i as u64).unwrap(), e);
        assert_eq!(log.index_of(&e.entry_id), Some(i as u64));
    }
    // The duplicate index survived the reopen.
    assert!(matches!(
        append(&mut log, &dup, &w),
        Err(KernelError::DuplicateEntry { existing, .. }) if *existing == envelopes[1]
    ));
    // So did the delegation lookup and the hash chain.
    let a = signed(
        &action(
            agent.key_id(),
            Some(envelopes[0].entry_id.clone()),
            &[b"src/y"],
        ),
        &agent,
    );
    let e = append(&mut log, &a, &w).unwrap();
    assert_eq!(e.index, 2);
    assert_eq!(
        e.prev_entry_hash,
        ALG.digest(&envelopes[1].encode().unwrap())
    );
}

#[test]
fn reopening_an_identity_log_rebuilds_the_key_state() {
    let mut w = world();
    let keys = KeyStateModel::new();
    let phone = key();
    let s = signed(&addition(b"alice", &phone), &w.alice);
    w.identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
    let a = signed(&approval(&[3; 48], ApproverRole::OrgAdmin), &w.admins[0]);
    w.identity
        .append(&a.payload, &a.signature, &keys, 0)
        .unwrap();

    let mut copy = MemoryLogStorage::new();
    for i in 0..w.identity.len() {
        copy.append(&w.identity.get(i).unwrap()).unwrap();
    }
    let policy = w.identity.policy().unwrap().clone();
    let mut reopened = ActionLog::open(
        copy,
        config(LogKind::Identity {
            policy: policy.clone(),
        }),
        clock().1,
    )
    .unwrap();
    assert_eq!(reopened.key_state_model(), w.identity.key_state_model());
    assert_eq!(reopened.root().unwrap(), w.identity.root().unwrap());
    // The rebuilt state authorizes the next record the same way.
    let tablet = key();
    let s = signed(&addition(b"alice", &tablet), &phone);
    let e1 = w
        .identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
    let e2 = reopened.append(&s.payload, &s.signature, &keys, 0).unwrap();
    assert_eq!(e1, e2);
}

#[test]
fn opening_rejects_stored_entries_that_do_not_fit() {
    let w = world();
    let (mut log, _) = repo();
    for t in 0..3 {
        let mut rec = action(w.alice.key_id(), None, &[]);
        rec.client_time = t;
        append(&mut log, &signed(&rec, &w.alice), &w).unwrap();
    }
    let entries: Vec<StoredEntry> = (0..3).map(|i| log.get(i).unwrap()).collect();
    let open_with = |change: &dyn Fn(&mut Vec<StoredEntry>)| {
        let mut e = entries.clone();
        change(&mut e);
        let mut s = MemoryLogStorage::new();
        for x in &e {
            s.append(x).unwrap();
        }
        ActionLog::open(s, config(LogKind::Repo), clock().1).map(|_| ())
    };
    assert!(open_with(&|_| {}).is_ok());
    let corrupt_at = |i: u64| move |r: Result<(), KernelError>| matches!(r, Err(KernelError::Corrupt { index }) if index == i);
    // Swapped entries: index and chain break at 0.
    assert!(corrupt_at(0)(open_with(&|e| e.swap(0, 1))));
    // A changed payload: its Entry_ID no longer matches.
    assert!(corrupt_at(1)(open_with(&|e| {
        let last = e[1].payload.len() - 1;
        e[1].payload[last] ^= 1;
    })));
    // A replaced signature: the signature hash no longer matches.
    assert!(corrupt_at(2)(open_with(&|e| {
        e[2].signature = e[1].signature.clone();
    })));
    // A changed server time in an envelope: that envelope still decodes and
    // nothing checks the time on open, but the next previous hash breaks.
    // The time's last byte follows the tag, the index and three 48-byte hashes.
    let time_last_byte = b"pqvcs/envelope/v1\0".len() + 8 + 3 * (4 + 48) + 7;
    assert!(corrupt_at(2)(open_with(&|e| {
        e[1].envelope[time_last_byte] ^= 1;
    })));
    // A damaged envelope encoding is reported at its own index.
    assert!(corrupt_at(1)(open_with(&|e| {
        e[1].envelope.push(0);
    })));
    // Opened as the other log kind.
    let mut s = MemoryLogStorage::new();
    for x in &entries {
        s.append(x).unwrap();
    }
    let policy = w.identity.policy().unwrap().clone();
    assert!(matches!(
        ActionLog::open(s, config(LogKind::Identity { policy }), clock().1),
        Err(KernelError::Corrupt { index: 0 })
    ));
}

struct BatchBlock {
    batch: usize,
    started: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

struct ReleaseOnDrop(mpsc::Sender<()>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// A counting storage spy that slows `append_batch` briefly so concurrent
/// writers coalesce into shared batches, and counts batch/single/get calls.
struct CountingStorage {
    inner: MemoryLogStorage,
    append_calls: Arc<std::sync::atomic::AtomicUsize>,
    batch_calls: Arc<std::sync::atomic::AtomicUsize>,
    get_calls: Arc<std::sync::atomic::AtomicUsize>,
    max_batch_seen: Arc<std::sync::atomic::AtomicUsize>,
    delay: std::time::Duration,
    fail_on_append: Option<usize>,
    fail_on_batch: Option<usize>,
    panic_on_batch: Option<usize>,
    block_batch: Option<BatchBlock>,
}

impl CountingStorage {
    fn new(delay: std::time::Duration) -> Self {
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
fn concurrent_appends_coalesce_batches_and_replay_cleanly() {
    let w = world();
    let dir = TestDir::new("concurrent-replay");
    let path = dir.path().join("repo.log");
    let (storage, _) = FileLogStorage::open(&path).unwrap();
    let inner = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let threads = 8usize;
    let per_thread = 6usize;
    let total = threads * per_thread;
    let barrier = std::sync::Barrier::new(threads);

    let envelopes: Vec<ServerEnvelope> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            handles.push(scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
                        rec.client_time = (t * 100 + i) as u64;
                        signed(&rec, &w.alice)
                    })
                    .collect();
                b.wait();
                records
                    .iter()
                    .map(|s| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            }));
        }
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });

    assert_eq!(envelopes.len(), total);
    let mut by_index = envelopes;
    by_index.sort_by_key(|e| e.index);
    let mut expected_prev = ALG.zero();
    for (i, env) in by_index.iter().enumerate() {
        assert_eq!(env.index, i as u64);
        assert_eq!(env.prev_entry_hash, expected_prev);
        expected_prev = ALG.digest(&env.encode().unwrap());
    }

    let inner = log.into_inner().unwrap();
    let root = inner.root().unwrap();
    assert_eq!(inner.len(), total as u64);
    drop(inner);

    // Reopen from disk and verify exact replay.
    let (reopened_storage, report) = FileLogStorage::open(&path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    let reopened = ActionLog::open(reopened_storage, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(reopened.len(), total as u64);
    assert_eq!(reopened.root().unwrap(), root);
    for env in &by_index {
        assert_eq!(&reopened.envelope(env.index).unwrap(), env);
    }
}

#[test]
fn concurrent_writers_coalesce_fewer_syncs_than_entries() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(5));
    let batch_calls = spy.batch_calls.clone();
    let append_calls = spy.append_calls.clone();
    let max_batch_seen = spy.max_batch_seen.clone();
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let threads = 12usize;
    let per_thread = 3usize;
    let total = threads * per_thread;
    let barrier = std::sync::Barrier::new(threads);

    std::thread::scope(|scope| {
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        let mut rec = action(w.alice.key_id(), None, &[b"src/x"]);
                        rec.client_time = (t * 100 + i) as u64;
                        signed(&rec, &w.alice)
                    })
                    .collect();
                b.wait();
                for s in &records {
                    log.append(&s.payload, &s.signature, w.keys(), w.position())
                        .unwrap();
                }
            });
        }
    });

    assert_eq!(log.len().unwrap(), total as u64);
    assert_eq!(
        append_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "group commit must use append_batch, not single append"
    );
    let batches = batch_calls.load(std::sync::atomic::Ordering::SeqCst);
    let max_batch = max_batch_seen.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        batches < total / 2,
        "expected group commit coalescing, got {batches} batches for {total} entries"
    );
    assert!(
        max_batch >= 2,
        "expected multi-entry batch, max seen was {max_batch}"
    );
}

#[test]
fn intra_batch_duplicate_returns_first_entry_envelope() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(20));
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    // One distinct entry to hold the leader busy while duplicates queue up.
    let mut lead_rec = action(w.alice.key_id(), None, &[b"src/lead"]);
    lead_rec.client_time = 1;
    let lead_signed = signed(&lead_rec, &w.alice);

    // Identical signed payload submitted concurrently by 4 threads.
    let mut dup_rec = action(w.alice.key_id(), None, &[b"src/dup"]);
    dup_rec.client_time = 2;
    let dup_signed = signed(&dup_rec, &w.alice);
    let dup_id_hex = hex::encode(ALG.digest(&dup_signed.payload));

    let results: Vec<Result<ServerEnvelope, KernelError>> = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let lead = &lead_signed;
        let dup = &dup_signed;

        let lead_handle =
            scope.spawn(move || log.append(&lead.payload, &lead.signature, w.keys(), w.position()));
        // Let the leader enter append_batch so the duplicate threads land in
        // the same pending batch.
        std::thread::sleep(std::time::Duration::from_millis(5));
        let dup_handles: Vec<_> = (0..4)
            .map(|_| {
                scope
                    .spawn(move || log.append(&dup.payload, &dup.signature, w.keys(), w.position()))
            })
            .collect();

        lead_handle.join().unwrap().unwrap();
        dup_handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut accepted = Vec::new();
    let mut duplicates = Vec::new();
    for res in results {
        match res {
            Ok(env) => accepted.push(env),
            Err(KernelError::DuplicateEntry { entry_id, existing }) => {
                assert_eq!(entry_id, dup_id_hex);
                duplicates.push(*existing);
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!(accepted.len(), 1, "exactly one duplicate must be accepted");
    assert_eq!(duplicates.len(), 3, "other three must be DuplicateEntry");
    for existing in &duplicates {
        assert_eq!(existing, &accepted[0]);
    }
    assert_eq!(log.len().unwrap(), 2);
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
fn concurrent_log_supports_delegation_identity_and_close_batch() {
    let w = world();
    let (repo_log, _) = repo();
    let concurrent = ConcurrentActionLog::new(repo_log);
    let agent = key();
    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = concurrent
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();

    let act = signed(
        &action(agent.key_id(), Some(del_env.entry_id.clone()), &[b"src/a"]),
        &agent,
    );
    let act_env = concurrent
        .append(&act.payload, &act.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(act_env.index, 1);

    let log_key = key();
    let cp = concurrent.close_batch(&log_key).unwrap();
    let decoded = cp.decode_record().unwrap();
    assert_eq!(decoded.tree_size, 2);
    assert_eq!(decoded.root_hash, concurrent.root().unwrap());

    // Identity log through ConcurrentActionLog.
    let id_concurrent = ConcurrentActionLog::new(w.identity);
    let phone = key();
    let add = signed(&addition(b"alice", &phone), &w.alice);
    let env = id_concurrent
        .append(&add.payload, &add.signature, &KeyStateModel::new(), 0)
        .unwrap();
    assert_eq!(env.index, 1);
    assert_eq!(id_concurrent.len().unwrap(), 2);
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
fn concurrent_delegated_appends_coalesce_into_append_batch() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(5));
    let append_calls = spy.append_calls.clone();
    let batch_calls = spy.batch_calls.clone();
    let get_calls = spy.get_calls.clone();
    let max_batch_seen = spy.max_batch_seen.clone();
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let agent = key();
    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();
    let did = del_env.entry_id;

    let threads = 12usize;
    let per_thread = 3usize;
    let total = threads * per_thread;
    let barrier = std::sync::Barrier::new(threads);

    std::thread::scope(|scope| {
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            let agent = &agent;
            let did = &did;
            scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        let mut rec =
                            action(agent.key_id(), Some(did.clone()), &[b"src/delegated"]);
                        rec.client_time = (t * 100 + i) as u64;
                        signed(&rec, agent)
                    })
                    .collect();
                b.wait();
                for s in &records {
                    log.append(&s.payload, &s.signature, w.keys(), w.position())
                        .unwrap();
                }
            });
        }
    });

    assert_eq!(log.len().unwrap(), (total + 1) as u64);
    assert_eq!(
        append_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cached delegated appends must use append_batch, not single append"
    );
    assert_eq!(
        get_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cached delegated appends must not read storage"
    );
    let batches = batch_calls.load(std::sync::atomic::Ordering::SeqCst);
    let max_batch = max_batch_seen.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        batches < total / 2,
        "expected delegated group commit coalescing, got {batches} batches for {total} entries"
    );
    assert!(
        max_batch >= 2,
        "expected multi-entry delegated batch, max seen was {max_batch}"
    );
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

    // First delegated action misses cache, runs sequentially, and syncs mirror.
    let mut a1 = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/1"]);
    a1.client_time = 1;
    let s1 = signed(&a1, &agent);
    concurrent
        .append(&s1.payload, &s1.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(append_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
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
    assert_eq!(append_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(batch_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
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
fn verifier_full_log_parity_for_concurrent_delegated_log() {
    let w = world();
    let (repo_log, _) = repo();
    let log = ConcurrentActionLog::new(repo_log);
    let agent = key();

    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();
    let did = del_env.entry_id;

    let threads = 6usize;
    let per_thread = 4usize;
    let barrier = std::sync::Barrier::new(threads);

    std::thread::scope(|scope| {
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            let agent = &agent;
            let did = &did;
            scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        if i % 2 == 0 {
                            let mut rec =
                                action(agent.key_id(), Some(did.clone()), &[b"src/agent"]);
                            rec.client_time = (t * 100 + i) as u64;
                            signed(&rec, agent)
                        } else {
                            let mut rec = action(w.alice.key_id(), None, &[b"src/direct"]);
                            rec.client_time = (t * 100 + i) as u64;
                            signed(&rec, &w.alice)
                        }
                    })
                    .collect();
                b.wait();
                for s in &records {
                    log.append(&s.payload, &s.signature, w.keys(), w.position())
                        .unwrap();
                }
            });
        }
    });

    let inner = log.into_inner().unwrap();
    let root = inner.root().unwrap();
    let entries: Vec<StoredEntry> = (0..inner.len()).map(|i| inner.get(i).unwrap()).collect();

    let verifier = crate::verify::Verifier::new(P, ALG);
    let report = verifier.verify_full_log(entries, w.keys(), w.keys(), Some(&root));
    assert!(
        report.first_failure.is_none(),
        "unexpected failure: {:?}",
        report.first_failure
    );
    assert_eq!(report.entries_checked, inner.len());
    assert!(report.passed());
    assert!(report.flagged.is_empty());
}

#[test]
fn concurrent_append_and_close_batch_stress_linearizable() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(1));
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);
    let log_key = key();
    let agent = key();

    // Append a delegation first so an exclusive writer can submit
    // delegation-referencing actions concurrently with group commits.
    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();

    let direct_writers = 8usize;
    let per_writer = 8usize;
    let delegated_count = 6usize;
    let total = 1 + direct_writers * per_writer + delegated_count;
    let done = std::sync::atomic::AtomicBool::new(false);
    let barrier = std::sync::Barrier::new(direct_writers + 3);

    let (envelopes, checkpoints) = std::thread::scope(|scope| {
        let mut writer_handles = Vec::new();
        for t in 0..direct_writers {
            let log = &log;
            let w = &w;
            let barrier = &barrier;
            writer_handles.push(scope.spawn(move || {
                let records: Vec<_> = (0..per_writer)
                    .map(|i| {
                        let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
                        rec.client_time = (t * 100 + i + 10) as u64;
                        signed(&rec, &w.alice)
                    })
                    .collect();
                barrier.wait();
                records
                    .iter()
                    .map(|s| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            }));
        }

        // Exclusive-path writer submitting delegation-referencing actions.
        let del_handle = {
            let log = &log;
            let w = &w;
            let agent = &agent;
            let del_id = del_env.entry_id.clone();
            let barrier = &barrier;
            scope.spawn(move || {
                let records: Vec<_> = (0..delegated_count)
                    .map(|i| {
                        let mut rec = action(agent.key_id(), Some(del_id.clone()), &[b"src/a"]);
                        rec.client_time = (10_000 + i) as u64;
                        signed(&rec, agent)
                    })
                    .collect();
                barrier.wait();
                records
                    .iter()
                    .map(|s| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            })
        };

        // Two concurrent checkpoint closers.
        let cp_handles: Vec<_> = (0..2)
            .map(|_| {
                let log = &log;
                let log_key = &log_key;
                let done = &done;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let mut cps = Vec::new();
                    while !done.load(std::sync::atomic::Ordering::Acquire) {
                        cps.push(log.close_batch(log_key).unwrap());
                        std::thread::yield_now();
                    }
                    cps.push(log.close_batch(log_key).unwrap());
                    cps
                })
            })
            .collect();

        let mut all_envelopes = vec![del_env];
        for h in writer_handles {
            all_envelopes.extend(h.join().unwrap());
        }
        all_envelopes.extend(del_handle.join().unwrap());
        done.store(true, std::sync::atomic::Ordering::Release);

        let mut all_cps = Vec::new();
        for h in cp_handles {
            all_cps.extend(h.join().unwrap());
        }
        (all_envelopes, all_cps)
    });

    assert_eq!(envelopes.len(), total);
    let mut by_index = envelopes;
    by_index.sort_by_key(|e| e.index);
    let mut expected_prev = ALG.zero();
    for (i, env) in by_index.iter().enumerate() {
        assert_eq!(env.index, i as u64);
        assert_eq!(env.prev_entry_hash, expected_prev);
        expected_prev = ALG.digest(&env.encode().unwrap());
    }

    let inner = log.into_inner().unwrap();
    assert_eq!(inner.len(), total as u64);
    assert!(!checkpoints.is_empty());
    for cp in &checkpoints {
        cp.verify(P, log_key.public()).unwrap();
        let decoded = cp.decode_record().unwrap();
        assert!(decoded.tree_size <= total as u64);
        assert_eq!(
            decoded.root_hash,
            inner.tree().root(decoded.tree_size).unwrap()
        );
    }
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

#[test]
fn concurrent_append_preserves_error_precedence() {
    let w = world();
    let (repo_log, _) = repo();
    let log = ConcurrentActionLog::new(repo_log);

    // 1. Unknown record tag (identity record sent to repo log).
    let enroll = signed(&enrollment(&w.alice), &w.alice);
    assert!(matches!(
        log.append(&enroll.payload, &enroll.signature, w.keys(), w.position()),
        Err(KernelError::Decode(DecodeError::UnknownRecord { .. }))
    ));

    // 2. Profile mismatch (Strict action sent to Default repo log).
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let strict_rec = action(strict_key.key_id(), None, &[b"src/s"]);
    let strict_signed = SignedRecord::sign(&strict_rec, &strict_key, Profile::Strict).unwrap();
    assert!(matches!(
        log.append(
            &strict_signed.payload,
            &strict_signed.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::ProfileMismatch {
            expected: Profile::Default,
            ..
        })
    ));

    // 3. Algorithm mismatch (Default payload with Strict signature alg).
    let good = signed(&action(w.alice.key_id(), None, &[b"src/a"]), &w.alice);
    let wrong_alg_sig = Signature::new(
        crate::crypto::SigAlgorithm::MlDsa87,
        good.signature.bytes().to_vec(),
    );
    assert!(matches!(
        log.append(&good.payload, &wrong_alg_sig, w.keys(), w.position()),
        Err(KernelError::Signature(SigError::AlgorithmMismatch))
    ));

    // 4. Delegation exceeding MAX_DELEGATION_MS.
    let agent = key();
    let too_long = signed(
        &delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1),
        &w.alice,
    );
    assert!(matches!(
        log.append(
            &too_long.payload,
            &too_long.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::Delegation(DelegationError::TooLong))
    ));

    // 5. Unknown actor key.
    let stranger = key();
    let stranger_act = signed(&action(stranger.key_id(), None, &[b"src/x"]), &stranger);
    assert!(matches!(
        log.append(
            &stranger_act.payload,
            &stranger_act.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::KeyState {
            state: KeyState::NotYetAdded,
            ..
        })
    ));

    assert_eq!(log.len().unwrap(), 0);
}

#[test]
fn close_batch_and_metadata_reads_do_not_block_on_append_batch_sync() {
    let w = world();
    let (c, boxed_clock) = clock();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    // Batch 1 commits entry 0; Batch 2 blocks mid-sync while readers and
    // `close_batch` query the durable prefix.
    spy.block_batch = Some(BatchBlock {
        batch: 2,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), boxed_clock).unwrap();
    let log = ConcurrentActionLog::new(inner);
    let log_key = key();

    let mut rec0 = action(w.alice.key_id(), None, &[b"src/0"]);
    rec0.client_time = 1;
    let s0 = signed(&rec0, &w.alice);
    let env0 = log
        .append(&s0.payload, &s0.signature, w.keys(), w.position())
        .unwrap();
    let pre_root = log.root().unwrap();

    let mut rec1 = action(w.alice.key_id(), None, &[b"src/1"]);
    rec1.client_time = 2;
    let s1 = signed(&rec1, &w.alice);
    let id1 = ALG.digest(&s1.payload);

    let env1 = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let s1 = &s1;
        let log_key = &log_key;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let writer =
            scope.spawn(move || log.append(&s1.payload, &s1.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("batch 2 did not reach storage.append_batch");

        // While batch 2 is blocked inside `storage.append_batch`, all metadata
        // reads and `close_batch` must complete without blocking and observe
        // only the pre-batch durable prefix (entry 0).
        c.set(T0 + 500);
        assert_eq!(log.len().unwrap(), 1);
        assert!(!log.is_empty().unwrap());
        assert_eq!(log.index_of(&env0.entry_id).unwrap(), Some(0));
        assert_eq!(log.index_of(&id1).unwrap(), None);
        assert_eq!(log.root().unwrap(), pre_root);

        let cp = log.close_batch(log_key).unwrap();
        cp.verify(P, log_key.public()).unwrap();
        let decoded = cp.decode_record().unwrap();
        assert_eq!(decoded.tree_size, 1);
        assert_eq!(decoded.root_hash, pre_root);
        assert_eq!(decoded.time, T0 + 500);

        drop(release_guard);
        writer.join().unwrap().unwrap()
    });

    assert_eq!(env1.index, 1);
    assert_eq!(log.len().unwrap(), 2);
    assert_eq!(log.index_of(&id1).unwrap(), Some(1));
    let post_root = log.root().unwrap();
    assert_ne!(post_root, pre_root);

    let post_cp = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(post_cp.tree_size, 2);
    assert_eq!(post_cp.root_hash, post_root);
}

#[test]
fn failed_append_batch_preserves_read_state_and_failed_rollback_poisons_storage() {
    use std::io::{Seek, SeekFrom, Write};

    use super::super::frames::{self, AppendIo, AppendState, Frame, TailRule};

    struct FaultAppendIo {
        file: std::fs::File,
        fail_write: bool,
        fail_truncate: bool,
    }

    impl AppendIo for FaultAppendIo {
        fn seek_to(&mut self, offset: u64) -> io::Result<()> {
            self.file.seek(SeekFrom::Start(offset)).map(|_| ())
        }

        fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
            if self.fail_write {
                let partial = frame.len().min(5);
                self.file.write_all(&frame[..partial])?;
                return Err(io::Error::other("injected write failure"));
            }
            self.file.write_all(frame)
        }

        fn sync_data(&mut self) -> io::Result<()> {
            self.file.sync_data()
        }

        fn truncate(&mut self, len: u64) -> io::Result<()> {
            if self.fail_truncate {
                return Err(io::Error::other("injected rollback truncate failure"));
            }
            self.file.set_len(len)
        }
    }

    struct FaultFileStorage {
        io: FaultAppendIo,
        frames: Vec<Frame>,
        end: u64,
        append_state: AppendState,
        entries: Vec<StoredEntry>,
        fail_on_batch: std::collections::HashMap<usize, bool>,
        batch_calls: usize,
    }

    impl FaultFileStorage {
        fn open(path: &std::path::Path) -> Self {
            let opened =
                frames::open(path, TailRule::M1, |body| StoredEntry::decode(body).ok()).unwrap();
            Self {
                io: FaultAppendIo {
                    file: opened.file,
                    fail_write: false,
                    fail_truncate: false,
                },
                frames: opened.frames,
                end: opened.end,
                append_state: AppendState::default(),
                entries: opened.bodies,
                fail_on_batch: std::collections::HashMap::new(),
                batch_calls: 0,
            }
        }
    }

    impl LogStorage for FaultFileStorage {
        fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
            self.append_batch(std::slice::from_ref(stored))
        }

        fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
            self.batch_calls += 1;
            if let Some(&fail_truncate) = self.fail_on_batch.get(&self.batch_calls) {
                self.io.fail_write = true;
                self.io.fail_truncate = fail_truncate;
            } else {
                self.io.fail_write = false;
                self.io.fail_truncate = false;
            }
            frames::append_batch_with(
                &mut self.io,
                &mut self.frames,
                &mut self.end,
                &mut self.append_state,
                entries,
                StoredEntry::encoded_len_hint,
                StoredEntry::encode_into,
            )?;
            self.entries.extend_from_slice(entries);
            Ok(())
        }

        fn len(&self) -> u64 {
            self.entries.len() as u64
        }

        fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
            self.entries
                .get(index as usize)
                .cloned()
                .ok_or(KernelError::InvalidParams("log index out of range"))
        }

        fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
            Box::new(self.entries.iter().cloned().map(Ok))
        }
    }

    let dir = TestDir::new("concurrent-fault-rollback");
    let path = dir.path().join("log.bin");
    let mut storage = FaultFileStorage::open(&path);
    // Batch 2 fails write with successful rollback; Batch 4 fails write AND rollback.
    storage.fail_on_batch.insert(2, false);
    storage.fail_on_batch.insert(4, true);

    let w = world();
    let log_key = key();
    let inner = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    // Batch 1 succeeds.
    let mut r0 = action(w.alice.key_id(), None, &[b"src/0"]);
    r0.client_time = 1;
    let s0 = signed(&r0, &w.alice);
    let env0 = log
        .append(&s0.payload, &s0.signature, w.keys(), w.position())
        .unwrap();
    let pre_root = log.root().unwrap();

    // Batch 2 fails write; rollback succeeds -> read state stays at entry 0.
    let mut r1 = action(w.alice.key_id(), None, &[b"src/1"]);
    r1.client_time = 2;
    let s1 = signed(&r1, &w.alice);
    let id1 = ALG.digest(&s1.payload);
    assert!(matches!(
        log.append(&s1.payload, &s1.signature, w.keys(), w.position()),
        Err(KernelError::Io(_))
    ));
    assert_eq!(log.len().unwrap(), 1);
    assert_eq!(log.root().unwrap(), pre_root);
    assert_eq!(log.index_of(&env0.entry_id).unwrap(), Some(0));
    assert_eq!(log.index_of(&id1).unwrap(), None);
    let cp = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(cp.tree_size, 1);
    assert_eq!(cp.root_hash, pre_root);

    // Batch 3 retries r1 and succeeds.
    let env1 = log
        .append(&s1.payload, &s1.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(env1.index, 1);
    let root_after_1 = log.root().unwrap();

    // Batch 4 fails write AND rollback -> AppendRollbackUncertain, read state unchanged.
    let mut r2 = action(w.alice.key_id(), None, &[b"src/2"]);
    r2.client_time = 3;
    let s2 = signed(&r2, &w.alice);
    let id2 = ALG.digest(&s2.payload);
    assert!(matches!(
        log.append(&s2.payload, &s2.signature, w.keys(), w.position()),
        Err(KernelError::AppendRollbackUncertain { .. })
    ));
    assert_eq!(log.len().unwrap(), 2);
    assert_eq!(log.root().unwrap(), root_after_1);
    assert_eq!(log.index_of(&id2).unwrap(), None);
    let cp2 = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(cp2.tree_size, 2);
    assert_eq!(cp2.root_hash, root_after_1);

    // Batch 5 must be refused with AppendStateUncertain.
    let mut r3 = action(w.alice.key_id(), None, &[b"src/3"]);
    r3.client_time = 4;
    let s3 = signed(&r3, &w.alice);
    assert!(matches!(
        log.append(&s3.payload, &s3.signature, w.keys(), w.position()),
        Err(KernelError::AppendStateUncertain)
    ));
    assert_eq!(log.len().unwrap(), 2);
}
