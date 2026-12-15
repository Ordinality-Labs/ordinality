// Feature: m4-server-core, Properties AT-06/AT-07: root activation replay
use super::*;
use crate::authority_event::{RootActivated, RootPackage};
use crate::root_transition::RootSigCheck;

struct Sha384;
impl AuthDigest for Sha384 {
    fn sha384(&self, bytes: &[u8]) -> [u8; 48] {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes);
        let mut out = [0; 48];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

struct AcceptRoots;
impl RootSigCheck for AcceptRoots {
    fn verifies(&self, root: &[u8; 48], digest: &[u8], pkg: &RootPackage) -> bool {
        digest.len() > 32 && pkg.sig.as_slice() == root
    }
}

fn package(root: [u8; 48]) -> RootPackage {
    RootPackage {
        alg: b"test".to_vec(),
        index: Vec::new(),
        sig: root.to_vec(),
    }
}

fn fixture() -> (RootActivationState, AuthorityEvent, Vec<u8>) {
    let old = [1; 48];
    let parent = [3; 48];
    let r = TransitionR {
        domain: [0xd0; 16],
        old_root: old,
        new_alg: b"test".to_vec(),
        new_key: b"new key".to_vec(),
        new_root: Sha384.sha384(&root_id_input(b"test", b"new key")),
        next_epoch: 1,
        last_witnessed_j: (b"sha384".to_vec(), parent.to_vec()),
        region: b"us-east".to_vec(),
    };
    let old_pkg = package(old);
    let new_pkg = package(r.new_root);
    let mut list = 2u32.to_be_bytes().to_vec();
    list.extend(package_bytes(&old_pkg));
    list.extend(package_bytes(&new_pkg));
    let body = RootActivated {
        journal: [0x44; 16],
        old_root: old,
        new_alg: r.new_alg.clone(),
        new_key: r.new_key.clone(),
        new_root: r.new_root,
        next_epoch: 1,
        last_witnessed_j: r.last_witnessed_j.clone(),
        region: r.region.clone(),
        old_root_package: old_pkg,
        new_root_package: new_pkg,
        auth_digest: Sha384.sha384(&list),
    };
    let event = AuthorityEvent {
        event_type: EventType::RootActivated,
        domain: r.domain,
        seq: 19,
        prev_header_hash: parent.to_vec(),
        body: Body::RootActivated(Box::new(body)),
    };
    let state = RootActivationState {
        domain: r.domain,
        journal: [0x44; 16],
        root: Some(old),
        epoch: 0,
        bound_repositories: BTreeMap::from([([0xa1; 16], old), ([0xa2; 16], old)]),
        halted: false,
    };
    (state, event, parent.to_vec())
}

fn approvals(seq: u64) -> [VerifiedRootApproval; 2] {
    [
        VerifiedRootApproval {
            account: [0x31; 16],
            event_seq: seq,
            prior_policy: [9; 48],
            parent: vec![3; 48],
            signature_valid: true,
        },
        VerifiedRootApproval {
            account: [0x32; 16],
            event_seq: seq,
            prior_policy: [9; 48],
            parent: vec![3; 48],
            signature_valid: true,
        },
    ]
}

fn evidence<'a>(
    parent: &'a [u8],
    witnessed: &'a [u8],
    computed: &'a [u8],
    approvals: &'a [VerifiedRootApproval],
) -> RootActivationEvidence<'a> {
    RootActivationEvidence {
        prior_head: (b"sha384", parent),
        witnessed_event: (b"sha384", witnessed),
        event_header_id: (b"sha384", computed),
        prior_policy: [9; 48],
        threshold: 2,
        approvals,
    }
}

#[test]
fn at06_witnessed_exact_transition_switches_the_whole_bound_cohort() {
    let (mut state, event, parent) = fixture();
    let votes = approvals(event.seq);
    let header = [0x55; 48];
    let result = replay_root_activation(
        &mut state,
        &event,
        &evidence(&parent, &header, &header, &votes),
        &Sha384,
        &AcceptRoots,
    )
    .unwrap();
    assert_eq!(result.repositories.len(), 2);
    assert!(result
        .repositories
        .values()
        .all(|root| *root == result.new_root));
    assert_eq!(result.old_root, [1; 48]);
    assert_eq!(result.epoch, 1);
    assert_eq!(state.root, Some([1; 48]));
}

#[test]
fn at07_rejects_wrong_witness_threshold_and_mixed_cohort_without_partial_switch() {
    let (mut state, event, parent) = fixture();
    let votes = approvals(event.seq);
    let bad_witness = [0x66; 48];
    let header = [0x55; 48];
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &bad_witness, &header, &votes),
            &Sha384,
            &AcceptRoots
        ),
        Err(RootActivationError::WitnessMismatch)
    );
    let one_vote = [votes[0].clone()];
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &header, &header, &one_vote),
            &Sha384,
            &AcceptRoots
        ),
        Err(RootActivationError::MissingPriorThreshold)
    );
    state.bound_repositories.insert([0xa2; 16], [0x77; 48]);
    let mixed = state.clone();
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &header, &header, &votes),
            &Sha384,
            &AcceptRoots
        ),
        Err(RootActivationError::CohortMismatch)
    );
    assert_eq!(state, mixed);
}

#[test]
fn at07_missing_predecessor_halts_without_emergency_bypass() {
    let (mut state, event, parent) = fixture();
    state.root = None;
    let votes = approvals(event.seq);
    let header = [0x55; 48];
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &header, &header, &votes),
            &Sha384,
            &AcceptRoots
        ),
        Err(RootActivationError::MissingPredecessor)
    );
    assert!(state.halted);
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &header, &header, &votes),
            &Sha384,
            &AcceptRoots
        ),
        Err(RootActivationError::Halted)
    );
}
