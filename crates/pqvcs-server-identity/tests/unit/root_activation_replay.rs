use pqvcs_server_identity::authority_event::{AuthorityEvent, Body, EventType};
use pqvcs_server_identity::root_transition::{AuthDigest, TransitionR};
use std::collections::BTreeMap;

// Feature: m4-server-core, Properties AT-06/AT-07: root activation replay
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::wire::ALG_COMPOSITE_RFC;
use pqvcs_server_identity::authority_event::{RootActivated, RootPackage, TAG as EVENT_TAG};
use pqvcs_server_identity::root_activation_replay::{
    replay_root_activation, RootActivationError, RootActivationEvidence, RootActivationState,
    VerifiedRootApproval,
};
use pqvcs_server_identity::root_transition::{encode_type11, RootSigCheck};
use pqvcs_wire_test_support::wire as e;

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

fn fixture() -> (RootActivationState, AuthorityEvent, Vec<u8>, Vec<u8>) {
    let old = [1; 48];
    let parent = [3; 48];
    let mut key = vec![0x5a; 2_689];
    key[2_592] = 4;
    let new_root = pqvcs_server_identity::certificate_lifecycle::root_key_id_for_profile(
        Profile::Default,
        ALG_COMPOSITE_RFC,
        &key,
    )
    .unwrap();
    let r = TransitionR {
        domain: [0xd0; 16],
        old_root: old,
        new_alg: ALG_COMPOSITE_RFC.to_vec(),
        new_key: key,
        new_root,
        next_epoch: 1,
        last_witnessed_j: (b"sha384".to_vec(), parent.to_vec()),
        region: b"us-east".to_vec(),
    };
    let old_pkg = package(old);
    let new_pkg = package(r.new_root);
    let old_bytes = pqvcs_server_identity::root_transition::root_package_bytes(&old_pkg).unwrap();
    let new_bytes = pqvcs_server_identity::root_transition::root_package_bytes(&new_pkg).unwrap();
    let list = pqvcs_server_identity::root_transition::package_list_bytes(&old_bytes, &new_bytes);
    let body = RootActivated {
        journal: [0x44; 16],
        old_root: old,
        new_alg: r.new_alg.clone(),
        new_key: r.new_key.clone(),
        new_root: r.new_root,
        next_epoch: 1,
        last_witnessed_j: r.last_witnessed_j.clone(),
        region: r.region.clone(),
        old_root_package: old_pkg.clone(),
        new_root_package: new_pkg.clone(),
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
        profile: Profile::Default,
        bound_repositories: BTreeMap::from([([0xa1; 16], old), ([0xa2; 16], old)]),
        halted: false,
    };
    let mut common = EVENT_TAG.to_vec();
    common.extend(e::u(11));
    common.extend(e::d(0xd0));
    common.extend(e::u(event.seq));
    common.extend(e::b(&parent));
    let payload = encode_type11(&common, [0x44; 16], &r, &old_pkg, &new_pkg, &Sha384).unwrap();
    (state, event, parent.to_vec(), payload)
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
    payload: &'a [u8],
    seq: u64,
) -> RootActivationEvidence<'a> {
    RootActivationEvidence {
        prior_head: (b"sha384", parent),
        immediate_parent: (b"sha384", parent),
        witnessed_event: (b"sha384", witnessed),
        event_header_id: (b"sha384", computed),
        witnessed_payload: payload,
        prior_position: seq - 1,
        event_position: seq,
        prior_policy: [9; 48],
        threshold: 2,
        approvals,
    }
}

#[test]
fn at06_witnessed_exact_transition_switches_the_whole_bound_cohort() {
    let (mut state, event, parent, payload) = fixture();
    let votes = approvals(event.seq);
    let header = [0x55; 48];
    let result = replay_root_activation(
        &mut state,
        &event,
        &evidence(&parent, &header, &header, &votes, &payload, event.seq),
        &Sha384,
        &AcceptRoots,
        &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default(),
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
    let (mut state, event, parent, payload) = fixture();
    let votes = approvals(event.seq);
    let bad_witness = [0x66; 48];
    let header = [0x55; 48];
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &bad_witness, &header, &votes, &payload, event.seq),
            &Sha384,
            &AcceptRoots,
            &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default()
        ),
        Err(RootActivationError::WitnessMismatch)
    );
    let one_vote = [votes[0].clone()];
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &header, &header, &one_vote, &payload, event.seq),
            &Sha384,
            &AcceptRoots,
            &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default()
        ),
        Err(RootActivationError::MissingPriorThreshold)
    );
    state.bound_repositories.insert([0xa2; 16], [0x77; 48]);
    let mixed = state.clone();
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &header, &header, &votes, &payload, event.seq),
            &Sha384,
            &AcceptRoots,
            &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default()
        ),
        Err(RootActivationError::CohortMismatch)
    );
    assert_eq!(state, mixed);
}

#[test]
fn at07_missing_predecessor_halts_without_emergency_bypass() {
    let (mut state, event, parent, payload) = fixture();
    state.root = None;
    let votes = approvals(event.seq);
    let header = [0x55; 48];
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &header, &header, &votes, &payload, event.seq),
            &Sha384,
            &AcceptRoots,
            &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default()
        ),
        Err(RootActivationError::MissingPredecessor)
    );
    assert!(state.halted);
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &evidence(&parent, &header, &header, &votes, &payload, event.seq),
            &Sha384,
            &AcceptRoots,
            &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default()
        ),
        Err(RootActivationError::Halted)
    );
}

#[test]
fn at07_rejects_wrong_event_scope_transition_id_and_signature_commitment() {
    let (mut state, mut event, parent, payload) = fixture();
    let votes = approvals(event.seq);
    let header = [0x55; 48];
    let ev = evidence(&parent, &header, &header, &votes, &payload, event.seq);

    let mut wrong_scope = event.clone();
    wrong_scope.domain[0] ^= 1;
    assert_eq!(
        replay_root_activation(
            &mut state,
            &wrong_scope,
            &ev,
            &Sha384,
            &AcceptRoots,
            &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default(),
        ),
        Err(RootActivationError::EventScope)
    );

    if let Body::RootActivated(body) = &mut event.body {
        body.next_epoch += 1;
    }
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &ev,
            &Sha384,
            &AcceptRoots,
            &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default(),
        ),
        Err(RootActivationError::TransitionMismatch)
    );

    let (mut state, mut event, parent, payload) = fixture();
    if let Body::RootActivated(body) = &mut event.body {
        body.new_root[0] ^= 1;
    }
    let votes = approvals(event.seq);
    let ev = evidence(&parent, &header, &header, &votes, &payload, event.seq);
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &ev,
            &Sha384,
            &AcceptRoots,
            &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default(),
        ),
        Err(RootActivationError::NewRootIdMismatch)
    );

    let (mut state, mut event, parent, payload) = fixture();
    if let Body::RootActivated(body) = &mut event.body {
        body.auth_digest[0] ^= 1;
    }
    let votes = approvals(event.seq);
    let ev = evidence(&parent, &header, &header, &votes, &payload, event.seq);
    assert_eq!(
        replay_root_activation(
            &mut state,
            &event,
            &ev,
            &Sha384,
            &AcceptRoots,
            &mut pqvcs_server_identity::certificate_lifecycle::RootQLedger::default(),
        ),
        Err(RootActivationError::RootSignaturesInvalid)
    );
}
