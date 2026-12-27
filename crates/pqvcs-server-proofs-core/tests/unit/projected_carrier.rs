use pqvcs_server_identity::authority_event::{EventType, ProjectionBody};
use pqvcs_server_identity::{approval_v2, identity_v2};
use pqvcs_server_ops_core::{hold_approval, policy_receipt, redaction};

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_identity::authority_event::{self, Body};
use pqvcs_server_ops_workflows::hold_subject;
use pqvcs_server_proofs_core::projected_carrier::{
    admit, dispatch, CarrierError, CarrierKind, EvidenceHasher, Offered, Owner, PrimarySlot,
};
use pqvcs_wire_test_support::wire as e;

const HASH: u8 = 0xe5;

struct TestHasher;

impl EvidenceHasher for TestHasher {
    fn evidence_set(&self, _ids_sorted_unique: &[Vec<u8>]) -> Vec<u8> {
        vec![HASH; 48]
    }
}

fn hasher() -> TestHasher {
    TestHasher
}

fn id(fill: u8) -> Vec<u8> {
    e::id384(fill)
}

fn ids(last: u8) -> Vec<Vec<u8>> {
    (1..=last).map(id).collect()
}

fn projection(actor_fill: u8, index: u64, candidate: u8, moves_main: bool) -> ProjectionBody {
    let expected = [0x40; 48];
    let new = if moves_main { [0x41; 48] } else { expected };
    ProjectionBody {
        journal_log: [0x01; 16],
        request: [0x02; 16],
        actor: [actor_fill; 48],
        candidate: vec![candidate; 48],
        repo: [0x05; 16],
        expected_head: expected.to_vec(),
        new_head: new.to_vec(),
        repo_index: index,
        envelope_digest: vec![0x08; 48],
        identity_size: 9,
        identity_root: vec![0x0a; 48],
        policy: vec![0x0b; 48],
        decision: vec![0x0c; 48],
        evidence_set: vec![HASH; 48],
        object_closure: vec![0x0e; 48],
        witness_policy: [0x0f; 48],
        stamp: 16,
    }
}

fn encoded_type2(actor_fill: u8, index: u64, candidate: u8) -> Vec<u8> {
    let head = [0x40; 48];
    [
        authority_event::TAG.to_vec(),
        e::u(2),
        e::d(0xd0),
        e::u(4),
        e::b(&[0xaa; 48]),
        e::d(0x01),
        e::d(0x02),
        e::k(actor_fill),
        e::b(&[candidate; 48]),
        e::d(0x05),
        e::b(&head),
        e::b(&head),
        e::u(index),
        e::b(&[0x08; 48]),
        e::u(9),
        e::b(&[0x0a; 48]),
        e::b(&[0x0b; 48]),
        e::b(&[0x0c; 48]),
        e::b(&[HASH; 48]),
        e::b(&[0x0e; 48]),
        e::k(0x0f),
        e::u(16),
    ]
    .concat()
}

fn decoded_type2(actor_fill: u8, index: u64, candidate: u8) -> ProjectionBody {
    let bytes = encoded_type2(actor_fill, index, candidate);
    let event = authority_event::decode(&bytes, &ProfileSet::all()).expect("valid type-2 event");
    match event.body {
        Body::Projection(pb) => *pb,
        other => panic!("type 2 decoded to {other:?}"),
    }
}

fn offered<'a>(
    event: EventType,
    tag: &'a [u8],
    pb: &'a ProjectionBody,
    carrier: CarrierKind,
    evidence: &'a [Vec<u8>],
) -> Offered<'a> {
    Offered::new(event, tag, pb, carrier, evidence)
}

fn admit_err(index: u64, offered: &Offered<'_>) -> CarrierError {
    admit(index, offered, &hasher()).expect_err("offer must be refused")
}

#[test]
fn distinct_projected_hold_and_vote_advance_consecutive_indices() {
    let hold_pb = decoded_type2(0, 5, 0x51);
    let hold_evidence = ids(3);
    let hold = offered(
        EventType::RepoAccepted,
        policy_receipt::TAG,
        &hold_pb,
        CarrierKind::Repo,
        &hold_evidence,
    );
    let first = admit(5, &hold, &hasher()).expect("generated hold receipt");
    assert_eq!(first.next_index, 6);

    let vote_pb = projection(0x03, 6, 0x52, false);
    let vote_evidence = ids(1);
    let vote = offered(
        EventType::RepoAccepted,
        hold_approval::TAG,
        &vote_pb,
        CarrierKind::Repo,
        &vote_evidence,
    );
    let second = admit(first.next_index, &vote, &hasher()).expect("role-1 vote");
    assert_eq!(second.next_index, 7);
    assert_ne!(hold_pb.candidate, vote_pb.candidate);
    assert!(hold.actor_zero);
    assert!(!vote.actor_zero);
}

#[test]
fn mutated_second_carrier_is_wrong_carrier_before_index_advance() {
    let pb = projection(0x03, 99, 0x52, false);
    let evidence = ids(1);
    for actual in [CarrierKind::Flog, CarrierKind::Identity] {
        let vote = offered(
            EventType::RepoAccepted,
            hold_approval::TAG,
            &pb,
            actual,
            &evidence,
        );
        let caller_index = 6;
        assert_eq!(
            admit_err(caller_index, &vote),
            CarrierError::WrongCarrier {
                expected: CarrierKind::Repo,
                actual,
            }
        );
        assert_eq!(caller_index, 6);
    }
}

#[test]
fn generated_and_signed_slots_are_exact() {
    let evidence = ids(3);
    let generated_with_actor = projection(0x03, 5, 0x51, false);
    let hold = offered(
        EventType::RepoAccepted,
        policy_receipt::TAG,
        &generated_with_actor,
        CarrierKind::Repo,
        &evidence,
    );
    assert_eq!(
        admit_err(5, &hold),
        CarrierError::WrongSlot {
            expected: PrimarySlot::Generated,
            actual: PrimarySlot::Role1Signer,
        }
    );

    let vote_evidence = ids(1);
    let signed_without_actor = projection(0, 6, 0x52, false);
    let vote = offered(
        EventType::RepoAccepted,
        hold_approval::TAG,
        &signed_without_actor,
        CarrierKind::Repo,
        &vote_evidence,
    );
    assert_eq!(
        admit_err(6, &vote),
        CarrierError::WrongSlot {
            expected: PrimarySlot::Role1Signer,
            actual: PrimarySlot::Generated,
        }
    );
}

#[test]
fn head_movement_and_index_are_checked_in_order() {
    let evidence = ids(1);
    let moved = ProjectionBody {
        new_head: vec![0x41; 48],
        ..projection(0x03, 6, 0x52, false)
    };
    let vote = offered(
        EventType::RepoAccepted,
        hold_approval::TAG,
        &moved,
        CarrierKind::Repo,
        &evidence,
    );
    assert_eq!(admit_err(6, &vote), CarrierError::MainMoved);

    let off_by_one = projection(0x03, 7, 0x52, false);
    let vote = offered(
        EventType::RepoAccepted,
        hold_approval::TAG,
        &off_by_one,
        CarrierKind::Repo,
        &evidence,
    );
    assert_eq!(
        admit_err(6, &vote),
        CarrierError::IndexNotNext {
            expected: 6,
            actual: 7,
        }
    );
}

#[test]
fn journal_only_types_name_their_separate_owners() {
    let pb = projection(0x03, 5, 0x52, false);
    let evidence = ids(1);
    let cases = [
        (EventType::AuthorityGenesis, Owner::Genesis),
        (EventType::LogKeyLifecycle, Owner::LogKey),
        (EventType::RepoBound, Owner::RepoBinding),
        (EventType::IssuanceSealed, Owner::IssuanceSeal),
        (EventType::RootActivated, Owner::RootActivation),
        (EventType::StopDisposition, Owner::StopDisposition),
    ];
    for (event, owner) in cases {
        let entry = offered(event, hold_approval::TAG, &pb, CarrierKind::Repo, &evidence);
        let caller_index = 5;
        assert_eq!(
            admit_err(caller_index, &entry),
            CarrierError::NotProjected { owner }
        );
        assert_eq!(caller_index, 5);
    }
}

#[test]
fn holdsubject_is_form_three_evidence_not_an_entry_subject() {
    assert_eq!(
        dispatch(EventType::RepoAccepted, hold_subject::TAG),
        Err(CarrierError::UnknownSubject)
    );
    let pb = projection(0x03, 5, 0x52, false);
    let evidence = ids(1);
    let entry = offered(
        EventType::RepoAccepted,
        hold_subject::TAG,
        &pb,
        CarrierKind::Repo,
        &evidence,
    );
    assert_eq!(admit_err(5, &entry), CarrierError::UnknownSubject);
}

#[test]
fn evidence_must_be_sorted_unique_well_formed_complete_and_committed() {
    let pb = projection(0, 5, 0x51, false);
    let good = ids(3);
    for bad in [
        vec![id(2), id(1), id(3)],
        vec![id(1), id(1), id(2)],
        vec![id(1), id(2)],
        vec![id(1), b"not a typed id".to_vec(), id(2)],
    ] {
        let entry = offered(
            EventType::RepoAccepted,
            policy_receipt::TAG,
            &pb,
            CarrierKind::Repo,
            &bad,
        );
        assert_eq!(admit_err(5, &entry), CarrierError::EvidenceMismatch);
    }
    let wrong_hash = ProjectionBody {
        evidence_set: vec![0xe4; 48],
        ..pb.clone()
    };
    let entry = offered(
        EventType::RepoAccepted,
        policy_receipt::TAG,
        &wrong_hash,
        CarrierKind::Repo,
        &good,
    );
    assert_eq!(admit_err(5, &entry), CarrierError::EvidenceMismatch);
}

#[test]
fn dispatch_rows_cover_the_approved_projection_dictionary() {
    fn row_is(
        tag: &'static [u8],
        event: EventType,
        carrier: CarrierKind,
        slot: PrimarySlot,
        moves_main: bool,
    ) {
        let row = dispatch(event, tag).expect("approved row");
        assert_eq!(row.carrier, carrier);
        assert_eq!(row.slot, slot);
        assert_eq!(row.moves_main, moves_main);
    }
    row_is(
        identity_v2::TAG,
        EventType::IdentityCommitted,
        CarrierKind::Identity,
        PrimarySlot::Role1Signer,
        false,
    );
    row_is(
        approval_v2::TAG,
        EventType::IdentityCommitted,
        CarrierKind::Identity,
        PrimarySlot::Role1Signer,
        false,
    );
    row_is(
        hold_approval::TAG,
        EventType::RepoAccepted,
        CarrierKind::Repo,
        PrimarySlot::Role1Signer,
        false,
    );
    row_is(
        policy_receipt::TAG,
        EventType::RepoAccepted,
        CarrierKind::Repo,
        PrimarySlot::Generated,
        false,
    );
    row_is(
        redaction::TAG,
        EventType::RedactionCommitted,
        CarrierKind::Repo,
        PrimarySlot::Role1Signer,
        false,
    );
    row_is(
        b"pqvcs/action/v2\0",
        EventType::RepoAccepted,
        CarrierKind::Repo,
        PrimarySlot::Role1Signer,
        true,
    );
    row_is(
        b"pqvcs/artifactsig/v1\0",
        EventType::ArtifactAccepted,
        CarrierKind::Flog,
        PrimarySlot::Role1PlusRole9,
        false,
    );
}

#[test]
fn error_codes_are_stable() {
    assert_eq!(
        CarrierError::WrongCarrier {
            expected: CarrierKind::Repo,
            actual: CarrierKind::Flog,
        }
        .code(),
        "ERR_CARRIER_WRONG_CARRIER"
    );
    assert_eq!(
        CarrierError::WrongSlot {
            expected: PrimarySlot::Generated,
            actual: PrimarySlot::Role1Signer,
        }
        .code(),
        "ERR_CARRIER_WRONG_SLOT"
    );
    assert_eq!(
        CarrierError::UnknownSubject.code(),
        "ERR_CARRIER_UNKNOWN_SUBJECT"
    );
    assert_eq!(
        CarrierError::NotProjected {
            owner: Owner::RootActivation,
        }
        .code(),
        "ERR_CARRIER_NOT_PROJECTED"
    );
    assert_eq!(
        CarrierError::EvidenceMismatch.code(),
        "ERR_CARRIER_EVIDENCE_MISMATCH"
    );
    assert_eq!(
        CarrierError::IndexNotNext {
            expected: 5,
            actual: 6,
        }
        .code(),
        "ERR_CARRIER_INDEX_NOT_NEXT"
    );
    assert_eq!(CarrierError::MainMoved.code(), "ERR_CARRIER_MAIN_MOVED");
}
