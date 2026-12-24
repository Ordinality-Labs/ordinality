// Feature: m4-server-core, AT-02/AT-08/AT-C18: protected admission evidence completeness

use super::*;
use aws_lc_rs::digest;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::SignedHeader;
use pqvcs_server_proofs::intake_fence::IntakeLeaf;
use pqvcs_server_proofs::witness_intake_reconciliation::ReconciliationClockStatus;
use pqvcs_wire::signer_roster::{Operator, Roster};
use pqvcs_wire_test_support::rec_codec as e;
use std::collections::BTreeSet;

const ALG_MLDSA87: &[u8] = b"ML-DSA-87";
const DOMAIN: [u8; 16] = [1; 16];
const ACCOUNT: [u8; 16] = [2; 16];
const LINEAGE: [u8; 16] = [6; 16];
const OPERATOR: [u8; 16] = [7; 16];

fn native_sha384(_algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    Some(digest::digest(&digest::SHA384, bytes).as_ref().to_vec())
}

fn key_id(_algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
    let digest = digest::digest(&digest::SHA384, public);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    Some(out)
}

fn monitor_public() -> Vec<u8> {
    vec![0x51; 2592]
}

fn monitor_typed_pk() -> Vec<u8> {
    [e::b(ALG_MLDSA87), e::b(&monitor_public())].concat()
}

fn header() -> SignedHeader {
    SignedHeader {
        profile: pqvcs_server_foundation::config::Profile::Strict,
        algorithm: ALG_MLDSA87.to_vec(),
        key_ids: vec![key_id(ALG_MLDSA87, &monitor_public()).expect("key id")],
        profile_offset: 0,
    }
}

fn roster() -> Roster {
    Roster {
        log: [8; 16],
        origin: b"origin".to_vec(),
        epoch: 0,
        f: 0,
        q: 1,
        operators: vec![Operator {
            id: OPERATOR,
            note_keys: vec![b"note".to_vec()],
            strict_pk: None,
            monitor_pk: monitor_typed_pk(),
        }],
    }
}

fn leaf(serial: u64) -> IntakeLeaf {
    IntakeLeaf {
        serial,
        lineage: LINEAGE,
        stop_payload: TypedId::sha384_filled(0x20),
        issue_j_head: TypedId::sha384_filled(0x21),
        policy: TypedId::sha384_filled(0x22),
    }
}

fn leaf_root(leaf: &IntakeLeaf) -> TypedId {
    let encoded = leaf.encode().expect("leaf encodes");
    let mut input = Vec::with_capacity(encoded.len().saturating_add(1));
    input.push(0);
    input.extend_from_slice(&encoded);
    TypedId {
        alg: HashAlg::Sha384,
        digest: digest::digest(&digest::SHA384, &input).as_ref().to_vec(),
    }
}

fn ticket(serial: u64) -> MonitorTicket {
    let leaf = leaf(serial);
    MonitorTicket {
        header: header(),
        domain: DOMAIN,
        account: ACCOUNT,
        operator: OPERATOR,
        roster_epoch: 0,
        new_size: serial.saturating_add(1),
        new_root: leaf_root(&leaf),
        leaf,
    }
}

fn response(intake_size: u64, intake_root: TypedId) -> IntakeResponse {
    IntakeResponse {
        header: header(),
        domain: DOMAIN,
        operator: OPERATOR,
        account: ACCOUNT,
        lineage: LINEAGE,
        roster_epoch: 0,
        nonce: [9; 16],
        intake_size,
        intake_root,
        note_digest32: [10; 32],
        j_head: TypedId::sha384_filled(0x11),
        cut_size: 41,
        cut_root: TypedId::sha384_filled(0x12),
        policy: TypedId::sha384_filled(0x13),
        lo_ms: 100,
        hi_ms: 200,
    }
}

fn challenge() -> IntakeChallenge {
    IntakeChallenge {
        lineage: LINEAGE,
        nonce: [9; 16],
        note_digest32: [10; 32],
        j_head: TypedId::sha384_filled(0x11),
        cut_size: 41,
        cut_root: TypedId::sha384_filled(0x12),
        policy: TypedId::sha384_filled(0x13),
        expires_ms: 1_000,
    }
}

fn evaluation(allowed: bool) -> ProtectedWriteEvaluation {
    ProtectedWriteEvaluation {
        decision: if allowed {
            pqvcs_server_proofs::witness_intake_reconciliation::ProtectedWriteDecision::Allowed
        } else {
            pqvcs_server_proofs::witness_intake_reconciliation::ProtectedWriteDecision::Refused
        },
        pair_clock: ReconciliationClockStatus::Affirmative,
        obligation_clock: ReconciliationClockStatus::Affirmative,
        check_clock: ReconciliationClockStatus::Affirmative,
        witness_check_intersection_size: Some(1),
        refusals: if allowed {
            Vec::new()
        } else {
            vec![ProtectedWriteRefusal::UncoveredObligations]
        },
    }
}

fn check_quorum() -> MonitorCheckQuorum {
    MonitorCheckQuorum {
        domain: DOMAIN,
        account: ACCOUNT,
        origin: b"origin".to_vec(),
        roster_hash: [4; 48],
        roster_epoch: 0,
        note_digest32: [10; 32],
        j_head: TypedId::sha384_filled(0x11),
        cut_size: 41,
        cut_root: TypedId::sha384_filled(0x12),
        policy: TypedId::sha384_filled(0x13),
        interval: TimeIntervalMs::new(100, 200).expect("valid interval"),
        operators: BTreeSet::from([OPERATOR]),
    }
}

fn live<'a>(
    roster: &'a Roster,
    profiles: &'a ProfileSet,
    responses: &'a [IntakeResponse],
    challenge: &'a IntakeChallenge,
    quorum: &'a MonitorCheckQuorum,
    evaluation: &'a ProtectedWriteEvaluation,
    stops: &'a [ObservedStopEvidence<'a>],
) -> LiveWriteAdmissionEvidence<'a> {
    LiveWriteAdmissionEvidence {
        responses,
        monitor: MonitorPins {
            domain: DOMAIN,
            account: ACCOUNT,
            roster,
            roster_epoch: 0,
            native_hash: HashAlg::Sha384,
            profiles,
        },
        challenge,
        now_ms: 500,
        check_quorum: quorum,
        evaluation,
        observed_stops: stops,
    }
}

#[test]
fn at02_observed_stop_ticket_must_be_complete_and_cryptographically_valid() {
    let roster = roster();
    let profiles = ProfileSet::all();
    let first = ticket(0);
    let root = first.new_root.clone();
    let responses = [response(1, root)];
    let challenge = challenge();
    let quorum = check_quorum();
    let allowed = evaluation(true);
    let proof = InclusionProof { path: Vec::new() };
    let stops = [ObservedStopEvidence {
        ticket: &first,
        inclusion: &proof,
    }];
    let evidence = live(
        &roster, &profiles, &responses, &challenge, &quorum, &allowed, &stops,
    );
    verify_observed_stops(&evidence, &native_sha384, &key_id).expect("complete census verifies");

    let dropped: [ObservedStopEvidence<'_>; 0] = [];
    let incomplete = live(
        &roster, &profiles, &responses, &challenge, &quorum, &allowed, &dropped,
    );
    let error = verify_observed_stops(&incomplete, &native_sha384, &key_id)
        .expect_err("dropping one observed stop refuses");
    assert!(matches!(
        error,
        ProtectedAdmissionError::ObservedStopIncomplete {
            expected: 1,
            supplied: 0
        }
    ));
}

#[test]
fn atc18_reconciled_cut_must_bind_exact_response_operators_and_interval() {
    let roster = roster();
    let profiles = ProfileSet::all();
    let responses = [response(0, TypedId::sha384_filled(0x30))];
    let challenge = challenge();
    let mut quorum = check_quorum();
    let allowed = evaluation(true);
    let stops: [ObservedStopEvidence<'_>; 0] = [];
    let evidence = live(
        &roster, &profiles, &responses, &challenge, &quorum, &allowed, &stops,
    );
    check_reconciled_cut(&evidence).expect("exact quorum binds");

    quorum.operators = BTreeSet::from([[0x99; 16]]);
    let wrong_operators = live(
        &roster, &profiles, &responses, &challenge, &quorum, &allowed, &stops,
    );
    assert!(matches!(
        check_reconciled_cut(&wrong_operators),
        Err(ProtectedAdmissionError::MonitorCutMismatch(
            "quorumOperators"
        ))
    ));

    quorum.operators = BTreeSet::from([OPERATOR]);
    quorum.interval = TimeIntervalMs::new(100, 199).expect("valid interval");
    let wrong_interval = live(
        &roster, &profiles, &responses, &challenge, &quorum, &allowed, &stops,
    );
    assert!(matches!(
        check_reconciled_cut(&wrong_interval),
        Err(ProtectedAdmissionError::MonitorCutMismatch(
            "quorumInterval"
        ))
    ));
}

#[test]
fn at08_unknown_reconciliation_and_nonconsensus_intake_are_refusals() {
    let roster = roster();
    let profiles = ProfileSet::all();
    let responses = [response(0, TypedId::sha384_filled(0x30))];
    let challenge = challenge();
    let quorum = check_quorum();
    let refused = evaluation(false);
    let stops: [ObservedStopEvidence<'_>; 0] = [];
    let evidence = live(
        &roster, &profiles, &responses, &challenge, &quorum, &refused, &stops,
    );
    assert!(matches!(
        check_live_reconciliation(&evidence),
        Err(ProtectedAdmissionError::LiveWriteRefused(_))
    ));
}
