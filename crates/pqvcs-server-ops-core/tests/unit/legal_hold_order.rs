use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_ops_core::legal_hold::LegalHold;
use pqvcs_server_ops_core::redaction::{CopyRow, Redaction};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, SignedHeader};
use pqvcs_server_ops_core::legal_hold::TAG as HOLD_TAG;
use pqvcs_server_ops_core::legal_hold_order::{
    EventPrestate, HumanAuthorizationFacts, LegalHoldEvent, LegalHoldOrderError,
    LegalHoldOrderSequencer, PurgeStatusFacts, RedactionEvent, RegionalScope,
};
use pqvcs_wire_test_support::rec_codec as e;

// Feature: m4-server-core, Property V-RED-01..07/AT-C03: legal-hold/purge ordering

const EPOCH: u64 = 9;
const OBJECT_SEQ: u64 = 7;
const REGION: &[u8] = b"primary";

fn object() -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0x71; 48],
    }
}

fn digest(fill: u8) -> Vec<u8> {
    vec![fill; 48]
}

fn scope() -> RegionalScope {
    RegionalScope {
        domain: [1; 16],
        journal: [2; 16],
        repo: [3; 16],
        target_log: [4; 16],
        region: REGION.to_vec(),
    }
}

fn ctx() -> Ctx {
    Ctx {
        domain: [1; 16],
        journal: [2; 16],
        repo: Some([3; 16]),
        target_log: [4; 16],
        policy_epoch: EPOCH,
    }
}

fn header() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![[0x4e; 48]],
        profile_offset: 0,
    }
}

fn copy_rows(outcomes: [u64; 2]) -> Vec<CopyRow> {
    outcomes
        .iter()
        .enumerate()
        .map(|(index, outcome)| {
            let fill = u8::try_from(index + 1).unwrap();
            CopyRow {
                copy_id: [fill; 16],
                ack_key: [fill + 0x20; 48],
                outcome: *outcome,
                ack: if matches!(outcome, 0 | 1) {
                    Vec::new()
                } else {
                    vec![0xc0, fill]
                },
            }
        })
        .collect()
}

fn redaction(
    phase: u64,
    generation: u64,
    prev: &[u8],
    auth: &[u8],
    outcomes: [u64; 2],
    cut: u64,
) -> Redaction {
    Redaction {
        header: header(),
        ctx: ctx(),
        original: object(),
        original_seq: OBJECT_SEQ,
        generation,
        phase,
        reason: 0,
        region: REGION.to_vec(),
        prev_status_digest: prev.to_vec(),
        auth_digest_ref: auth.to_vec(),
        observed_cut: cut,
        copy_rows: copy_rows(outcomes),
        phase_offset: 0,
    }
}

fn red_event<'a>(
    redaction: &'a Redaction,
    payload_digest: &'a [u8],
    cut: u64,
) -> RedactionEvent<'a> {
    RedactionEvent {
        redaction,
        payload_digest,
        prestate: EventPrestate {
            journal_cut: cut,
            policy_epoch: EPOCH,
        },
        human_authorization: HumanAuthorizationFacts::all_satisfied(),
        status_evidence: PurgeStatusFacts::all_satisfied(),
    }
}

fn apply_red(
    seq: &mut LegalHoldOrderSequencer,
    redaction: &Redaction,
    payload_digest: &[u8],
    cut: u64,
) -> Result<(), LegalHoldOrderError> {
    seq.apply_redaction(red_event(redaction, payload_digest, cut))
}

fn hold_bytes(op: u64, acquire_digest: &[u8], cut: u64) -> Vec<u8> {
    let target = [e::id384(0x71), e::u(OBJECT_SEQ)].concat();
    [
        HOLD_TAG.to_vec(),
        e::sh_strict(),
        e::ctx(EPOCH),
        e::u(op),
        e::d(0x44),
        e::b(REGION),
        e::u(cut),
        e::list(&[target]),
        e::b(acquire_digest),
    ]
    .concat()
}

fn hold(op: u64, acquire_digest: &[u8], cut: u64) -> LegalHold {
    LegalHold::decode(&hold_bytes(op, acquire_digest, cut)).unwrap()
}

fn hold_event<'a>(
    hold: &'a LegalHold,
    acquire_record_digest: &'a [u8],
    cut: u64,
) -> LegalHoldEvent<'a> {
    LegalHoldEvent {
        hold,
        acquire_record_digest,
        prestate: EventPrestate {
            journal_cut: cut,
            policy_epoch: EPOCH,
        },
        human_authorization: HumanAuthorizationFacts::all_satisfied(),
    }
}

fn apply_hold(
    seq: &mut LegalHoldOrderSequencer,
    hold: &LegalHold,
    acquire_record_digest: &[u8],
    cut: u64,
) -> Result<(), LegalHoldOrderError> {
    seq.apply_hold(hold_event(hold, acquire_record_digest, cut))
}

fn authorize(seq: &mut LegalHoldOrderSequencer) -> Vec<u8> {
    let d1 = digest(1);
    let r1 = redaction(1, 1, &[], &[], [0, 0], 10);
    assert_eq!(apply_red(seq, &r1, &d1, 10), Ok(()));
    d1
}

fn intent(seq: &mut LegalHoldOrderSequencer, auth: &[u8], fill: u8, cut: u64) -> Vec<u8> {
    let d = digest(fill);
    let r = redaction(2, 1, auth, auth, [1, 1], cut);
    assert_eq!(apply_red(seq, &r, &d, cut), Ok(()));
    d
}

fn complete_lifecycle(seq: &mut LegalHoldOrderSequencer) {
    let d1 = authorize(seq);
    let d2 = intent(seq, &d1, 2, 11);
    let d3 = digest(3);
    let r3 = redaction(3, 1, &d2, &d1, [2, 5], 12);
    assert_eq!(apply_red(seq, &r3, &d3, 12), Ok(()));
    let d4 = digest(4);
    let r4 = redaction(2, 1, &d3, &d1, [2, 1], 13);
    assert_eq!(apply_red(seq, &r4, &d4, 13), Ok(()));
    let d5 = digest(5);
    let r5 = redaction(5, 1, &d4, &d1, [2, 2], 14);
    assert_eq!(apply_red(seq, &r5, &d5, 14), Ok(()));
}

#[test]
fn v_red_01_positive_ordered_authorization_intent_partial_retry_and_complete() {
    let mut seq = LegalHoldOrderSequencer::new(scope());
    complete_lifecycle(&mut seq);

    let snapshot = seq.snapshot(&object(), OBJECT_SEQ).unwrap();
    assert_eq!(snapshot.generation, 1);
    assert_eq!(snapshot.phase, Some(5));
    assert!(!snapshot.open_hold);
    assert!(seq.complete_purge_permitted(&object(), OBJECT_SEQ, 1));
    assert!(!seq.complete_purge_permitted(&object(), OBJECT_SEQ, 2));
    assert_eq!(seq.accepted_events(), 5);
}

#[test]
fn v_red_02_earlier_hold_defeats_intent_and_completion() {
    let mut seq = LegalHoldOrderSequencer::new(scope());
    let d1 = authorize(&mut seq);
    let acquire_digest = digest(0xa1);
    let acquire = hold(1, &[], 11);
    assert_eq!(apply_hold(&mut seq, &acquire, &acquire_digest, 11), Ok(()));

    let d2 = digest(2);
    let r2 = redaction(2, 1, &d1, &d1, [1, 1], 12);
    assert_eq!(
        apply_red(&mut seq, &r2, &d2, 12),
        Err(LegalHoldOrderError::LegalHoldSupremacy)
    );
    assert_eq!(seq.snapshot(&object(), OBJECT_SEQ).unwrap().phase, Some(1));

    let d4 = digest(4);
    let r4 = redaction(4, 1, &d1, &d1, [3, 3], 13);
    assert_eq!(apply_red(&mut seq, &r4, &d4, 13), Ok(()));

    let d5 = digest(5);
    let r5 = redaction(5, 1, &d4, &d1, [2, 2], 14);
    assert_eq!(
        apply_red(&mut seq, &r5, &d5, 14),
        Err(LegalHoldOrderError::LegalHoldSupremacy)
    );
    let mut terminal_removal = redaction(7, 1, &d4, &d1, [2, 2], 15);
    terminal_removal.reason = 4;
    assert_eq!(
        apply_red(&mut seq, &terminal_removal, &digest(7), 15),
        Err(LegalHoldOrderError::InvalidPhaseSemantics(
            "newRemovalAfterHold"
        ))
    );

    let snapshot = seq.snapshot(&object(), OBJECT_SEQ).unwrap();
    assert_eq!(snapshot.phase, Some(4));
    assert!(snapshot.open_hold);
    assert!(!seq.complete_purge_permitted(&object(), OBJECT_SEQ, 1));
}

#[test]
fn v_red_03_hold_after_unlink_preserves_remaining_copy_and_blocks_new_removal() {
    let mut seq = LegalHoldOrderSequencer::new(scope());
    let d1 = authorize(&mut seq);
    let d2 = intent(&mut seq, &d1, 2, 11);
    let d3 = digest(3);
    let r3 = redaction(3, 1, &d2, &d1, [2, 5], 12);
    assert_eq!(apply_red(&mut seq, &r3, &d3, 12), Ok(()));

    let acquire_digest = digest(0xa3);
    let acquire = hold(1, &[], 13);
    assert_eq!(apply_hold(&mut seq, &acquire, &acquire_digest, 13), Ok(()));

    let bad_digest = digest(0x0b);
    let bad_held = redaction(4, 1, &d3, &d1, [2, 2], 14);
    assert_eq!(
        apply_red(&mut seq, &bad_held, &bad_digest, 14),
        Err(LegalHoldOrderError::InvalidPhaseSemantics(
            "newRemovalAfterHold"
        ))
    );

    let d4 = digest(4);
    let held = redaction(4, 1, &d3, &d1, [2, 3], 14);
    assert_eq!(apply_red(&mut seq, &held, &d4, 14), Ok(()));
    let snapshot = seq.snapshot(&object(), OBJECT_SEQ).unwrap();
    assert_eq!(snapshot.copy_outcomes.get(&[1; 16]), Some(&2));
    assert_eq!(snapshot.copy_outcomes.get(&[2; 16]), Some(&3));
    assert!(!seq.complete_purge_permitted(&object(), OBJECT_SEQ, 1));
}

#[test]
fn v_red_04_release_requires_explicit_fresh_recheck_not_automatic_purge() {
    let mut seq = LegalHoldOrderSequencer::new(scope());
    let d1 = authorize(&mut seq);
    let d2 = intent(&mut seq, &d1, 2, 11);
    let acquire_digest = digest(0xa4);
    let acquire = hold(1, &[], 12);
    assert_eq!(apply_hold(&mut seq, &acquire, &acquire_digest, 12), Ok(()));
    let mut release = hold(2, &acquire_digest, 13);
    release.ctx.policy_epoch = EPOCH + 1;
    let mut release_input = hold_event(&release, &[], 13);
    release_input.prestate.policy_epoch = EPOCH + 1;
    assert_eq!(seq.apply_hold(release_input), Ok(()));
    assert!(
        seq.snapshot(&object(), OBJECT_SEQ)
            .unwrap()
            .release_recheck_pending
    );

    let mut facts = PurgeStatusFacts::all_satisfied();
    facts.no_hold_rechecked_under_fence = false;
    let d5 = digest(5);
    let mut r5 = redaction(5, 1, &d2, &d1, [2, 2], 14);
    r5.ctx.policy_epoch = EPOCH + 1;
    let mut input = red_event(&r5, &d5, 14);
    input.prestate.policy_epoch = EPOCH + 1;
    input.status_evidence = facts;
    assert_eq!(
        seq.apply_redaction(input),
        Err(LegalHoldOrderError::MissingStatusEvidence("noHoldRecheck"))
    );
    assert!(
        seq.snapshot(&object(), OBJECT_SEQ)
            .unwrap()
            .release_recheck_pending
    );

    let mut fresh_input = red_event(&r5, &d5, 14);
    fresh_input.prestate.policy_epoch = EPOCH + 1;
    assert_eq!(seq.apply_redaction(fresh_input), Ok(()));
    assert!(
        !seq.snapshot(&object(), OBJECT_SEQ)
            .unwrap()
            .release_recheck_pending
    );
    assert!(seq.complete_purge_permitted(&object(), OBJECT_SEQ, 1));
}

#[test]
fn v_red_05_stale_cut_epoch_digest_and_inventory_mutants_fail_unchanged() {
    let mut seq = LegalHoldOrderSequencer::new(scope());
    let d1 = authorize(&mut seq);
    let d2 = digest(2);

    let wrong_cut = redaction(2, 1, &d1, &d1, [1, 1], 99);
    let mut input = red_event(&wrong_cut, &d2, 11);
    input.prestate.journal_cut = 11;
    assert_eq!(
        seq.apply_redaction(input),
        Err(LegalHoldOrderError::StaleObservedCut)
    );

    let repeated_cut = redaction(2, 1, &d1, &d1, [1, 1], 10);
    assert_eq!(
        apply_red(&mut seq, &repeated_cut, &d2, 10),
        Err(LegalHoldOrderError::StaleObservedCut)
    );

    let hold_without_threshold = hold(1, &[], 11);
    let hold_digest = digest(0xa5);
    let mut hold_input = hold_event(&hold_without_threshold, &hold_digest, 11);
    hold_input
        .human_authorization
        .independent_threshold_satisfied = false;
    assert_eq!(
        seq.apply_hold(hold_input),
        Err(LegalHoldOrderError::MissingHumanAuthorization(
            "independentThreshold"
        ))
    );

    let mut wrong_epoch = redaction(2, 1, &d1, &d1, [1, 1], 11);
    wrong_epoch.ctx.policy_epoch = EPOCH - 1;
    assert_eq!(
        apply_red(&mut seq, &wrong_epoch, &d2, 11),
        Err(LegalHoldOrderError::PolicyEpochMismatch)
    );

    let wrong_chain = redaction(2, 1, &digest(0xee), &d1, [1, 1], 11);
    assert_eq!(
        apply_red(&mut seq, &wrong_chain, &d2, 11),
        Err(LegalHoldOrderError::DigestChainMismatch("prevStatusDigest"))
    );

    let mut wrong_inventory = redaction(2, 1, &d1, &d1, [1, 1], 11);
    wrong_inventory.copy_rows.pop();
    assert_eq!(
        apply_red(&mut seq, &wrong_inventory, &d2, 11),
        Err(LegalHoldOrderError::CopyInventoryMismatch("inventory"))
    );

    let snapshot = seq.snapshot(&object(), OBJECT_SEQ).unwrap();
    assert_eq!(snapshot.phase, Some(1));
    assert_eq!(seq.accepted_events(), 1);
}

#[test]
fn v_red_06_replacement_requires_phase7_exact_next_generation_and_no_inherited_completion() {
    let mut seq = LegalHoldOrderSequencer::new(scope());
    let d1 = authorize(&mut seq);
    let d2 = intent(&mut seq, &d1, 2, 11);
    let d3 = digest(3);
    let r3 = redaction(3, 1, &d2, &d1, [2, 5], 12);
    assert_eq!(apply_red(&mut seq, &r3, &d3, 12), Ok(()));

    let wrong_gen = redaction(1, 3, &d3, &[], [0, 0], 13);
    assert_eq!(
        apply_red(&mut seq, &wrong_gen, &digest(8), 13),
        Err(LegalHoldOrderError::GenerationConflict)
    );

    let d7 = digest(7);
    let wrong_reason = redaction(7, 1, &d3, &d1, [2, 5], 13);
    assert_eq!(
        apply_red(&mut seq, &wrong_reason, &d7, 13),
        Err(LegalHoldOrderError::InvalidPhaseSemantics(
            "supersededReason"
        ))
    );

    let mut wrong_outcomes = redaction(7, 1, &d3, &d1, [2, 4], 13);
    wrong_outcomes.reason = 4;
    assert_eq!(
        apply_red(&mut seq, &wrong_outcomes, &d7, 13),
        Err(LegalHoldOrderError::ReplacementMismatch("lastOutcomes"))
    );

    let mut r7 = redaction(7, 1, &d3, &d1, [2, 5], 13);
    r7.reason = 4;
    let mut missing_original = red_event(&r7, &d7, 13);
    missing_original
        .human_authorization
        .original_proposer_signed = false;
    assert_eq!(
        seq.apply_redaction(missing_original),
        Err(LegalHoldOrderError::MissingHumanAuthorization(
            "originalProposer"
        ))
    );
    assert_eq!(apply_red(&mut seq, &r7, &d7, 13), Ok(()));

    let wrong_replacement_gen = redaction(1, 3, &d7, &[], [0, 0], 14);
    assert_eq!(
        apply_red(&mut seq, &wrong_replacement_gen, &digest(8), 14),
        Err(LegalHoldOrderError::GenerationConflict)
    );
    let wrong_replacement_reason = redaction(1, 2, &d7, &[], [0, 0], 14);
    assert_eq!(
        apply_red(&mut seq, &wrong_replacement_reason, &digest(8), 14),
        Err(LegalHoldOrderError::ReplacementMismatch("reason"))
    );

    let replacement_digest = digest(8);
    let mut replacement = redaction(1, 2, &d7, &[], [0, 0], 14);
    replacement.reason = 1;
    assert_eq!(
        apply_red(&mut seq, &replacement, &replacement_digest, 14),
        Ok(())
    );
    let snapshot = seq.snapshot(&object(), OBJECT_SEQ).unwrap();
    assert_eq!(snapshot.generation, 2);
    assert_eq!(snapshot.phase, Some(1));
    assert_eq!(snapshot.copy_outcomes.get(&[1; 16]), Some(&0));
    assert_eq!(snapshot.copy_outcomes.get(&[2; 16]), Some(&0));
    assert!(!seq.complete_purge_permitted(&object(), OBJECT_SEQ, 1));
    assert!(!seq.complete_purge_permitted(&object(), OBJECT_SEQ, 2));
}

#[test]
fn v_red_07_atc03_pending_or_unknown_intent_is_not_completion() {
    let mut seq = LegalHoldOrderSequencer::new(scope());
    let d1 = authorize(&mut seq);
    let d2 = intent(&mut seq, &d1, 2, 11);

    assert!(!seq.complete_purge_permitted(&object(), OBJECT_SEQ, 1));
    let incomplete = redaction(5, 1, &d2, &d1, [2, 4], 12);
    assert_eq!(
        apply_red(&mut seq, &incomplete, &digest(5), 12),
        Err(LegalHoldOrderError::InvalidPhaseSemantics(
            "completeRowsNotRemoved"
        ))
    );
    assert_eq!(seq.snapshot(&object(), OBJECT_SEQ).unwrap().phase, Some(2));

    let unknown = redaction(3, 1, &d2, &d1, [2, 4], 12);
    let d3 = digest(3);
    assert_eq!(apply_red(&mut seq, &unknown, &d3, 12), Ok(()));

    let regressed = redaction(2, 1, &d3, &d1, [1, 1], 13);
    assert_eq!(
        apply_red(&mut seq, &regressed, &digest(4), 13),
        Err(LegalHoldOrderError::InvalidPhaseSemantics(
            "removedCopyRegressed"
        ))
    );

    let snapshot = seq.snapshot(&object(), OBJECT_SEQ).unwrap();
    assert_eq!(snapshot.phase, Some(3));
    assert_eq!(snapshot.copy_outcomes.get(&[2; 16]), Some(&4));
    assert!(!seq.complete_purge_permitted(&object(), OBJECT_SEQ, 1));
}
