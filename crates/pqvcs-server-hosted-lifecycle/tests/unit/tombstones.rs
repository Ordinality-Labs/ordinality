use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_ops_core::redaction::Redaction;

use pqvcs_server_hosted_lifecycle::tombstones::{
    decode_log, entry_preimage, frame_encode, log_header, parse_frame, RetentionEvidence,
    TombstoneAccessOperation, TombstoneError, TombstonePin, TombstoneReplay, TombstoneReplayPins,
    TombstoneStatus, HEADER_LEN,
};
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;
use pqvcs_wire_test_support::rec_codec as e;

// Feature: m4-server-core, Property AT-C03/V-RED-01-07: tombstone replay and access fencing

const REGION: &[u8] = b"eu-west-1";
const GENERATION: u64 = 9;

fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; alg.width()];
    for (index, byte) in bytes.iter().enumerate() {
        let slot = index % alg.width();
        out[slot] ^= byte.rotate_left((index % 8) as u32);
    }
    for (index, byte) in out.iter_mut().enumerate() {
        *byte ^= (index as u8).wrapping_mul(19).wrapping_add(7);
    }
    out
}

#[derive(Debug)]
struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(fake_hash(alg, bytes))
    }
}

static HASHER: TestHasher = TestHasher;

fn row(copy: u8, outcome: u64, ack: &[u8]) -> Vec<u8> {
    [e::d(copy), e::k(copy), e::u(outcome), e::b(ack)].concat()
}

fn rows(outcome: u64, ack: &[u8]) -> Vec<Vec<u8>> {
    vec![row(0x10, outcome, ack), row(0x20, outcome, ack)]
}

#[allow(clippy::too_many_arguments)]
fn payload(
    object_fill: u8,
    original_seq: u64,
    generation: u64,
    phase: u64,
    reason: u64,
    prev: &[u8],
    auth: &[u8],
    cut: u64,
    rows: &[Vec<u8>],
) -> Vec<u8> {
    [
        pqvcs_server_ops_core::redaction::TAG.to_vec(),
        e::sh_strict(),
        e::ctx(3),
        e::id384(object_fill),
        e::u(original_seq),
        e::u(generation),
        e::u(phase),
        e::u(reason),
        e::b(REGION),
        e::b(prev),
        e::b(auth),
        e::u(cut),
        e::list(rows),
    ]
    .concat()
}

fn phase1(object_fill: u8) -> Vec<u8> {
    payload(
        object_fill,
        42,
        GENERATION,
        1,
        0,
        b"",
        b"",
        10,
        &rows(0, b""),
    )
}

fn digest(bytes: &[u8]) -> Vec<u8> {
    fake_hash(HashAlg::Sha384, bytes)
}

fn chained(object_fill: u8, phases: &[(u64, u64, u64, u64, &[u8])]) -> Vec<Vec<u8>> {
    let first = phase1(object_fill);
    let auth = digest(&first);
    let mut out = vec![first.clone()];
    let mut previous = first;
    for (index, (phase, reason, cut, outcome, ack)) in phases.iter().enumerate() {
        let previous_digest = digest(&previous);
        let next = payload(
            object_fill,
            42,
            GENERATION,
            *phase,
            *reason,
            &previous_digest,
            &auth,
            *cut,
            &rows(*outcome, ack),
        );
        assert!(index < 100);
        out.push(next.clone());
        previous = next;
    }
    out
}

fn pin_for(image_end: usize, index: u64, previous: &TombstonePin, payload: &[u8]) -> TombstonePin {
    let preimage = entry_preimage(index, &previous.digest.digest, payload).unwrap();
    TombstonePin {
        entry_count: index + 1,
        end: image_end as u64,
        digest: TypedId {
            alg: HashAlg::Sha384,
            digest: fake_hash(HashAlg::Sha384, &preimage),
        },
    }
}

fn build_log(payloads: &[Vec<u8>]) -> (Vec<u8>, TombstonePin) {
    let mut image = log_header(HashAlg::Sha384);
    let mut pin = TombstonePin::empty(&HASHER, HashAlg::Sha384).unwrap();
    for (index, payload) in payloads.iter().enumerate() {
        let frame = frame_encode(index as u64, payload).unwrap();
        image.extend_from_slice(&frame);
        pin = pin_for(image.len(), index as u64, &pin, payload);
    }
    (image, pin)
}

fn pins(tip: TombstonePin) -> TombstoneReplayPins {
    TombstoneReplayPins {
        domain: [1; 16],
        journal: [2; 16],
        region: REGION.to_vec(),
        native_hash: HashAlg::Sha384,
        tip,
    }
}

fn replay(payloads: &[Vec<u8>]) -> TombstoneReplay {
    let (image, tip) = build_log(payloads);
    decode_log(&image, &pins(tip), &HASHER).unwrap()
}

fn transition_err(payloads: &[Vec<u8>]) -> TombstoneError {
    let (image, tip) = build_log(payloads);
    decode_log(&image, &pins(tip), &HASHER).unwrap_err()
}

#[test]
fn positive_replay_chains_lifecycle_and_exposes_fences() {
    let payloads = chained(
        6,
        &[
            (2, 0, 11, 1, b""),
            (3, 0, 12, 2, b"copy-ack"),
            (5, 0, 13, 2, b"copy-ack"),
        ],
    );
    let replayed = replay(&payloads);
    assert_eq!(replayed.entries().len(), 4);
    assert_eq!(replayed.pin().entry_count, 4);
    let state = replayed.state(&TypedId::sha384_filled(6)).unwrap();
    assert_eq!(state.phase, 5);
    assert_eq!(state.status, TombstoneStatus::CompleteAtCut);
    assert!(state.status.is_complete_at_cut());
    assert_eq!(state.copy_rows.len(), 2);
    assert_eq!(replayed.redaction_fences().len(), 1);
    assert_eq!(
        replayed.redaction_fences()[0].tombstone_generation,
        GENERATION
    );
}

#[test]
fn access_gate_blocks_reintroduction_and_permits_only_proven_canceled_survivor_reads() {
    let canceled = chained(6, &[(6, 5, 11, 3, b"held-ack")]);
    let replayed = replay(&canceled);
    let id = TypedId::sha384_filled(6);
    for operation in [
        TombstoneAccessOperation::Upload,
        TombstoneAccessOperation::CopyOrImport,
        TombstoneAccessOperation::Restore,
    ] {
        let error = replayed
            .check_access(&id, operation, RetentionEvidence::default())
            .unwrap_err();
        assert_eq!(error.code(), "ERR_TOMBSTONE_RESURRECTION_REFUSED");
    }
    let blocked_read = replayed
        .check_access(
            &id,
            TombstoneAccessOperation::ReadSurvivingCopy,
            RetentionEvidence::default(),
        )
        .unwrap_err();
    assert_eq!(blocked_read.code(), "ERR_TOMBSTONE_ACCESS_BLOCKED");
    assert_eq!(
        replayed.check_access(
            &id,
            TombstoneAccessOperation::ReadSurvivingCopy,
            RetentionEvidence {
                continuous_retention_proven: true,
                access_authorized: true,
            },
        ),
        Ok(())
    );
    assert_eq!(
        replayed.check_access(
            &TypedId::sha384_filled(7),
            TombstoneAccessOperation::Upload,
            RetentionEvidence::default(),
        ),
        Ok(())
    );
}

#[test]
fn active_tombstone_blocks_even_surviving_reads_without_cancellation() {
    let replayed = replay(&[phase1(6)]);
    let error = replayed
        .check_access(
            &TypedId::sha384_filled(6),
            TombstoneAccessOperation::ReadSurvivingCopy,
            RetentionEvidence {
                continuous_retention_proven: true,
                access_authorized: true,
            },
        )
        .unwrap_err();
    assert_eq!(error.code(), "ERR_TOMBSTONE_ACCESS_BLOCKED");
}

#[test]
fn stale_or_wrong_tip_pin_refuses_replay() {
    let payloads = [phase1(6)];
    let (image, tip) = build_log(&payloads);
    let mut stale = tip.clone();
    stale.end += 1;
    assert_eq!(
        decode_log(&image, &pins(stale), &HASHER).unwrap_err(),
        TombstoneError::PinMismatch
    );
    let mut wrong = tip;
    wrong.digest.digest[0] ^= 1;
    assert_eq!(
        decode_log(&image, &pins(wrong), &HASHER).unwrap_err(),
        TombstoneError::PinMismatch
    );
}

#[test]
fn first_record_must_be_phase_one_authorization() {
    let bad_first = payload(
        6,
        42,
        GENERATION,
        2,
        0,
        &[8; 48],
        &[9; 48],
        10,
        &rows(1, b""),
    );
    assert_eq!(
        transition_err(&[bad_first]),
        TombstoneError::Transition("first phase is not authorization")
    );
}

#[test]
fn status_digest_chain_copy_inventory_and_phase_graph_are_enforced() {
    let first = phase1(6);
    let auth = digest(&first);

    let wrong_prev = payload(6, 42, GENERATION, 2, 0, &[0; 48], &auth, 11, &rows(1, b""));
    assert_eq!(
        transition_err(&[first.clone(), wrong_prev]),
        TombstoneError::Transition("previous status digest mismatch")
    );

    let changed_rows = vec![row(0x10, 1, b""), row(0x30, 1, b"")];
    let changed_inventory = payload(
        6,
        42,
        GENERATION,
        2,
        0,
        &digest(&first),
        &auth,
        11,
        &changed_rows,
    );
    assert_eq!(
        transition_err(&[first.clone(), changed_inventory]),
        TombstoneError::Transition("copy inventory changed")
    );

    let direct_complete = payload(
        6,
        42,
        GENERATION,
        5,
        0,
        &digest(&first),
        &auth,
        11,
        &rows(2, b"copy-ack"),
    );
    assert_eq!(
        transition_err(&[first, direct_complete]),
        TombstoneError::Transition("illegal phase transition")
    );
}

#[test]
fn complete_purge_requires_removed_copy_acknowledgements_for_every_copy() {
    let first = phase1(6);
    let auth = digest(&first);
    let second = payload(
        6,
        42,
        GENERATION,
        2,
        0,
        &digest(&first),
        &auth,
        11,
        &rows(1, b""),
    );
    let incomplete_complete = payload(
        6,
        42,
        GENERATION,
        5,
        0,
        &digest(&second),
        &auth,
        12,
        &rows(3, b"retained-ack"),
    );
    assert_eq!(
        transition_err(&[first, second, incomplete_complete]),
        TombstoneError::Transition("complete purge lacks removed copy acknowledgements")
    );
}

#[test]
fn replacement_generation_requires_superseded_terminal_predecessor() {
    let first = phase1(6);
    let auth = digest(&first);
    let superseded = payload(
        6,
        42,
        GENERATION,
        7,
        4,
        &digest(&first),
        &auth,
        11,
        &rows(0, b""),
    );
    let replacement = payload(
        6,
        42,
        GENERATION + 1,
        1,
        1,
        &digest(&superseded),
        b"",
        12,
        &rows(0, b""),
    );
    let replayed = replay(&[first.clone(), superseded.clone(), replacement.clone()]);
    let state = replayed.state(&TypedId::sha384_filled(6)).unwrap();
    assert_eq!(state.generation, GENERATION + 1);
    assert_eq!(state.phase, 1);
    assert_eq!(state.status, TombstoneStatus::LogicallyTombstoned);

    let unreplaced = payload(
        6,
        42,
        GENERATION + 1,
        1,
        1,
        &digest(&first),
        b"",
        11,
        &rows(0, b""),
    );
    assert_eq!(
        transition_err(&[first, unreplaced]),
        TombstoneError::Transition("generation succession violated")
    );
}

#[test]
fn malformed_frames_and_truncated_tails_fail_closed_before_any_fence() {
    let payloads = [phase1(6)];
    let (image, tip) = build_log(&payloads);

    let mut bad_crc = image.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 1;
    let error = decode_log(&bad_crc, &pins(tip.clone()), &HASHER).unwrap_err();
    assert_eq!(error, TombstoneError::Corrupt("frame checksum mismatch"));

    let truncated = &image[..image.len() - 1];
    let error = decode_log(truncated, &pins(tip), &HASHER).unwrap_err();
    assert_eq!(error.code(), "ERR_TOMBSTONE_CORRUPT");
}

#[test]
fn regional_and_scope_pins_are_part_of_replay_validation() {
    let payloads = [phase1(6)];
    let (image, tip) = build_log(&payloads);
    let mut wrong = pins(tip);
    wrong.region = b"us-east-1".to_vec();
    assert_eq!(
        decode_log(&image, &wrong, &HASHER).unwrap_err(),
        TombstoneError::Transition("region pin mismatch")
    );
}

#[test]
fn entry_frames_have_exact_index_and_canonical_redaction_bytes() {
    let first = phase1(6);
    let (image, tip) = build_log(&[first]);
    let mut position = HEADER_LEN;
    let (index, payload, frame_len) = parse_frame(&image, &mut position).unwrap();
    assert_eq!(index, 0);
    assert_eq!(Redaction::decode(payload).unwrap().phase, 1);
    assert_eq!(position, image.len());
    assert_eq!(frame_len + HEADER_LEN, image.len());
    assert_eq!(tip.entry_count, 1);

    let mut noncanonical = Redaction::decode(payload).unwrap();
    noncanonical.reason = 1;
    let mut encoded = noncanonical.encode().unwrap();
    encoded.pop();
    assert!(Redaction::decode(&encoded).is_err());
}
