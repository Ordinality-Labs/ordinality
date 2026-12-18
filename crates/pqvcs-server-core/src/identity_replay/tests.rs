// Feature: m4-server-core, Property AT-01/AT-02/AT-21: identity pre-state replay
//
// The byte encoders below are independent field-by-field fixtures built with
// crate::wire::testenc. Each negative changes one structural fact and asserts
// the exact existing record-error kind and logical position.

use super::*;
use crate::approval_v2::ApprovalRole;
use crate::config::ProfileSet;
use crate::error::RefusalReason;
use crate::id::AuthorityDomainId;
use crate::rootdigest_v2::{self, RootPurpose};
use crate::wire::testenc as e;

const DOMAIN: [u8; 16] = [0xd0; 16];
const JLOG: [u8; 16] = [0x10; 16];
const ILOG: [u8; 16] = [0x1d; 16];
const REPO_LOG: [u8; 16] = [0x20; 16];
const KEY: [u8; 48] = [0x0a; 48];
const SHA384: &[u8] = b"sha384";

fn h(data: &[u8]) -> Vec<u8> {
    let mut out = [0u8; 48];
    for (index, byte) in data.iter().enumerate() {
        let slot = index % 48;
        out[slot] = out[slot]
            .wrapping_add(*byte)
            .wrapping_add((index % 251) as u8)
            .wrapping_add(1);
    }
    out.to_vec()
}

fn digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    (algorithm == SHA384).then(|| h(bytes))
}

fn key_id(_algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
    if public.len() != 48 {
        return None;
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(public);
    Some(out)
}

fn merkle(leaves: &[&[u8]]) -> Vec<u8> {
    match leaves.len() {
        0 => h(b""),
        1 => {
            let mut input = vec![0u8];
            input.extend_from_slice(leaves[0]);
            h(&input)
        }
        n => {
            let mut split = 1usize;
            while split * 2 < n {
                split *= 2;
            }
            let mut input = vec![1u8];
            input.extend_from_slice(&merkle(&leaves[..split]));
            input.extend_from_slice(&merkle(&leaves[split..]));
            h(&input)
        }
    }
}

fn typed_inner(public: &[u8]) -> Vec<u8> {
    let mut inner = e::b(b"ML-DSA-87");
    inner.extend(e::b(public));
    inner
}

fn typed(public: &[u8]) -> Vec<u8> {
    e::b(&typed_inner(public))
}

fn nested_recovery() -> Vec<u8> {
    [
        e::u(1),
        e::u(0),
        e::u(0),
        e::list(&[]),
        e::b(b""),
        e::b(b""),
    ]
    .concat()
}

fn nested_roster() -> Vec<u8> {
    [
        e::d(0x44),
        e::b(b"publication-origin"),
        e::u(0),
        e::u(0),
        e::u(1),
        e::list(&[]),
    ]
    .concat()
}

fn genesis_event() -> Vec<u8> {
    [
        authority_event::TAG.to_vec(),
        e::u(0),
        e::d(0xd0),
        e::u(0),
        e::b(b""),
        e::d(0x10),
        e::d(0x1d),
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(SHA384),
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(b"ML-DSA-87"),
        e::b(&[0x77; 48]),
        e::k(0x99),
        e::b(b"test-region"),
        e::b(&nested_recovery()),
        e::b(b"initial-policy"),
        e::list(&[]),
        e::b(b"publication-origin"),
        e::k(0x77),
        e::u(2),
        e::list(&[]),
        e::u(100),
        e::d(0xac),
        e::k(0x99),
        typed(&[0x99; 48]),
        e::u(0),
        e::b(&nested_roster()),
        e::u(1),
    ]
    .concat()
}

fn enroll_subject() -> Vec<u8> {
    [
        identity_v2::TAG.to_vec(),
        e::sh_strict(0x0a),
        e::d(0xd0),
        e::d(0x1d),
        e::d(0xac),
        e::d(0x11),
        e::u(0),
        e::u(1),
        e::u(2),
        e::u(0),
        e::k(0x0a),
        typed(&KEY),
        e::u(1),
        e::u(PURPOSE_LAND | PURPOSE_IDENTITY),
        e::u(9_000),
        e::b(b""),
        e::b(b""),
        e::list(&[]),
        vec![0],
    ]
    .concat()
}

fn projection_prefix(event_type: u64, seq: u64, prev: &[u8]) -> Vec<u8> {
    [
        authority_event::TAG.to_vec(),
        e::u(event_type),
        e::d(0xd0),
        e::u(seq),
        e::b(prev),
    ]
    .concat()
}

fn identity_event(seq: u64, prev: &[u8], subject: &[u8], leaf: &[u8]) -> Vec<u8> {
    [
        projection_prefix(1, seq, prev),
        e::d(0x10),
        e::d(0x01),
        e::k(0x0a),
        e::b(&h(subject)),
        e::d(0),
        e::b(&[0u8; 48]),
        e::b(&[0u8; 48]),
        e::u(0),
        e::b(&h(leaf)),
        e::u(0),
        e::b(&h(b"")),
        e::b(&h(b"policy")),
        e::b(&h(b"decision")),
        e::b(&h(b"evidence")),
        e::b(&h(b"objects")),
        e::k(0x77),
        e::u(100),
    ]
    .concat()
}

fn repo_event(seq: u64, prev: &[u8], identity_size: u64, identity_root: &[u8]) -> Vec<u8> {
    [
        projection_prefix(2, seq, prev),
        e::d(0x10),
        e::d(0x02),
        e::k(0x0a),
        e::b(&h(b"land-subject")),
        e::d(0x20),
        e::b(&h(b"old-head")),
        e::b(&h(b"new-head")),
        e::u(0),
        e::b(&h(b"repo-envelope")),
        e::u(identity_size),
        e::b(identity_root),
        e::b(&h(b"policy")),
        e::b(&h(b"decision")),
        e::b(&h(b"evidence")),
        e::b(&h(b"objects")),
        e::k(0x77),
        e::u(200),
    ]
    .concat()
}

fn header_digest(payload: &[u8]) -> Vec<u8> {
    // sha384 Jcommon length: tag 25 + type 8 + domain 20 + seq 8
    // + B length 4 + digest 48 = 113 bytes.
    h(&payload[..113])
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Fixture {
    genesis: Vec<u8>,
    rootdigest: Vec<u8>,
    identity_subject: Vec<u8>,
    identity_leaf: Vec<u8>,
    identity_event: Vec<u8>,
    repo_event: Vec<u8>,
    identity_root: Vec<u8>,
}

fn fixture() -> Fixture {
    let genesis = genesis_event();
    let rootdigest =
        rootdigest_v2::encode(RootPurpose::AuthorityGenesis, &genesis).expect("encode");
    let identity_subject = enroll_subject();
    let first = header_digest(&genesis);
    let identity_leaf = b"exact-identity-leaf".to_vec();
    let identity_event = identity_event(1, &first, &identity_subject, &identity_leaf);
    let identity_root = merkle(&[&identity_leaf]);
    let second = header_digest(&identity_event);
    let repo_event = repo_event(2, &second, 1, &identity_root);
    Fixture {
        genesis,
        rootdigest,
        identity_subject,
        identity_leaf,
        identity_event,
        repo_event,
        identity_root,
    }
}

fn action() -> ActionEvidence {
    ActionEvidence {
        delegator: Some(KEY),
        lower_ms: 10,
        upper_ms: 20,
        purpose_mask: PURPOSE_LAND,
    }
}

fn inputs<'a>(f: &'a Fixture, include_delta: bool) -> Vec<JournalEventInput<'a>> {
    let delta = include_delta.then_some(IdentityDelta {
        leaf: Some(&f.identity_leaf),
        subject: Some(&f.identity_subject),
        approval_pin: None,
        recovery_authorization: None,
    });
    vec![
        JournalEventInput {
            payload: &f.genesis,
            identity_delta: None,
            action: None,
        },
        JournalEventInput {
            payload: &f.identity_event,
            identity_delta: delta,
            action: None,
        },
        JournalEventInput {
            payload: &f.repo_event,
            identity_delta: None,
            action: Some(action()),
        },
    ]
}

fn profiles() -> ProfileSet {
    ProfileSet::all()
}

fn replay_fixture(f: &Fixture) -> Result<Prestate, ReplayFailure> {
    let enabled = profiles();
    let config = ReplayConfig {
        domain: AuthorityDomainId::from_array(DOMAIN),
        journal_log: JLOG,
        identity_log: ILOG,
        enabled: &enabled,
        genesis_rootdigest: Some(&f.rootdigest),
    };
    replay_prefix(&config, &inputs(f, true), 3, &digest, &key_id)
}

fn assert_kind(failure: &ReplayFailure, kind: RecordErrorKind, position: u64) {
    assert_eq!(failure.detail.kind, kind);
    assert_eq!(failure.position, position);
}

fn id_bytes(algorithm: &[u8], digest_bytes: &[u8]) -> Vec<u8> {
    [e::b(algorithm), e::b(digest_bytes)].concat()
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_payload(
    kind: u64,
    log_fill: u8,
    position: u64,
    size: u64,
    native_root: &[u8],
    cut_size: u64,
    cut_root: &[u8],
    identity_size: u64,
    identity_root: &[u8],
    anchor_hash: &[u8],
    serial: u64,
) -> Vec<u8> {
    let anchor_index = if kind == 2 { 0 } else { position - 1 };
    [
        checkpoint_v2::TAG.to_vec(),
        e::sh_strict(0x30),
        e::d(0xd0),
        e::d(log_fill),
        e::u(kind),
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(SHA384),
        e::k(0x40),
        e::u(0),
        e::u(size),
        id_bytes(SHA384, native_root),
        e::u(cut_size),
        id_bytes(SHA384, cut_root),
        e::u(identity_size),
        id_bytes(SHA384, identity_root),
        e::u(serial),
        e::u(position),
        e::b(b"publication-origin"),
        e::u(anchor_index),
        e::b(anchor_hash),
        e::u(1_000 + position),
        e::u(900),
    ]
    .concat()
}

fn identity_anchor(witness: &CutWitness, position: u64, serial: u64) -> Vec<u8> {
    checkpoint_payload(
        2,
        0x1d,
        position,
        witness.identity_size,
        &witness.identity_root,
        witness.cut_size,
        &witness.journal_root,
        witness.identity_size,
        &witness.identity_root,
        b"",
        serial,
    )
}

fn dependent_checkpoint(
    witness: &CutWitness,
    position: u64,
    anchor_payload: &[u8],
    serial: u64,
) -> Vec<u8> {
    checkpoint_payload(
        1,
        0x20,
        position,
        10,
        &h(b"repo-native-root"),
        witness.cut_size,
        &witness.journal_root,
        witness.identity_size,
        &witness.identity_root,
        &h(anchor_payload),
        serial,
    )
}

fn pair(witness: &CutWitness, first_position: u64, serial: u64) -> (Vec<u8>, Vec<u8>) {
    let anchor = identity_anchor(witness, first_position, serial);
    let dependent = dependent_checkpoint(witness, first_position + 1, &anchor, serial + 1);
    (anchor, dependent)
}

fn pins() -> Vec<CheckpointPin> {
    vec![
        CheckpointPin {
            domain: DOMAIN,
            log: ILOG,
            kind: CheckpointKind::Identity,
        },
        CheckpointPin {
            domain: DOMAIN,
            log: REPO_LOG,
            kind: CheckpointKind::Repo,
        },
    ]
}

fn validate_two_leaves(
    first: u64,
    left: &[u8],
    right: &[u8],
    witness: &CutWitness,
) -> Result<ValidatedSuffix, ReplayFailure> {
    let enabled = profiles();
    validate_publication_suffix(
        &enabled,
        &pins(),
        std::slice::from_ref(witness),
        &[
            PublicationLeaf {
                position: first,
                payload: left,
            },
            PublicationLeaf {
                position: first + 1,
                payload: right,
            },
        ],
        &digest,
    )
}

#[test]
fn positive_replay_authorization_and_adjacent_anchor_pair() {
    // AT-01: the exact journal prefix yields p and the recomputed native root.
    // AT-02: actor and delegator are authorized at that prefix only.
    // AT-21: the dependent checkpoint is adjacent to its native identity anchor.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    assert_eq!(prestate.journal_size, 3);
    assert_eq!(prestate.identity_size, 1);
    assert_eq!(prestate.identity_root, f.identity_root);
    assert_eq!(prestate.lineage_count(), 1);
    prestate
        .authorize_action(&KEY, &action())
        .expect("actor and delegator valid at prefix");

    let witness = prestate.cut_witness();
    let (anchor, dependent) = pair(&witness, 5, 1);
    let validated = validate_two_leaves(5, &anchor, &dependent, &witness).expect("valid pair");
    assert_eq!(validated.dependent_pairs, 1);
    assert_eq!(validated.max_cut, Some(3));
}

#[test]
fn gap_in_suffix_is_monotonicity_violation_at_next_position() {
    // AT-21 mutant: a one-leaf gap in the checked publication suffix.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let witness = prestate.cut_witness();
    let (anchor, dependent) = pair(&witness, 5, 1);
    let enabled = profiles();
    let failure = validate_publication_suffix(
        &enabled,
        &pins(),
        &[witness],
        &[
            PublicationLeaf {
                position: 5,
                payload: &anchor,
            },
            PublicationLeaf {
                position: 7,
                payload: &dependent,
            },
        ],
        &digest,
    )
    .expect_err("gap must fail");
    assert_kind(&failure, RecordErrorKind::MonotonicityViolation, 7);
    assert_eq!(
        failure.domain,
        DomainError::refused(RefusalReason::MalformedInput)
    );
}

#[test]
fn decreasing_identity_position_is_rejected() {
    // AT-21 mutant: identity positions decrease even though both anchors decode.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let witness = prestate.cut_witness();
    let high = identity_anchor(&witness, 5, 1);
    let mut lower_witness = witness.clone();
    lower_witness.identity_size = 0;
    lower_witness.identity_root = h(b"");
    let low = identity_anchor(&lower_witness, 6, 2);
    let enabled = profiles();
    let failure = validate_publication_suffix(
        &enabled,
        &pins(),
        &[witness],
        &[
            PublicationLeaf {
                position: 5,
                payload: &high,
            },
            PublicationLeaf {
                position: 6,
                payload: &low,
            },
        ],
        &digest,
    )
    .expect_err("decrease must fail");
    assert_kind(&failure, RecordErrorKind::MonotonicityViolation, 6);
    assert_eq!(
        failure.domain,
        DomainError::refused(RefusalReason::MalformedInput)
    );
}

#[test]
fn root_mismatch_is_scope_mismatch_at_dependent_position() {
    // AT-21 mutant: the committed identity root differs from the replayed root.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let witness = prestate.cut_witness();
    let (anchor, dependent) = pair(&witness, 5, 1);
    let mut wrong = witness.clone();
    wrong.identity_root = h(b"wrong identity root");
    let failure =
        validate_two_leaves(5, &anchor, &dependent, &wrong).expect_err("root mismatch must fail");
    assert_kind(&failure, RecordErrorKind::ScopeMismatch, 6);
    assert_eq!(
        failure.domain,
        DomainError::refused(RefusalReason::MalformedInput)
    );
}

#[test]
fn withheld_identity_delta_is_incomplete_and_input_is_unchanged() {
    // AT-01 mutant: a withheld projection delta is never success or an empty root.
    let f = fixture();
    let before = f.clone();
    let enabled = profiles();
    let config = ReplayConfig {
        domain: AuthorityDomainId::from_array(DOMAIN),
        journal_log: JLOG,
        identity_log: ILOG,
        enabled: &enabled,
        genesis_rootdigest: Some(&f.rootdigest),
    };
    let failure = replay_prefix(&config, &inputs(&f, false), 3, &digest, &key_id)
        .expect_err("withheld delta must fail");
    assert_kind(&failure, RecordErrorKind::Incomplete, 1);
    assert_eq!(
        failure.domain,
        DomainError::Storage(StorageFailure::NotFound)
    );
    assert_eq!(f, before);
}

#[test]
fn out_of_order_cut_is_rejected_even_at_equal_projected_size() {
    // AT-21 mutant: the cut moves backward while identity size p stays equal.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let cut3 = prestate.cut_witness();
    let mut cut4 = cut3.clone();
    cut4.cut_size = 4;
    cut4.journal_root = h(b"journal root at cut four");
    let (anchor4, dependent4) = pair(&cut4, 5, 1);
    let (anchor3, dependent3) = pair(&cut3, 7, 3);
    let enabled = profiles();
    let failure = validate_publication_suffix(
        &enabled,
        &pins(),
        &[cut4, cut3],
        &[
            PublicationLeaf {
                position: 5,
                payload: &anchor4,
            },
            PublicationLeaf {
                position: 6,
                payload: &dependent4,
            },
            PublicationLeaf {
                position: 7,
                payload: &anchor3,
            },
            PublicationLeaf {
                position: 8,
                payload: &dependent3,
            },
        ],
        &digest,
    )
    .expect_err("out-of-order cut must fail");
    assert_kind(&failure, RecordErrorKind::MonotonicityViolation, 7);
    assert_eq!(
        failure.domain,
        DomainError::refused(RefusalReason::MalformedInput)
    );
}

#[test]
fn failed_authorization_leaves_replayed_state_unchanged() {
    // AT-02: refusal is pure and does not mutate the replayed pre-state.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let before = prestate.clone();
    let expired = ActionEvidence {
        delegator: Some(KEY),
        lower_ms: 8_990,
        upper_ms: 9_000,
        purpose_mask: PURPOSE_LAND,
    };
    let failure = prestate
        .authorize_action(&KEY, &expired)
        .expect_err("expired interval must fail");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 3);
    assert_eq!(prestate, before);
}

// Feature: m4-server-core, Property AT-14/AT-15: lineage stop transitions.
//
// These fixtures use the independent byte encoders above and drive the public
// journal replay API rather than private reducer state. A stop must suspend
// without displacement, remove delegate power immediately, preserve stop-only
// countersuspension, and bind the exact target generation.

const ACCOUNT_STOP: [u8; 16] = [0xac; 16];
const LINEAGE_A: [u8; 16] = [0x11; 16];
const LINEAGE_B: [u8; 16] = [0x12; 16];
const LINEAGE_C: [u8; 16] = [0x13; 16];
const LINEAGE_D: [u8; 16] = [0x14; 16];
const LINEAGE_E: [u8; 16] = [0x15; 16];
const KEY_A: [u8; 48] = [0x0a; 48];
const KEY_B: [u8; 48] = [0x0b; 48];
const KEY_C: [u8; 48] = [0x0c; 48];
const KEY_D: [u8; 48] = [0x0d; 48];
const KEY_E: [u8; 48] = [0x0e; 48];
const RECOVERY_POLICY: [u8; 48] = [0x77; 48];
const STOP_AUTHORIZERS: [([u8; 48], ApprovalRole); 3] = [
    (KEY_A, ApprovalRole::AccountDevice),
    (KEY_B, ApprovalRole::AccountDevice),
    (KEY_C, ApprovalRole::AccountDevice),
];

fn sh_key(key: &[u8; 48]) -> Vec<u8> {
    [
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(b"ML-DSA-87"),
        e::list(&[e::b(key)]),
    ]
    .concat()
}

#[allow(clippy::too_many_arguments)]
fn stop_identity_tx(
    signer: &[u8; 48],
    lineage: &[u8; 16],
    kind: u64,
    phase: u64,
    generation: u64,
    target_key: &[u8; 48],
    new_key: Option<&[u8; 48]>,
    request_id: &[u8],
    epoch: u64,
) -> Vec<u8> {
    let has_key = new_key.is_some();
    let typed_key = new_key.map_or_else(Vec::new, |key| typed(key));
    [
        identity_v2::TAG.to_vec(),
        sh_key(signer),
        e::d(0xd0),
        e::d(0x1d),
        e::b(&ACCOUNT_STOP),
        e::b(lineage),
        e::u(epoch),
        e::u(kind),
        e::u(phase),
        e::u(generation),
        e::b(target_key),
        if has_key { typed_key } else { e::b(b"") },
        e::u(if has_key { 1 } else { 0 }),
        e::u(if has_key {
            PURPOSE_LAND | PURPOSE_IDENTITY
        } else {
            0
        }),
        e::u(if has_key { 9_000 } else { 0 }),
        e::b(request_id),
        e::b(b""),
        e::list(&[]),
        vec![0],
    ]
    .concat()
}

fn enroll_a() -> Vec<u8> {
    stop_identity_tx(&KEY_A, &LINEAGE_A, 1, 2, 0, &KEY_A, Some(&KEY_A), b"", 0)
}

fn add_b_propose() -> Vec<u8> {
    stop_identity_tx(&KEY_A, &LINEAGE_B, 2, 1, 0, &KEY_B, Some(&KEY_B), b"", 0)
}

fn add_b_apply(request: &[u8]) -> Vec<u8> {
    stop_identity_tx(
        &KEY_A,
        &LINEAGE_B,
        2,
        2,
        0,
        &KEY_B,
        Some(&KEY_B),
        request,
        0,
    )
}

fn stop_tx(
    issuer: &[u8; 48],
    target_lineage: &[u8; 16],
    target_key: &[u8; 48],
    generation: u64,
    epoch: u64,
) -> Vec<u8> {
    stop_identity_tx(
        issuer,
        target_lineage,
        4,
        2,
        generation,
        target_key,
        None,
        b"",
        epoch,
    )
}

fn restore_b(propose: bool, generation: u64, request: &[u8]) -> Vec<u8> {
    stop_identity_tx(
        &KEY_A,
        &LINEAGE_B,
        5,
        if propose { 1 } else { 2 },
        generation,
        &KEY_B,
        None,
        request,
        0,
    )
}

fn add_device_tx(
    signer: &[u8; 48],
    lineage: &[u8; 16],
    key: &[u8; 48],
    phase: u64,
    request: &[u8],
) -> Vec<u8> {
    stop_identity_tx(signer, lineage, 2, phase, 0, key, Some(key), request, 0)
}

fn recovery_row(
    lineage: &[u8; 16],
    current_key: &[u8; 48],
    expected_stop_gen: u64,
    disposition: u64,
) -> Vec<u8> {
    [
        e::b(lineage),
        e::b(current_key),
        e::u(expected_stop_gen),
        e::u(disposition),
    ]
    .concat()
}

fn recovery_clear(issuer: &[u8; 16], target: &[u8; 16], exact_generation: u64) -> Vec<u8> {
    [e::b(issuer), e::b(target), e::u(exact_generation)].concat()
}

fn replacement_block(fresh_lineage: &[u8; 16], public_key: &[u8; 48]) -> Vec<u8> {
    [
        e::b(fresh_lineage),
        e::b(&typed_inner(public_key)),
        e::u(1),
        e::u(PURPOSE_LAND | PURPOSE_IDENTITY),
        e::u(0),
        e::u(10_000),
    ]
    .concat()
}

fn recovery_suffix(
    counter: u64,
    rows: &[Vec<u8>],
    replacement: &[u8],
    clears: &[Vec<u8>],
) -> Vec<u8> {
    [
        e::u(counter),
        e::b(&RECOVERY_POLICY),
        e::b(&ACCOUNT_STOP),
        e::list(rows),
        e::b(replacement),
        e::list(clears),
        e::b(b""),
    ]
    .concat()
}

#[allow(clippy::too_many_arguments)]
fn recovery_tx(
    signer: &[u8; 48],
    proposer_lineage: &[u8; 16],
    proposer_key: &[u8; 48],
    generation: u64,
    counter: u64,
    rows: &[Vec<u8>],
    replacement: &[u8],
    clears: &[Vec<u8>],
) -> Vec<u8> {
    [
        identity_v2::TAG.to_vec(),
        sh_key(signer),
        e::d(0xd0),
        e::d(0x1d),
        e::b(&ACCOUNT_STOP),
        e::b(proposer_lineage),
        e::u(0),
        e::u(8),
        e::u(2),
        e::u(generation),
        e::b(proposer_key),
        e::b(b""),
        e::u(0),
        e::u(0),
        e::u(0),
        e::b(b""),
        e::b(&typed_inner(&[0x70; 48])),
        recovery_suffix(counter, rows, replacement, clears),
        vec![0],
    ]
    .concat()
}

fn counter_recovery_tx(counter: u64) -> Vec<u8> {
    recovery_tx(&KEY_C, &LINEAGE_C, &KEY_C, 1, counter, &[], b"", &[])
}

fn vector_recovery_rows() -> Vec<Vec<u8>> {
    vec![
        recovery_row(&LINEAGE_A, &KEY_A, 2, 1),
        recovery_row(&LINEAGE_B, &KEY_B, 2, 2),
    ]
}

fn vector_recovery_clears() -> Vec<Vec<u8>> {
    vec![
        recovery_clear(&LINEAGE_A, &LINEAGE_B, 2),
        recovery_clear(&LINEAGE_B, &LINEAGE_A, 2),
    ]
}

fn vector_recovery_tx(clears: &[Vec<u8>], replacement_key: &[u8; 48]) -> Vec<u8> {
    let replacement = replacement_block(&LINEAGE_D, replacement_key);
    recovery_tx(
        &KEY_C,
        &LINEAGE_C,
        &KEY_C,
        1,
        4,
        &vector_recovery_rows(),
        &replacement,
        clears,
    )
}

fn approval_tx(approver: &[u8; 48], proposal: &[u8], generation: u64) -> Vec<u8> {
    [
        approval_v2::TAG.to_vec(),
        sh_key(approver),
        e::d(0xd0),
        e::d(0x1d),
        e::b(&ACCOUNT_STOP),
        e::b(approver),
        e::u(0),
        e::b(SHA384),
        e::b(proposal),
        e::u(generation),
        e::u(2),
        e::u(1),
    ]
    .concat()
}

#[derive(Clone, Debug)]
struct ApprovalMeta {
    proposal: Vec<u8>,
    generation: u64,
}

#[derive(Clone, Debug)]
struct StopIdentityItem {
    subject: Vec<u8>,
    leaf: Vec<u8>,
    approval: Option<ApprovalMeta>,
    recovery_authorization: Option<crate::recovery_authorization::RecoveryAuthorization>,
}

#[derive(Clone, Debug)]
struct StopJournal {
    events: Vec<Vec<u8>>,
    items: Vec<Option<StopIdentityItem>>,
    identity_leaves: Vec<Vec<u8>>,
    next_seq: u64,
    prev_header: Vec<u8>,
    event_headers: Vec<Vec<u8>>,
    rootdigest: Vec<u8>,
}

impl StopJournal {
    fn new() -> Self {
        let genesis = genesis_event();
        let rootdigest = rootdigest_v2::encode(RootPurpose::AuthorityGenesis, &genesis)
            .expect("genesis rootdigest");
        let prev_header = header_digest(&genesis);
        Self {
            events: vec![genesis],
            items: vec![None],
            identity_leaves: Vec::new(),
            next_seq: 1,
            prev_header: prev_header.clone(),
            event_headers: vec![prev_header],
            rootdigest,
        }
    }

    fn root(&self) -> Vec<u8> {
        merkle(
            &self
                .identity_leaves
                .iter()
                .map(Vec::as_slice)
                .collect::<Vec<_>>(),
        )
    }

    fn add_identity(&mut self, subject: Vec<u8>, actor: &[u8; 48], approval: Option<ApprovalMeta>) {
        let seq = self.next_seq;
        let recovery_authorization = if subject.starts_with(identity_v2::TAG) {
            let tx = decode_recovery_subject(&subject);
            if tx.kind == crate::identity_v2::IdentityKind::Recover {
                let prior = self.replay().expect("exact prefix before recovery");
                let owner = tx
                    .recovery
                    .as_ref()
                    .expect("recovery suffix")
                    .credential_owner;
                let state = prior.recovery_state(&owner, 100 + seq);
                Some(
                    crate::recovery_authorization::RecoveryAuthorization::test_replay_witness(
                        &subject,
                        owner,
                        crate::recovery_authorization::RecoveryScope {
                            domain: DOMAIN,
                            journal: JLOG,
                            identity_log: ILOG,
                            policy_epoch: tx.epoch,
                            parent: self.prev_header.clone(),
                            prior_policy: RECOVERY_POLICY.to_vec(),
                        },
                        state,
                    ),
                )
            } else {
                None
            }
        } else {
            None
        };
        let leaf = format!("exact-stop-leaf-{seq}").into_bytes();
        let identity_size = self.identity_leaves.len() as u64;
        let identity_root = self.root();
        let event = [
            projection_prefix(1, seq, &self.prev_header),
            e::d(0x10),
            e::d(0x01),
            e::b(actor),
            e::b(&h(&subject)),
            e::d(0),
            e::b(&[0u8; 48]),
            e::b(&[0u8; 48]),
            e::u(identity_size),
            e::b(&h(&leaf)),
            e::u(identity_size),
            e::b(&identity_root),
            e::b(&h(b"policy")),
            e::b(&h(b"decision")),
            e::b(&h(b"evidence")),
            e::b(&h(b"objects")),
            e::k(0x77),
            e::u(100 + seq),
        ]
        .concat();
        self.prev_header = header_digest(&event);
        self.event_headers.push(self.prev_header.clone());
        self.next_seq += 1;
        self.events.push(event);
        self.identity_leaves.push(leaf.clone());
        self.items.push(Some(StopIdentityItem {
            subject,
            leaf,
            approval,
            recovery_authorization,
        }));
    }

    fn add_stop_disposition(
        &mut self,
        stop_subject: &[u8],
        cause_seq: u64,
        target: &[u8; 16],
        expected: u64,
    ) {
        let seq = self.next_seq;
        let stop_id = h(stop_subject);
        let cause_header = self.event_headers[cause_seq as usize].clone();
        let id = |digest: &[u8]| [e::b(SHA384), e::b(digest)].concat();
        let event = [
            projection_prefix(12, seq, &self.prev_header),
            e::d(0x10),
            e::b(&ACCOUNT_STOP),
            e::b(target),
            id(&stop_id),
            id(&cause_header),
            e::u(cause_seq),
            e::u(expected),
            e::u(1),
            e::u(cause_seq),
            id(&cause_header),
            id(&h(b"stop-policy")),
        ]
        .concat();
        self.prev_header = header_digest(&event);
        self.event_headers.push(self.prev_header.clone());
        self.next_seq += 1;
        self.events.push(event);
        self.items.push(None);
    }

    fn install_stop(
        &mut self,
        subject: Vec<u8>,
        signer: &[u8; 48],
        target: &[u8; 16],
        expected: u64,
    ) {
        let cause_seq = self.next_seq;
        self.add_identity(subject.clone(), signer, None);
        self.add_stop_disposition(&subject, cause_seq, target, expected);
    }

    fn inputs(&self) -> Vec<JournalEventInput<'_>> {
        self.events
            .iter()
            .enumerate()
            .map(|(index, payload)| {
                let identity_delta = if index == 0 {
                    None
                } else {
                    self.items[index].as_ref().map(|item| IdentityDelta {
                        leaf: Some(&item.leaf),
                        subject: Some(&item.subject),
                        approval_pin: item.approval.as_ref().map(|approval| ApprovalPin {
                            domain: DOMAIN,
                            identity_log: ILOG,
                            account: ACCOUNT_STOP,
                            proposal: (SHA384, &approval.proposal),
                            generation: approval.generation,
                            authorizers: &STOP_AUTHORIZERS,
                        }),
                        recovery_authorization: item.recovery_authorization.as_ref(),
                    })
                };
                JournalEventInput {
                    payload,
                    identity_delta,
                    action: None,
                }
            })
            .collect()
    }

    fn replay(&self) -> Result<Prestate, ReplayFailure> {
        let enabled = profiles();
        let config = ReplayConfig {
            domain: AuthorityDomainId::from_array(DOMAIN),
            journal_log: JLOG,
            identity_log: ILOG,
            enabled: &enabled,
            genesis_rootdigest: Some(&self.rootdigest),
        };
        let inputs = self.inputs();
        replay_prefix(&config, &inputs, self.events.len() as u64, &digest, &key_id)
    }
}

fn two_device_journal() -> StopJournal {
    let mut journal = StopJournal::new();
    journal.add_identity(enroll_a(), &KEY_A, None);
    let propose = add_b_propose();
    let proposal_id = h(&propose);
    journal.add_identity(propose, &KEY_A, None);
    let approval = approval_tx(&KEY_A, &proposal_id, 0);
    journal.add_identity(
        approval,
        &KEY_A,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 0,
        }),
    );
    journal.add_identity(add_b_apply(&proposal_id), &KEY_A, None);
    journal
}

fn install_added_device(journal: &mut StopJournal, lineage: &[u8; 16], key: &[u8; 48]) {
    let propose = add_device_tx(&KEY_A, lineage, key, 1, b"");
    let proposal_id = h(&propose);
    journal.add_identity(propose, &KEY_A, None);
    let approval = approval_tx(&KEY_A, &proposal_id, 0);
    journal.add_identity(
        approval,
        &KEY_A,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 0,
        }),
    );
    journal.add_identity(
        add_device_tx(&KEY_A, lineage, key, 2, &proposal_id),
        &KEY_A,
        None,
    );
}

fn three_device_journal() -> StopJournal {
    let mut journal = two_device_journal();
    install_added_device(&mut journal, &LINEAGE_C, &KEY_C);
    journal
}

fn recovery_vector_journal() -> StopJournal {
    let mut journal = three_device_journal();
    for counter in 0..4 {
        journal.add_identity(counter_recovery_tx(counter), &KEY_C, None);
    }
    journal.install_stop(
        stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 1, 0),
        &KEY_A,
        &LINEAGE_B,
        1,
    );
    journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_A, &KEY_A, 1, 0),
        &KEY_B,
        &LINEAGE_A,
        1,
    );
    journal
}

fn stopped_b_journal() -> StopJournal {
    let mut journal = two_device_journal();
    let before = journal.replay().expect("two active devices");
    let delegation = ActionEvidence {
        delegator: Some(KEY_B),
        lower_ms: 10,
        upper_ms: 20,
        purpose_mask: PURPOSE_LAND,
    };
    before
        .authorize_action(&KEY_A, &delegation)
        .expect("B has delegate power before the stop");
    journal.install_stop(
        stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 1, 0),
        &KEY_A,
        &LINEAGE_B,
        1,
    );
    journal
}

fn restore_stopped_b(journal: &mut StopJournal) {
    let propose = restore_b(true, 2, b"");
    let proposal_id = h(&propose);
    journal.add_identity(propose, &KEY_A, None);
    let approval = approval_tx(&KEY_A, &proposal_id, 2);
    journal.add_identity(
        approval,
        &KEY_A,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 2,
        }),
    );
    journal.add_identity(restore_b(false, 2, &proposal_id), &KEY_A, None);
}

#[test]
fn positive_stop_suspends_without_displacement_and_removes_delegate_power() {
    let journal = stopped_b_journal();
    let prestate = journal.replay().expect("valid stop");
    let stopped = prestate
        .replayed_lineage(&LINEAGE_B)
        .expect("stopped lineage remains enrolled");
    assert_eq!(stopped.key, KEY_B, "stop displaced the current key");
    assert_eq!(
        stopped.status,
        crate::lineage_stop::LineageStatus::Suspended
    );
    assert_eq!(stopped.generation, 2);
    assert_eq!(stopped.stop_generation, 2);
    assert!(!stopped.account_frozen);
    let edge = prestate
        .stop_edge(&LINEAGE_A, &LINEAGE_B)
        .expect("live stop edge");
    assert_eq!(edge.generation, 2);

    let delegated = ActionEvidence {
        delegator: Some(KEY_B),
        lower_ms: 10,
        upper_ms: 20,
        purpose_mask: PURPOSE_LAND,
    };
    let failure = prestate
        .authorize_action(&KEY_A, &delegated)
        .expect_err("stopped delegator has no power");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 7);
}

#[test]
fn positive_reciprocal_stop_freezes_without_erasing_either_lineage() {
    let mut journal = stopped_b_journal();
    journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_A, &KEY_A, 1, 0),
        &KEY_B,
        &LINEAGE_A,
        1,
    );
    let prestate = journal
        .replay()
        .expect("suspended sibling keeps stop-only power");
    for lineage in [LINEAGE_A, LINEAGE_B] {
        let replayed = prestate
            .replayed_lineage(&lineage)
            .expect("lineage retained");
        assert_eq!(
            replayed.status,
            crate::lineage_stop::LineageStatus::Suspended
        );
        assert_eq!(replayed.generation, 2);
    }
    assert!(prestate.account_frozen(&ACCOUNT_STOP));
    assert!(prestate.stop_edge(&LINEAGE_A, &LINEAGE_B).is_some());
    assert!(prestate.stop_edge(&LINEAGE_B, &LINEAGE_A).is_some());
    let action = ActionEvidence {
        delegator: None,
        lower_ms: 10,
        upper_ms: 20,
        purpose_mask: PURPOSE_LAND,
    };
    assert!(prestate.authorize_action(&KEY_A, &action).is_err());
    assert!(prestate.authorize_action(&KEY_B, &action).is_err());
}

#[test]
fn positive_restored_lineage_can_be_restopped_at_new_generation() {
    let mut journal = stopped_b_journal();
    restore_stopped_b(&mut journal);
    let restored = journal.replay().expect("valid independent restore");
    let lineage = restored.replayed_lineage(&LINEAGE_B).expect("restored B");
    assert_eq!(lineage.status, crate::lineage_stop::LineageStatus::Active);
    assert_eq!(lineage.generation, 3);
    assert_eq!(lineage.stop_generation, 0);
    assert!(restored.stop_edge(&LINEAGE_A, &LINEAGE_B).is_none());

    journal.install_stop(
        stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 3, 0),
        &KEY_A,
        &LINEAGE_B,
        3,
    );
    let restopped = journal.replay().expect("re-stop at the new generation");
    let lineage = restopped.replayed_lineage(&LINEAGE_B).expect("restopped B");
    assert_eq!(
        lineage.status,
        crate::lineage_stop::LineageStatus::Suspended
    );
    assert_eq!(lineage.generation, 4);
    assert_eq!(lineage.stop_generation, 4);
    assert_eq!(
        restopped
            .stop_edge(&LINEAGE_A, &LINEAGE_B)
            .expect("new edge")
            .generation,
        4
    );
}

#[test]
fn negative_pending_signer_has_no_stop_power() {
    let mut journal = StopJournal::new();
    journal.add_identity(enroll_a(), &KEY_A, None);
    journal.add_identity(add_b_propose(), &KEY_A, None);
    journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_A, &KEY_A, 1, 0),
        &KEY_B,
        &LINEAGE_A,
        1,
    );
    let failure = journal
        .replay()
        .expect_err("pending signer must be refused");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 4);
}

#[test]
fn negative_stopped_signer_cannot_approve_or_restore_power() {
    let mut journal = stopped_b_journal();
    let proposal_id = h(b"stopped-signer-approval-target");
    journal.add_identity(
        approval_tx(&KEY_B, &proposal_id, 2),
        &KEY_B,
        Some(ApprovalMeta {
            proposal: proposal_id,
            generation: 2,
        }),
    );
    let failure = journal
        .replay()
        .expect_err("stopped signer must not contribute approval power");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 7);
}

#[test]
fn negative_stop_carrying_replacement_key_is_displacement_refused() {
    let mut journal = two_device_journal();
    let displacing = stop_identity_tx(&KEY_A, &LINEAGE_B, 4, 2, 1, &KEY_B, Some(&KEY_C), b"", 0);
    journal.add_identity(displacing, &KEY_A, None);
    let failure = journal
        .replay()
        .expect_err("stop must not replace or displace the key");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 5);

    let valid = two_device_journal();
    let unaffected = valid.replay().expect("unaffected valid pre-state");
    let lineage = unaffected.replayed_lineage(&LINEAGE_B).expect("B remains");
    assert_eq!(lineage.key, KEY_B);
    assert_eq!(lineage.status, crate::lineage_stop::LineageStatus::Active);
}

#[test]
fn negative_stale_generation_is_never_rebased_after_restore() {
    let mut journal = stopped_b_journal();
    restore_stopped_b(&mut journal);
    journal
        .replay()
        .expect("restore establishes generation three");
    let stale = stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 1, 1);
    let stale_cause = journal.next_seq;
    journal.add_identity(stale.clone(), &KEY_A, None);
    journal.add_stop_disposition(&stale, stale_cause, &LINEAGE_B, 1);
    let failure = journal
        .replay()
        .expect_err("distinct stale-generation stop must not be rebased");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 11);
}

// Feature: m4-server-core, Property AT-15: recovery application.
//
// These cases drive the public journal replay API. The one atomicity assertion
// additionally compares the private reducer state before and after a direct
// refused application, because a failed public replay intentionally returns no
// post-error pre-state.

fn decode_recovery_subject(subject: &[u8]) -> crate::identity_v2::IdentityV2 {
    let enabled = profiles();
    let pin = crate::identity_v2::IdentityPin {
        domain: DOMAIN,
        identity_log: ILOG,
        expected_generation: None,
    };
    crate::identity_v2::decode(subject, &enabled, &pin).expect("recovery fixture decodes")
}

fn last_position(journal: &StopJournal) -> u64 {
    journal.next_seq.saturating_sub(1)
}

#[test]
fn at15_positive_recovery_applies_whole_list_and_permits_restop() {
    let mut journal = recovery_vector_journal();
    let before = journal.replay().expect("reciprocal-stop pre-state");
    assert_eq!(before.recovery_counter(&ACCOUNT_STOP), 4);
    assert!(before.account_frozen(&ACCOUNT_STOP));
    assert!(before.stop_edge(&LINEAGE_A, &LINEAGE_B).is_some());
    assert!(before.stop_edge(&LINEAGE_B, &LINEAGE_A).is_some());
    let projection = before.recovery_state(&ACCOUNT_STOP, 150);
    assert_eq!(projection.counter, 4);
    assert_eq!(projection.stop_edges.len(), 2);
    assert!(projection
        .lineages
        .values()
        .all(|lineage| !lineage.expired && !lineage.removed));

    journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );
    let recovered = journal.replay().expect("valid recovery application");
    assert_eq!(recovered.recovery_counter(&ACCOUNT_STOP), 5);

    let revoked = recovered.replayed_lineage(&LINEAGE_A).expect("A remains");
    assert_eq!(revoked.status, crate::lineage_stop::LineageStatus::Revoked);
    assert_eq!(revoked.generation, 3);
    assert_eq!(revoked.stop_generation, 0);
    let restored = recovered.replayed_lineage(&LINEAGE_B).expect("B remains");
    assert_eq!(restored.status, crate::lineage_stop::LineageStatus::Active);
    assert_eq!(restored.generation, 3);
    assert_eq!(restored.stop_generation, 0);
    let replacement = recovered
        .replayed_lineage(&LINEAGE_D)
        .expect("replacement installed");
    assert_eq!(
        replacement.status,
        crate::lineage_stop::LineageStatus::Active
    );
    assert_eq!(replacement.key, KEY_D);
    assert_eq!(replacement.generation, 1);

    assert!(recovered.stop_edge(&LINEAGE_A, &LINEAGE_B).is_none());
    assert!(recovered.stop_edge(&LINEAGE_B, &LINEAGE_A).is_none());
    assert!(!recovered.account_frozen(&ACCOUNT_STOP));
    let projection = recovered.recovery_state(&ACCOUNT_STOP, 150);
    assert_eq!(projection.counter, 5);
    assert_eq!(
        projection.personal_credential,
        Some(typed_inner(&[0x70; 48]))
    );
    assert!(projection.stop_edges.is_empty());
    assert!(projection.used_lineages.contains(&LINEAGE_D));

    journal.install_stop(
        stop_tx(&KEY_C, &LINEAGE_B, &KEY_B, 3, 0),
        &KEY_C,
        &LINEAGE_B,
        3,
    );
    let restopped = journal.replay().expect("later re-stop at new generation");
    let lineage = restopped.replayed_lineage(&LINEAGE_B).expect("restopped B");
    assert_eq!(
        lineage.status,
        crate::lineage_stop::LineageStatus::Suspended
    );
    assert_eq!(lineage.generation, 4);
    assert_eq!(lineage.stop_generation, 4);
    assert_eq!(
        restopped
            .stop_edge(&LINEAGE_C, &LINEAGE_B)
            .expect("new stop edge")
            .generation,
        4
    );
}

#[test]
fn at15_recovery_retires_old_stop_requests_but_accepts_new_requests() {
    let mut stale_journal = recovery_vector_journal();
    let stale_request = stop_tx(&KEY_B, &LINEAGE_C, &KEY_C, 1, 0);
    let stale_cause = stale_journal.next_seq;
    stale_journal.add_identity(stale_request.clone(), &KEY_B, None);
    stale_journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );
    stale_journal.add_stop_disposition(&stale_request, stale_cause, &LINEAGE_C, 1);
    let failure = stale_journal
        .replay()
        .expect_err("pre-recovery request from a restored issuer is retired");
    assert_kind(
        &failure,
        RecordErrorKind::InvalidValue,
        last_position(&stale_journal),
    );

    let mut fresh_journal = recovery_vector_journal();
    fresh_journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );
    fresh_journal.replay().expect("recovery restores B");
    fresh_journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_C, &KEY_C, 1, 0),
        &KEY_B,
        &LINEAGE_C,
        1,
    );
    fresh_journal
        .replay()
        .expect("new post-recovery request is installable");
}

#[test]
fn at15_duplicate_redemption_rejects_consumed_counter() {
    let mut journal = recovery_vector_journal();
    let recovery = vector_recovery_tx(&vector_recovery_clears(), &KEY_D);
    journal.add_identity(recovery.clone(), &KEY_C, None);
    journal.add_identity(recovery, &KEY_C, None);
    let position = last_position(&journal);
    let failure = journal
        .replay()
        .expect_err("second redemption must consume no additional recovery");
    assert_kind(&failure, RecordErrorKind::MonotonicityViolation, position);
}

#[test]
fn at15_replay_requires_exact_verified_recovery_authorization() {
    let mut journal = recovery_vector_journal();
    journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );

    let mut missing = journal.clone();
    missing
        .items
        .last_mut()
        .expect("recovery item")
        .as_mut()
        .unwrap()
        .recovery_authorization = None;
    let failure = missing
        .replay()
        .expect_err("missing authorization fails closed");
    assert_kind(
        &failure,
        RecordErrorKind::Incomplete,
        last_position(&missing),
    );

    let mut different = recovery_vector_journal();
    different.add_identity(
        vector_recovery_tx(&vector_recovery_clears()[..1], &KEY_D),
        &KEY_C,
        None,
    );
    let mismatched_authorization = different
        .items
        .last()
        .unwrap()
        .as_ref()
        .unwrap()
        .recovery_authorization
        .clone()
        .unwrap();
    journal
        .items
        .last_mut()
        .unwrap()
        .as_mut()
        .unwrap()
        .recovery_authorization = Some(mismatched_authorization);
    let failure = journal
        .replay()
        .expect_err("authorization for another payload is refused");
    assert_kind(
        &failure,
        RecordErrorKind::ScopeMismatch,
        last_position(&journal),
    );
}

#[test]
fn at15_omitted_incident_edge_rejects_without_mutation() {
    let journal = recovery_vector_journal();
    let prestate = journal.replay().expect("valid recovery pre-state");
    let mut state = prestate.identity.clone();
    let clears = vec![recovery_clear(&LINEAGE_A, &LINEAGE_B, 2)];
    let subject = vector_recovery_tx(&clears, &KEY_D);
    let tx = decode_recovery_subject(&subject);

    let failure = apply_recovery(&mut state, &tx, &key_id, 150, 0)
        .expect_err("omitted reciprocal edge must refuse the whole recovery");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 0);
    assert_eq!(state, prestate.identity, "refusal mutated recovery state");
}

#[test]
fn at15_stale_row_stop_generation_rejects_without_mutation() {
    let journal = recovery_vector_journal();
    let prestate = journal.replay().expect("valid recovery pre-state");
    let mut state = prestate.identity.clone();
    let rows = vec![
        recovery_row(&LINEAGE_A, &KEY_A, 2, 1),
        recovery_row(&LINEAGE_B, &KEY_B, 3, 2),
    ];
    let replacement = replacement_block(&LINEAGE_D, &KEY_D);
    let subject = recovery_tx(
        &KEY_C,
        &LINEAGE_C,
        &KEY_C,
        1,
        4,
        &rows,
        &replacement,
        &vector_recovery_clears(),
    );
    let tx = decode_recovery_subject(&subject);

    let failure = apply_recovery(&mut state, &tx, &key_id, 150, 0)
        .expect_err("stale row stop generation must refuse the whole recovery");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 0);
    assert_eq!(state, prestate.identity, "refusal mutated recovery state");
}

#[test]
fn at15_expired_restore_rejects_without_mutation() {
    let journal = recovery_vector_journal();
    let prestate = journal.replay().expect("valid recovery pre-state");
    assert_eq!(
        prestate
            .replayed_lineage(&LINEAGE_B)
            .expect("B remains")
            .not_after_ms,
        9_000
    );

    let mut state = prestate.identity.clone();
    let subject = vector_recovery_tx(&vector_recovery_clears(), &KEY_D);
    let tx = decode_recovery_subject(&subject);
    let failure = apply_recovery(&mut state, &tx, &key_id, 9_000, 0)
        .expect_err("expired lineage cannot be restored");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 0);
    assert_eq!(state, prestate.identity, "refusal mutated recovery state");
}

#[test]
fn at15_recovery_cancels_stale_requests_and_burns_contributed_approvals() {
    let mut journal = three_device_journal();
    for counter in 0..4 {
        journal.add_identity(counter_recovery_tx(counter), &KEY_C, None);
    }
    let propose = add_device_tx(&KEY_A, &LINEAGE_E, &KEY_E, 1, b"");
    let proposal_id = h(&propose);
    journal.add_identity(propose, &KEY_A, None);
    let stale_approval = approval_tx(&KEY_A, &proposal_id, 0);
    journal.add_identity(
        stale_approval,
        &KEY_A,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 0,
        }),
    );
    journal.install_stop(
        stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 1, 0),
        &KEY_A,
        &LINEAGE_B,
        1,
    );
    journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_A, &KEY_A, 1, 0),
        &KEY_B,
        &LINEAGE_A,
        1,
    );
    journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );

    let recovered = journal.replay().expect("valid recovery application");
    assert!(
        !recovered.identity.pending.contains_key(&LINEAGE_E),
        "stale proposal survived recovery"
    );
    assert!(
        !recovered
            .identity
            .approvals
            .iter()
            .any(|approval| approval.approver == KEY_A),
        "approval power contributed by revoked A survived recovery"
    );

    let replacement_approval = approval_tx(&KEY_C, &proposal_id, 0);
    journal.add_identity(
        replacement_approval,
        &KEY_C,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 0,
        }),
    );
    journal.add_identity(
        add_device_tx(&KEY_C, &LINEAGE_E, &KEY_E, 2, &proposal_id),
        &KEY_C,
        None,
    );
    let position = last_position(&journal);
    let failure = journal
        .replay()
        .expect_err("canceled proposal must not later activate");
    assert_kind(&failure, RecordErrorKind::InvalidValue, position);
}

#[test]
fn at15_replacement_key_must_be_fresh() {
    let mut journal = recovery_vector_journal();
    journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_C),
        &KEY_C,
        None,
    );
    let position = last_position(&journal);
    let failure = journal
        .replay()
        .expect_err("replacement cannot reuse an installed key");
    assert_kind(&failure, RecordErrorKind::InvalidValue, position);
}

// Feature: m4-server-core, AT-C08/AT-C18: replay-backed ACL regressions.
#[test]
fn concealment_acl_rejects_frozen_account_with_active_third_lineage() {
    use crate::concealment_acl::{tests::replay_permit, ConcealmentAclErrorKind};
    use crate::config::Profile;
    use crate::http_request::{SignatureAlgorithm, SignedHeader};
    let mut journal = three_device_journal();
    journal.install_stop(
        stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 1, 0),
        &KEY_A,
        &LINEAGE_B,
        1,
    );
    let before = journal.replay().expect("one-way stop");
    let header = SignedHeader {
        profile: Profile::Strict,
        algorithm: SignatureAlgorithm::MlDsa87,
        key_ids: vec![KEY_C],
    };
    replay_permit(&before, header.clone(), ACCOUNT_STOP).expect("active sibling is authorized");
    journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_A, &KEY_A, 1, 0),
        &KEY_B,
        &LINEAGE_A,
        1,
    );
    let frozen = journal.replay().expect("reciprocal stop");
    assert!(frozen.replayed_key(&KEY_C).expect("third key").active);
    assert!(frozen.account_frozen(&ACCOUNT_STOP));
    assert!(frozen
        .authorize_action(
            &KEY_C,
            &ActionEvidence {
                delegator: None,
                ..action()
            }
        )
        .is_err());
    let error = replay_permit(&frozen, header, ACCOUNT_STOP).expect_err("account-wide freeze");
    assert_eq!(error.kind(), ConcealmentAclErrorKind::Concealed);
    assert_eq!(error.http_status(), 403);
}

#[test]
fn concealment_acl_resolves_exact_replayed_composite_signer() {
    use crate::certificate_lifecycle::typed_key_ids;
    use crate::concealment_acl::{tests::replay_permit, ConcealmentAclErrorKind};
    use crate::config::Profile;
    use crate::http_request::{SignatureAlgorithm, SignedHeader};
    for algorithm in [
        SignatureAlgorithm::CompositeMlDsa87EcdsaP384,
        SignatureAlgorithm::InterimMlDsa87EcdsaP384,
    ] {
        let mut public = vec![0x41; 2592];
        public.push(4);
        public.extend_from_slice(&[0x42; 96]);
        let (key, components) = typed_key_ids(algorithm.id(), &public).expect("typed key");
        let mut f = fixture();
        let header_bytes = [
            e::b(crate::wire::PROFILE_DEFAULT_ID),
            e::b(algorithm.id()),
            e::list(&components.iter().map(|key| e::b(key)).collect::<Vec<_>>()),
        ]
        .concat();
        f.identity_subject = [
            identity_v2::TAG.to_vec(),
            header_bytes,
            e::d(0xd0),
            e::d(0x1d),
            e::d(0xac),
            e::d(0x11),
            e::u(0),
            e::u(1),
            e::u(2),
            e::u(0),
            e::b(&key),
            e::b(&[e::b(algorithm.id()), e::b(&public)].concat()),
            e::u(1),
            e::u(PURPOSE_LAND | PURPOSE_IDENTITY),
            e::u(9_000),
            e::b(b""),
            e::b(b""),
            e::list(&[]),
            vec![0],
        ]
        .concat();
        f.identity_event = identity_event(
            1,
            &header_digest(&f.genesis),
            &f.identity_subject,
            &f.identity_leaf,
        );
        let enabled = profiles();
        let config = ReplayConfig {
            domain: AuthorityDomainId::from_array(DOMAIN),
            journal_log: JLOG,
            identity_log: ILOG,
            enabled: &enabled,
            genesis_rootdigest: Some(&f.rootdigest),
        };
        let inputs = inputs(&f, true);
        let derive =
            |alg: &[u8], public: &[u8]| typed_key_ids(alg, public).ok().map(|(key, _)| key);
        let prestate = replay_prefix(&config, &inputs[..2], 2, &digest, &derive)
            .expect("replay composite enrollment");
        let header = SignedHeader {
            profile: Profile::Default,
            algorithm,
            key_ids: components,
        };
        let permit = replay_permit(&prestate, header.clone(), [0xac; 16]).expect("composite grant");
        assert_eq!(permit.key, key);
        for mutation in [0, 1, 2] {
            let mut wrong = header.clone();
            match mutation {
                0 => wrong.key_ids.reverse(),
                1 => wrong.key_ids[1] = [0xff; 48],
                _ => {
                    wrong.algorithm = if algorithm == SignatureAlgorithm::CompositeMlDsa87EcdsaP384
                    {
                        SignatureAlgorithm::InterimMlDsa87EcdsaP384
                    } else {
                        SignatureAlgorithm::CompositeMlDsa87EcdsaP384
                    }
                }
            }
            assert_eq!(
                replay_permit(&prestate, wrong, [0xac; 16])
                    .expect_err("mismatched mapping")
                    .kind(),
                ConcealmentAclErrorKind::Concealed
            );
        }
    }
}

fn aws_lc_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    match algorithm {
        b"sha384" => Some(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes)
                .as_ref()
                .to_vec(),
        ),
        b"sha512" => Some(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA512, bytes)
                .as_ref()
                .to_vec(),
        ),
        _ => None,
    }
}

struct ScaleJournal {
    rootdigest: Vec<u8>,
    events: Vec<Vec<u8>>,
    subjects: Vec<Vec<u8>>,
    leaves: Vec<Vec<u8>>,
    final_identity_root: Vec<u8>,
}

fn enroll_subject_for(index: u64) -> ([u8; 48], Vec<u8>) {
    let mut account = [0u8; 16];
    account[..8].copy_from_slice(&index.to_be_bytes());
    account[8..].copy_from_slice(&0xac_u64.to_be_bytes());
    let mut lineage = [0u8; 16];
    lineage[..8].copy_from_slice(&index.to_be_bytes());
    lineage[8..].copy_from_slice(&0x11_u64.to_be_bytes());
    let mut key = [0u8; 48];
    key[..8].copy_from_slice(&index.to_be_bytes());
    key[8] = 0x0a;
    let subject = [
        identity_v2::TAG.to_vec(),
        e::sh_strict(0x0a),
        e::d(0xd0),
        e::d(0x1d),
        e::b(&account),
        e::b(&lineage),
        e::u(0),
        e::u(1),
        e::u(2),
        e::u(0),
        e::b(&key),
        typed(&key),
        e::u(1),
        e::u(PURPOSE_LAND | PURPOSE_IDENTITY),
        e::u(900_000),
        e::b(b""),
        e::b(b""),
        e::list(&[]),
        vec![0],
    ]
    .concat();
    (key, subject)
}

fn build_scale_journal<D: NativeDigest + ?Sized>(count: usize, digester: &D) -> ScaleJournal {
    let hash_bytes = |bytes: &[u8]| digester.digest(SHA384, bytes).expect("sha384 digest");
    let genesis = genesis_event();
    let rootdigest =
        rootdigest_v2::encode(RootPurpose::AuthorityGenesis, &genesis).expect("genesis rootdigest");
    let mut prev_header = hash_bytes(&genesis[..113]);
    let mut events = Vec::with_capacity(count + 1);
    let mut subjects = Vec::with_capacity(count);
    let mut leaves = Vec::with_capacity(count);
    events.push(genesis);

    let mut frontier = IdentityMerkleFrontier::default();
    let mut identity_root = hash_bytes(b"");

    for index in 0..count {
        let seq = (index + 1) as u64;
        let identity_size = index as u64;
        let (key, subject) = enroll_subject_for(seq);
        let leaf = format!("scale-identity-leaf-{seq}").into_bytes();
        let event = [
            projection_prefix(1, seq, &prev_header),
            e::d(0x10),
            e::d(0x01),
            e::b(&key),
            e::b(&hash_bytes(&subject)),
            e::d(0),
            e::b(&[0u8; 48]),
            e::b(&[0u8; 48]),
            e::u(identity_size),
            e::b(&hash_bytes(&leaf)),
            e::u(identity_size),
            e::b(&identity_root),
            e::b(&hash_bytes(b"policy")),
            e::b(&hash_bytes(b"decision")),
            e::b(&hash_bytes(b"evidence")),
            e::b(&hash_bytes(b"objects")),
            e::k(0x77),
            e::u(100 + seq),
        ]
        .concat();
        prev_header = hash_bytes(&event[..113]);
        events.push(event);
        subjects.push(subject);

        frontier
            .push(digester, SHA384, &leaf, seq)
            .expect("frontier push");
        identity_root = frontier.root(digester, SHA384, seq).expect("frontier root");
        leaves.push(leaf);
    }

    ScaleJournal {
        rootdigest,
        events,
        subjects,
        leaves,
        final_identity_root: identity_root,
    }
}

impl ScaleJournal {
    fn inputs(&self) -> Vec<JournalEventInput<'_>> {
        let mut out = Vec::with_capacity(self.events.len());
        out.push(JournalEventInput {
            payload: &self.events[0],
            identity_delta: None,
            action: None,
        });
        for i in 0..self.subjects.len() {
            out.push(JournalEventInput {
                payload: &self.events[i + 1],
                identity_delta: Some(IdentityDelta {
                    leaf: Some(&self.leaves[i]),
                    subject: Some(&self.subjects[i]),
                    approval_pin: None,
                    recovery_authorization: None,
                }),
                action: None,
            });
        }
        out
    }

    fn config<'a>(&'a self, enabled: &'a ProfileSet) -> ReplayConfig<'a> {
        ReplayConfig {
            domain: AuthorityDomainId::from_array(DOMAIN),
            journal_log: JLOG,
            identity_log: ILOG,
            enabled,
            genesis_rootdigest: Some(&self.rootdigest),
        }
    }
}

struct CountingDigest<D> {
    inner: D,
    calls: std::sync::atomic::AtomicUsize,
}

impl<D> CountingDigest<D> {
    fn new(inner: D) -> Self {
        Self {
            inner,
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn count(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn reset(&self) {
        self.calls.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

impl<D: NativeDigest> NativeDigest for CountingDigest<D> {
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.digest(algorithm, bytes)
    }
}

#[test]
fn identity_merkle_frontier_matches_reference_merkle_for_0_to_257_leaves() {
    let owned_leaves: Vec<Vec<u8>> = (0..257usize)
        .map(|i| format!("identity-frontier-leaf-{i}").into_bytes())
        .collect();
    let leaf_slices: Vec<&[u8]> = owned_leaves.iter().map(Vec::as_slice).collect();

    // Verify exact equality against test reference `merkle` (sha384) and zero root merges on powers of two.
    let counter = CountingDigest::new(digest);
    let mut frontier = IdentityMerkleFrontier::default();
    assert_eq!(
        frontier.root(&counter, SHA384, 0).expect("empty root"),
        merkle(&[])
    );
    for count in 1..=257usize {
        frontier
            .push(&counter, SHA384, leaf_slices[count - 1], count as u64)
            .expect("push leaf");
        let before_root = counter.count();
        let got = frontier
            .root(&counter, SHA384, count as u64)
            .expect("frontier root");
        let root_digests = counter.count() - before_root;
        if count.is_power_of_two() {
            assert_eq!(
                root_digests, 0,
                "power-of-two count {count} must do 0 root merges"
            );
        }
        assert_eq!(
            got,
            merkle(&leaf_slices[..count]),
            "sha384 reference mismatch at leaf count {count}"
        );
    }

    // Verify exact equality against `merkle_root` with real AWS-LC sha384 and sha512.
    for algorithm in [b"sha384".as_slice(), b"sha512".as_slice()] {
        let mut frontier = IdentityMerkleFrontier::default();
        assert_eq!(
            frontier
                .root(&aws_lc_digest, algorithm, 0)
                .expect("empty aws-lc root"),
            merkle_root(&aws_lc_digest, algorithm, &[], 0).expect("ref empty root")
        );
        for count in 1..=257usize {
            frontier
                .push(
                    &aws_lc_digest,
                    algorithm,
                    leaf_slices[count - 1],
                    count as u64,
                )
                .expect("aws-lc push");
            let got = frontier
                .root(&aws_lc_digest, algorithm, count as u64)
                .expect("aws-lc root");
            let expected = merkle_root(
                &aws_lc_digest,
                algorithm,
                &leaf_slices[..count],
                count as u64,
            )
            .expect("ref merkle_root");
            assert_eq!(
                got,
                expected,
                "aws-lc {} mismatch at leaf count {count}",
                String::from_utf8_lossy(algorithm)
            );
        }
    }

    // Verify `None` from NativeDigest propagates as ReplayFailure(Incomplete) at `position`.
    let fail_all = |_: &[u8], _: &[u8]| -> Option<Vec<u8>> { None };
    let mut empty = IdentityMerkleFrontier::default();
    let err = empty
        .root(&fail_all, SHA384, 42)
        .expect_err("empty root failure");
    assert_kind(&err, RecordErrorKind::Incomplete, 42);
    let err = empty
        .push(&fail_all, SHA384, b"leaf", 77)
        .expect_err("push failure");
    assert_kind(&err, RecordErrorKind::Incomplete, 77);

    let mut non_pow2 = IdentityMerkleFrontier::default();
    for i in 0..3u64 {
        non_pow2
            .push(&digest, SHA384, &[i as u8], i)
            .expect("seed 3 leaves");
    }
    let err = non_pow2
        .root(&fail_all, SHA384, 99)
        .expect_err("non-power-of-two root fold failure");
    assert_kind(&err, RecordErrorKind::Incomplete, 99);
}

#[test]
fn identity_replay_merkle_frontier_digest_count_regression_m1000() {
    const M: usize = 1_000;

    // Frontier-only digest count for M=1,000: 1,000 leaf hashes + 994 push merges + 3,938 root merges = 5,932.
    let frontier_counter = CountingDigest::new(digest);
    let mut frontier = IdentityMerkleFrontier::default();
    for i in 1..=M {
        let leaf = format!("count-leaf-{i}").into_bytes();
        frontier
            .push(&frontier_counter, SHA384, &leaf, i as u64)
            .expect("push");
        let _ = frontier
            .root(&frontier_counter, SHA384, i as u64)
            .expect("root");
    }
    assert_eq!(frontier_counter.count(), 5_932);
    assert!(
        frontier_counter.count() < 10_000,
        "frontier digests {} must stay below 10,000 (1,000,000 quadratic baseline)",
        frontier_counter.count()
    );

    // End-to-end replay_prefix digest count for M=1,000 identity events.
    let journal = build_scale_journal(M, &digest);
    let enabled = profiles();
    let config = journal.config(&enabled);
    let inputs = journal.inputs();
    let cut = inputs.len() as u64;

    let replay_counter = CountingDigest::new(digest);
    replay_counter.reset();
    let prestate = replay_prefix(&config, &inputs, cut, &replay_counter, &key_id)
        .expect("M=1,000 replay succeeds");
    assert_eq!(prestate.identity_size, M as u64);
    assert_eq!(prestate.identity_root, journal.final_identity_root);
    // 2 (genesis) + 4*1000 (per-event checks) + 5932 (identity frontier) + 2001 (journal_root) = 11,935
    // vs 1,006,003 with quadratic per-event merkle_root.
    assert_eq!(replay_counter.count(), 11_935);
}

#[test]
#[ignore = "release wall-clock benchmark for replay_prefix at M=1,000 and M=10,000"]
fn bench_replay_prefix_identity_merkle_aws_lc_sha384() {
    let enabled = profiles();
    for count in [1_000usize, 10_000usize] {
        let journal = build_scale_journal(count, &aws_lc_digest);
        let config = journal.config(&enabled);
        let inputs = journal.inputs();
        let cut = inputs.len() as u64;
        let started = std::time::Instant::now();
        let prestate = replay_prefix(&config, &inputs, cut, &aws_lc_digest, &key_id)
            .expect("scale replay succeeds");
        let elapsed = started.elapsed();
        assert_eq!(prestate.identity_size, count as u64);
        assert_eq!(prestate.identity_root, journal.final_identity_root);
        println!(
            "replay_prefix M={count}: {:.2} ms",
            elapsed.as_secs_f64() * 1_000.0
        );
    }
}
