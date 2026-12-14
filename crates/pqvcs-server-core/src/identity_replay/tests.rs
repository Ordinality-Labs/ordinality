// Feature: m4-server-core, Property AT-01/AT-02/AT-21: identity pre-state replay
//
// The byte encoders below are independent field-by-field fixtures built with
// crate::wire::testenc. Each negative changes one structural fact and asserts
// the exact existing record-error kind and logical position.

use super::*;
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

fn typed(public: &[u8]) -> Vec<u8> {
    let mut inner = e::b(b"ML-DSA-87");
    inner.extend(e::b(public));
    e::b(&inner)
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
