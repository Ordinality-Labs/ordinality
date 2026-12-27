use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind, TypedId};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_ops_workflows::monitor_state::{
    Cursor, ExternalPins, MonitorState, PreimageKind, PreimageLookup, MAX_NOTE_BYTES, TAG,
};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: monitor-state/v1 positive and single-field negatives

const OP1: u8 = 0x0a;
const OP2: u8 = 0x0b;
const ROSTER: [[u8; 16]; 2] = [[OP1; 16], [OP2; 16]];

fn id512(fill: u8) -> Vec<u8> {
    [e::b(b"sha512"), e::b(&[fill; 64])].concat()
}

fn cursor(operator: u8, size: u64, root: Vec<u8>) -> Vec<u8> {
    [e::d(operator), e::u(size), root].concat()
}

fn cursor0() -> Vec<u8> {
    cursor(OP1, 100, e::id384(0x21))
}

fn cursor1() -> Vec<u8> {
    cursor(OP2, 200, e::id384(0x22))
}

fn list_count(count: u32, items: &[Vec<u8>]) -> Vec<u8> {
    [count.to_be_bytes().to_vec(), items.concat()].concat()
}

fn b_len(len: u32, bytes: &[u8]) -> Vec<u8> {
    [len.to_be_bytes().to_vec(), bytes.to_vec()].concat()
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("domain", e::d(1)),
        ("account", e::d(2)),
        ("rosterHash", e::k(3)),
        ("note", e::b(b"monitor note")),
        ("cursors", e::list(&[cursor0(), cursor1()])),
        (
            "unresolvedTickets",
            e::list(&[e::id384(0x31), e::id384(0x32)]),
        ),
        ("alerts", e::list(&[e::id384(0x41)])),
    ])
}

fn fail(kind: RecordErrorKind, offset: usize) -> Result<MonitorState, RecordError> {
    Err(RecordError::new(kind, offset))
}

fn fail_bytes(kind: RecordErrorKind, offset: usize) -> Result<Vec<u8>, RecordError> {
    Err(RecordError::new(kind, offset))
}

fn dec(p: &Parts) -> Result<MonitorState, RecordError> {
    MonitorState::decode(&p.bytes())
}

fn good_state() -> MonitorState {
    dec(&parts()).unwrap()
}

fn typed384(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn cursor_obj(operator: u8, size: u64, root: u8) -> Cursor {
    Cursor {
        operator: [operator; 16],
        size,
        root: typed384(root),
    }
}

fn external_pins(heads: &[Cursor]) -> ExternalPins<'_> {
    ExternalPins {
        domain: [1; 16],
        account: [2; 16],
        roster_hash: [3; 48],
        roster_operators: &ROSTER,
        verified_head_floors: heads,
    }
}

fn valid_preimage(_: PreimageKind, _: &TypedId) -> PreimageLookup {
    PreimageLookup::Valid
}

fn good_floors() -> Vec<Cursor> {
    vec![cursor_obj(OP1, 90, 0x99), cursor_obj(OP2, 190, 0x99)]
}

fn first_cursor_at(p: &Parts) -> usize {
    p.at("cursors") + 4
}

fn second_cursor_at(p: &Parts) -> usize {
    first_cursor_at(p) + cursor0().len()
}

fn operator_at(cursor_at: usize) -> usize {
    cursor_at + 4
}

fn size_last_at(cursor_at: usize) -> usize {
    cursor_at + 20 + 7
}

fn root_alg_at(cursor_at: usize) -> usize {
    cursor_at + 20 + 8 + 4
}

fn root_digest_prefix_at(cursor_at: usize) -> usize {
    cursor_at + 20 + 8 + 10
}

#[test]
fn positive_cases_roundtrip_byte_for_byte() {
    let p = parts();
    assert_eq!(TAG.len(), 23);
    let state = dec(&p).unwrap();
    assert_eq!(state.domain, [1; 16]);
    assert_eq!(state.account, [2; 16]);
    assert_eq!(state.roster_hash, [3; 48]);
    assert_eq!(state.note, b"monitor note");
    assert_eq!(state.cursors.len(), 2);
    assert_eq!(state.cursors[0].operator, [OP1; 16]);
    assert_eq!(state.cursors[0].size, 100);
    assert_eq!(state.cursors[1].size, 200);
    assert_eq!(state.unresolved_tickets.len(), 2);
    assert_eq!(state.alerts.len(), 1);
    assert_eq!(state.encode().unwrap(), p.bytes());

    // Empty note, cursor list and reference lists are canonical.
    let empty = p
        .with("note", e::b(b""))
        .with("cursors", e::list(&[]))
        .with("unresolvedTickets", e::list(&[]))
        .with("alerts", e::list(&[]));
    let state = dec(&empty).unwrap();
    assert!(state.cursors.is_empty());
    assert!(state.unresolved_tickets.is_empty());
    assert!(state.alerts.is_empty());
    assert_eq!(state.encode().unwrap(), empty.bytes());

    // SHA-512 IDs are accepted wherever the grammar has an ID.
    let sha512 = p
        .with(
            "cursors",
            e::list(&[cursor(OP1, 100, id512(0x21)), cursor1()]),
        )
        .with("alerts", e::list(&[id512(0x41)]));
    let state = dec(&sha512).unwrap();
    assert_eq!(state.cursors[0].root.alg, HashAlg::Sha512);
    assert_eq!(state.alerts[0].alg, HashAlg::Sha512);
    assert_eq!(state.encode().unwrap(), sha512.bytes());

    // Unicode note text and the exact W5 boundary are accepted.
    let unicode = "monitor café — ticket queue".as_bytes().to_vec();
    let unicode_parts = p.with("note", e::b(&unicode));
    let state = dec(&unicode_parts).unwrap();
    assert_eq!(state.note, unicode);
    assert_eq!(state.encode().unwrap(), unicode_parts.bytes());
    let boundary_text = "é".repeat(MAX_NOTE_BYTES / 2).into_bytes();
    assert_eq!(boundary_text.len(), MAX_NOTE_BYTES);
    let boundary = p.with("note", e::b(&boundary_text));
    let state = dec(&boundary).unwrap();
    assert_eq!(state.note.len(), MAX_NOTE_BYTES);
    assert_eq!(state.encode().unwrap(), boundary.bytes());
}

#[test]
fn tag_and_fixed_width_field_negatives_have_exact_errors() {
    let p = parts();
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/monitor-state/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/Monitor-state/v1\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    for width in [15usize, 17] {
        assert_eq!(
            dec(&p.with("domain", e::b(&vec![1; width]))),
            fail(RecordErrorKind::Malformed, p.at("domain"))
        );
        assert_eq!(
            dec(&p.with("account", e::b(&vec![2; width]))),
            fail(RecordErrorKind::Malformed, p.at("account"))
        );
    }
    for width in [47usize, 49] {
        assert_eq!(
            dec(&p.with("rosterHash", e::b(&vec![3; width]))),
            fail(RecordErrorKind::Malformed, p.at("rosterHash"))
        );
    }

    let mut trailing = p.bytes();
    trailing.push(0);
    assert_eq!(
        MonitorState::decode(&trailing),
        fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
    );
}

#[test]
fn note_negatives_have_exact_errors() {
    let p = parts();
    let note_at = p.at("note") + 4;
    for bad in [b"before\0after".as_slice(), &[0xff][..], &[0xc0, 0xaf][..]] {
        assert_eq!(
            dec(&p.with("note", e::b(bad))),
            fail(RecordErrorKind::InvalidValue, note_at)
        );
    }
    let overlong = vec![b'x'; MAX_NOTE_BYTES + 1];
    assert_eq!(
        dec(&p.with("note", e::b(&overlong))),
        fail(RecordErrorKind::InvalidValue, note_at)
    );
    assert_eq!(
        dec(&p.with("note", b_len(u32::MAX, b""))),
        fail(RecordErrorKind::Malformed, p.at("note"))
    );
}

#[test]
fn cursor_negatives_have_exact_errors() {
    let p = parts();
    assert_eq!(
        dec(&p.with("cursors", list_count(u32::MAX, &[]))),
        fail(RecordErrorKind::Malformed, p.at("cursors"))
    );

    let first = first_cursor_at(&p);
    for width in [15usize, 17] {
        let bad_item = [e::b(&vec![OP1; width]), e::u(100), e::id384(0x21)].concat();
        assert_eq!(
            dec(&p.with("cursors", e::list(&[bad_item]))),
            fail(RecordErrorKind::Malformed, first)
        );
    }

    // Operators must strictly ascend; a duplicate is one cursor too many.
    let second = second_cursor_at(&p);
    let second_operator = operator_at(second);
    let reversed = p.with(
        "cursors",
        e::list(&[
            cursor(OP2, 200, e::id384(0x22)),
            cursor(OP1, 100, e::id384(0x21)),
        ]),
    );
    assert_eq!(
        dec(&reversed),
        fail(RecordErrorKind::InvalidValue, second_operator)
    );
    let duplicate = p.with(
        "cursors",
        e::list(&[
            cursor(OP1, 100, e::id384(0x21)),
            cursor(OP1, 101, e::id384(0x23)),
        ]),
    );
    assert_eq!(
        dec(&duplicate),
        fail(RecordErrorKind::InvalidValue, second_operator)
    );

    let bad_alg_item = [e::d(OP1), e::u(100), e::b(b"sha256"), e::b(&[0x21; 48])].concat();
    assert_eq!(
        dec(&p.with("cursors", e::list(&[bad_alg_item]))),
        fail(RecordErrorKind::InvalidValue, root_alg_at(first))
    );
    let bad_width_item = [e::d(OP1), e::u(100), e::b(b"sha384"), e::b(&[0x21; 47])].concat();
    assert_eq!(
        dec(&p.with("cursors", e::list(&[bad_width_item]))),
        fail(RecordErrorKind::Malformed, root_digest_prefix_at(first))
    );
}

#[test]
fn id_list_negatives_have_exact_errors() {
    let p = parts();
    for field in ["unresolvedTickets", "alerts"] {
        let at = p.at(field);
        assert_eq!(
            dec(&p.with(field, list_count(u32::MAX, &[]))),
            fail(RecordErrorKind::Malformed, at),
            "{field} count"
        );

        let bad_alg = [e::b(b"sha256"), e::b(&[1; 48])].concat();
        assert_eq!(
            dec(&p.with(field, e::list(&[bad_alg]))),
            fail(RecordErrorKind::InvalidValue, at + 4 + 4),
            "{field} algorithm"
        );
        let bad_width = [e::b(b"sha512"), e::b(&[1; 48])].concat();
        assert_eq!(
            dec(&p.with(field, e::list(&[bad_width]))),
            fail(RecordErrorKind::Malformed, at + 4 + 10),
            "{field} digest width"
        );

        let item_len = e::id384(1).len();
        for list in [
            vec![e::id384(2), e::id384(1)],
            vec![e::id384(1), e::id384(1)],
        ] {
            assert_eq!(
                dec(&p.with(field, e::list(&list))),
                fail(RecordErrorKind::InvalidValue, at + 4 + item_len),
                "{field} ordering"
            );
        }
    }
}

#[test]
fn every_truncation_is_refused_without_a_panic() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = MonitorState::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn encoder_refuses_noncanonical_public_values_with_exact_offsets() {
    let p = parts();
    let mut state = good_state();
    state.note = b"bad\0note".to_vec();
    assert_eq!(
        state.encode(),
        fail_bytes(RecordErrorKind::InvalidValue, p.at("note") + 4)
    );

    let mut state = good_state();
    state.cursors.swap(0, 1);
    assert_eq!(
        state.encode(),
        fail_bytes(
            RecordErrorKind::InvalidValue,
            operator_at(second_cursor_at(&p)),
        )
    );

    let mut state = good_state();
    state.cursors[0].root.digest = vec![0x21; 47];
    assert_eq!(
        state.encode(),
        fail_bytes(
            RecordErrorKind::Malformed,
            root_digest_prefix_at(first_cursor_at(&p)),
        )
    );

    let mut state = good_state();
    state.unresolved_tickets.swap(0, 1);
    assert_eq!(
        state.encode(),
        fail_bytes(
            RecordErrorKind::InvalidValue,
            p.at("unresolvedTickets") + 4 + e::id384(0x31).len(),
        )
    );
}

#[test]
fn no_profile_admits_monitor_state_as_authority() {
    let state = good_state();
    for active in [
        ProfileSet::singleton(Profile::Strict),
        ProfileSet::singleton(Profile::Default),
        ProfileSet::all(),
    ] {
        assert_eq!(
            state.admit(&active),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
    }
}

#[test]
fn reopen_accepts_exact_pins_valid_preimages_and_newer_verified_heads() {
    let state = good_state();
    let floors = good_floors();
    let pins = external_pins(&floors);
    let mut calls = Vec::new();
    let mut resolve = |kind: PreimageKind, id: &TypedId| {
        calls.push((kind, id.clone()));
        PreimageLookup::Valid
    };
    assert_eq!(state.check_reopen(&pins, &mut resolve), Ok(()));
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].0, PreimageKind::Ticket);
    assert_eq!(calls[2].0, PreimageKind::Alert);

    // Exactly equal floors are also accepted.
    let floors = vec![cursor_obj(OP1, 100, 0x21), cursor_obj(OP2, 200, 0x22)];
    let pins = external_pins(&floors);
    assert_eq!(state.check_reopen(&pins, &mut valid_preimage), Ok(()));
}

#[test]
fn reopen_refuses_scope_pin_mismatches_at_their_content_bytes() {
    let p = parts();
    let state = good_state();
    let floors = Vec::new();
    let good = external_pins(&floors);

    let mut bad = good.clone();
    bad.domain[0] ^= 1;
    assert_eq!(
        state.check_reopen(&bad, &mut valid_preimage),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            p.at("domain") + 4,
        ))
    );
    let mut bad = good.clone();
    bad.account[0] ^= 1;
    assert_eq!(
        state.check_reopen(&bad, &mut valid_preimage),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            p.at("account") + 4,
        ))
    );
    let mut bad = good;
    bad.roster_hash[0] ^= 1;
    assert_eq!(
        state.check_reopen(&bad, &mut valid_preimage),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            p.at("rosterHash") + 4,
        ))
    );

    // A cursor for an operator outside the pinned roster is not opened.
    let mut foreign = state.clone();
    foreign.cursors[0].operator = [0x09; 16];
    let pins = external_pins(&floors);
    assert_eq!(
        foreign.check_reopen(&pins, &mut valid_preimage),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            operator_at(first_cursor_at(&p)),
        ))
    );

    // A floor that itself names an operator outside the roster is inconsistent.
    let mut foreign_floor = good_floors();
    foreign_floor.push(cursor_obj(0x09, 1, 0x21));
    let pins = external_pins(&foreign_floor);
    assert_eq!(
        state.check_reopen(&pins, &mut valid_preimage),
        Err(RecordError::new(RecordErrorKind::ScopeMismatch, 0))
    );
}

#[test]
fn reopen_enforces_monotonic_verified_head_floors() {
    let p = parts();
    let state = good_state();
    let first = first_cursor_at(&p);

    // A cursor with no external verified-head pin is incomplete evidence,
    // not a trusted cursor.
    assert_eq!(
        state.check_reopen(&external_pins(&[]), &mut valid_preimage),
        Err(RecordError::new(RecordErrorKind::Incomplete, 0))
    );

    // State behind the externally pinned floor is rollback.
    let floors = vec![cursor_obj(OP1, 101, 0x21), cursor_obj(OP2, 190, 0x99)];
    assert_eq!(
        state.check_reopen(&external_pins(&floors), &mut valid_preimage),
        Err(RecordError::new(
            RecordErrorKind::MonotonicityViolation,
            size_last_at(first),
        ))
    );

    // The same size with another root contradicts the pin.
    let floors = vec![cursor_obj(OP1, 100, 0x99), cursor_obj(OP2, 190, 0x99)];
    assert_eq!(
        state.check_reopen(&external_pins(&floors), &mut valid_preimage),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            root_alg_at(first),
        ))
    );

    // Erasing the cursor is rollback even though no byte field remains to blame.
    let floors = vec![cursor_obj(OP1, 100, 0x21), cursor_obj(OP2, 190, 0x99)];
    let mut erased = state.clone();
    erased.cursors.remove(0);
    assert_eq!(
        erased.check_reopen(&external_pins(&floors), &mut valid_preimage),
        Err(RecordError::new(RecordErrorKind::MonotonicityViolation, 0,))
    );
}

#[test]
fn reopen_requires_ticket_and_alert_preimages() {
    let p = parts();
    let state = good_state();
    let floors = good_floors();
    let pins = external_pins(&floors);

    let mut missing = |_: PreimageKind, _: &TypedId| PreimageLookup::Missing;
    assert_eq!(
        state.check_reopen(&pins, &mut missing),
        Err(RecordError::new(RecordErrorKind::Incomplete, 0))
    );

    let mut invalid = |_: PreimageKind, _: &TypedId| PreimageLookup::Invalid;
    assert_eq!(
        state.check_reopen(&pins, &mut invalid),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            p.at("unresolvedTickets") + 4 + 4,
        ))
    );

    let mut invalid_alert = |kind: PreimageKind, _: &TypedId| {
        if kind == PreimageKind::Alert {
            PreimageLookup::Invalid
        } else {
            PreimageLookup::Valid
        }
    };
    assert_eq!(
        state.check_reopen(&pins, &mut invalid_alert),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            p.at("alerts") + 4 + 4,
        ))
    );
}

#[test]
fn successor_accepts_idempotent_growth_and_new_cursors() {
    let prior = good_state();
    assert_eq!(prior.check_successor(&prior), Ok(()));

    let mut next = prior.clone();
    next.cursors[0].size = 101;
    next.cursors[0].root = typed384(0x61);
    next.cursors.push(cursor_obj(0x0c, 1, 0x62));
    next.note = b"new note".to_vec();
    next.unresolved_tickets.remove(0);
    assert_eq!(next.check_successor(&prior), Ok(()));
}

#[test]
fn successor_refuses_pin_changes_and_verified_head_rollback() {
    let p = parts();
    let prior = good_state();
    let first = first_cursor_at(&p);

    let mut regressed = prior.clone();
    regressed.cursors[0].size = 99;
    assert_eq!(
        regressed.check_successor(&prior),
        Err(RecordError::new(
            RecordErrorKind::MonotonicityViolation,
            size_last_at(first),
        ))
    );

    let mut conflicting = prior.clone();
    conflicting.cursors[0].root = typed384(0x99);
    assert_eq!(
        conflicting.check_successor(&prior),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            root_alg_at(first),
        ))
    );

    let mut erased = prior.clone();
    erased.cursors.remove(0);
    assert_eq!(
        erased.check_successor(&prior),
        Err(RecordError::new(RecordErrorKind::MonotonicityViolation, 0,))
    );

    let mut domain = prior.clone();
    domain.domain[0] ^= 1;
    assert_eq!(
        domain.check_successor(&prior),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            p.at("domain") + 4,
        ))
    );
    let mut account = prior.clone();
    account.account[0] ^= 1;
    assert_eq!(
        account.check_successor(&prior),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            p.at("account") + 4,
        ))
    );
    let mut roster = prior.clone();
    roster.roster_hash[0] ^= 1;
    assert_eq!(
        roster.check_successor(&prior),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            p.at("rosterHash") + 4,
        ))
    );
}
