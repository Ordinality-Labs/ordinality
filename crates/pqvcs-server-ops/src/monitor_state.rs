//! `monitor-state/v1` (task 1.25): a monitor's local derived index state.
//!
//! ```text
//! tag(monitor-state/v1) + D(domain) + D(account) + K(rosterHash) + B(note)
//!   + L(cursor) + L(ID(unresolvedTicket)) + L(ID(alert))
//! cursor = D(operator) || U(size) || ID(root)
//! ```
//!
//! `note` follows table bound W5: UTF-8, no NUL byte and at most 4,096 bytes.
//! Cursor operators are strictly ascending, so each operator has at most one
//! cursor and the cursor list is in canonical encoded-byte order. The ticket
//! and alert ID lists are sorted by encoded bytes and unique.
//!
//! The record is a local derived index object, never exported authority. It
//! has no signed header and no signature; [`MonitorState::admit`] therefore
//! refuses authority admission for every profile set, active or inactive.
//!
//! Persistence is separated from decoding. [`MonitorState::check_reopen`]
//! compares the state with caller-supplied external pins and verifies that the
//! ticket and alert preimages were independently resolved before the state is
//! opened. [`MonitorState::check_successor`] is the runtime no-rollback rule:
//! the domain, account and roster hash pins cannot change, a cursor cannot
//! disappear or move to a smaller verified head size, and a different root at
//! the same size is a scope mismatch. A larger size may carry a new root; the
//! consistency proof for that growth belongs to the checkpoint verifier, not
//! this codec.
//!
//! Assumptions where the table is silent: roster membership is supplied to
//! reopen validation as the operator list of the externally pinned roster, and
//! each external verified-head pin is a monotone floor. A state cursor may be
//! ahead of its floor, may equal it exactly, but may not be missing, behind it,
//! or different at the same size. Every state cursor must have a floor and
//! every floor must still have a cursor; otherwise reopening stays closed. A
//! roster transition therefore requires a new external pin and a reopen/migration
//! decision outside this codec; an in-place successor never repins itself.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, Reader, RecordError, RecordErrorKind, Span,
    TypedId,
};

/// The exact tag, including the terminal NUL (23 bytes).
pub const TAG: &[u8] = b"pqvcs/monitor-state/v1\0";
/// Largest note text in bytes (table bound W5).
pub const MAX_NOTE_BYTES: usize = 4_096;

/// Smallest encoded cursor: `D` (20), `U` (8) and the shortest `ID`
/// (`sha384`, 62 bytes).
const MIN_CURSOR_BYTES: usize = 90;

/// One operator's verified head cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    /// Witness/monitor operator ID.
    pub operator: [u8; 16],
    /// Verified tree size. This is monotone for one operator.
    pub size: u64,
    /// Verified root at `size`.
    pub root: TypedId,
}

/// A decoded `monitor-state/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorState {
    /// Authority domain being monitored.
    pub domain: [u8; 16],
    /// Monitor service account.
    pub account: [u8; 16],
    /// SHA-384 of the externally pinned roster bytes.
    pub roster_hash: [u8; 48],
    /// Operator-supplied note text.
    pub note: Vec<u8>,
    /// Verified-head cursors sorted by operator and unique.
    pub cursors: Vec<Cursor>,
    /// Unresolved ticket object IDs, sorted by encoded ID bytes and unique.
    pub unresolved_tickets: Vec<TypedId>,
    /// Alert object IDs, sorted by encoded ID bytes and unique.
    pub alerts: Vec<TypedId>,
}

/// External pins needed before a persisted state may be reopened.
///
/// The caller obtains these values from its independent pin store. `roster_hash`
/// is exact because it names one immutable roster. `verified_head_floors` are
/// monotone lower bounds: a state cursor may be newer than a floor, but it may
/// not roll behind it or contradict it at the same size. Floors use the same
/// `(operator, size, root)` shape as a cursor.
#[derive(Debug, Clone)]
pub struct ExternalPins<'a> {
    /// Independently pinned authority domain.
    pub domain: [u8; 16],
    /// Independently pinned monitor account.
    pub account: [u8; 16],
    /// Independently pinned SHA-384 roster hash.
    pub roster_hash: [u8; 48],
    /// Operator IDs in the roster named by `roster_hash`.
    pub roster_operators: &'a [[u8; 16]],
    /// Monotone verified-head floors, keyed by operator.
    pub verified_head_floors: &'a [Cursor],
}

/// Which list a referenced preimage is expected to belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreimageKind {
    /// An unresolved-ticket preimage.
    Ticket,
    /// An alert preimage.
    Alert,
}

/// What the caller established about one referenced preimage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreimageLookup {
    /// The object or one of its inputs is unavailable.
    Missing,
    /// The object is present but is not a valid preimage of the expected kind,
    /// or its bytes do not hash to the referenced ID.
    Invalid,
    /// The object exists, hashes to the referenced ID and is a valid preimage
    /// of the expected kind.
    Valid,
}

/// Byte positions used by state checks. All positions are the decisive byte
/// positions of the canonical encoding.
#[derive(Debug, Default)]
struct Offsets {
    domain: usize,
    account: usize,
    roster_hash: usize,
    cursors: Vec<CursorOffsets>,
    unresolved_tickets: Vec<usize>,
    alerts: Vec<usize>,
}

/// Byte positions inside one cursor.
#[derive(Debug, Default)]
struct CursorOffsets {
    operator: usize,
    size: usize,
    root: usize,
}

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn scope(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::ScopeMismatch, at)
}

fn monotonic(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::MonotonicityViolation, at)
}

fn note_text(span: Span<'_>) -> Result<Vec<u8>, RecordError> {
    if span.bytes.len() > MAX_NOTE_BYTES
        || span.bytes.contains(&0)
        || std::str::from_utf8(span.bytes).is_err()
    {
        return Err(invalid(span.start));
    }
    Ok(span.bytes.to_vec())
}

fn read_cursor(r: &mut Reader<'_>) -> Result<(Cursor, CursorOffsets), RecordError> {
    let operator_at = r.pos().saturating_add(4);
    let operator = r.d()?;
    let size_at = r.pos().saturating_add(7);
    let size = r.u64()?;
    let root_at = r.pos().saturating_add(4);
    let root = r.id()?;
    Ok((
        Cursor {
            operator,
            size,
            root,
        },
        CursorOffsets {
            operator: operator_at,
            size: size_at,
            root: root_at,
        },
    ))
}

fn check_preimages(
    kind: PreimageKind,
    ids: &[TypedId],
    positions: &[usize],
    resolve: &mut dyn FnMut(PreimageKind, &TypedId) -> PreimageLookup,
) -> Result<(), RecordError> {
    for (id, at) in ids.iter().zip(positions.iter()) {
        match resolve(kind, id) {
            PreimageLookup::Valid => {}
            PreimageLookup::Missing => {
                return Err(RecordError::new(RecordErrorKind::Incomplete, 0));
            }
            PreimageLookup::Invalid => return Err(scope(*at)),
        }
    }
    Ok(())
}

impl MonitorState {
    /// Decodes exactly one canonical payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let domain = r.d()?;
        let account = r.d()?;
        let roster_hash = r.k()?;
        let note = note_text(r.b()?)?;

        let count = r.count(MIN_CURSOR_BYTES)?;
        let mut cursors: Vec<Cursor> = Vec::new();
        for _ in 0..count {
            let (cursor, offsets) = read_cursor(&mut r)?;
            if cursors
                .last()
                .is_some_and(|prev| prev.operator >= cursor.operator)
            {
                return Err(invalid(offsets.operator));
            }
            cursors.push(cursor);
        }

        let unresolved_tickets = r.id_list(false)?;
        let alerts = r.id_list(false)?;
        r.finish()?;
        Ok(Self {
            domain,
            account,
            roster_hash,
            note,
            cursors,
            unresolved_tickets,
            alerts,
        })
    }

    fn build(&self) -> Result<(Vec<u8>, Offsets), RecordError> {
        let mut out = Vec::from(TAG);

        let domain = out.len().saturating_add(4);
        put_b(&mut out, &self.domain)?;
        let account = out.len().saturating_add(4);
        put_b(&mut out, &self.account)?;
        let roster_hash = out.len().saturating_add(4);
        put_b(&mut out, &self.roster_hash)?;
        put_b(&mut out, &self.note)?;
        let mut at = Offsets {
            domain,
            account,
            roster_hash,
            cursors: Vec::new(),
            unresolved_tickets: Vec::new(),
            alerts: Vec::new(),
        };

        put_n(&mut out, self.cursors.len())?;
        for cursor in &self.cursors {
            let mut cursor_at = CursorOffsets {
                operator: out.len().saturating_add(4),
                ..CursorOffsets::default()
            };
            put_b(&mut out, &cursor.operator)?;
            cursor_at.size = out.len().saturating_add(7);
            put_u64(&mut out, cursor.size);
            cursor_at.root = out.len().saturating_add(4);
            put_id(&mut out, &cursor.root)?;
            at.cursors.push(cursor_at);
        }

        put_n(&mut out, self.unresolved_tickets.len())?;
        for ticket in &self.unresolved_tickets {
            at.unresolved_tickets.push(out.len().saturating_add(4));
            put_id(&mut out, ticket)?;
        }
        put_n(&mut out, self.alerts.len())?;
        for alert in &self.alerts {
            at.alerts.push(out.len().saturating_add(4));
            put_id(&mut out, alert)?;
        }
        Ok((out, at))
    }

    fn encoded_and_offsets(&self) -> Result<(Vec<u8>, Offsets), RecordError> {
        let (bytes, offsets) = self.build()?;
        if Self::decode(&bytes)? != *self {
            return Err(invalid(0));
        }
        Ok((bytes, offsets))
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    ///
    /// Public fields make invalid values constructible. The encoder validates
    /// the exact bytes with the decoder and refuses, with the decoder's error
    /// and offset, rather than emitting non-canonical bytes.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let (bytes, _) = self.encoded_and_offsets()?;
        Ok(bytes)
    }

    /// Authority admission: none. The wire-table carrier is a local derived
    /// index object, never exported authority, so no active or inactive profile
    /// can admit it as authority. Local persistence uses [`Self::encode`],
    /// [`Self::check_reopen`] and [`Self::check_successor`] instead.
    pub fn admit(&self, _active: &ProfileSet) -> Result<(), RecordError> {
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    }

    /// Checks a decoded state against independent pins and preimage evidence
    /// before reopening it.
    ///
    /// `resolve` must look up one referenced object, verify that its exact bytes
    /// hash to the supplied ID and validate it as the expected ticket or alert
    /// kind. A missing object or missing proof input is `Incomplete` at offset
    /// 0; an invalid or wrong-kind preimage is `ScopeMismatch` at that ID's
    /// first algorithm byte. No error path opens the state.
    pub fn check_reopen(
        &self,
        pins: &ExternalPins<'_>,
        resolve: &mut dyn FnMut(PreimageKind, &TypedId) -> PreimageLookup,
    ) -> Result<(), RecordError> {
        let (_, at) = self.encoded_and_offsets()?;
        if self.domain != pins.domain {
            return Err(scope(at.domain));
        }
        if self.account != pins.account {
            return Err(scope(at.account));
        }
        if self.roster_hash != pins.roster_hash {
            return Err(scope(at.roster_hash));
        }

        for (cursor, cursor_at) in self.cursors.iter().zip(at.cursors.iter()) {
            let in_roster = pins.roster_operators.contains(&cursor.operator);
            if !in_roster {
                return Err(scope(cursor_at.operator));
            }
        }

        for cursor in &self.cursors {
            let has_floor = pins
                .verified_head_floors
                .iter()
                .any(|floor| floor.operator == cursor.operator);
            if !has_floor {
                return Err(RecordError::new(RecordErrorKind::Incomplete, 0));
            }
        }

        for floor in pins.verified_head_floors {
            let floor_in_roster = pins.roster_operators.contains(&floor.operator);
            if !floor_in_roster {
                return Err(scope(0));
            }
            let mut found = None;
            for (cursor, cursor_at) in self.cursors.iter().zip(at.cursors.iter()) {
                if cursor.operator == floor.operator {
                    found = Some((cursor, cursor_at));
                    break;
                }
            }
            let Some((cursor, cursor_at)) = found else {
                return Err(monotonic(0));
            };
            if cursor.size < floor.size {
                return Err(monotonic(cursor_at.size));
            }
            if cursor.size == floor.size && cursor.root != floor.root {
                return Err(scope(cursor_at.root));
            }
        }

        check_preimages(
            PreimageKind::Ticket,
            &self.unresolved_tickets,
            &at.unresolved_tickets,
            resolve,
        )?;
        check_preimages(PreimageKind::Alert, &self.alerts, &at.alerts, resolve)
    }

    /// Checks that this state may follow `prior` without rolling back a
    /// verified head or changing a pinned scope.
    ///
    /// Every prior cursor must still be present. Its size may stay the same or
    /// increase; a decrease or disappearance is `MonotonicityViolation`. At the
    /// same size the root must be byte-identical, otherwise the pin mismatch is
    /// `ScopeMismatch`. Domain, account and roster hash are exact pins. New
    /// cursors may appear, and ticket or alert lists may change as work is
    /// resolved or newly observed. A state-error offset with no corresponding
    /// field in the bytes is 0.
    pub fn check_successor(&self, prior: &Self) -> Result<(), RecordError> {
        let _ = prior.encoded_and_offsets()?;
        let (_, at) = self.encoded_and_offsets()?;
        if self.domain != prior.domain {
            return Err(scope(at.domain));
        }
        if self.account != prior.account {
            return Err(scope(at.account));
        }
        if self.roster_hash != prior.roster_hash {
            return Err(scope(at.roster_hash));
        }

        for prior_cursor in &prior.cursors {
            let mut found = None;
            for (cursor, cursor_at) in self.cursors.iter().zip(at.cursors.iter()) {
                if cursor.operator == prior_cursor.operator {
                    found = Some((cursor, cursor_at));
                    break;
                }
            }
            let Some((cursor, cursor_at)) = found else {
                return Err(monotonic(0));
            };
            if cursor.size < prior_cursor.size {
                return Err(monotonic(cursor_at.size));
            }
            if cursor.size == prior_cursor.size && cursor.root != prior_cursor.root {
                return Err(scope(cursor_at.root));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_foundation::rec_codec::HashAlg;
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
}
