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
