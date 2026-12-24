//! Observer validation of capsule section 8: publication notes, witness
//! operators, time material and optional monitor freshness evidence.
//!
//! Section 8 items are `U(variant) || B(body)` and are canonically sorted by
//! `(variant, exact body bytes)`.  The closed variants are:
//!
//! ```text
//! 1 prior publication note       B(origin) || B(exact signed note)
//! 2 covering publication note    B(origin) || B(exact signed note)
//! 3 roster                       exact Bootstrap roster bytes
//! 4 time material                U(prev_ms) || U(close_ms) || U(policy_epoch) || ID(policy)
//! 5 monitor/intake evidence      B(S(intakeResponse)) || U(oldSize) || B(oldRoot)
//!                                || L(B(ticketItem)) || L(B(consistencyNode))
//! 6 reserved                     rejected as not enabled in this edition
//! 7 root-transition note         U(transitionSeq) || U(stage)
//!                                || B(origin) || B(exact signed note)
//! ```
//!
//! `ticketItem` is `B(leaf) || B(S(ticket)) || B(stopPayload) || L(package)
//! || B(Path)`, where `Path` is the RFC 9162 inclusion-path tail
//! `D(log) || U(index) || U(size) || L(B(sibling))`.  The consistency nodes are
//! the RFC 9162 consistency proof digests for `oldSize/oldRoot` extending to
//! the response's intake size/root.
//!
//! Publication notes use the C2SP signed-note/checkpoint shape.  This module
//! parses and binds the exact unsigned note text (including its SHA-256 note
//! digest), while cryptographic signature verification is supplied through
//! [`NoteSignatureVerifier`].  The verifier must return exact verifier-key
//! byte strings; this module then pins the publisher separately and counts
//! witness quorum by distinct roster operator, never by signature count.
//!
//! Time validation is deliberately graduated.  Malformed or conflicting bytes
//! are errors, but absent time or freshness evidence cannot raise the output
//! tier: it yields [`TimeTier::Unknown`] or [`FreshnessStatus::Unknown`].  No
//! wall clock is read here.  `closing_ms` in [`TimeBinding`] is the signed
//! closing checkpoint claim chosen by the caller; a time blob whose close is
//! beyond that signed close bracket is rejected.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::digest;

use crate::external_pin::PinFile;
use crate::intake_fence::{
    verify_intake_quorum, verify_intake_response, verify_ticket, DenyPackage, InclusionProof,
    IntakeChallenge, IntakeLeaf, IntakeResponse, MonitorPins, MonitorTicket, QuorumStatus, Signed,
    VerifyError,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_u64, HashAlg, Reader, RecordError, RecordErrorKind, Span,
    TypedId, MAX_RECORD_BYTES,
};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::identity_replay::{KeyIdDerivation, NativeDigest};
use pqvcs_server_identity::identity_v2::{self, IdentityKind, IdentityPin, Phase};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_identity::verify::{FreshnessStatus, TimeTier, WitnessQuorumStatus};
use pqvcs_server_ops::bound_time::{self, BoundTimeError};
use pqvcs_wire::capsule::Capsule;
use pqvcs_wire::signer_roster::Roster;

/// Capsule section validated by this module.
pub const NOTE_TIME_SECTION: u64 = 8;
/// Variant 1: prior publication note.
pub const VARIANT_PRIOR_NOTE: u64 = 1;
/// Variant 2: covering publication note.
pub const VARIANT_COVERING_NOTE: u64 = 2;
/// Variant 3: pinned signer roster.
pub const VARIANT_ROSTER: u64 = 3;
/// Variant 4: immutable time material.
pub const VARIANT_TIME_MATERIAL: u64 = 4;
/// Variant 5: monitor/intake freshness evidence.
pub const VARIANT_INTAKE_EVIDENCE: u64 = 5;
/// Variant 6: reserved roster-transition form, not enabled in this edition.
pub const VARIANT_RESERVED_ROSTER_TRANSITION: u64 = 6;
/// Variant 7: witnessed root-transition stage note.
pub const VARIANT_TRANSITION_NOTE: u64 = 7;
/// Root-transition stage 1: predecessor cut.
pub const TRANSITION_STAGE_PREDECESSOR_CUT: u64 = 1;
/// Root-transition stage 2: transition coverage.
pub const TRANSITION_STAGE_COVERAGE: u64 = 2;
/// Maximum number of Merkle nodes in one inclusion path for a u64 tree.
pub const MAX_TREE_PROOF_NODES: usize = 64;
/// Maximum number of nodes in an RFC 9162 consistency proof, including the seed.
pub const MAX_CONSISTENCY_PROOF_NODES: usize = 65;
/// Maximum number of detached stop packages in one ticket item.
pub const MAX_STOP_PACKAGES: usize = 64;

const MIN_TICKET_ITEM_BYTES: usize = 4;
const MIN_STOP_PACKAGE_BYTES: usize = 8 + 52 + 4 + 4;
const SHA256_LEN: usize = 32;

fn invalid(offset: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, offset)
}

fn malformed(offset: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, offset)
}

fn end_u(offset: usize) -> usize {
    offset.saturating_add(7)
}

/// Which publication-note role an item has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationNoteRole {
    /// Variant 1: note pinned by a warm prior publication pin.
    Prior,
    /// Variant 2: new covering publication note.
    Covering,
}

impl PublicationNoteRole {
    /// Wire variant carrying this role.
    pub const fn variant(self) -> u64 {
        match self {
            Self::Prior => VARIANT_PRIOR_NOTE,
            Self::Covering => VARIANT_COVERING_NOTE,
        }
    }
}

/// A decoded variant-1 or variant-2 publication-note item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationNoteItem {
    /// Note role.
    pub role: PublicationNoteRole,
    /// Origin bytes carried outside the signed note.
    pub origin: Vec<u8>,
    /// Exact C2SP signed-note bytes.
    pub signed_note: Vec<u8>,
    /// Item-relative offset of the first signed-note content byte.
    pub signed_note_at: usize,
    /// Exact item body bytes used for canonical ordering.
    pub body_bytes: Vec<u8>,
}

/// Immutable time material opened by a native `timeRef` digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeMaterial {
    /// Lower sample bound in milliseconds.
    pub prev_ms: u64,
    /// Closing sample bound in milliseconds.
    pub close_ms: u64,
    /// Exact policy epoch in force for the group.
    pub policy_epoch: u64,
    /// Exact governing policy payload ID.
    pub policy: TypedId,
    /// Exact time-material body bytes.
    pub body_bytes: Vec<u8>,
}

/// RFC 9162 inclusion-path tail carried by a monitor ticket item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketPath {
    /// Intake log/account whose tree is being proven.
    pub log: [u8; 16],
    /// Leaf index; must equal the ticket leaf serial.
    pub index: u64,
    /// Tree size; must equal the signed ticket's new size.
    pub size: u64,
    /// Sibling hashes in RFC 9162 leaf-to-root order.
    pub siblings: Vec<Vec<u8>>,
}

/// One nested monitor ticket and the exact stopped-leaf evidence it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketEvidence {
    /// Exact canonical intake-leaf bytes.
    pub leaf_bytes: Vec<u8>,
    /// Decoded canonical leaf.
    pub leaf: IntakeLeaf,
    /// Exact `S(ticket)` package.
    pub ticket: Signed<MonitorTicket>,
    /// Exact stop payload named by the leaf.
    pub stop_payload: Vec<u8>,
    /// Detached stop packages in canonical order.
    pub packages: Vec<DenyPackage>,
    /// Inclusion path under the ticket root.
    pub path: TicketPath,
}

/// A decoded variant-5 monitor/intake evidence item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeEvidence {
    /// Exact signed intake response.
    pub response: Signed<IntakeResponse>,
    /// Old intake-tree size whose root is extended.
    pub old_size: u64,
    /// Old intake-tree root.
    pub old_root: Vec<u8>,
    /// Ticket evidence items in wire order.
    pub tickets: Vec<TicketEvidence>,
    /// RFC 9162 consistency nodes.
    pub consistency_nodes: Vec<Vec<u8>>,
    /// Exact item body bytes used for canonical ordering.
    pub body_bytes: Vec<u8>,
}

/// A decoded variant-7 root-transition stage note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionNoteItem {
    /// Root-transition sequence.
    pub transition_seq: u64,
    /// Stage 1 (predecessor cut) or 2 (transition coverage).
    pub stage: u64,
    /// Origin bytes carried outside the signed note.
    pub origin: Vec<u8>,
    /// Exact C2SP signed-note bytes.
    pub signed_note: Vec<u8>,
    /// Item-relative offset of the first signed-note content byte.
    pub signed_note_at: usize,
    /// Exact item body bytes used for canonical ordering.
    pub body_bytes: Vec<u8>,
}

/// One strictly decoded section-8 item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Section8Item {
    /// Variant 1 or 2 publication note.
    PublicationNote(PublicationNoteItem),
    /// Variant 3 exact roster bytes.
    Roster(Vec<u8>),
    /// Variant 4 time material.
    TimeMaterial(TimeMaterial),
    /// Variant 5 monitor/intake evidence.
    IntakeEvidence(Box<IntakeEvidence>),
    /// Variant 7 root-transition stage note.
    TransitionNote(TransitionNoteItem),
}

impl Section8Item {
    /// Wire variant.
    pub const fn variant(&self) -> u64 {
        match self {
            Self::PublicationNote(item) => item.role.variant(),
            Self::Roster(_) => VARIANT_ROSTER,
            Self::TimeMaterial(_) => VARIANT_TIME_MATERIAL,
            Self::IntakeEvidence(_) => VARIANT_INTAKE_EVIDENCE,
            Self::TransitionNote(_) => VARIANT_TRANSITION_NOTE,
        }
    }

    /// Exact body bytes used in the canonical order key.
    pub fn body_bytes(&self) -> &[u8] {
        match self {
            Self::PublicationNote(item) => &item.body_bytes,
            Self::Roster(bytes) => bytes,
            Self::TimeMaterial(item) => &item.body_bytes,
            Self::IntakeEvidence(item) => &item.body_bytes,
            Self::TransitionNote(item) => &item.body_bytes,
        }
    }
}

fn decode_publication_note_body(
    body: Span<'_>,
    role: PublicationNoteRole,
) -> Result<PublicationNoteItem, RecordError> {
    check_record_size(body.bytes)?;
    let mut r = Reader::within(body);
    let origin = r.b_max(pqvcs_wire::signer_roster::MAX_ORIGIN_BYTES)?;
    if origin.bytes.is_empty() {
        return Err(invalid(origin.start));
    }
    let signed_note = r.b_max(MAX_RECORD_BYTES)?;
    if signed_note.bytes.is_empty() {
        return Err(invalid(signed_note.start));
    }
    r.finish()?;
    Ok(PublicationNoteItem {
        role,
        origin: origin.bytes.to_vec(),
        signed_note: signed_note.bytes.to_vec(),
        body_bytes: body.bytes.to_vec(),
        signed_note_at: signed_note.start,
    })
}

fn decode_time_material_body(body: Span<'_>) -> Result<TimeMaterial, RecordError> {
    check_record_size(body.bytes)?;
    let mut r = Reader::within(body);
    let prev_ms = r.u64()?;
    let close_ms = r.u64()?;
    let policy_epoch = r.u64()?;
    let policy = r.id()?;
    r.finish()?;
    Ok(TimeMaterial {
        prev_ms,
        close_ms,
        policy_epoch,
        policy,
        body_bytes: body.bytes.to_vec(),
    })
}

fn read_stop_package(r: &mut Reader<'_>) -> Result<DenyPackage, RecordError> {
    let role_at = r.pos();
    let role = r.u64()?;
    if !((1..=9).contains(&role) || role == 11) {
        return Err(invalid(end_u(role_at)));
    }
    let signer = r.k()?;
    let algorithm = r.b()?;
    if algorithm.bytes.is_empty() {
        return Err(invalid(algorithm.start));
    }
    let signature = r.b_max(MAX_SIGNATURE_BYTES)?;
    if signature.bytes.is_empty() {
        return Err(invalid(signature.start));
    }
    Ok(DenyPackage {
        role,
        signer,
        algorithm: algorithm.bytes.to_vec(),
        signature: signature.bytes.to_vec(),
    })
}

fn decode_hash_list(r: &mut Reader<'_>, max_nodes: usize) -> Result<Vec<Vec<u8>>, RecordError> {
    let count_at = r.pos();
    let count = r.count(5)?;
    if count > max_nodes {
        return Err(malformed(count_at));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let node = r.b()?;
        if !matches!(node.bytes.len(), 48 | 64) {
            return Err(malformed(node.prefix()));
        }
        out.push(node.bytes.to_vec());
    }
    Ok(out)
}

fn decode_ticket_path(path: Span<'_>) -> Result<TicketPath, RecordError> {
    check_record_size(path.bytes)?;
    let mut r = Reader::within(path);
    let log = r.d()?;
    let index = r.u64()?;
    let size = r.u64()?;
    let siblings = decode_hash_list(&mut r, MAX_TREE_PROOF_NODES)?;
    r.finish()?;
    Ok(TicketPath {
        log,
        index,
        size,
        siblings,
    })
}

fn decode_ticket_item(item: Span<'_>) -> Result<TicketEvidence, RecordError> {
    check_record_size(item.bytes)?;
    let mut r = Reader::within(item);
    let leaf_span = r.b_max(MAX_RECORD_BYTES)?;
    let leaf = IntakeLeaf::decode(leaf_span.bytes)
        .map_err(|error| rebase_record_error(error, leaf_span.start))?;
    if leaf.encode()?.as_slice() != leaf_span.bytes {
        return Err(invalid(leaf_span.start));
    }
    let ticket_span = r.b_max(MAX_RECORD_BYTES)?;
    if ticket_span.bytes.is_empty() {
        return Err(invalid(ticket_span.start));
    }
    let ticket = MonitorTicket::decode_signed(ticket_span.bytes)
        .map_err(|error| rebase_record_error(error, ticket_span.start))?;
    let stop_payload = r.b_max(MAX_RECORD_BYTES)?;
    if stop_payload.bytes.is_empty() {
        return Err(invalid(stop_payload.start));
    }
    let package_count_at = r.pos();
    let package_count = r.count(MIN_STOP_PACKAGE_BYTES)?;
    if package_count > MAX_STOP_PACKAGES {
        return Err(malformed(package_count_at));
    }
    let mut packages = Vec::with_capacity(package_count);
    for _ in 0..package_count {
        let at = r.pos();
        let package = read_stop_package(&mut r)?;
        if packages
            .last()
            .is_some_and(|prev: &DenyPackage| prev >= &package)
        {
            return Err(invalid(at));
        }
        packages.push(package);
    }
    let path_span = r.b_max(MAX_RECORD_BYTES)?;
    let path = decode_ticket_path(path_span)?;
    r.finish()?;
    Ok(TicketEvidence {
        leaf_bytes: leaf_span.bytes.to_vec(),
        leaf,
        ticket,
        stop_payload: stop_payload.bytes.to_vec(),
        packages,
        path,
    })
}

fn decode_intake_evidence_body(body: Span<'_>) -> Result<IntakeEvidence, RecordError> {
    check_record_size(body.bytes)?;
    let mut r = Reader::within(body);
    let response_span = r.b_max(MAX_RECORD_BYTES)?;
    if response_span.bytes.is_empty() {
        return Err(invalid(response_span.start));
    }
    let response = IntakeResponse::decode_signed(response_span.bytes)
        .map_err(|error| rebase_record_error(error, response_span.start))?;
    let old_size = r.u64()?;
    let old_root = r.b()?;
    if !matches!(old_root.bytes.len(), 48 | 64) {
        return Err(malformed(old_root.prefix()));
    }
    let ticket_count = r.count(MIN_TICKET_ITEM_BYTES)?;
    let mut tickets = Vec::with_capacity(ticket_count);
    for _ in 0..ticket_count {
        let item = r.b_max(MAX_RECORD_BYTES)?;
        tickets.push(decode_ticket_item(item)?);
    }
    let consistency_nodes = decode_hash_list(&mut r, MAX_CONSISTENCY_PROOF_NODES)?;
    r.finish()?;
    Ok(IntakeEvidence {
        response,
        old_size,
        old_root: old_root.bytes.to_vec(),
        tickets,
        consistency_nodes,
        body_bytes: body.bytes.to_vec(),
    })
}

fn decode_transition_note_body(body: Span<'_>) -> Result<TransitionNoteItem, RecordError> {
    check_record_size(body.bytes)?;
    let mut r = Reader::within(body);
    let transition_seq = r.u64()?;
    let stage_at = r.pos();
    let stage = r.u64()?;
    if !matches!(
        stage,
        TRANSITION_STAGE_PREDECESSOR_CUT | TRANSITION_STAGE_COVERAGE
    ) {
        return Err(invalid(end_u(stage_at)));
    }
    let origin = r.b_max(pqvcs_wire::signer_roster::MAX_ORIGIN_BYTES)?;
    if origin.bytes.is_empty() {
        return Err(invalid(origin.start));
    }
    let signed_note = r.b_max(MAX_RECORD_BYTES)?;
    if signed_note.bytes.is_empty() {
        return Err(invalid(signed_note.start));
    }
    r.finish()?;
    Ok(TransitionNoteItem {
        transition_seq,
        stage,
        origin: origin.bytes.to_vec(),
        signed_note: signed_note.bytes.to_vec(),
        body_bytes: body.bytes.to_vec(),
        signed_note_at: signed_note.start,
    })
}

/// Strictly decodes one section-8 item as `U(variant) || B(body)`.
///
/// Offsets are relative to the start of the item.  Variant 6 is reserved and
/// returns `NotEnabled`; unknown variants return `InvalidValue` at the last
/// byte of the variant field.
pub fn decode_item(bytes: &[u8]) -> Result<Section8Item, RecordError> {
    check_record_size(bytes)?;
    let mut r = Reader::new(bytes);
    let variant_at = r.pos();
    let variant = r.u64()?;
    if variant == VARIANT_RESERVED_ROSTER_TRANSITION {
        return Err(RecordError::new(
            RecordErrorKind::NotEnabled,
            end_u(variant_at),
        ));
    }
    if !(VARIANT_PRIOR_NOTE..=VARIANT_TRANSITION_NOTE).contains(&variant) {
        return Err(invalid(end_u(variant_at)));
    }
    let body_span = r.b_max(MAX_RECORD_BYTES)?;
    r.finish()?;
    let item = match variant {
        VARIANT_PRIOR_NOTE => Section8Item::PublicationNote(decode_publication_note_body(
            body_span,
            PublicationNoteRole::Prior,
        )?),
        VARIANT_COVERING_NOTE => Section8Item::PublicationNote(decode_publication_note_body(
            body_span,
            PublicationNoteRole::Covering,
        )?),
        VARIANT_ROSTER => Section8Item::Roster(body_span.bytes.to_vec()),
        VARIANT_TIME_MATERIAL => Section8Item::TimeMaterial(decode_time_material_body(body_span)?),
        VARIANT_INTAKE_EVIDENCE => {
            Section8Item::IntakeEvidence(Box::new(decode_intake_evidence_body(body_span)?))
        }
        VARIANT_TRANSITION_NOTE => {
            Section8Item::TransitionNote(decode_transition_note_body(body_span)?)
        }
        _ => return Err(invalid(end_u(variant_at))),
    };
    Ok(item)
}

/// Canonical bytes for one section-8 item.
pub fn encode_item(item: &Section8Item) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    put_u64(&mut out, item.variant());
    put_b(&mut out, item.body_bytes())?;
    if decode_item(&out)? != *item {
        return Err(invalid(0));
    }
    Ok(out)
}

/// Parsed C2SP checkpoint note text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublicationNote {
    /// Exact unsigned note text, including its final newline.
    pub note_text: Vec<u8>,
    /// SHA-256 digest of `note_text`.
    pub digest32: [u8; 32],
    /// Origin line bytes.
    pub origin: Vec<u8>,
    /// Tree size line as canonical decimal.
    pub tree_size: u64,
    /// Root line decoded as exactly 32 bytes.
    pub root: [u8; 32],
    /// Opaque non-empty extension lines after the root line.
    pub extensions: Vec<Vec<u8>>,
    /// Number of structurally valid signature lines.
    pub signature_count: usize,
}

fn note_error(field: &'static str, offset: usize) -> NoteTimeError {
    NoteTimeError::InvalidNote { field, offset }
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(byte.wrapping_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0').saturating_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes canonical padded standard base64.  The bit arithmetic is bounded:
/// at most seven unread bits are carried between input sextets.
fn decode_base64_canonical(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
    if padding > 2 {
        return None;
    }
    let data_len = bytes.len().saturating_sub(padding);
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'=' {
            if index < data_len {
                return None;
            }
        } else if index >= data_len || base64_value(*byte).is_none() {
            return None;
        }
    }

    let mut out = Vec::with_capacity(data_len.saturating_mul(3).checked_div(4)?);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for byte in bytes.iter().take(data_len) {
        let value = base64_value(*byte)?;
        acc = acc.wrapping_shl(6) | u32::from(value);
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            let decoded = acc.wrapping_shr(bits) & 0xff;
            out.push(u8::try_from(decoded).ok()?);
            let mask = 1u32.wrapping_shl(bits).wrapping_sub(1);
            acc &= mask;
        }
    }
    let expected_bits = match padding {
        0 => 0,
        1 => 2,
        2 => 4,
        _ => return None,
    };
    if bits == expected_bits && acc == 0 {
        Some(out)
    } else {
        None
    }
}

fn ascii_control_offset(bytes: &[u8]) -> Option<usize> {
    bytes
        .iter()
        .enumerate()
        .find(|(_, byte)| **byte < 0x20 && **byte != b'\n')
        .map(|(index, _)| index)
}

fn last_blank_line_separator(bytes: &[u8]) -> Option<usize> {
    let mut found = None;
    for (index, window) in bytes.windows(2).enumerate() {
        if window == b"\n\n" {
            found = Some(index);
        }
    }
    found
}

fn parse_decimal_u64(text: &str) -> Option<u64> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    let mut value = 0u64;
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?;
        value = value.checked_add(u64::from(byte.wrapping_sub(b'0')))?;
    }
    Some(value)
}

/// Parses a C2SP checkpoint note and computes its unsigned-note digest.
///
/// The parser enforces UTF-8, the absence of ASCII controls other than
/// newline, the final blank-line separator, well-formed signature lines with
/// canonical base64 signatures, the three mandatory checkpoint lines and
/// canonical decimal/root encodings.  `base` is added to offsets so callers can
/// report item-relative positions.
pub fn parse_publication_note(
    signed_note: &[u8],
    base: usize,
) -> Result<ParsedPublicationNote, NoteTimeError> {
    if signed_note.len() > MAX_RECORD_BYTES {
        return Err(note_error("signedNote", base));
    }
    if let Some(offset) = ascii_control_offset(signed_note) {
        return Err(note_error("signedNote", base.saturating_add(offset)));
    }
    let text = std::str::from_utf8(signed_note)
        .map_err(|err| note_error("signedNote", base.saturating_add(err.valid_up_to())))?;
    let separator = last_blank_line_separator(signed_note)
        .ok_or_else(|| note_error("signatureSeparator", base.saturating_add(signed_note.len())))?;
    let text_end = separator.saturating_add(1);
    let signatures_start = separator.saturating_add(2);
    let Some(note_text_bytes) = signed_note.get(..text_end) else {
        return Err(note_error(
            "signatureSeparator",
            base.saturating_add(separator),
        ));
    };
    let Some(signature_block) = text.get(signatures_start..) else {
        return Err(note_error(
            "signatureSeparator",
            base.saturating_add(separator),
        ));
    };
    if signature_block.is_empty() || !signature_block.ends_with('\n') {
        return Err(note_error(
            "signature",
            base.saturating_add(signed_note.len().saturating_sub(1)),
        ));
    }

    let mut signature_count = 0usize;
    let mut signature_identities = BTreeSet::new();
    let mut signature_offset = signatures_start;
    for line in signature_block.split_inclusive('\n') {
        let line_without_newline = line.strip_suffix('\n').unwrap_or(line);
        let line_at = base.saturating_add(signature_offset);
        let Some(rest) = line_without_newline.strip_prefix("— ") else {
            return Err(note_error("signature", line_at));
        };
        let Some((key_name, encoded_signature)) = rest.split_once(' ') else {
            return Err(note_error("signature", line_at));
        };
        if key_name.is_empty()
            || key_name.chars().any(char::is_whitespace)
            || key_name.contains('+')
        {
            return Err(note_error("signatureKey", line_at));
        }
        let Some(signature) = decode_base64_canonical(encoded_signature) else {
            return Err(note_error("signatureBytes", line_at));
        };
        if signature.len() < 4 {
            return Err(note_error("signatureBytes", line_at));
        }
        let mut key_id = [0u8; 4];
        let Some(key_bytes) = signature.get(..4) else {
            return Err(note_error("signatureBytes", line_at));
        };
        key_id.copy_from_slice(key_bytes);
        if !signature_identities.insert((key_name.as_bytes().to_vec(), key_id)) {
            return Err(note_error("signatureKey", line_at));
        }
        signature_count = signature_count.saturating_add(1);
        signature_offset = signature_offset.saturating_add(line.len());
    }
    if signature_count == 0 {
        return Err(note_error(
            "signature",
            base.saturating_add(signatures_start),
        ));
    }

    let note_text = std::str::from_utf8(note_text_bytes)
        .map_err(|err| note_error("noteText", base.saturating_add(err.valid_up_to())))?;
    let mut lines = Vec::new();
    let mut line_start = 0usize;
    for line in note_text.split_inclusive('\n') {
        lines.push((line_start, line.strip_suffix('\n').unwrap_or(line)));
        line_start = line_start.saturating_add(line.len());
    }
    if lines.len() < 3 {
        return Err(note_error("noteText", base));
    }
    let Some((origin_at, origin_line)) = lines.first() else {
        return Err(note_error("origin", base));
    };
    if origin_line.is_empty() {
        return Err(note_error("origin", base.saturating_add(*origin_at)));
    }
    let Some((size_at, size_line)) = lines.get(1) else {
        return Err(note_error("treeSize", base));
    };
    let Some(tree_size) = parse_decimal_u64(size_line) else {
        return Err(note_error("treeSize", base.saturating_add(*size_at)));
    };
    let Some((root_at, root_line)) = lines.get(2) else {
        return Err(note_error("root", base));
    };
    let Some(root_bytes) = decode_base64_canonical(root_line) else {
        return Err(note_error("root", base.saturating_add(*root_at)));
    };
    if root_bytes.len() != SHA256_LEN {
        return Err(note_error("root", base.saturating_add(*root_at)));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_bytes);
    let mut extensions = Vec::new();
    for (at, line) in lines.iter().skip(3) {
        if line.is_empty() {
            return Err(note_error("extension", base.saturating_add(*at)));
        }
        extensions.push(line.as_bytes().to_vec());
    }

    let note_digest = digest::digest(&digest::SHA256, note_text_bytes);
    let mut digest32 = [0u8; 32];
    digest32.copy_from_slice(note_digest.as_ref());
    Ok(ParsedPublicationNote {
        note_text: note_text_bytes.to_vec(),
        digest32,
        origin: origin_line.as_bytes().to_vec(),
        tree_size,
        root,
        extensions,
        signature_count,
    })
}

/// Cryptographic verification boundary for C2SP notes.
///
/// Implementations return the exact distinct verifier-key byte strings whose
/// known signatures verify over `note_text`.  Unknown signatures are ignored
/// by the implementation as C2SP requires.  `None` means the note is malformed
/// at the signature layer or a known-key signature failed; the verifier never
/// returns keys for unverified signatures.  This module performs the roster
/// and publisher binding itself.
pub trait NoteSignatureVerifier: fmt::Debug {
    /// Verifies the signature lines in `signed_note` over exact `note_text`.
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>>;
}

impl<F> NoteSignatureVerifier for F
where
    F: Fn(&[u8], &[u8]) -> Option<Vec<Vec<u8>>> + fmt::Debug,
{
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        self(note_text, signed_note)
    }
}

/// Cryptographic verification boundary for monitor tickets and intake responses.
///
/// The payload bytes carry their own `ord/ticket/1\0` or `ord/intake/1\0`
/// context.  Return `Some(true)` for valid, `Some(false)` for invalid, and
/// `None` when the algorithm is unavailable.
pub trait MonitorSignatureVerifier: fmt::Debug {
    /// Verifies one operational signature over exact payload bytes.
    fn verify_monitor_signature(
        &self,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool>;
}

impl<F> MonitorSignatureVerifier for F
where
    F: Fn(&[u8], &[u8], &[u8]) -> Option<bool> + fmt::Debug,
{
    fn verify_monitor_signature(
        &self,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        self(payload, algorithm, signature)
    }
}

/// Verification boundary for one decoded identity stop request and its detached packages.
///
/// Implementations must check the cryptographic detached packages over the exact
/// scoped signing input and the caller-verified issue-cut authority facts. Returning
/// true merely because the payload hashes correctly is a verifier bug: the payload
/// digest is already checked by this module before this boundary is invoked.
pub trait StopRequestVerifier: fmt::Debug {
    /// Verifies the exact stop payload, decoded request, detached packages and context.
    fn verify_stop_request(
        &self,
        payload_bytes: &[u8],
        request: &identity_v2::IdentityV2,
        packages: &[DenyPackage],
        need: &StopEvidenceNeed,
        account: [u8; 16],
        lineage: [u8; 16],
    ) -> bool;
}

impl<F> StopRequestVerifier for F
where
    F: Fn(
            &[u8],
            &identity_v2::IdentityV2,
            &[DenyPackage],
            &StopEvidenceNeed,
            [u8; 16],
            [u8; 16],
        ) -> bool
        + fmt::Debug,
{
    fn verify_stop_request(
        &self,
        payload_bytes: &[u8],
        request: &identity_v2::IdentityV2,
        packages: &[DenyPackage],
        need: &StopEvidenceNeed,
        account: [u8; 16],
        lineage: [u8; 16],
    ) -> bool {
        self(payload_bytes, request, packages, need, account, lineage)
    }
}

/// Verification boundary for publication-log coverage of the checkpoints that
/// supplied signed time brackets.
///
/// Sections 9/10 are outside this module. An implementation of this trait must
/// use their verified inclusion/publication proof results and key them to the
/// exact covering note tree; a structural note match or a bare boolean supplied
/// by the proof composer is not sufficient. Returning false keeps the time tier
/// unknown rather than rejecting otherwise valid section-8 evidence.
pub trait PublicationCoverageVerifier: fmt::Debug {
    /// Whether `covering_note` verifiably covers every checkpoint relied on by
    /// `time_bindings`.
    fn covers_time_checkpoints(
        &self,
        covering_note: &ParsedPublicationNote,
        time_bindings: &[TimeBinding],
    ) -> bool;
}

impl<F> PublicationCoverageVerifier for F
where
    F: Fn(&ParsedPublicationNote, &[TimeBinding]) -> bool + fmt::Debug,
{
    fn covers_time_checkpoints(
        &self,
        covering_note: &ParsedPublicationNote,
        time_bindings: &[TimeBinding],
    ) -> bool {
        self(covering_note, time_bindings)
    }
}

/// Exact time evidence expected for one relied-on `timeRef`.
///
/// `predecessor_ms` and `closing_ms` are the signed previous/closing checkpoint
/// claims selected by the caller.  The time blob must lie inside that closed
/// signed bracket in addition to being internally non-decreasing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeBinding {
    /// Raw native digest carried by the envelope `timeRef`.
    pub time_ref: Vec<u8>,
    /// Exact policy payload ID expected for the group.
    pub policy: TypedId,
    /// Exact policy epoch expected for the group.
    pub policy_epoch: u64,
    /// Signed predecessor checkpoint claim, milliseconds.
    pub predecessor_ms: u64,
    /// Signed closing checkpoint claim, milliseconds.
    pub closing_ms: u64,
}

/// Caller-verified issue-cut facts for the exact stop request whose intake
/// evidence is required.
///
/// These are typed replay facts, not claims copied from the capsule. The
/// historical issue head and issue policy are deliberately distinct from the
/// current freshness cut and response policy carried directly by
/// [`FreshnessNeed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopEvidenceNeed {
    /// Identity log in which the stop request was issued.
    pub identity_log: [u8; 16],
    /// Exact native object ID of the unsigned stop payload.
    pub stop_payload: TypedId,
    /// Exact historical issue journal head committed in the intake leaf.
    pub issue_j_head: TypedId,
    /// Exact policy governing the stop request at its issue cut.
    pub issue_policy: TypedId,
    /// Target generation signed by the stop request.
    pub expected_generation: u64,
    /// Target Key_ID signed by the stop request.
    pub target_key: [u8; 48],
}

/// Live freshness challenge and caller-supplied evaluation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessNeed {
    /// Account whose intake tree is queried.
    pub account: [u8; 16],
    /// Exact stopped lineage.
    pub lineage: [u8; 16],
    /// Outstanding one-use nonce.
    pub nonce: [u8; 16],
    /// Exact journal head ID.
    pub j_head: TypedId,
    /// Exact journal cut size.
    pub cut_size: u64,
    /// Exact journal cut root.
    pub cut_root: TypedId,
    /// Exact governing policy.
    pub policy: TypedId,
    /// Nonce expiration, milliseconds.
    pub expires_ms: u64,
    /// Lower bound of the checking client's trusted UTC/POSIX now interval.
    pub now_lo_ms: u64,
    /// Upper bound of the checking client's trusted UTC/POSIX now interval.
    pub now_hi_ms: u64,
    /// Policy freshness threshold delta in milliseconds.
    pub max_age_ms: u64,
    /// Trusted intake-tree size that the response must equal or extend.
    pub trusted_intake_size: u64,
    /// Trusted intake-tree root that the response must equal or extend.
    pub trusted_intake_root: TypedId,
    /// Exact stop evidence required for the challenged lineage.
    pub stop: StopEvidenceNeed,
}

/// A root-transition stage that must be witnessed by one variant-7 note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransitionNoteNeed {
    /// Root-transition sequence.
    pub transition_seq: u64,
    /// Required stage, 1 or 2.
    pub stage: u64,
    /// Tree size of the exact checkpoint that must witness this stage.
    pub tree_size: u64,
    /// Root of the exact checkpoint that must witness this stage.
    pub root: [u8; 32],
}

/// Inputs to section-8 observer validation.
pub struct NoteTimeInput<'a> {
    /// Decoded capsule whose section 8 is read.
    pub capsule: &'a Capsule<'a>,
    /// Independently installed external pin.
    pub pin: &'a PinFile,
    /// Profiles active in the authority domain.
    pub profiles: &'a ProfileSet,
    /// C2SP note signature verifier.
    pub notes: &'a dyn NoteSignatureVerifier,
    /// Monitor operational signature verifier.
    pub monitor_signatures: &'a dyn MonitorSignatureVerifier,
    /// Stop-request detached-signature and authority verifier.
    pub stop_requests: &'a dyn StopRequestVerifier,
    /// Verified publication coverage boundary; absent coverage cannot raise the time tier.
    pub publication_coverage: Option<&'a dyn PublicationCoverageVerifier>,
    /// Native digest implementation for `pin.native_hash`.
    pub native: &'a dyn NativeDigest,
    /// Key_ID derivation for monitor typed keys.
    pub keys: &'a dyn KeyIdDerivation,
    /// SHA-256 digest of the trusted prior unsigned publication note, if warm.
    pub prior_publication: Option<[u8; 32]>,
    /// Every relied-on time reference in journal/log order, with its exact policy/epoch
    /// and signed close bracket.
    pub time_bindings: &'a [TimeBinding],
    /// Outstanding freshness challenge; absent for historical replay.
    pub freshness: Option<FreshnessNeed>,
    /// Root-transition stages whose notes are relied on by the caller.
    pub transition_needs: &'a [TransitionNoteNeed],
}

impl fmt::Debug for NoteTimeInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoteTimeInput")
            .field("prior_publication", &self.prior_publication)
            .field("time_bindings", &self.time_bindings)
            .field("freshness", &self.freshness)
            .field("transition_needs", &self.transition_needs)
            .finish_non_exhaustive()
    }
}

/// A publication note after structural, publisher and roster validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPublicationNote {
    /// Note role.
    pub role: PublicationNoteRole,
    /// Parsed note text and digest.
    pub note: ParsedPublicationNote,
    /// Distinct roster operators with at least one verified key.
    pub operators: BTreeSet<[u8; 16]>,
    /// Distinct-operator quorum status.
    pub quorum: WitnessQuorumStatus,
}

/// A time blob matched to at least one relied-on `timeRef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTimeMaterial {
    /// Native digest opening the blob.
    pub time_ref: Vec<u8>,
    /// Decoded immutable time material.
    pub material: TimeMaterial,
    /// Validated `[prev_ms, close_ms]` interval.
    pub interval: TimeIntervalMs,
    /// Number of bindings satisfied by this exact blob.
    pub uses: usize,
}

/// A verified root-transition stage note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransitionNote {
    /// Root-transition sequence.
    pub transition_seq: u64,
    /// Witnessed stage.
    pub stage: u64,
    /// Verified note.
    pub note: VerifiedPublicationNote,
}

/// The section-8 observer assessment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNoteTime {
    /// Native-hash digest binding the manifest and exact sections 3, 4 and 8
    /// of the capsule whose observer evidence verified.
    pub capsule_binding: TypedId,
    /// Pinned roster decoded from the exact pinned bytes.
    pub roster: Roster,
    /// Covering publication note.
    pub covering_note: VerifiedPublicationNote,
    /// Prior publication note when extending a warm pin.
    pub prior_note: Option<VerifiedPublicationNote>,
    /// Root-transition notes matched to caller needs.
    pub transition_notes: Vec<VerifiedTransitionNote>,
    /// Time blobs matched to relied-on references.
    pub time_materials: Vec<VerifiedTimeMaterial>,
    /// Relied-on time references with no matching blob.
    pub missing_time_refs: Vec<Vec<u8>>,
    /// Covering-note distinct-operator quorum status.
    pub witness_quorum: WitnessQuorumStatus,
    /// Live freshness status; never raised by omitted evidence.
    pub freshness: FreshnessStatus,
    /// Output time tier; never raised by omitted time or witness evidence.
    pub time_tier: TimeTier,
}

/// Why section-8 observer validation failed.
#[derive(Debug)]
pub enum NoteTimeError {
    /// A wire/record grammar failure with an exact item-relative offset.
    Codec(RecordError),
    /// The C2SP note is structurally invalid.
    InvalidNote {
        /// Logical note field.
        field: &'static str,
        /// Item-relative or semantic offset.
        offset: usize,
    },
    /// A note signature was malformed or failed verification.
    InvalidNoteSignature,
    /// A monitor ticket or intake response signature was invalid.
    InvalidMonitorSignature,
    /// A required singleton or caller-needed item is absent.
    MissingItem {
        /// Missing variant or semantic item class.
        variant: u64,
    },
    /// Evidence is present although the proof does not or may not use it.
    UnexpectedItem {
        /// Unexpected variant or semantic item class.
        variant: u64,
    },
    /// Canonical `(variant, exact body bytes)` ordering failed.
    Ordering {
        /// Zero-based section item position.
        index: usize,
    },
    /// Two values pinned to one another differ.
    ScopeMismatch {
        /// Logical field.
        field: &'static str,
        /// Item-relative or semantic offset.
        offset: usize,
    },
    /// The publisher's exact pinned key did not sign the note.
    PublisherMissing,
    /// A verified note key is neither the publisher nor a roster operator key.
    UnknownNoteSigner,
    /// A verified signer key was repeated by the crypto boundary.
    DuplicateNoteSigner,
    /// A prior note does not match the warm prior publication pin.
    PriorPublicationMismatch,
    /// A publication pin or ordered time sample moves backwards.
    MonotonicityViolation {
        /// Logical field moving backwards.
        field: &'static str,
    },
    /// The native digest implementation was unavailable or returned a bad width.
    NativeHashUnavailable,
    /// Two different time blobs have the same native digest.
    NativeHashMismatch,
    /// Time material failed bracket validation.
    BoundTime(BoundTimeError),
    /// A relied-on time blob is not used by any binding.
    UnusedTimeMaterial,
    /// Monitor/intake verification failed.
    Intake(VerifyError),
    /// Required stop evidence is absent.
    MissingStopEvidence,
    /// Stop bytes, detached packages or issue-cut authority validation failed.
    InvalidStopEvidence,
    /// A note required for a transition stage did not meet distinct-operator quorum.
    WitnessQuorumNotMet,
    /// A roster codec/admission/publisher check failed.
    Roster(RecordError),
}

impl NoteTimeError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Codec(error) | Self::Roster(error) => error.kind.code(),
            Self::InvalidNote { .. } => "ERR_NOTE_TIME_INVALID_NOTE",
            Self::InvalidNoteSignature => "ERR_NOTE_TIME_INVALID_NOTE_SIGNATURE",
            Self::InvalidMonitorSignature => "ERR_NOTE_TIME_INVALID_MONITOR_SIGNATURE",
            Self::MissingItem { .. } => "ERR_NOTE_TIME_MISSING_ITEM",
            Self::UnexpectedItem { .. } => "ERR_NOTE_TIME_UNEXPECTED_ITEM",
            Self::Ordering { .. } => "ERR_NOTE_TIME_ORDERING",
            Self::ScopeMismatch { .. } => "ERR_NOTE_TIME_SCOPE_MISMATCH",
            Self::PublisherMissing => "ERR_NOTE_TIME_PUBLISHER_MISSING",
            Self::UnknownNoteSigner => "ERR_NOTE_TIME_UNKNOWN_SIGNER",
            Self::DuplicateNoteSigner => "ERR_NOTE_TIME_DUPLICATE_SIGNER",
            Self::PriorPublicationMismatch => "ERR_NOTE_TIME_PRIOR_PUBLICATION_MISMATCH",
            Self::MonotonicityViolation { .. } => "ERR_NOTE_TIME_MONOTONICITY_VIOLATION",
            Self::NativeHashUnavailable => "ERR_NOTE_TIME_NATIVE_HASH_UNAVAILABLE",
            Self::NativeHashMismatch => "ERR_NOTE_TIME_NATIVE_HASH_MISMATCH",
            Self::BoundTime(error) => error.code(),
            Self::UnusedTimeMaterial => "ERR_NOTE_TIME_UNUSED_TIME_MATERIAL",
            Self::Intake(_) => "ERR_NOTE_TIME_INTAKE_EVIDENCE",
            Self::MissingStopEvidence => "ERR_NOTE_TIME_MISSING_STOP_EVIDENCE",
            Self::InvalidStopEvidence => "ERR_NOTE_TIME_INVALID_STOP_EVIDENCE",
            Self::WitnessQuorumNotMet => "ERR_NOTE_TIME_WITNESS_QUORUM_NOT_MET",
        }
    }
}

impl fmt::Display for NoteTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) | Self::Roster(error) => write!(f, "{error}"),
            Self::InvalidNote { field, offset } => {
                write!(f, "invalid publication note in {field} at byte {offset}")
            }
            Self::InvalidNoteSignature => f.write_str("publication note signature invalid"),
            Self::InvalidMonitorSignature => f.write_str("monitor evidence signature invalid"),
            Self::MissingItem { variant } => write!(f, "section-8 variant {variant} missing"),
            Self::UnexpectedItem { variant } => write!(f, "section-8 variant {variant} unused"),
            Self::Ordering { index } => {
                write!(f, "section-8 canonical order fails at item {index}")
            }
            Self::ScopeMismatch { field, offset } => {
                write!(f, "scope mismatch in {field} at byte {offset}")
            }
            Self::PublisherMissing => f.write_str("publisher key did not sign the note"),
            Self::UnknownNoteSigner => f.write_str("note signer is not pinned"),
            Self::DuplicateNoteSigner => f.write_str("note signer key repeated"),
            Self::PriorPublicationMismatch => f.write_str("prior note does not match its pin"),
            Self::MonotonicityViolation { field } => {
                write!(f, "monotonicity violation in {field}")
            }
            Self::NativeHashUnavailable => f.write_str("native hash unavailable or wrong width"),
            Self::NativeHashMismatch => f.write_str("conflicting time blobs share a native digest"),
            Self::BoundTime(error) => write!(f, "{error}"),
            Self::UnusedTimeMaterial => f.write_str("time material is not relied on"),
            Self::Intake(error) => write!(f, "{error}"),
            Self::MissingStopEvidence => f.write_str("required stop evidence missing"),
            Self::InvalidStopEvidence => f.write_str("stop evidence invalid"),
            Self::WitnessQuorumNotMet => f.write_str("witness quorum not met"),
        }
    }
}

impl std::error::Error for NoteTimeError {}

impl From<RecordError> for NoteTimeError {
    fn from(value: RecordError) -> Self {
        Self::Codec(value)
    }
}

fn scope(field: &'static str, offset: usize) -> NoteTimeError {
    NoteTimeError::ScopeMismatch { field, offset }
}

fn rebase_record_error(error: RecordError, base: usize) -> RecordError {
    RecordError::new(error.kind, base.saturating_add(error.offset))
}

fn pin_hash_alg(pin: &PinFile) -> Result<HashAlg, NoteTimeError> {
    match pin.native_hash.as_slice() {
        b"sha384" => Ok(HashAlg::Sha384),
        b"sha512" => Ok(HashAlg::Sha512),
        _ => Err(scope("nativeHash", 0)),
    }
}

fn native_digest(
    digester: &dyn NativeDigest,
    algorithm: HashAlg,
    bytes: &[u8],
) -> Result<Vec<u8>, NoteTimeError> {
    let digest = digester
        .digest(algorithm.name(), bytes)
        .ok_or(NoteTimeError::NativeHashUnavailable)?;
    if digest.len() == algorithm.width() {
        Ok(digest)
    } else {
        Err(NoteTimeError::NativeHashUnavailable)
    }
}

fn capsule_stage_binding(
    capsule: &Capsule<'_>,
    algorithm: HashAlg,
    digester: &dyn NativeDigest,
) -> Result<TypedId, NoteTimeError> {
    let preimage =
        pqvcs_wire::capsule::stage_binding_preimage(capsule).map_err(NoteTimeError::Codec)?;
    let digest = native_digest(digester, algorithm, &preimage)?;
    Ok(TypedId {
        alg: algorithm,
        digest,
    })
}

fn require_native_id(
    id: &TypedId,
    algorithm: HashAlg,
    field: &'static str,
    offset: usize,
) -> Result<(), NoteTimeError> {
    if id.alg == algorithm && id.digest.len() == algorithm.width() {
        Ok(())
    } else {
        Err(scope(field, offset))
    }
}

fn leaf_or_node_digest(
    digester: &dyn NativeDigest,
    algorithm: HashAlg,
    domain: u8,
    parts: &[&[u8]],
) -> Result<Vec<u8>, NoteTimeError> {
    let len = parts
        .iter()
        .fold(1usize, |acc, part| acc.saturating_add(part.len()));
    let mut input = Vec::with_capacity(len);
    input.push(domain);
    for part in parts {
        input.extend_from_slice(part);
    }
    native_digest(digester, algorithm, &input)
}

fn node_digest(
    digester: &dyn NativeDigest,
    algorithm: HashAlg,
    left: &[u8],
    right: &[u8],
) -> Result<Vec<u8>, NoteTimeError> {
    leaf_or_node_digest(digester, algorithm, 1, &[left, right])
}

/// RFC 9162 section 2.1.4.2 over width-checked digests.
fn verify_consistency_math(
    digester: &dyn NativeDigest,
    algorithm: HashAlg,
    old_size: u64,
    new_size: u64,
    old_root: &[u8],
    new_root: &[u8],
    proof: &[Vec<u8>],
) -> Result<(), NoteTimeError> {
    if old_size == 0 {
        return Err(NoteTimeError::Codec(invalid(0)));
    }
    if old_size > new_size {
        return Err(NoteTimeError::Codec(RecordError::new(
            RecordErrorKind::MonotonicityViolation,
            0,
        )));
    }
    if old_root.len() != algorithm.width()
        || new_root.len() != algorithm.width()
        || proof.iter().any(|node| node.len() != algorithm.width())
    {
        return Err(NoteTimeError::Codec(malformed(0)));
    }
    if old_size == new_size {
        if !proof.is_empty() {
            return Err(NoteTimeError::Codec(invalid(0)));
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(scope("consistencyRoot", 0))
        };
    }
    let mut path: Vec<&[u8]> = Vec::with_capacity(proof.len().saturating_add(1));
    if old_size.is_power_of_two() {
        path.push(old_root);
    }
    path.extend(proof.iter().map(Vec::as_slice));
    let mut f = old_size.saturating_sub(1);
    let mut s = new_size.saturating_sub(1);
    while !f.is_multiple_of(2) {
        f >>= 1;
        s >>= 1;
    }
    let Some((seed, rest)) = path.split_first() else {
        return Err(NoteTimeError::Codec(invalid(0)));
    };
    let mut fr = seed.to_vec();
    let mut sr = fr.clone();
    for node in rest {
        if s == 0 {
            return Err(NoteTimeError::Codec(invalid(0)));
        }
        if !f.is_multiple_of(2) || f == s {
            fr = node_digest(digester, algorithm, node, &fr)?;
            sr = node_digest(digester, algorithm, node, &sr)?;
            while f.is_multiple_of(2) && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node_digest(digester, algorithm, &sr, node)?;
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        return Err(NoteTimeError::Codec(invalid(0)));
    }
    if fr == old_root && sr == new_root {
        Ok(())
    } else {
        Err(scope("consistencyRoot", 0))
    }
}

fn quorum_status(required: u64, seen: usize) -> WitnessQuorumStatus {
    let required16 = u16::try_from(required).unwrap_or(u16::MAX);
    let seen16 = u16::try_from(seen).unwrap_or(u16::MAX);
    if required <= u64::try_from(seen).unwrap_or(u64::MAX) {
        WitnessQuorumStatus::Met {
            required: required16,
            seen: seen16,
        }
    } else {
        WitnessQuorumStatus::NotMet {
            required: required16,
            seen: seen16,
        }
    }
}

fn operator_note_key_map(roster: &Roster) -> BTreeMap<Vec<u8>, [u8; 16]> {
    let mut out = BTreeMap::new();
    for operator in &roster.operators {
        for key in &operator.note_keys {
            out.insert(key.clone(), operator.id);
        }
    }
    out
}

fn verify_note(
    role: PublicationNoteRole,
    origin: &[u8],
    signed_note: &[u8],
    roster: &Roster,
    pin: &PinFile,
    verifier: &dyn NoteSignatureVerifier,
    note_base: usize,
) -> Result<VerifiedPublicationNote, NoteTimeError> {
    let note = parse_publication_note(signed_note, note_base)?;
    if origin != pin.origin || note.origin != pin.origin {
        return Err(scope("origin", 0));
    }
    let signers = verifier
        .verify_note_signers(&note.note_text, signed_note)
        .ok_or(NoteTimeError::InvalidNoteSignature)?;
    let mut unique = BTreeSet::new();
    for key in &signers {
        if !unique.insert(key.clone()) {
            return Err(NoteTimeError::DuplicateNoteSigner);
        }
    }
    if !unique.contains(&pin.publisher_note_key) {
        return Err(NoteTimeError::PublisherMissing);
    }
    let key_operators = operator_note_key_map(roster);
    for key in &unique {
        if key != &pin.publisher_note_key && !key_operators.contains_key(key) {
            return Err(NoteTimeError::UnknownNoteSigner);
        }
    }
    let mut operators = BTreeSet::new();
    for operator in &roster.operators {
        if operator.note_keys.iter().all(|key| unique.contains(key)) {
            operators.insert(operator.id);
        }
    }
    let quorum = quorum_status(roster.q, operators.len());
    Ok(VerifiedPublicationNote {
        role,
        note,
        operators,
        quorum,
    })
}

fn quorum_is_met(status: WitnessQuorumStatus) -> bool {
    matches!(status, WitnessQuorumStatus::Met { .. })
}

fn native_roster_digest(roster_bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, roster_bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn validate_roster(
    roster_bytes: &[u8],
    input: &NoteTimeInput<'_>,
) -> Result<Roster, NoteTimeError> {
    if native_roster_digest(roster_bytes) != input.pin.roster {
        return Err(scope("roster", 0));
    }
    let roster = Roster::decode(roster_bytes).map_err(NoteTimeError::Roster)?;
    roster
        .admit(input.profiles)
        .map_err(NoteTimeError::Roster)?;
    roster
        .check_publisher(&input.pin.publisher_note_key)
        .map_err(NoteTimeError::Roster)?;
    if roster.origin != input.pin.origin {
        return Err(scope("origin", 0));
    }
    Ok(roster)
}

fn check_time_material(
    binding_index: usize,
    binding: &TimeBinding,
    material: &TimeMaterial,
    time_ref: &[u8],
) -> Result<TimeIntervalMs, NoteTimeError> {
    if binding.time_ref != time_ref {
        return Err(scope("timeRef", binding_index));
    }
    if material.policy != binding.policy {
        return Err(scope("policy", binding_index));
    }
    if material.policy_epoch != binding.policy_epoch {
        return Err(scope("policyEpoch", binding_index));
    }
    bound_time::bracket(binding.predecessor_ms, binding.closing_ms)
        .map_err(NoteTimeError::BoundTime)?;
    let interval = bound_time::bracket(material.prev_ms, material.close_ms)
        .map_err(NoteTimeError::BoundTime)?;
    if material.prev_ms < binding.predecessor_ms || material.close_ms > binding.closing_ms {
        return Err(NoteTimeError::BoundTime(BoundTimeError::OutsideBracket));
    }
    Ok(interval)
}

fn check_ticket_binding(
    evidence: &TicketEvidence,
    need: &FreshnessNeed,
    pins: &MonitorPins<'_>,
    input: &NoteTimeInput<'_>,
    algorithm: HashAlg,
) -> Result<(), NoteTimeError> {
    let signed = &evidence.ticket;
    let Some(valid) = input.monitor_signatures.verify_monitor_signature(
        &signed.payload_bytes,
        &signed.algorithm,
        &signed.signature,
    ) else {
        return Err(NoteTimeError::InvalidMonitorSignature);
    };
    if !valid {
        return Err(NoteTimeError::InvalidMonitorSignature);
    }
    let ticket = &signed.payload;
    if ticket.leaf != evidence.leaf {
        return Err(scope("ticketLeaf", 0));
    }
    if evidence.path.log != ticket.account {
        return Err(scope("path.log", 0));
    }
    if evidence.path.index != ticket.leaf.serial {
        return Err(scope("path.index", 0));
    }
    if evidence.path.size != ticket.new_size {
        return Err(scope("path.size", 0));
    }
    require_native_id(&evidence.leaf.stop_payload, algorithm, "stopPayload", 0)?;
    require_native_id(&evidence.leaf.issue_j_head, algorithm, "issueJHead", 0)?;
    require_native_id(&evidence.leaf.policy, algorithm, "policy", 0)?;
    if evidence.leaf.lineage != need.lineage {
        return Err(scope("leaf.lineage", 0));
    }
    if evidence.leaf.stop_payload != need.stop.stop_payload {
        return Err(scope("leaf.stopPayload", 0));
    }
    if evidence.leaf.issue_j_head != need.stop.issue_j_head {
        return Err(scope("leaf.issueJHead", 0));
    }
    if evidence.leaf.policy != need.stop.issue_policy {
        return Err(scope("leaf.policy", 0));
    }
    let stop_digest = native_digest(input.native, algorithm, &evidence.stop_payload)?;
    if stop_digest != evidence.leaf.stop_payload.digest {
        return Err(scope("stopPayload", 0));
    }
    let identity_pin = IdentityPin {
        domain: input.pin.domain,
        identity_log: need.stop.identity_log,
        expected_generation: Some(need.stop.expected_generation),
    };
    let request = identity_v2::decode(&evidence.stop_payload, input.profiles, &identity_pin)
        .map_err(|_| NoteTimeError::InvalidStopEvidence)?;
    if request.kind != IdentityKind::Suspend
        || request.phase != Phase::Apply
        || request.account != need.account
        || request.lineage != need.lineage
        || request.target_key_id != need.stop.target_key
    {
        return Err(NoteTimeError::InvalidStopEvidence);
    }
    if evidence.packages.is_empty()
        || !input.stop_requests.verify_stop_request(
            &evidence.stop_payload,
            &request,
            &evidence.packages,
            &need.stop,
            need.account,
            need.lineage,
        )
    {
        return Err(NoteTimeError::InvalidStopEvidence);
    }
    let proof = InclusionProof {
        path: evidence.path.siblings.clone(),
    };
    verify_ticket(ticket, pins, &proof, input.native, input.keys).map_err(NoteTimeError::Intake)
}

fn check_intake_evidence(
    evidence: &IntakeEvidence,
    need: &FreshnessNeed,
    pins: &MonitorPins<'_>,
    input: &NoteTimeInput<'_>,
    algorithm: HashAlg,
    note_digest32: [u8; 32],
) -> Result<(), NoteTimeError> {
    let signed = &evidence.response;
    let Some(valid) = input.monitor_signatures.verify_monitor_signature(
        &signed.payload_bytes,
        &signed.algorithm,
        &signed.signature,
    ) else {
        return Err(NoteTimeError::InvalidMonitorSignature);
    };
    if !valid {
        return Err(NoteTimeError::InvalidMonitorSignature);
    }
    let challenge = IntakeChallenge {
        lineage: need.lineage,
        nonce: need.nonce,
        note_digest32,
        j_head: need.j_head.clone(),
        cut_size: need.cut_size,
        cut_root: need.cut_root.clone(),
        policy: need.policy.clone(),
        expires_ms: need.expires_ms,
    };
    require_native_id(&signed.payload.j_head, algorithm, "Jhead", 0)?;
    require_native_id(&signed.payload.cut_root, algorithm, "cutRoot", 0)?;
    require_native_id(&signed.payload.policy, algorithm, "policy", 0)?;
    verify_intake_response(
        &signed.payload,
        pins,
        &challenge,
        need.now_hi_ms,
        input.keys,
    )
    .map_err(NoteTimeError::Intake)?;
    require_native_id(&need.trusted_intake_root, algorithm, "trustedIntakeRoot", 0)?;
    if evidence.old_size != need.trusted_intake_size {
        return Err(scope("trustedIntakeSize", 0));
    }
    if evidence.old_root != need.trusted_intake_root.digest {
        return Err(scope("trustedIntakeRoot", 0));
    }
    if evidence.old_root.len() != algorithm.width() {
        return Err(scope("oldRoot", 0));
    }
    verify_consistency_math(
        input.native,
        algorithm,
        evidence.old_size,
        signed.payload.intake_size,
        &evidence.old_root,
        &signed.payload.intake_root.digest,
        &evidence.consistency_nodes,
    )?;
    if evidence.tickets.is_empty() {
        return Err(NoteTimeError::MissingStopEvidence);
    }
    for ticket in &evidence.tickets {
        check_ticket_binding(ticket, need, pins, input, algorithm)?;
        let signed_ticket = &ticket.ticket.payload;
        let head_at_old_cut = signed_ticket.new_size == evidence.old_size
            && signed_ticket.new_root.digest == evidence.old_root;
        let head_at_response = signed_ticket.new_size == signed.payload.intake_size
            && signed_ticket.new_root.digest == signed.payload.intake_root.digest;
        if !head_at_old_cut && !head_at_response {
            return Err(scope("ticketIntakeHead", 0));
        }
    }
    Ok(())
}

fn evaluate_freshness(
    items: &[&IntakeEvidence],
    roster: &Roster,
    input: &NoteTimeInput<'_>,
    algorithm: HashAlg,
    note_digest32: [u8; 32],
) -> Result<FreshnessStatus, NoteTimeError> {
    let Some(need) = &input.freshness else {
        if items.is_empty() {
            return Ok(FreshnessStatus::NotEvaluated);
        }
        return Err(NoteTimeError::UnexpectedItem {
            variant: VARIANT_INTAKE_EVIDENCE,
        });
    };
    if items.is_empty() {
        return Ok(FreshnessStatus::Unknown);
    }
    let pins = MonitorPins {
        domain: input.pin.domain,
        account: need.account,
        roster,
        roster_epoch: roster.epoch,
        native_hash: algorithm,
        profiles: input.profiles,
    };
    let mut responses = Vec::with_capacity(items.len());
    for evidence in items {
        check_intake_evidence(evidence, need, &pins, input, algorithm, note_digest32)?;
        let response = &evidence.response.payload;
        if response.lo_ms <= need.now_hi_ms {
            responses.push(response.clone());
        }
    }
    let challenge = IntakeChallenge {
        lineage: need.lineage,
        nonce: need.nonce,
        note_digest32,
        j_head: need.j_head.clone(),
        cut_size: need.cut_size,
        cut_root: need.cut_root.clone(),
        policy: need.policy.clone(),
        expires_ms: need.expires_ms,
    };
    let quorum = verify_intake_quorum(&responses, &pins, &challenge, need.now_hi_ms, input.keys)
        .map_err(NoteTimeError::Intake)?;
    if quorum != QuorumStatus::WriteEnabling || need.now_lo_ms > need.now_hi_ms {
        return Ok(FreshnessStatus::Unknown);
    }
    let mut fresh_replies = 0u64;
    let mut possibly_fresh_replies = 0u64;
    for response in &responses {
        let Some(max_age) = need.now_hi_ms.checked_sub(response.lo_ms) else {
            continue;
        };
        let min_age = need.now_lo_ms.saturating_sub(response.hi_ms);
        if max_age <= need.max_age_ms {
            fresh_replies = fresh_replies.saturating_add(1);
        }
        if min_age <= need.max_age_ms {
            possibly_fresh_replies = possibly_fresh_replies.saturating_add(1);
        }
    }
    let usable = u64::try_from(responses.len()).unwrap_or(u64::MAX);
    if fresh_replies >= roster.q {
        Ok(FreshnessStatus::Fresh)
    } else if usable >= roster.q && possibly_fresh_replies < roster.q {
        Ok(FreshnessStatus::Stale)
    } else {
        Ok(FreshnessStatus::Unknown)
    }
}

struct DecodedItems {
    publication_notes: Vec<PublicationNoteItem>,
    roster_items: Vec<Vec<u8>>,
    time_items: Vec<TimeMaterial>,
    intake_items: Vec<IntakeEvidence>,
    transition_items: Vec<TransitionNoteItem>,
}

fn decode_section_items(input: &NoteTimeInput<'_>) -> Result<DecodedItems, NoteTimeError> {
    let section = input
        .capsule
        .section(NOTE_TIME_SECTION)
        .ok_or(NoteTimeError::MissingItem { variant: 0 })?;
    let mut previous: Option<(u64, Vec<u8>)> = None;
    let mut out = DecodedItems {
        publication_notes: Vec::new(),
        roster_items: Vec::new(),
        time_items: Vec::new(),
        intake_items: Vec::new(),
        transition_items: Vec::new(),
    };
    for (index, raw) in section.items.iter().enumerate() {
        let item = decode_item(raw).map_err(NoteTimeError::Codec)?;
        let key = (item.variant(), item.body_bytes().to_vec());
        if previous.as_ref().is_some_and(|prev| *prev >= key) {
            return Err(NoteTimeError::Ordering { index });
        }
        previous = Some(key);
        match item {
            Section8Item::PublicationNote(note) => out.publication_notes.push(note),
            Section8Item::Roster(bytes) => out.roster_items.push(bytes),
            Section8Item::TimeMaterial(material) => out.time_items.push(material),
            Section8Item::IntakeEvidence(evidence) => out.intake_items.push(*evidence),
            Section8Item::TransitionNote(note) => out.transition_items.push(note),
        }
    }
    Ok(out)
}

fn take_singleton<T>(items: Vec<T>, variant: u64) -> Result<T, NoteTimeError> {
    let mut iter = items.into_iter();
    let Some(first) = iter.next() else {
        return Err(NoteTimeError::MissingItem { variant });
    };
    if iter.next().is_some() {
        return Err(NoteTimeError::UnexpectedItem { variant });
    }
    Ok(first)
}

/// Verifies capsule section 8 as an observer assessment.
///
/// The function is complete for structural and scope validation.  Insufficient
/// note quorum, absent time blobs and absent/insufficient freshness evidence
/// are reported in the returned orthogonal statuses rather than being silently
/// promoted: they can only keep [`TimeTier::Unknown`] or
/// [`FreshnessStatus::Unknown`], never raise them.  Conflicting bytes, bad
/// signatures, wrong pins, unused time blobs and unused evidence items remain
/// hard errors.
pub fn verify_note_time(input: &NoteTimeInput<'_>) -> Result<VerifiedNoteTime, NoteTimeError> {
    let algorithm = pin_hash_alg(input.pin)?;
    if input.capsule.manifest.domain != input.pin.domain {
        return Err(scope("manifest.domain", 0));
    }
    let capsule_binding = capsule_stage_binding(input.capsule, algorithm, input.native)?;
    let decoded = decode_section_items(input)?;

    let roster_bytes = take_singleton(decoded.roster_items, VARIANT_ROSTER)?;
    let roster = validate_roster(&roster_bytes, input)?;

    let mut prior_items = Vec::new();
    let mut covering_items = Vec::new();
    for note in decoded.publication_notes {
        match note.role {
            PublicationNoteRole::Prior => prior_items.push(note),
            PublicationNoteRole::Covering => covering_items.push(note),
        }
    }
    let covering_item = take_singleton(covering_items, VARIANT_COVERING_NOTE)?;
    let prior_item = match (input.prior_publication, prior_items.len()) {
        (Some(_), 1) => Some(take_singleton(prior_items, VARIANT_PRIOR_NOTE)?),
        (Some(_), 0) => {
            return Err(NoteTimeError::MissingItem {
                variant: VARIANT_PRIOR_NOTE,
            })
        }
        (Some(_), _) => {
            return Err(NoteTimeError::UnexpectedItem {
                variant: VARIANT_PRIOR_NOTE,
            })
        }
        (None, 0) => None,
        (None, _) => {
            return Err(NoteTimeError::UnexpectedItem {
                variant: VARIANT_PRIOR_NOTE,
            })
        }
    };

    let covering_note = verify_note(
        PublicationNoteRole::Covering,
        &covering_item.origin,
        &covering_item.signed_note,
        &roster,
        input.pin,
        input.notes,
        covering_item.signed_note_at,
    )?;
    let prior_note = prior_item
        .map(|item| {
            verify_note(
                PublicationNoteRole::Prior,
                &item.origin,
                &item.signed_note,
                &roster,
                input.pin,
                input.notes,
                item.signed_note_at,
            )
        })
        .transpose()?;
    if let (Some(want), Some(note)) = (input.prior_publication, prior_note.as_ref()) {
        if note.note.digest32 != want {
            return Err(NoteTimeError::PriorPublicationMismatch);
        }
    }
    if let Some(prior) = prior_note.as_ref() {
        if covering_note.note.tree_size < prior.note.tree_size {
            return Err(NoteTimeError::MonotonicityViolation { field: "treeSize" });
        }
        if covering_note.note.tree_size == prior.note.tree_size
            && covering_note.note.root != prior.note.root
        {
            return Err(scope("sameSizeRoot", 0));
        }
    }

    let mut by_digest: BTreeMap<Vec<u8>, (usize, &TimeMaterial)> = BTreeMap::new();
    for (index, material) in decoded.time_items.iter().enumerate() {
        let digest = native_digest(input.native, algorithm, &material.body_bytes)?;
        if let Some((_, previous)) = by_digest.get(&digest) {
            if previous.body_bytes != material.body_bytes {
                return Err(NoteTimeError::NativeHashMismatch);
            }
        } else {
            by_digest.insert(digest, (index, material));
        }
    }

    let mut missing_time_refs = Vec::new();
    let mut used: BTreeMap<Vec<u8>, (TimeIntervalMs, usize)> = BTreeMap::new();
    let mut last_ordered: Option<(&[u8], u64)> = None;
    for (binding_index, binding) in input.time_bindings.iter().enumerate() {
        require_native_id(&binding.policy, algorithm, "policy", binding_index)?;
        if binding.time_ref.len() != algorithm.width() {
            return Err(scope("timeRef", binding_index));
        }
        let Some((_, material)) = by_digest.get(&binding.time_ref) else {
            missing_time_refs.push(binding.time_ref.clone());
            continue;
        };
        let interval = check_time_material(binding_index, binding, material, &binding.time_ref)?;
        if let Some((previous_ref, previous_close)) = last_ordered {
            if previous_ref != binding.time_ref.as_slice() && material.prev_ms < previous_close {
                return Err(NoteTimeError::BoundTime(BoundTimeError::Rollback));
            }
        }
        last_ordered = Some((&binding.time_ref, material.close_ms));
        used.entry(binding.time_ref.clone())
            .and_modify(|(_, uses)| *uses = uses.saturating_add(1))
            .or_insert((interval, 1));
    }
    if by_digest.keys().any(|digest| !used.contains_key(digest)) {
        return Err(NoteTimeError::UnusedTimeMaterial);
    }
    let mut time_materials = Vec::new();
    for (digest, (interval, uses)) in &used {
        let Some((_, material)) = by_digest.get(digest) else {
            return Err(NoteTimeError::NativeHashMismatch);
        };
        time_materials.push(VerifiedTimeMaterial {
            time_ref: digest.clone(),
            material: (*material).clone(),
            interval: *interval,
            uses: *uses,
        });
    }

    let mut transition_needs = BTreeSet::new();
    for need in input.transition_needs {
        if !matches!(
            need.stage,
            TRANSITION_STAGE_PREDECESSOR_CUT | TRANSITION_STAGE_COVERAGE
        ) {
            return Err(NoteTimeError::Codec(invalid(0)));
        }
        transition_needs.insert((need.transition_seq, need.stage));
    }
    let mut transition_notes = Vec::new();
    let mut satisfied = BTreeSet::new();
    for item in decoded.transition_items {
        let key = (item.transition_seq, item.stage);
        if !transition_needs.contains(&key) || satisfied.contains(&key) {
            return Err(NoteTimeError::UnexpectedItem {
                variant: VARIANT_TRANSITION_NOTE,
            });
        }
        let note = verify_note(
            PublicationNoteRole::Covering,
            &item.origin,
            &item.signed_note,
            &roster,
            input.pin,
            input.notes,
            item.signed_note_at,
        )?;
        let expected = input
            .transition_needs
            .iter()
            .find(|need| need.transition_seq == item.transition_seq && need.stage == item.stage)
            .ok_or(NoteTimeError::UnexpectedItem {
                variant: VARIANT_TRANSITION_NOTE,
            })?;
        if note.note.tree_size != expected.tree_size || note.note.root != expected.root {
            return Err(scope("transitionCheckpoint", item.signed_note_at));
        }
        if !quorum_is_met(note.quorum) {
            return Err(NoteTimeError::WitnessQuorumNotMet);
        }
        satisfied.insert(key);
        transition_notes.push(VerifiedTransitionNote {
            transition_seq: item.transition_seq,
            stage: item.stage,
            note,
        });
    }
    if satisfied != transition_needs {
        return Err(NoteTimeError::MissingItem {
            variant: VARIANT_TRANSITION_NOTE,
        });
    }

    let intake_refs = decoded.intake_items.iter().collect::<Vec<_>>();
    let freshness = evaluate_freshness(
        &intake_refs,
        &roster,
        input,
        algorithm,
        covering_note.note.digest32,
    )?;

    let time_complete = !input.time_bindings.is_empty() && missing_time_refs.is_empty();
    let publication_covers_time = input.publication_coverage.is_some_and(|coverage| {
        coverage.covers_time_checkpoints(&covering_note.note, input.time_bindings)
    });
    let time_tier =
        if quorum_is_met(covering_note.quorum) && time_complete && publication_covers_time {
            TimeTier::OperatorBoundedTime
        } else {
            TimeTier::Unknown
        };
    Ok(VerifiedNoteTime {
        capsule_binding,
        roster,
        witness_quorum: covering_note.quorum,
        covering_note,
        prior_note,
        transition_notes,
        time_materials,
        missing_time_refs,
        freshness,
        time_tier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_wire_test_support::rec_codec as e;

    fn sha384(bytes: &[u8]) -> Vec<u8> {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes)
            .as_ref()
            .to_vec()
    }

    struct NativeSha384;

    impl NativeDigest for NativeSha384 {
        fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
            (algorithm == b"sha384").then(|| sha384(bytes))
        }
    }

    #[test]
    fn consistency_math_accepts_one_to_two_extension_and_rejects_wrong_root() {
        let leaf0 = b"leaf-zero";
        let leaf1 = b"leaf-one";
        let leaf_hash = |leaf: &[u8]| sha384(&[&[0u8], leaf].concat());
        let h0 = leaf_hash(leaf0);
        let h1 = leaf_hash(leaf1);
        let mut node_input = vec![1u8];
        node_input.extend_from_slice(&h0);
        node_input.extend_from_slice(&h1);
        let new_root = sha384(&node_input);
        let native = NativeSha384;
        verify_consistency_math(
            &native,
            HashAlg::Sha384,
            1,
            2,
            &h0,
            &new_root,
            std::slice::from_ref(&h1),
        )
        .unwrap();
        let mut wrong_root = new_root.clone();
        wrong_root[0] ^= 1;
        assert!(matches!(
            verify_consistency_math(&native, HashAlg::Sha384, 1, 2, &h0, &wrong_root, &[h1]),
            Err(NoteTimeError::ScopeMismatch {
                field: "consistencyRoot",
                ..
            })
        ));
    }

    #[test]
    fn nested_ticket_decode_offsets_are_rebased_to_the_item() {
        let bytes = [
            e::b(b""),
            e::b(b"ticket"),
            e::b(b"stop"),
            e::list(&[]),
            e::b(b"path"),
        ]
        .concat();
        let span = pqvcs_server_foundation::rec_codec::Span {
            bytes: &bytes,
            start: 0,
        };
        let error = decode_ticket_item(span).unwrap_err();
        assert_eq!(error.offset, 4);
    }
}
