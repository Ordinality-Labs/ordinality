use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_u64, Reader, RecordError, RecordErrorKind, Span, TypedId,
    MAX_RECORD_BYTES,
};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_proofs_custody::intake_fence::{
    DenyPackage, IntakeLeaf, IntakeResponse, MonitorTicket, Signed,
};

use super::verify::rebase_record_error;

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
pub(super) const VARIANT_RESERVED_ROSTER_TRANSITION: u64 = 6;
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
pub(super) const SHA256_LEN: usize = 32;

pub(super) fn invalid(offset: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, offset)
}

pub(super) fn malformed(offset: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, offset)
}

pub(super) fn end_u(offset: usize) -> usize {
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

#[doc(hidden)]
pub fn decode_ticket_item(item: Span<'_>) -> Result<TicketEvidence, RecordError> {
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
