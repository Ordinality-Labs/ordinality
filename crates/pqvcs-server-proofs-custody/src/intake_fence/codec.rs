use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_u64, HashAlg, Reader, RecordError, RecordErrorKind,
    SignedHeader, Span, TypedId, MAX_RECORD_BYTES,
};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;

/// `(algorithmBytes, digestBytes)` in the representation used by authority-event bodies.
pub type HeaderId = (Vec<u8>, Vec<u8>);
/// `(causeSeq, causeHeader)` replay evidence.
pub type Cause = (u64, HeaderId);
pub(super) type KeyComponent<'a> = (&'a [u8], &'a [u8]);

/// Exact monitor-ticket signing context.
pub const TICKET_CONTEXT: &[u8] = b"ord/ticket/1\0";
/// Exact intake nonce-response signing context.
pub const INTAKE_CONTEXT: &[u8] = b"ord/intake/1\0";
/// Exact fence-floor signing context.
pub const FLOOR_CONTEXT: &[u8] = b"ord/floor/1\0";
/// Exact restart floor-read signing context.
pub const FLOOR_READ_CONTEXT: &[u8] = b"ord/floor-read/1\0";

pub(super) const ALG_MLDSA87: &[u8] = b"ML-DSA-87";
pub(super) const ALG_ECDSA_P384: &[u8] = b"ECDSA-P384";
pub(super) const ALG_COMPOSITE_RFC: &[u8] = b"id-MLDSA87-ECDSA-P384-SHA512";
pub(super) const ALG_COMPOSITE_INTERIM: &[u8] = b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512";
pub(super) const MLDSA_PUBLIC_BYTES: usize = 2_592;
pub(super) const COMPOSITE_PUBLIC_BYTES: usize = 2_689;

pub(super) const MAX_LEAF_BYTES: usize = 8 + 20 + 3 * (10 + 68);
#[doc(hidden)]
pub const MAX_DIGEST_WIDTH: usize = 64;
pub(super) const MAX_STOP_PAYLOAD_BYTES: usize = MAX_RECORD_BYTES;
#[doc(hidden)]
pub const MAX_DENY_PACKAGES: usize = 64;
pub(super) const MIN_DENY_PACKAGE_BYTES: usize = 8 + 52 + 4 + 4;

pub(super) fn invalid(offset: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, offset)
}

pub(super) fn malformed(offset: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, offset)
}

pub(super) fn add(a: usize, b: usize) -> usize {
    a.saturating_add(b)
}

pub(super) fn end_u(offset: usize) -> usize {
    add(offset, 7)
}

pub(super) fn content_after_prefix(offset: usize) -> usize {
    add(offset, 4)
}

pub(super) fn id_encoded_len(id: &TypedId) -> usize {
    add(add(4, id.alg.name().len()), add(4, id.digest.len()))
}

pub(super) fn sh_encoded_len(header: &SignedHeader) -> usize {
    let profile_len = match header.profile {
        pqvcs_server_foundation::config::Profile::Default => b"pqvcs-profile-default-v1".len(),
        pqvcs_server_foundation::config::Profile::Strict => b"pqvcs-profile-strict-v1".len(),
    };
    let keys = header.key_ids.len().saturating_mul(52);
    add(
        add(add(4, profile_len), add(4, header.algorithm.len())),
        add(4, keys),
    )
}

pub(super) fn write_d(out: &mut Vec<u8>, value: &[u8; 16]) -> Result<(), RecordError> {
    put_b(out, value)
}

pub(super) fn write_k(out: &mut Vec<u8>, value: &[u8; 48]) -> Result<(), RecordError> {
    put_b(out, value)
}

pub(super) fn hash_width_ok(bytes: &[u8]) -> bool {
    bytes.len() == HashAlg::Sha384.width() || bytes.len() == HashAlg::Sha512.width()
}

pub(super) fn validate_hash_b(span: Span<'_>) -> Result<Vec<u8>, RecordError> {
    if hash_width_ok(span.bytes) {
        Ok(span.bytes.to_vec())
    } else {
        Err(invalid(span.start))
    }
}

/// A canonical intake-tree leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeLeaf {
    /// Zero-based serial and Merkle leaf index.
    pub serial: u64,
    /// Stopped lineage.
    pub lineage: [u8; 16],
    /// Exact stop payload object ID.
    pub stop_payload: TypedId,
    /// Exact issue journal head object ID.
    pub issue_j_head: TypedId,
    /// Exact governing policy object ID.
    pub policy: TypedId,
}

impl IntakeLeaf {
    /// Decodes exactly one leaf payload, requiring no trailing bytes.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        let leaf = Self::read(&mut r)?;
        r.finish()?;
        Ok(leaf)
    }

    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self, RecordError> {
        Ok(Self {
            serial: r.u64()?,
            lineage: r.d()?,
            stop_payload: r.id()?,
            issue_j_head: r.id()?,
            policy: r.id()?,
        })
    }

    #[doc(hidden)]
    pub fn build(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        put_u64(&mut out, self.serial);
        write_d(&mut out, &self.lineage)?;
        put_id(&mut out, &self.stop_payload)?;
        put_id(&mut out, &self.issue_j_head)?;
        put_id(&mut out, &self.policy)?;
        Ok(out)
    }

    /// Encodes the canonical leaf bytes, refusing a value the decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let out = self.build()?;
        Self::decode(&out)?;
        Ok(out)
    }

    pub(super) fn encoded_len(&self) -> usize {
        add(
            28,
            add(
                id_encoded_len(&self.stop_payload),
                add(
                    id_encoded_len(&self.issue_j_head),
                    id_encoded_len(&self.policy),
                ),
            ),
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct TicketOffsets {
    pub(super) domain: usize,
    pub(super) account: usize,
    pub(super) operator: usize,
    pub(super) roster_epoch: usize,
    pub(super) new_root: usize,
}

impl TicketOffsets {
    pub(super) fn of(ticket: &MonitorTicket) -> Self {
        let mut at = add(TICKET_CONTEXT.len(), sh_encoded_len(&ticket.header));
        let domain = content_after_prefix(at);
        at = add(at, 20);
        let account = content_after_prefix(at);
        at = add(at, 20);
        let operator = content_after_prefix(at);
        at = add(at, 20);
        let roster_epoch = end_u(at);
        at = add(at, 8);
        let leaf_len = ticket.leaf.encoded_len();
        at = add(at, add(4, leaf_len));
        at = add(at, 8);
        let new_root = content_after_prefix(at);
        Self {
            domain,
            account,
            operator,
            roster_epoch,
            new_root,
        }
    }
}

/// A decoded monitor intake ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorTicket {
    /// Signed header.
    pub header: SignedHeader,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Account owning the intake tree.
    pub account: [u8; 16],
    /// Witness/monitor operator.
    pub operator: [u8; 16],
    /// Roster epoch in which the operator signed.
    pub roster_epoch: u64,
    /// Canonical intake leaf.
    pub leaf: IntakeLeaf,
    /// New intake tree size, exactly `leaf.serial + 1`.
    pub new_size: u64,
    /// New intake root.
    pub new_root: TypedId,
}

impl MonitorTicket {
    /// Decodes exactly one ticket signing payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TICKET_CONTEXT)?;
        let header = r.signed_header()?;
        let domain = r.d()?;
        let account = r.d()?;
        let operator = r.d()?;
        let roster_epoch = r.u64()?;
        let leaf_span = r.b_max(MAX_LEAF_BYTES)?;
        let mut nested = Reader::within(leaf_span);
        let leaf = IntakeLeaf::read(&mut nested)?;
        nested.finish()?;
        let size_at = r.pos();
        let new_size = r.u64()?;
        let want = leaf
            .serial
            .checked_add(1)
            .ok_or_else(|| invalid(end_u(size_at)))?;
        if new_size != want {
            return Err(invalid(end_u(size_at)));
        }
        let new_root = r.id()?;
        r.finish()?;
        Ok(Self {
            header,
            domain,
            account,
            operator,
            roster_epoch,
            leaf,
            new_size,
            new_root,
        })
    }

    #[doc(hidden)]
    pub fn build(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(TICKET_CONTEXT);
        self.header.encode(&mut out)?;
        write_d(&mut out, &self.domain)?;
        write_d(&mut out, &self.account)?;
        write_d(&mut out, &self.operator)?;
        put_u64(&mut out, self.roster_epoch);
        put_b(&mut out, &self.leaf.build()?)?;
        put_u64(&mut out, self.new_size);
        put_id(&mut out, &self.new_root)?;
        Ok(out)
    }

    /// Encodes the canonical signing payload, refusing a value the decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let out = self.build()?;
        Self::decode(&out)?;
        Ok(out)
    }

    /// Decodes `S(ticket)` and checks that package algorithm and header agree.
    pub fn decode_signed(input: &[u8]) -> Result<Signed<Self>, RecordError> {
        decode_signed_role(input, TICKET_CONTEXT, Self::decode)
    }

    /// Encodes `S(ticket)` from the canonical payload and caller signature.
    pub fn encode_signed(&self, signature: &[u8]) -> Result<Vec<u8>, RecordError> {
        encode_signed_role(&self.encode()?, &self.header.algorithm, signature)
    }
}

/// A decoded intake nonce response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeResponse {
    /// Signed header.
    pub header: SignedHeader,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Witness/monitor operator.
    pub operator: [u8; 16],
    /// Account owning the intake tree.
    pub account: [u8; 16],
    /// Stopped lineage.
    pub lineage: [u8; 16],
    /// Roster epoch.
    pub roster_epoch: u64,
    /// One-use challenge nonce.
    pub nonce: [u8; 16],
    /// Observed intake tree size.
    pub intake_size: u64,
    /// Observed intake root.
    pub intake_root: TypedId,
    /// Exactly 32 bytes of note digest.
    pub note_digest32: [u8; 32],
    /// Issuing journal head.
    pub j_head: TypedId,
    /// Issuing journal cut size.
    pub cut_size: u64,
    /// Issuing journal cut root.
    pub cut_root: TypedId,
    /// Governing policy.
    pub policy: TypedId,
    /// Observation interval lower bound, milliseconds.
    pub lo_ms: u64,
    /// Observation interval upper bound, milliseconds.
    pub hi_ms: u64,
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct IntakeOffsets {
    pub(super) domain: usize,
    pub(super) operator: usize,
    #[doc(hidden)]
    pub account: usize,
    pub(super) lineage: usize,
    pub(super) roster_epoch: usize,
    #[doc(hidden)]
    pub nonce: usize,
    pub(super) intake_root: usize,
    #[doc(hidden)]
    pub note_digest: usize,
    #[doc(hidden)]
    pub j_head: usize,
    #[doc(hidden)]
    pub cut_size: usize,
    #[doc(hidden)]
    pub cut_root: usize,
    pub(super) policy: usize,
}

impl IntakeOffsets {
    #[doc(hidden)]
    pub fn of(response: &IntakeResponse) -> Self {
        let mut at = add(INTAKE_CONTEXT.len(), sh_encoded_len(&response.header));
        let domain = content_after_prefix(at);
        at = add(at, 20);
        let operator = content_after_prefix(at);
        at = add(at, 20);
        let account = content_after_prefix(at);
        at = add(at, 20);
        let lineage = content_after_prefix(at);
        at = add(at, 20);
        let roster_epoch = end_u(at);
        at = add(at, 8);
        let nonce = content_after_prefix(at);
        at = add(at, 20);
        at = add(at, 8);
        let intake_root = content_after_prefix(at);
        at = add(at, id_encoded_len(&response.intake_root));
        let note_digest = content_after_prefix(at);
        at = add(at, 36);
        let j_head = content_after_prefix(at);
        at = add(at, id_encoded_len(&response.j_head));
        let cut_size = end_u(at);
        at = add(at, 8);
        let cut_root = content_after_prefix(at);
        at = add(at, id_encoded_len(&response.cut_root));
        let policy = content_after_prefix(at);
        Self {
            domain,
            operator,
            account,
            lineage,
            roster_epoch,
            nonce,
            intake_root,
            note_digest,
            j_head,
            cut_size,
            cut_root,
            policy,
        }
    }
}

impl IntakeResponse {
    /// Decodes exactly one nonce-response signing payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(INTAKE_CONTEXT)?;
        let header = r.signed_header()?;
        let domain = r.d()?;
        let operator = r.d()?;
        let account = r.d()?;
        let lineage = r.d()?;
        let roster_epoch = r.u64()?;
        let nonce = r.d()?;
        let intake_size = r.u64()?;
        let intake_root = r.id()?;
        let note_span = r.b_exact(32)?;
        let mut note_digest32 = [0u8; 32];
        note_digest32.copy_from_slice(note_span.bytes);
        let j_head = r.id()?;
        let cut_size = r.u64()?;
        let cut_root = r.id()?;
        let policy = r.id()?;
        let lo_at = r.pos();
        let lo_ms = r.u64()?;
        let hi_at = r.pos();
        let hi_ms = r.u64()?;
        if lo_ms > hi_ms {
            return Err(invalid(end_u(hi_at.max(lo_at))));
        }
        r.finish()?;
        Ok(Self {
            header,
            domain,
            operator,
            account,
            lineage,
            roster_epoch,
            nonce,
            intake_size,
            intake_root,
            note_digest32,
            j_head,
            cut_size,
            cut_root,
            policy,
            lo_ms,
            hi_ms,
        })
    }

    #[doc(hidden)]
    pub fn build(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(INTAKE_CONTEXT);
        self.header.encode(&mut out)?;
        write_d(&mut out, &self.domain)?;
        write_d(&mut out, &self.operator)?;
        write_d(&mut out, &self.account)?;
        write_d(&mut out, &self.lineage)?;
        put_u64(&mut out, self.roster_epoch);
        write_d(&mut out, &self.nonce)?;
        put_u64(&mut out, self.intake_size);
        put_id(&mut out, &self.intake_root)?;
        put_b(&mut out, &self.note_digest32)?;
        put_id(&mut out, &self.j_head)?;
        put_u64(&mut out, self.cut_size);
        put_id(&mut out, &self.cut_root)?;
        put_id(&mut out, &self.policy)?;
        put_u64(&mut out, self.lo_ms);
        put_u64(&mut out, self.hi_ms);
        Ok(out)
    }

    /// Encodes the canonical signing payload, refusing a value the decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let out = self.build()?;
        Self::decode(&out)?;
        Ok(out)
    }

    /// Decodes `S(nonce response)` and checks package/header agreement.
    pub fn decode_signed(input: &[u8]) -> Result<Signed<Self>, RecordError> {
        decode_signed_role(input, INTAKE_CONTEXT, Self::decode)
    }

    /// Encodes `S(nonce response)`.
    pub fn encode_signed(&self, signature: &[u8]) -> Result<Vec<u8>, RecordError> {
        encode_signed_role(&self.encode()?, &self.header.algorithm, signature)
    }
}

/// Which operational role a signed payload has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SigningRole {
    /// `ord/ticket/1`.
    Ticket,
    /// `ord/intake/1`.
    IntakeResponse,
    /// `ord/floor/1`.
    FloorStatement,
    /// `ord/floor-read/1`.
    FloorReadResponse,
}

/// Classifies exact operational payload bytes by their complete context.
pub fn signing_role(payload: &[u8]) -> Option<SigningRole> {
    if payload.starts_with(TICKET_CONTEXT) {
        Some(SigningRole::Ticket)
    } else if payload.starts_with(INTAKE_CONTEXT) {
        Some(SigningRole::IntakeResponse)
    } else if payload.starts_with(FLOOR_READ_CONTEXT) {
        Some(SigningRole::FloorReadResponse)
    } else if payload.starts_with(FLOOR_CONTEXT) {
        Some(SigningRole::FloorStatement)
    } else {
        None
    }
}

/// A decoded `S(payload)` package with its typed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed<T> {
    /// Typed payload.
    pub payload: T,
    /// Exact canonical payload bytes inside `S`.
    pub payload_bytes: Vec<u8>,
    /// Signature algorithm bytes, equal to `payload.header.algorithm` where applicable.
    pub algorithm: Vec<u8>,
    /// Opaque signature bytes.
    pub signature: Vec<u8>,
}

#[doc(hidden)]
pub fn encode_signed_role(
    payload: &[u8],
    algorithm: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, RecordError> {
    if algorithm.is_empty() || signature.is_empty() || signature.len() > MAX_SIGNATURE_BYTES {
        return Err(invalid(0));
    }
    let mut out = Vec::new();
    put_b(&mut out, payload)?;
    put_b(&mut out, algorithm)?;
    put_b(&mut out, signature)?;
    Ok(out)
}

pub(super) fn decode_signed_role<T>(
    input: &[u8],
    context: &[u8],
    decode: fn(&[u8]) -> Result<T, RecordError>,
) -> Result<Signed<T>, RecordError> {
    check_record_size(input)?;
    let mut r = Reader::new(input);
    let payload_span = r.b_max(MAX_RECORD_BYTES)?;
    let alg_span = r.b()?;
    if alg_span.bytes.is_empty() {
        return Err(invalid(alg_span.start));
    }
    let sig_span = r.b_max(MAX_SIGNATURE_BYTES)?;
    if sig_span.bytes.is_empty() {
        return Err(invalid(sig_span.start));
    }
    r.finish()?;
    let payload = decode(payload_span.bytes).map_err(|mut error| {
        error.offset = payload_span.start.saturating_add(error.offset);
        error
    })?;
    if !payload_span.bytes.starts_with(context) {
        return Err(RecordError::new(RecordErrorKind::UnknownRecord, 0));
    }
    let payload_algorithm = payload_algorithm(&payload_span, context)?;
    if payload_algorithm != alg_span.bytes {
        return Err(invalid(alg_span.start));
    }
    Ok(Signed {
        payload,
        payload_bytes: payload_span.bytes.to_vec(),
        algorithm: alg_span.bytes.to_vec(),
        signature: sig_span.bytes.to_vec(),
    })
}

pub(super) fn payload_algorithm<'a>(
    span: &Span<'a>,
    context: &[u8],
) -> Result<&'a [u8], RecordError> {
    let mut r = Reader::within(*span);
    r.tag(context)?;
    let _profile = r.b()?;
    r.b().map(|alg| alg.bytes)
}
