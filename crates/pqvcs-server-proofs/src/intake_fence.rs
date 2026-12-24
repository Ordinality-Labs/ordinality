//! Monitor intake tickets, nonce responses, stop-disposition indexing and
//! fence floor statements (task 1.72).
//!
//! The operational statements are exactly the signed inputs of design.md
//! "Operational signing inputs":
//!
//! ```text
//! ord/ticket/1\0 || SH || D(domain) || D(account) || D(operator)
//!   || U(rosterEpoch) || B(leaf) || U(newSize) || ID(newRoot)
//!
//! ord/intake/1\0 || SH || D(domain) || D(operator) || D(account)
//!   || D(lineage) || U(rosterEpoch) || D(nonce) || U(intakeSize)
//!   || ID(intakeRoot) || B(noteDigest32) || ID(Jhead) || U(cutSize)
//!   || ID(cutRoot) || ID(policy) || U(lo_ms) || U(hi_ms)
//!
//! leaf = U(serial) || D(lineage) || ID(stopPayload) || ID(issueJHead)
//!        || ID(policy)
//!
//! ord/floor/1\0 || SH || D(operator) || D(domain) || U(f) || B(denyHash)
//!   || U(oldCount) || U(oldEnd) || B(oldRoot)
//! ```
//!
//! `ord/floor-read/1\0` is the restart floor-read form: the same fields as a
//! floor statement, followed by `D(nonce)`. Tickets, intake responses, floor
//! statements and floor-read responses are distinct roles. Their signed bytes
//! are exchanged as `S(payload) = B(payload) || B(algorithm) || B(signature)`;
//! the outer algorithm must equal the algorithm named by `SH`. This module
//! checks structure, binding, freshness and causal consistency only: actual
//! signature verification and nonce consumption are caller duties.
//!
//! A ticket is evidence of independent observation only. It is not a server
//! `Received`, not a land receipt, and not a promise of resolution. A floor
//! statement is a fence object and is never ticket evidence. The dictionary
//! here is a role-indexed verifier view, not a new exported wire object: the
//! approved table has no dictionary row, so this module deliberately invents
//! no bytes for it. Entries are canonically sorted by account, serial, operator
//! and roster epoch.
//!
//! Deny-entry bytes are the immutable entries whose hash a floor statement
//! binds:
//!
//! ```text
//! D(domain) || U(f) || B(prevDenyHash) || U(oldCount) || U(oldEnd)
//!   || B(oldRoot) || D(account) || D(target) || U(expected) || U(installed)
//!   || B(stopPayload) || L(package)
//! package = U(role) || K(signer) || B(sigAlg) || B(sig)
//! ```
//!
//! Genesis (`f = 0`) has an empty previous hash; every later entry has a
//! 48- or 64-byte previous digest. `installed` must be `expected + 1` and
//! packages are sorted by `(role, signer)` and unique. Roles 1 through 9 and
//! 11 are accepted; role 10 remains reserved. Chain verification is supplied
//! by [`check_floor_entry`] using a caller-supplied native digest.
//!
//! Assumptions where the design is silent: `noteDigest32` is exactly 32 bytes,
//! `lo_ms <= hi_ms` is part of the canonical response, and unsigned integer
//! offsets in verifier errors are the decisive byte in the response payload.
//! The ticket serial is the zero-based leaf index, so canonical ticket decode
//! requires `newSize == serial + 1`; the first serial is therefore 0.
//!
//! The disposition verifier implements the exact causal priority: outcome 1
//! (installation), then outcome 2 (target supersession/terminal transition),
//! then outcome 3 (issuer disqualification before install). Outcome 3 is never
//! a cleanup path for an already durable denial, installed claim, alert or
//! recovery fence; mere suspension that retains sibling-stop or stop-only
//! rights does not qualify; clock-only expiry does not qualify.

use std::collections::BTreeMap;
use std::fmt;

use crate::external_pin::PinMismatch;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, HashAlg, Reader, RecordError,
    RecordErrorKind, SignedHeader, Span, TypedId, MAX_RECORD_BYTES,
};
use pqvcs_server_identity::authority_event::StopDisposition;
use pqvcs_server_identity::identity_replay::{KeyIdDerivation, NativeDigest};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_wire::signer_roster::Roster;

/// `(algorithmBytes, digestBytes)` in the representation used by authority-event bodies.
pub type HeaderId = (Vec<u8>, Vec<u8>);
/// `(causeSeq, causeHeader)` replay evidence.
pub type Cause = (u64, HeaderId);
type KeyComponent<'a> = (&'a [u8], &'a [u8]);

/// Exact monitor-ticket signing context.
pub const TICKET_CONTEXT: &[u8] = b"ord/ticket/1\0";
/// Exact intake nonce-response signing context.
pub const INTAKE_CONTEXT: &[u8] = b"ord/intake/1\0";
/// Exact fence-floor signing context.
pub const FLOOR_CONTEXT: &[u8] = b"ord/floor/1\0";
/// Exact restart floor-read signing context.
pub const FLOOR_READ_CONTEXT: &[u8] = b"ord/floor-read/1\0";

const ALG_MLDSA87: &[u8] = b"ML-DSA-87";
const ALG_ECDSA_P384: &[u8] = b"ECDSA-P384";
const ALG_COMPOSITE_RFC: &[u8] = b"id-MLDSA87-ECDSA-P384-SHA512";
const ALG_COMPOSITE_INTERIM: &[u8] = b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512";
const MLDSA_PUBLIC_BYTES: usize = 2_592;
const COMPOSITE_PUBLIC_BYTES: usize = 2_689;

const MAX_LEAF_BYTES: usize = 8 + 20 + 3 * (10 + 68);
const MAX_DIGEST_WIDTH: usize = 64;
const MAX_STOP_PAYLOAD_BYTES: usize = MAX_RECORD_BYTES;
const MAX_DENY_PACKAGES: usize = 64;
const MIN_DENY_PACKAGE_BYTES: usize = 8 + 52 + 4 + 4;

fn invalid(offset: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, offset)
}

fn malformed(offset: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, offset)
}

fn add(a: usize, b: usize) -> usize {
    a.saturating_add(b)
}

fn end_u(offset: usize) -> usize {
    add(offset, 7)
}

fn content_after_prefix(offset: usize) -> usize {
    add(offset, 4)
}

fn id_encoded_len(id: &TypedId) -> usize {
    add(add(4, id.alg.name().len()), add(4, id.digest.len()))
}

fn sh_encoded_len(header: &SignedHeader) -> usize {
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

fn write_d(out: &mut Vec<u8>, value: &[u8; 16]) -> Result<(), RecordError> {
    put_b(out, value)
}

fn write_k(out: &mut Vec<u8>, value: &[u8; 48]) -> Result<(), RecordError> {
    put_b(out, value)
}

fn hash_width_ok(bytes: &[u8]) -> bool {
    bytes.len() == HashAlg::Sha384.width() || bytes.len() == HashAlg::Sha512.width()
}

fn validate_hash_b(span: Span<'_>) -> Result<Vec<u8>, RecordError> {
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

    fn read(r: &mut Reader<'_>) -> Result<Self, RecordError> {
        Ok(Self {
            serial: r.u64()?,
            lineage: r.d()?,
            stop_payload: r.id()?,
            issue_j_head: r.id()?,
            policy: r.id()?,
        })
    }

    fn build(&self) -> Result<Vec<u8>, RecordError> {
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

    fn encoded_len(&self) -> usize {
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
struct TicketOffsets {
    domain: usize,
    account: usize,
    operator: usize,
    roster_epoch: usize,
    new_root: usize,
}

impl TicketOffsets {
    fn of(ticket: &MonitorTicket) -> Self {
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

    fn build(&self) -> Result<Vec<u8>, RecordError> {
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
struct IntakeOffsets {
    domain: usize,
    operator: usize,
    account: usize,
    lineage: usize,
    roster_epoch: usize,
    nonce: usize,
    intake_root: usize,
    note_digest: usize,
    j_head: usize,
    cut_size: usize,
    cut_root: usize,
    policy: usize,
}

impl IntakeOffsets {
    fn of(response: &IntakeResponse) -> Self {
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

    fn build(&self) -> Result<Vec<u8>, RecordError> {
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

fn encode_signed_role(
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

fn decode_signed_role<T>(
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

fn payload_algorithm<'a>(span: &Span<'a>, context: &[u8]) -> Result<&'a [u8], RecordError> {
    let mut r = Reader::within(*span);
    r.tag(context)?;
    let _profile = r.b()?;
    r.b().map(|alg| alg.bytes)
}

/// A canonical unsigned stop payload package in a deny entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DenyPackage {
    /// Signature role: 1..=9 or 11.
    pub role: u64,
    /// Signer Key_ID.
    pub signer: [u8; 48],
    /// Signature algorithm.
    pub algorithm: Vec<u8>,
    /// Opaque signature bytes.
    pub signature: Vec<u8>,
}

impl DenyPackage {
    fn read(r: &mut Reader<'_>) -> Result<Self, RecordError> {
        let role_at = r.pos();
        let role = r.u64()?;
        if !((1..=9).contains(&role) || role == 11) {
            return Err(invalid(end_u(role_at)));
        }
        let signer = r.k()?;
        let algorithm_span = r.b()?;
        if algorithm_span.bytes.is_empty() {
            return Err(invalid(algorithm_span.start));
        }
        let signature_span = r.b_max(MAX_SIGNATURE_BYTES)?;
        if signature_span.bytes.is_empty() {
            return Err(invalid(signature_span.start));
        }
        Ok(Self {
            role,
            signer,
            algorithm: algorithm_span.bytes.to_vec(),
            signature: signature_span.bytes.to_vec(),
        })
    }

    #[cfg(test)]
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_u64(out, self.role);
        write_k(out, &self.signer)?;
        put_b(out, &self.algorithm)?;
        put_b(out, &self.signature)
    }

    fn encoded_len(&self) -> usize {
        add(
            MIN_DENY_PACKAGE_BYTES,
            add(self.algorithm.len(), self.signature.len()),
        )
    }

    fn encode_validated_into(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        let role_at = out.len();
        if !((1..=9).contains(&self.role) || self.role == 11) {
            return Err(invalid(end_u(role_at)));
        }
        put_u64(out, self.role);
        write_k(out, &self.signer)?;
        let algorithm_start = content_after_prefix(out.len());
        if self.algorithm.is_empty() {
            return Err(invalid(algorithm_start));
        }
        put_b(out, &self.algorithm)?;
        let signature_prefix = out.len();
        let signature_start = content_after_prefix(signature_prefix);
        if self.signature.len() > MAX_SIGNATURE_BYTES {
            return Err(malformed(signature_prefix));
        }
        if self.signature.is_empty() {
            return Err(invalid(signature_start));
        }
        put_b(out, &self.signature)
    }
}

/// An immutable recovery-fence deny entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyEntry {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Monotone fence generation.
    pub fence: u64,
    /// Empty for fence zero, otherwise the native digest of the previous entry.
    pub prev_hash: Vec<u8>,
    /// Old HWM count.
    pub old_count: u64,
    /// Old HWM end position.
    pub old_end: u64,
    /// Old HWM root, 48 or 64 bytes.
    pub old_root: Vec<u8>,
    /// Account owning the stopped lineage.
    pub account: [u8; 16],
    /// Issuer lineage whose validated authority installed this stop.
    pub issuer: [u8; 16],
    /// Stopped lineage.
    pub target: [u8; 16],
    /// Expected stop generation.
    pub expected: u64,
    /// Installed stop generation; exactly `expected + 1`.
    pub installed: u64,
    /// Exact unsigned stop payload.
    pub stop_payload: Vec<u8>,
    /// Detached original signatures sorted by `(role, signer)`.
    pub packages: Vec<DenyPackage>,
}

impl DenyEntry {
    /// Decodes exactly one immutable deny entry.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        let domain = r.d()?;
        let fence = r.u64()?;
        let prev_span = r.b_max(MAX_DIGEST_WIDTH)?;
        if fence == 0 {
            if !prev_span.bytes.is_empty() {
                return Err(invalid(prev_span.start));
            }
        } else if !hash_width_ok(prev_span.bytes) {
            return Err(invalid(prev_span.start));
        }
        let old_count = r.u64()?;
        let old_end = r.u64()?;
        let old_root = validate_hash_b(r.b_max(MAX_DIGEST_WIDTH)?)?;
        let account = r.d()?;
        let issuer = r.d()?;
        let target = r.d()?;
        let expected = r.u64()?;
        let installed_at = r.pos();
        let installed = r.u64()?;
        if expected.checked_add(1) != Some(installed) {
            return Err(invalid(end_u(installed_at)));
        }
        let stop_span = r.b_max(MAX_STOP_PAYLOAD_BYTES)?;
        if stop_span.bytes.is_empty() {
            return Err(invalid(stop_span.start));
        }
        let count_at = r.pos();
        let count = r.count(MIN_DENY_PACKAGE_BYTES)?;
        if count == 0 {
            return Err(invalid(count_at));
        }
        if count > MAX_DENY_PACKAGES {
            return Err(malformed(count_at));
        }
        let mut packages = Vec::new();
        for _ in 0..count {
            let at = r.pos();
            let package = DenyPackage::read(&mut r)?;
            if packages
                .last()
                .is_some_and(|prev: &DenyPackage| prev >= &package)
            {
                return Err(invalid(at));
            }
            packages.push(package);
        }
        r.finish()?;
        Ok(Self {
            domain,
            fence,
            prev_hash: prev_span.bytes.to_vec(),
            old_count,
            old_end,
            old_root,
            account,
            issuer,
            target,
            expected,
            installed,
            stop_payload: stop_span.bytes.to_vec(),
            packages,
        })
    }

    #[cfg(test)]
    fn build(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        write_d(&mut out, &self.domain)?;
        put_u64(&mut out, self.fence);
        put_b(&mut out, &self.prev_hash)?;
        put_u64(&mut out, self.old_count);
        put_u64(&mut out, self.old_end);
        put_b(&mut out, &self.old_root)?;
        write_d(&mut out, &self.account)?;
        write_d(&mut out, &self.issuer)?;
        write_d(&mut out, &self.target)?;
        put_u64(&mut out, self.expected);
        put_u64(&mut out, self.installed);
        put_b(&mut out, &self.stop_payload)?;
        put_n(&mut out, self.packages.len())?;
        for package in &self.packages {
            package.encode_into(&mut out)?;
        }
        Ok(out)
    }

    fn encoded_len(&self) -> usize {
        // 4 * D (80) + 5 * U (40) + 3 * B-prefix (12) + N(packages) (4) = 136
        let mut total = add(
            136,
            add(
                self.prev_hash.len(),
                add(self.old_root.len(), self.stop_payload.len()),
            ),
        );
        for package in &self.packages {
            total = add(total, package.encoded_len());
        }
        total
    }

    fn encode_into_inner(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        let total_len = self.encoded_len();
        if total_len > MAX_RECORD_BYTES {
            return Err(malformed(0));
        }
        out.reserve(total_len);
        write_d(out, &self.domain)?;
        put_u64(out, self.fence);

        let prev_prefix = out.len();
        let prev_start = content_after_prefix(prev_prefix);
        if self.prev_hash.len() > MAX_DIGEST_WIDTH {
            return Err(malformed(prev_prefix));
        }
        if self.fence == 0 {
            if !self.prev_hash.is_empty() {
                return Err(invalid(prev_start));
            }
        } else if !hash_width_ok(&self.prev_hash) {
            return Err(invalid(prev_start));
        }
        put_b(out, &self.prev_hash)?;

        put_u64(out, self.old_count);
        put_u64(out, self.old_end);

        let root_prefix = out.len();
        let root_start = content_after_prefix(root_prefix);
        if self.old_root.len() > MAX_DIGEST_WIDTH {
            return Err(malformed(root_prefix));
        }
        if !hash_width_ok(&self.old_root) {
            return Err(invalid(root_start));
        }
        put_b(out, &self.old_root)?;

        write_d(out, &self.account)?;
        write_d(out, &self.issuer)?;
        write_d(out, &self.target)?;
        put_u64(out, self.expected);

        let installed_at = out.len();
        if self.expected.checked_add(1) != Some(self.installed) {
            return Err(invalid(end_u(installed_at)));
        }
        put_u64(out, self.installed);

        let stop_prefix = out.len();
        let stop_start = content_after_prefix(stop_prefix);
        if self.stop_payload.len() > MAX_STOP_PAYLOAD_BYTES {
            return Err(malformed(stop_prefix));
        }
        if self.stop_payload.is_empty() {
            return Err(invalid(stop_start));
        }
        put_b(out, &self.stop_payload)?;

        let count_at = out.len();
        if self.packages.is_empty() {
            return Err(invalid(count_at));
        }
        if self.packages.len() > MAX_DENY_PACKAGES {
            return Err(malformed(count_at));
        }
        put_n(out, self.packages.len())?;

        let mut previous: Option<&DenyPackage> = None;
        for package in &self.packages {
            let at = out.len();
            package.encode_validated_into(out)?;
            if previous.is_some_and(|prev| prev >= package) {
                return Err(invalid(at));
            }
            previous = Some(package);
        }
        Ok(())
    }

    /// Encodes the canonical immutable entry bytes into `out`, clearing any
    /// prior contents and refusing a value the decoder would reject.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        out.clear();
        if let Err(err) = self.encode_into_inner(out) {
            out.clear();
            return Err(err);
        }
        Ok(())
    }

    /// Encodes the canonical immutable entry bytes, refusing a value the decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }
}

/// A decoded fence floor statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorStatement {
    /// Signed header.
    pub header: SignedHeader,
    /// Fence operator.
    pub operator: [u8; 16],
    /// Authority domain.
    pub domain: [u8; 16],
    /// Deny-entry fence generation.
    pub fence: u64,
    /// Native digest of the exact deny-entry bytes.
    pub deny_hash: Vec<u8>,
    /// Old HWM count.
    pub old_count: u64,
    /// Old HWM end.
    pub old_end: u64,
    /// Old HWM root, 48 or 64 bytes.
    pub old_root: Vec<u8>,
}

type FloorFields = (
    SignedHeader,
    [u8; 16],
    [u8; 16],
    u64,
    Vec<u8>,
    u64,
    u64,
    Vec<u8>,
);

impl FloorStatement {
    fn read_after_tag(r: &mut Reader<'_>) -> Result<FloorFields, RecordError> {
        let header = r.signed_header()?;
        let operator = r.d()?;
        let domain = r.d()?;
        let fence = r.u64()?;
        let deny_hash = validate_hash_b(r.b_max(MAX_DIGEST_WIDTH)?)?;
        let old_count = r.u64()?;
        let old_end = r.u64()?;
        let old_root = validate_hash_b(r.b_max(MAX_DIGEST_WIDTH)?)?;
        Ok((
            header, operator, domain, fence, deny_hash, old_count, old_end, old_root,
        ))
    }

    /// Decodes exactly one floor statement payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(FLOOR_CONTEXT)?;
        let (header, operator, domain, fence, deny_hash, old_count, old_end, old_root) =
            Self::read_after_tag(&mut r)?;
        r.finish()?;
        Ok(Self {
            header,
            operator,
            domain,
            fence,
            deny_hash,
            old_count,
            old_end,
            old_root,
        })
    }

    /// Encodes the canonical floor statement payload, refusing a value the decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(FLOOR_CONTEXT);
        self.encode_body(&mut out)?;
        Self::decode(&out)?;
        Ok(out)
    }

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        self.header.encode(out)?;
        write_d(out, &self.operator)?;
        write_d(out, &self.domain)?;
        put_u64(out, self.fence);
        put_b(out, &self.deny_hash)?;
        put_u64(out, self.old_count);
        put_u64(out, self.old_end);
        put_b(out, &self.old_root)
    }

    /// Decodes `S(floor statement)`.
    pub fn decode_signed(input: &[u8]) -> Result<Signed<Self>, RecordError> {
        decode_signed_role(input, FLOOR_CONTEXT, Self::decode)
    }

    /// Encodes `S(floor statement)`.
    pub fn encode_signed(&self, signature: &[u8]) -> Result<Vec<u8>, RecordError> {
        encode_signed_role(&self.encode()?, &self.header.algorithm, signature)
    }
}

/// A restart floor-read response: floor fields plus a one-use nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorReadResponse {
    /// Floor statement fields under the distinct floor-read context.
    pub floor: FloorStatement,
    /// The custodian has no floor head. This is reachability only and never
    /// attests that fence zero exists.
    pub empty: bool,
    /// One-use challenge nonce.
    pub nonce: [u8; 16],
}

impl FloorReadResponse {
    /// Decodes exactly one floor-read response payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(FLOOR_READ_CONTEXT)?;
        let (header, operator, domain, fence, deny_hash, old_count, old_end, old_root) =
            FloorStatement::read_after_tag(&mut r)?;
        let empty = r.u64_in(&[0, 1])? == 1;
        let nonce = r.d()?;
        r.finish()?;
        Ok(Self {
            floor: FloorStatement {
                header,
                operator,
                domain,
                fence,
                deny_hash,
                old_count,
                old_end,
                old_root,
            },
            empty,
            nonce,
        })
    }

    /// Encodes the canonical floor-read response payload, refusing a value the decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(FLOOR_READ_CONTEXT);
        self.floor.encode_body(&mut out)?;
        put_u64(&mut out, u64::from(self.empty));
        write_d(&mut out, &self.nonce)?;
        Self::decode(&out)?;
        Ok(out)
    }

    /// Decodes `S(floor-read response)`.
    pub fn decode_signed(input: &[u8]) -> Result<Signed<Self>, RecordError> {
        decode_signed_role(input, FLOOR_READ_CONTEXT, Self::decode)
    }

    /// Encodes `S(floor-read response)`.
    pub fn encode_signed(&self, signature: &[u8]) -> Result<Vec<u8>, RecordError> {
        encode_signed_role(&self.encode()?, &self.floor.header.algorithm, signature)
    }

    fn nonce_offset(&self) -> usize {
        let mut at = add(FLOOR_READ_CONTEXT.len(), sh_encoded_len(&self.floor.header));
        at = add(at, 40);
        at = add(at, 8);
        at = add(at, add(4, self.floor.deny_hash.len()));
        at = add(at, 16);
        at = add(at, add(4, self.floor.old_root.len()));
        at = add(at, 8);
        content_after_prefix(at)
    }
}

/// Exact verification failure for intake and fence evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Canonical codec refusal.
    Codec(RecordError),
    /// A cut or fence pin differs.
    PinMismatch(PinMismatch),
    /// A scope field differs.
    ScopeMismatch {
        /// Logical field name.
        field: &'static str,
        /// Decisive byte offset in the response payload.
        offset: usize,
    },
    /// The operator is absent from the pinned roster.
    UnknownOperator {
        /// Operator named by the statement.
        operator: [u8; 16],
        /// Operator field offset in the statement payload.
        offset: usize,
    },
    /// The challenge nonce has expired and cannot be consumed now.
    StaleNonce {
        /// Nonce field offset in the response payload.
        offset: usize,
    },
    /// Caller supplied no digest implementation for the native algorithm.
    HasherUnavailable,
    /// A Merkle proof is malformed or too short/long.
    InvalidProof,
    /// A Merkle proof computes a different root.
    RootMismatch,
    /// A deny chain is missing or inconsistent.
    FenceChain,
    /// Stop-disposition causal refusal.
    Disposition(DispositionError),
}

impl From<RecordError> for VerifyError {
    fn from(value: RecordError) -> Self {
        Self::Codec(value)
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => write!(f, "{error}"),
            Self::PinMismatch(error) => write!(
                f,
                "pin mismatch in {} at offset {}",
                error.field, error.offset
            ),
            Self::ScopeMismatch { field, offset } => {
                write!(f, "scope mismatch in {field} at offset {offset}")
            }
            Self::UnknownOperator { .. } => f.write_str("operator is not in the pinned roster"),
            Self::StaleNonce { offset } => write!(f, "stale nonce at offset {offset}"),
            Self::HasherUnavailable => f.write_str("native hasher unavailable"),
            Self::InvalidProof => f.write_str("invalid Merkle inclusion proof"),
            Self::RootMismatch => f.write_str("Merkle inclusion root mismatch"),
            Self::FenceChain => f.write_str("fence deny chain is inconsistent"),
            Self::Disposition(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// External monitor pins shared by ticket and intake-response verification.
#[derive(Debug, Clone, Copy)]
pub struct MonitorPins<'a> {
    /// Independently pinned authority domain.
    pub domain: [u8; 16],
    /// Independently pinned account whose intake tree is checked.
    pub account: [u8; 16],
    /// Externally pinned signer roster.
    pub roster: &'a Roster,
    /// Exact roster epoch.
    pub roster_epoch: u64,
    /// Native intake hash.
    pub native_hash: HashAlg,
    /// Profiles active for the authority domain.
    pub profiles: &'a ProfileSet,
}

fn scope(field: &'static str, offset: usize) -> VerifyError {
    VerifyError::ScopeMismatch { field, offset }
}

fn roster_operator<'a>(
    pins: &MonitorPins<'a>,
    operator: [u8; 16],
    epoch: u64,
    epoch_offset: usize,
    operator_offset: usize,
) -> Result<&'a pqvcs_wire::signer_roster::Operator, VerifyError> {
    if epoch != pins.roster_epoch || pins.roster.epoch != epoch {
        return Err(scope("rosterEpoch", epoch_offset));
    }
    pins.roster
        .operators
        .iter()
        .find(|op| op.id == operator)
        .ok_or(VerifyError::UnknownOperator {
            operator,
            offset: operator_offset,
        })
}

/// Parses the exact typed-key forms admitted by the signed-header profiles and
/// returns `(componentAlgorithm, componentPublicKey)` pairs in header order.
fn typed_key_components(typed_pk: &[u8]) -> Result<Vec<KeyComponent<'_>>, VerifyError> {
    let bad = || VerifyError::ScopeMismatch {
        field: "monitorTypedPK",
        offset: 0,
    };
    let mut r = Reader::new(typed_pk);
    let algorithm = r.b().map_err(|_| bad())?;
    let public = r.b().map_err(|_| bad())?;
    r.finish().map_err(|_| bad())?;
    if algorithm.bytes == ALG_MLDSA87 && public.bytes.len() == MLDSA_PUBLIC_BYTES {
        return Ok(vec![(ALG_MLDSA87, public.bytes)]);
    }
    if (algorithm.bytes == ALG_COMPOSITE_RFC || algorithm.bytes == ALG_COMPOSITE_INTERIM)
        && public.bytes.len() == COMPOSITE_PUBLIC_BYTES
    {
        let Some((pq, traditional)) = public.bytes.split_at_checked(MLDSA_PUBLIC_BYTES) else {
            return Err(bad());
        };
        return Ok(vec![(ALG_MLDSA87, pq), (ALG_ECDSA_P384, traditional)]);
    }
    Err(bad())
}

/// Verifies that the signed header's component Key_IDs are exactly those of
/// the operator's externally pinned monitor typed key. This is key binding
/// only; the signature bytes remain a caller-side cryptographic check.
fn check_monitor_key<K: KeyIdDerivation + ?Sized>(
    header: &SignedHeader,
    operator: &pqvcs_wire::signer_roster::Operator,
    keys: &K,
    offset: usize,
) -> Result<(), VerifyError> {
    let components = typed_key_components(&operator.monitor_pk)?;
    if components.len() != header.key_ids.len() {
        return Err(scope("monitorKey", offset));
    }
    for ((algorithm, public), want) in components.iter().zip(header.key_ids.iter()) {
        let got = keys
            .key_id(algorithm, public)
            .ok_or(VerifyError::HasherUnavailable)?;
        if got != *want {
            return Err(scope("monitorKey", offset));
        }
    }
    Ok(())
}

fn check_ticket_scope<'a>(
    ticket: &MonitorTicket,
    pins: &MonitorPins<'a>,
) -> Result<(TicketOffsets, &'a pqvcs_wire::signer_roster::Operator), VerifyError> {
    ticket.header.admit(pins.profiles)?;
    let offsets = TicketOffsets::of(ticket);
    if ticket.domain != pins.domain {
        return Err(scope("domain", offsets.domain));
    }
    if ticket.account != pins.account {
        return Err(scope("account", offsets.account));
    }
    let operator = roster_operator(
        pins,
        ticket.operator,
        ticket.roster_epoch,
        offsets.roster_epoch,
        offsets.operator,
    )?;
    Ok((offsets, operator))
}

fn hash_native<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    bytes: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    let digest = digester
        .digest(algorithm.name(), bytes)
        .ok_or(VerifyError::HasherUnavailable)?;
    if digest.len() == algorithm.width() {
        Ok(digest)
    } else {
        Err(VerifyError::HasherUnavailable)
    }
}

fn leaf_hash<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    leaf: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    let mut input = Vec::with_capacity(leaf.len().saturating_add(1));
    input.push(0);
    input.extend_from_slice(leaf);
    hash_native(digester, algorithm, &input)
}

fn node_hash<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    left: &[u8],
    right: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    let mut input = Vec::with_capacity(left.len().saturating_add(right.len()).saturating_add(1));
    input.push(1);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    hash_native(digester, algorithm, &input)
}

/// An RFC 9162 inclusion proof for one intake leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    /// Sibling hashes from leaf level upward in RFC 9162 audit-path order.
    pub path: Vec<Vec<u8>>,
}

/// Verifies an RFC 9162 inclusion proof using the caller's native digest.
///
/// The leaf index and tree size are u64 wire values, but the proof length is
/// capped at 64 hashes before allocation-dependent verification because a
/// u64-sized tree has at most 64 levels.
pub fn verify_inclusion<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    leaf_bytes: &[u8],
    index: u64,
    size: u64,
    proof: &InclusionProof,
    root: &[u8],
) -> Result<(), VerifyError> {
    if index >= size || proof.path.len() > 64 {
        return Err(VerifyError::InvalidProof);
    }
    if root.len() != algorithm.width() || proof.path.iter().any(|p| p.len() != algorithm.width()) {
        return Err(VerifyError::InvalidProof);
    }
    let mut running = leaf_hash(digester, algorithm, leaf_bytes)?;
    let mut f = index;
    let mut s = size.saturating_sub(1);
    for sibling in &proof.path {
        if s == 0 {
            return Err(VerifyError::InvalidProof);
        }
        if !f.is_multiple_of(2) || f == s {
            running = node_hash(digester, algorithm, sibling, &running)?;
            while f.is_multiple_of(2) && f != 0 {
                f = f.checked_div(2).unwrap_or(0);
                s = s.checked_div(2).unwrap_or(0);
            }
        } else {
            running = node_hash(digester, algorithm, &running, sibling)?;
        }
        f = f.checked_div(2).unwrap_or(0);
        s = s.checked_div(2).unwrap_or(0);
    }
    if s != 0 {
        return Err(VerifyError::InvalidProof);
    }
    if running == root {
        Ok(())
    } else {
        Err(VerifyError::RootMismatch)
    }
}

/// Verifies a decoded ticket against external pins and its inclusion proof.
///
/// This verifies exact binding and Merkle evidence, not the signature itself.
pub fn verify_ticket<D: NativeDigest + ?Sized, K: KeyIdDerivation + ?Sized>(
    ticket: &MonitorTicket,
    pins: &MonitorPins<'_>,
    proof: &InclusionProof,
    digester: &D,
    keys: &K,
) -> Result<(), VerifyError> {
    let (offsets, operator) = check_ticket_scope(ticket, pins)?;
    check_monitor_key(&ticket.header, operator, keys, offsets.operator)?;
    if ticket.new_root.alg != pins.native_hash {
        return Err(scope("newRoot", offsets.new_root));
    }
    let leaf = ticket.leaf.encode()?;
    verify_inclusion(
        digester,
        pins.native_hash,
        &leaf,
        ticket.leaf.serial,
        ticket.new_size,
        proof,
        &ticket.new_root.digest,
    )
}

/// Exact challenge and cut pins for a nonce response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeChallenge {
    /// Expected lineage.
    pub lineage: [u8; 16],
    /// Expected one-use nonce.
    pub nonce: [u8; 16],
    /// Exact note digest.
    pub note_digest32: [u8; 32],
    /// Exact journal head ID.
    pub j_head: TypedId,
    /// Exact journal cut size.
    pub cut_size: u64,
    /// Exact journal cut root.
    pub cut_root: TypedId,
    /// Exact governing policy ID.
    pub policy: TypedId,
    /// Expiration deadline in milliseconds; the nonce is stale at this time.
    pub expires_ms: u64,
}

fn pin(field: &'static str, offset: usize) -> VerifyError {
    VerifyError::PinMismatch(PinMismatch { field, offset })
}

/// Verifies a decoded response's scope, freshness and exact cut pins.
///
/// A wrong journal head, cut size, cut root or policy is specifically a
/// [`PinMismatch`]. Nonce expiry is [`VerifyError::StaleNonce`]; consumption of
/// the nonce is deliberately left to the caller so a failed verification cannot
/// consume it.
pub fn verify_intake_response<K: KeyIdDerivation + ?Sized>(
    response: &IntakeResponse,
    pins: &MonitorPins<'_>,
    challenge: &IntakeChallenge,
    now_ms: u64,
    keys: &K,
) -> Result<(), VerifyError> {
    response.header.admit(pins.profiles)?;
    let offsets = IntakeOffsets::of(response);
    if response.domain != pins.domain {
        return Err(scope("domain", offsets.domain));
    }
    if response.account != pins.account {
        return Err(scope("account", offsets.account));
    }
    let operator = roster_operator(
        pins,
        response.operator,
        response.roster_epoch,
        offsets.roster_epoch,
        offsets.operator,
    )?;
    check_monitor_key(&response.header, operator, keys, offsets.operator)?;
    if response.lineage != challenge.lineage {
        return Err(scope("lineage", offsets.lineage));
    }
    if response.nonce != challenge.nonce {
        return Err(scope("nonce", offsets.nonce));
    }
    if now_ms >= challenge.expires_ms {
        return Err(VerifyError::StaleNonce {
            offset: offsets.nonce,
        });
    }
    if response.intake_root.alg != pins.native_hash {
        return Err(scope("intakeRoot", offsets.intake_root));
    }
    if response.note_digest32 != challenge.note_digest32 {
        return Err(pin("noteDigest32", offsets.note_digest));
    }
    if response.j_head != challenge.j_head {
        return Err(pin("Jhead", offsets.j_head));
    }
    if response.cut_size != challenge.cut_size {
        return Err(pin("cutSize", offsets.cut_size));
    }
    if response.cut_root != challenge.cut_root {
        return Err(pin("cutRoot", offsets.cut_root));
    }
    if response.policy != challenge.policy {
        return Err(pin("policy", offsets.policy));
    }
    Ok(())
}

/// Whether a set of independently valid nonce replies is write-enabling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuorumStatus {
    /// At least `q` valid replies from distinct operators in one pinned epoch.
    WriteEnabling,
    /// Too few replies, duplicate operators, mixed epochs or unavailable evidence.
    Unknown,
}

/// Verifies and evaluates a live-write monitor quorum.
///
/// Each reply must independently pass [`verify_intake_response`] for the same
/// challenge. Aggregation is intentionally conservative: fewer than `q`
/// replies, any duplicate operator, any epoch differing from another reply or
/// from the pinned roster epoch is [`QuorumStatus::Unknown`], never partial
/// quorum evidence. Extra distinct valid operators above `q` do not weaken a
/// quorum. Signature bytes and nonce consumption remain caller duties.
pub fn verify_intake_quorum<K: KeyIdDerivation + ?Sized>(
    responses: &[IntakeResponse],
    pins: &MonitorPins<'_>,
    challenge: &IntakeChallenge,
    now_ms: u64,
    keys: &K,
) -> Result<QuorumStatus, VerifyError> {
    let count = u64::try_from(responses.len()).unwrap_or(u64::MAX);
    if count < pins.roster.q {
        return Ok(QuorumStatus::Unknown);
    }
    let mut operators = std::collections::BTreeSet::new();
    let mut epoch: Option<u64> = None;
    for response in responses {
        if !operators.insert(response.operator) {
            return Ok(QuorumStatus::Unknown);
        }
        if epoch.is_some_and(|e| e != response.roster_epoch) {
            return Ok(QuorumStatus::Unknown);
        }
        epoch = Some(response.roster_epoch);
    }
    if epoch != Some(pins.roster_epoch) || pins.roster.epoch != pins.roster_epoch {
        return Ok(QuorumStatus::Unknown);
    }
    for response in responses {
        verify_intake_response(response, pins, challenge, now_ms, keys)?;
    }
    Ok(QuorumStatus::WriteEnabling)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FloorOffsets {
    operator: usize,
    domain: usize,
    fence: usize,
    deny_hash: usize,
    old_count: usize,
    old_end: usize,
    old_root: usize,
}

impl FloorOffsets {
    fn of(statement: &FloorStatement, context_len: usize) -> Self {
        let mut at = add(context_len, sh_encoded_len(&statement.header));
        let operator = content_after_prefix(at);
        at = add(at, 20);
        let domain = content_after_prefix(at);
        at = add(at, 20);
        let fence = end_u(at);
        at = add(at, 8);
        let deny_hash = content_after_prefix(at);
        at = add(at, add(4, statement.deny_hash.len()));
        let old_count = end_u(at);
        at = add(at, 8);
        let old_end = end_u(at);
        at = add(at, 8);
        let old_root = content_after_prefix(at);
        Self {
            operator,
            domain,
            fence,
            deny_hash,
            old_count,
            old_end,
            old_root,
        }
    }
}

/// Fence pins for floor verification.
#[derive(Debug, Clone, Copy)]
pub struct FloorPins<'a> {
    /// Independently pinned operator.
    pub operator: [u8; 16],
    /// Independently pinned domain.
    pub domain: [u8; 16],
    /// Exact profile of the independently pinned floor signing key.
    pub signer_profile: Profile,
    /// Exact algorithm bytes of the independently pinned floor signing key.
    pub signer_algorithm: &'a [u8],
    /// Component Key_IDs of the independently pinned floor signing key.
    pub signer_key_ids: &'a [[u8; 48]],
    /// Native hash used for entry and HWM digests.
    pub native_hash: HashAlg,
    /// Active profiles.
    pub profiles: &'a ProfileSet,
}

pub(crate) fn check_floor_statement_at(
    statement: &FloorStatement,
    pins: &FloorPins<'_>,
    context_len: usize,
) -> Result<FloorOffsets, VerifyError> {
    statement.header.admit(pins.profiles)?;
    let offsets = FloorOffsets::of(statement, context_len);
    if statement.operator != pins.operator {
        return Err(scope("operator", offsets.operator));
    }
    if statement.domain != pins.domain {
        return Err(scope("domain", offsets.domain));
    }
    if statement.header.profile != pins.signer_profile
        || statement.header.algorithm != pins.signer_algorithm
        || statement.header.key_ids != pins.signer_key_ids
    {
        return Err(scope("floorSigner", offsets.operator));
    }
    if statement.deny_hash.len() != pins.native_hash.width() {
        return Err(pin("denyHash", offsets.deny_hash));
    }
    if statement.old_root.len() != pins.native_hash.width() {
        return Err(pin("oldRoot", offsets.old_root));
    }
    Ok(offsets)
}

pub(crate) fn check_floor_statement(
    statement: &FloorStatement,
    pins: &FloorPins<'_>,
) -> Result<FloorOffsets, VerifyError> {
    check_floor_statement_at(statement, pins, FLOOR_CONTEXT.len())
}

fn digest_entry<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    entry: &DenyEntry,
) -> Result<Vec<u8>, VerifyError> {
    hash_native(digester, algorithm, &entry.encode()?)
}

/// Verifies that a floor statement binds the exact next deny entry and chain.
///
/// Fence zero requires `previous == None`; every later fence requires the exact
/// preceding entry. The statement's `denyHash`, count, end and root must equal
/// the entry fields, and the entry's `prevDenyHash` must be the native digest of
/// the exact previous entry bytes.
pub fn check_floor_entry<D: NativeDigest + ?Sized>(
    statement: &FloorStatement,
    entry: &DenyEntry,
    previous: Option<&DenyEntry>,
    pins: &FloorPins<'_>,
    digester: &D,
) -> Result<(), VerifyError> {
    let offsets = check_floor_statement(statement, pins)?;
    if entry.domain != pins.domain
        || entry.old_root.len() != pins.native_hash.width()
        || (entry.fence != 0 && entry.prev_hash.len() != pins.native_hash.width())
    {
        return Err(VerifyError::FenceChain);
    }
    if entry.fence != statement.fence {
        return Err(pin("f", offsets.fence));
    }
    if digest_entry(digester, pins.native_hash, entry)? != statement.deny_hash {
        return Err(pin("denyHash", offsets.deny_hash));
    }
    if entry.old_count != statement.old_count {
        return Err(pin("oldCount", offsets.old_count));
    }
    if entry.old_end != statement.old_end {
        return Err(pin("oldEnd", offsets.old_end));
    }
    if entry.old_root != statement.old_root {
        return Err(pin("oldRoot", offsets.old_root));
    }
    match (entry.fence, previous) {
        (0, None) => {
            if entry.prev_hash.is_empty() {
                Ok(())
            } else {
                Err(VerifyError::FenceChain)
            }
        }
        (0, Some(_)) | (_, None) => Err(VerifyError::FenceChain),
        (_, Some(prev)) => {
            let next = prev.fence.checked_add(1);
            if next != Some(entry.fence) {
                return Err(VerifyError::FenceChain);
            }
            if digest_entry(digester, pins.native_hash, prev)? == entry.prev_hash {
                Ok(())
            } else {
                Err(VerifyError::FenceChain)
            }
        }
    }
}

/// A one-use restart floor-read challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorChallenge {
    /// Expected nonce.
    pub nonce: [u8; 16],
    /// Expiration deadline in milliseconds; the nonce is stale at this time.
    pub expires_ms: u64,
}

/// Verifies a floor-read response against floor pins and its outstanding nonce.
///
/// Chain continuity itself is checked with [`check_floor_entry`] using the
/// entry carried separately; this function binds only the signed answer, the
/// pinned operator/domain/key and the challenge.
pub fn verify_floor_read_response(
    response: &FloorReadResponse,
    pins: &FloorPins<'_>,
    challenge: &FloorChallenge,
    now_ms: u64,
) -> Result<(), VerifyError> {
    check_floor_statement_at(&response.floor, pins, FLOOR_READ_CONTEXT.len())?;
    if response.empty
        && (response.floor.fence != 0
            || response.floor.old_count != 0
            || response.floor.old_end != 0
            || response.floor.deny_hash.iter().any(|byte| *byte != 0)
            || response.floor.old_root.iter().any(|byte| *byte != 0))
    {
        return Err(scope(
            "emptyFloor",
            FloorOffsets::of(&response.floor, FLOOR_READ_CONTEXT.len()).deny_hash,
        ));
    }
    let offset = response.nonce_offset();
    if response.nonce != challenge.nonce {
        return Err(scope("nonce", offset));
    }
    if now_ms >= challenge.expires_ms {
        return Err(VerifyError::StaleNonce { offset });
    }
    Ok(())
}

/// Exact cause evidence supplied by replay for causal-disposition verification.
///
/// The caller obtains these facts by replaying the witnessed journal prefix.
/// They are inputs, not trusted claims in the type-12 body. `cause` tuples are
/// `(causeSeq, causeHeader)` where the header is `(algorithmBytes, digestBytes)`
/// in the same representation used by `authority_event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CausalState {
    /// Exact expected generation signed in the stop payload.
    pub expected_generation: u64,
    /// Installed generation of a matching kind-4 stop, if any.
    pub installed_generation: Option<u64>,
    /// Cause of the first matching installation, if any.
    pub installation_cause: Option<Cause>,
    /// Replay proved target supersession or terminal transition.
    pub target_superseded_or_terminal: bool,
    /// Cause of the first proven supersession/terminal transition, if any.
    pub supersession_cause: Option<Cause>,
    /// The named supersession is the first transition making this request stale
    /// or the target terminal; no matching installation intervened.
    pub supersession_is_first_stale_or_terminal: bool,
    /// Target generation is unchanged and nonterminal at disposition time.
    pub target_unchanged_nonterminal: bool,
    /// Issuer was eligible at the issue cut.
    pub issuer_eligible_at_issue: bool,
    /// First intervening issuer-disqualifying transition, if replay found one.
    pub disqualification_cause: Option<Cause>,
    /// That transition is the first intervening witnessed revocation/replacement
    /// or stop-authority withdrawal under the exact governing policy.
    pub disqualification_is_first_intervening: bool,
    /// The issuer credential has not regained eligibility.
    pub issuer_still_ineligible: bool,
    /// The apparent loss is only suspension retaining sibling-stop/stop-only rights.
    pub suspension_retains_stop_rights: bool,
    /// The apparent loss is clock-only expiry.
    pub clock_only_expiry: bool,
    /// A durable deny already exists for the request.
    pub durably_denied: bool,
    /// A matching installed claim already exists.
    pub installed_claim: bool,
    /// A matching F3 alert already exists.
    pub f3_alert: bool,
    /// A matching recovery-fence entry already exists.
    pub recovery_fence: bool,
}

/// Exact causal-disposition refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DispositionError {
    /// Outcome is not 1, 2 or 3.
    UnknownOutcome,
    /// The type-12 expected generation differs from the signed stop payload.
    ExpectedMismatch,
    /// Outcome 1 lacks the exact matching installation.
    MissingInstallation,
    /// Outcome 1 names the wrong cause.
    WrongInstallationCause,
    /// Installed generation is not exactly `expected + 1`.
    WrongInstalledGeneration,
    /// Outcome 2 is superseded by exact installation evidence.
    InstallationTakesPrecedence,
    /// Outcome 2 lacks proven supersession/terminal transition.
    MissingSupersession,
    /// Outcome 2 names the wrong cause.
    WrongSupersessionCause,
    /// The supersession is not the first stale/terminal transition.
    SupersessionNotFirst,
    /// Outcome 3 is unavailable because matching installation exists.
    MatchingInstallationExists,
    /// Outcome 3 is unavailable because a durable denial already exists.
    AlreadyDurablyDenied,
    /// Outcome 3 is unavailable because a durable claim/alert/fence exists.
    DurableStateExists,
    /// Target generation changed or became terminal.
    TargetChangedOrTerminal,
    /// Issuer was not eligible at the issue cut.
    IssuerNotEligibleAtIssue,
    /// No proven issuer-disqualifying transition exists.
    MissingDisqualification,
    /// Outcome 3 names the wrong cause.
    WrongDisqualificationCause,
    /// The disqualification is not the first intervening witnessed cause.
    DisqualificationNotFirst,
    /// The issuer credential regained eligibility.
    IssuerRegainedEligibility,
    /// Mere suspension retaining stop rights never qualifies as outcome 3.
    SuspensionRetainsStopRights,
    /// Clock-only expiry never qualifies as outcome 3.
    ClockOnlyExpiry,
    /// The disposition does not retire this ticket.
    TicketMismatch,
    /// Dictionary input was not sorted in canonical account/serial order.
    EntriesNotCanonical,
}

impl DispositionError {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownOutcome => "ERR_STOP_DISPOSITION_UNKNOWN_OUTCOME",
            Self::ExpectedMismatch => "ERR_STOP_DISPOSITION_EXPECTED_MISMATCH",
            Self::MissingInstallation => "ERR_STOP_DISPOSITION_MISSING_INSTALLATION",
            Self::WrongInstallationCause => "ERR_STOP_DISPOSITION_WRONG_INSTALLATION_CAUSE",
            Self::WrongInstalledGeneration => "ERR_STOP_DISPOSITION_WRONG_INSTALLED_GENERATION",
            Self::InstallationTakesPrecedence => "ERR_STOP_DISPOSITION_INSTALLATION_PRECEDES",
            Self::MissingSupersession => "ERR_STOP_DISPOSITION_MISSING_SUPERSESSION",
            Self::WrongSupersessionCause => "ERR_STOP_DISPOSITION_WRONG_SUPERSESSION_CAUSE",
            Self::SupersessionNotFirst => "ERR_STOP_DISPOSITION_SUPERSESSION_NOT_FIRST",
            Self::MatchingInstallationExists => "ERR_STOP_DISPOSITION_MATCHING_INSTALLATION",
            Self::AlreadyDurablyDenied => "ERR_STOP_DISPOSITION_ALREADY_DURABLY_DENIED",
            Self::DurableStateExists => "ERR_STOP_DISPOSITION_DURABLE_STATE_EXISTS",
            Self::TargetChangedOrTerminal => "ERR_STOP_DISPOSITION_TARGET_CHANGED",
            Self::IssuerNotEligibleAtIssue => "ERR_STOP_DISPOSITION_ISSUER_NOT_ELIGIBLE",
            Self::MissingDisqualification => "ERR_STOP_DISPOSITION_MISSING_DISQUALIFICATION",
            Self::WrongDisqualificationCause => "ERR_STOP_DISPOSITION_WRONG_DISQUALIFICATION_CAUSE",
            Self::DisqualificationNotFirst => "ERR_STOP_DISPOSITION_DISQUALIFICATION_NOT_FIRST",
            Self::IssuerRegainedEligibility => "ERR_STOP_DISPOSITION_ISSUER_REGAINED",
            Self::SuspensionRetainsStopRights => "ERR_STOP_DISPOSITION_SUSPENSION_ONLY",
            Self::ClockOnlyExpiry => "ERR_STOP_DISPOSITION_CLOCK_ONLY_EXPIRY",
            Self::TicketMismatch => "ERR_STOP_DISPOSITION_TICKET_MISMATCH",
            Self::EntriesNotCanonical => "ERR_STOP_DISPOSITION_ENTRIES_NOT_CANONICAL",
        }
    }
}

impl fmt::Display for DispositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for DispositionError {}

fn cause_of(disposition: &StopDisposition) -> Cause {
    (disposition.cause_seq, disposition.cause_header.clone())
}

/// Verifies the exact causal-disposition rule for a decoded type-12 body.
///
/// The function is deterministic and side-effect free. Cause resolution is
/// priority ordered: exact installation first, then proven target supersession
/// or terminal transition, then proven issuer disqualification. Any mismatched
/// or lower-priority cause is refused. Outcome 3 requires all of: unchanged
/// nonterminal target generation, eligibility at `issueCut`, no matching
/// installation in the replayed prefix, a first intervening disqualifying
/// witnessed transition, continuing ineligibility, and no durable deny/claim,
/// F3 alert or recovery fence. Suspension alone and clock-only expiry refuse.
pub fn verify_causal_disposition(
    disposition: &StopDisposition,
    state: &CausalState,
) -> Result<(), DispositionError> {
    if !(1..=3).contains(&disposition.outcome) {
        return Err(DispositionError::UnknownOutcome);
    }
    if disposition.expected != state.expected_generation {
        return Err(DispositionError::ExpectedMismatch);
    }
    let installed = state.installed_generation.is_some() || state.installation_cause.is_some();
    match disposition.outcome {
        1 => {
            let Some(installed_generation) = state.installed_generation else {
                return Err(DispositionError::MissingInstallation);
            };
            if disposition.expected.checked_add(1) != Some(installed_generation) {
                return Err(DispositionError::WrongInstalledGeneration);
            }
            if state
                .installation_cause
                .as_ref()
                .is_none_or(|c| *c != cause_of(disposition))
            {
                return Err(DispositionError::WrongInstallationCause);
            }
            Ok(())
        }
        2 => {
            if installed {
                return Err(DispositionError::InstallationTakesPrecedence);
            }
            if !state.target_superseded_or_terminal {
                return Err(DispositionError::MissingSupersession);
            }
            if state
                .supersession_cause
                .as_ref()
                .is_none_or(|c| *c != cause_of(disposition))
            {
                return Err(DispositionError::WrongSupersessionCause);
            }
            if !state.supersession_is_first_stale_or_terminal {
                return Err(DispositionError::SupersessionNotFirst);
            }
            Ok(())
        }
        3 => {
            if installed {
                return Err(DispositionError::MatchingInstallationExists);
            }
            if state.durably_denied {
                return Err(DispositionError::AlreadyDurablyDenied);
            }
            if state.installed_claim || state.f3_alert || state.recovery_fence {
                return Err(DispositionError::DurableStateExists);
            }
            if !state.target_unchanged_nonterminal {
                return Err(DispositionError::TargetChangedOrTerminal);
            }
            if !state.issuer_eligible_at_issue {
                return Err(DispositionError::IssuerNotEligibleAtIssue);
            }
            if state.suspension_retains_stop_rights {
                return Err(DispositionError::SuspensionRetainsStopRights);
            }
            if state.clock_only_expiry {
                return Err(DispositionError::ClockOnlyExpiry);
            }
            if !state.issuer_still_ineligible {
                return Err(DispositionError::IssuerRegainedEligibility);
            }
            let Some(cause) = state.disqualification_cause.as_ref() else {
                return Err(DispositionError::MissingDisqualification);
            };
            if *cause != cause_of(disposition) {
                return Err(DispositionError::WrongDisqualificationCause);
            }
            if !state.disqualification_is_first_intervening {
                return Err(DispositionError::DisqualificationNotFirst);
            }
            Ok(())
        }
        _ => Err(DispositionError::UnknownOutcome),
    }
}

/// Checks that a type-12 disposition names exactly the same request as a ticket.
pub fn check_ticket_disposition(
    ticket: &MonitorTicket,
    disposition: &StopDisposition,
    issue_cut: u64,
) -> Result<(), DispositionError> {
    let stop = (
        ticket.leaf.stop_payload.alg.name().to_vec(),
        ticket.leaf.stop_payload.digest.clone(),
    );
    let head = (
        ticket.leaf.issue_j_head.alg.name().to_vec(),
        ticket.leaf.issue_j_head.digest.clone(),
    );
    let policy = (
        ticket.leaf.policy.alg.name().to_vec(),
        ticket.leaf.policy.digest.clone(),
    );
    if ticket.account == disposition.account
        && ticket.leaf.lineage == disposition.lineage
        && stop == disposition.stop_payload
        && head == disposition.issue_j_head
        && issue_cut == disposition.issue_cut
        && policy == disposition.policy
    {
        Ok(())
    } else {
        Err(DispositionError::TicketMismatch)
    }
}

/// Canonical dictionary key: account first, then serial, then operator/epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TicketKey {
    /// Account.
    pub account: [u8; 16],
    /// Intake serial.
    pub serial: u64,
    /// Operator.
    pub operator: [u8; 16],
    /// Roster epoch.
    pub roster_epoch: u64,
}

/// One role-indexed disposition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispositionEntry {
    /// Canonical ordering key.
    pub key: TicketKey,
    /// Ticket role object.
    pub ticket: MonitorTicket,
    /// Exact issue cut supplied by the original challenge/cut evidence.
    pub issue_cut: u64,
    /// Type-12 role object.
    pub disposition: StopDisposition,
    /// Replayed causal facts for this exact request.
    pub causal: CausalState,
}

/// A role-separated stop-disposition dictionary.
///
/// This is an in-memory verifier dictionary, not a wire object. Construction
/// enforces canonical ordering by `(account, serial, operator, rosterEpoch)`.
/// A ticket and a floor statement cannot occupy the same role because floor
/// bytes have no representation in this type at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispositionDictionary {
    entries: BTreeMap<TicketKey, DispositionEntry>,
}

impl Default for DispositionDictionary {
    fn default() -> Self {
        Self::new()
    }
}

impl DispositionDictionary {
    /// An empty dictionary.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts an entry only if it is role-consistent, disposition-consistent
    /// and causally valid. A duplicate account/serial/operator/epoch is a
    /// canonical duplicate and is refused as a ticket mismatch.
    pub fn insert(&mut self, entry: DispositionEntry) -> Result<(), DispositionError> {
        let key = TicketKey {
            account: entry.ticket.account,
            serial: entry.ticket.leaf.serial,
            operator: entry.ticket.operator,
            roster_epoch: entry.ticket.roster_epoch,
        };
        if key != entry.key || self.entries.contains_key(&key) {
            return Err(DispositionError::TicketMismatch);
        }
        check_ticket_disposition(&entry.ticket, &entry.disposition, entry.issue_cut)?;
        verify_causal_disposition(&entry.disposition, &entry.causal)?;
        self.entries.insert(key, entry);
        Ok(())
    }

    /// Builds from caller-ordered entries, requiring strict canonical order in
    /// the input as well as in the stored view. This is the negative inverse of
    /// wire canonicalization for a verifier-side dictionary: callers cannot
    /// rely on insertion sorting to launder duplicate or unsorted evidence.
    pub fn from_entries(entries: Vec<DispositionEntry>) -> Result<Self, DispositionError> {
        let mut out = Self::new();
        let mut previous: Option<TicketKey> = None;
        for entry in entries {
            if previous.is_some_and(|prev| prev >= entry.key) {
                return Err(DispositionError::EntriesNotCanonical);
            }
            previous = Some(entry.key);
            out.insert(entry)?;
        }
        Ok(out)
    }

    /// Iterates in canonical account/serial/operator/epoch order.
    pub fn iter(&self) -> impl Iterator<Item = &DispositionEntry> {
        self.entries.values()
    }
}

#[cfg(test)]
mod tests;
