//! `redacted/v1` (task 1.38): a tombstone marker carried in place of bytes.
//!
//! ```text
//! tag(redacted/v1) + SH + CTX + ID(original) + U(originalJSeq)
//!   + ID(originalHeader) + ID(redactionAuthorization) + U(tombstoneGeneration)
//!   + U(status) + U(reasonCode) + B(region)
//!
//! capsuleItem = ID(original) || U(variant) || B(content)
//! variant 1 content = nonempty canonical CAS bytes
//! variant 2 content = B(S(redacted/v1)) || U(originalJSeq)
//!                     || U(authJSeq) || U(lastStatusJSeq)
//! S(p) = B(p) || B(signature algorithm) || B(signature)
//! ```
//!
//! Status is 1 logically tombstoned, 2 unlink-fenced, 3 regional copies purged,
//! 4 partial/unknown or 5 held; reason uses the redaction/v1 set 0 normal,
//! 1 policy request, 2 hold, 3 storage uncertainty, 4 superseded, 5 canceled.
//! The signature is outside the signed payload.
//!
//! Canonical rule: a marker is never a new leaf replacing the old one. It
//! verifies a commitment to the redaction state, never content and never global
//! erasure. This module therefore deliberately provides no API that produces
//! replacement content bytes.
//!
//! Execution is refused in M4 by decision D-03. [`Redacted::admit`] checks the
//! signed header's profile and the log-key usage bits, then always refuses.
//! Wire table row 1.38; design "Regional deletion"; R 13.2-13.4.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_u64, Ctx, Reader, RecordError, RecordErrorKind,
    SignedHeader, Span, TypedId, PROFILE_DEFAULT, PROFILE_STRICT,
};

/// The exact tag, including the terminal NUL (18 bytes).
pub const TAG: &[u8] = b"pqvcs/redacted/v1\0";

const USAGE_REDACTED_MARKER: u64 = 4;
const KNOWN_USAGE_BITS: u64 = 7;

fn region_ok(bytes: &[u8]) -> bool {
    (2..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| matches!(*b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn err(kind: RecordErrorKind, offset: usize) -> RecordError {
    RecordError::new(kind, offset)
}

fn shifted(error: RecordError, base: usize) -> RecordError {
    err(error.kind, error.offset.saturating_add(base))
}

fn profile_len(profile: Profile) -> usize {
    match profile {
        Profile::Strict => PROFILE_STRICT.len(),
        Profile::Default => PROFILE_DEFAULT.len(),
    }
}

// First content byte of the first Key_ID inside `SH`, using the table layout
// `TAG || B(profile) || B(algorithm) || N(count) || N(key-len) || key`.
fn sh_key_id_offset(header: &SignedHeader) -> usize {
    TAG.len()
        .saturating_add(4)
        .saturating_add(profile_len(header.profile))
        .saturating_add(4)
        .saturating_add(header.algorithm.len())
        .saturating_add(4)
        .saturating_add(4)
}

/// A decoded `redacted/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redacted {
    /// Signed header of the log key.
    pub header: SignedHeader,
    /// Scope of the marker.
    pub ctx: Ctx,
    /// Original object named by this marker.
    pub original: TypedId,
    /// Journal sequence number of the original object.
    pub original_jseq: u64,
    /// Header of the original object.
    pub original_header: TypedId,
    /// Redaction authorization that permits the tombstone.
    pub redaction_authorization: TypedId,
    /// Tombstone generation.
    pub tombstone_generation: u64,
    /// Status discriminant, 1 to 5.
    pub status: u64,
    /// Reason discriminant, 0 to 5.
    pub reason_code: u64,
    /// Region tag, ASCII `[a-z0-9-]{2,32}`.
    pub region: Vec<u8>,
    /// Offset of the first Key_ID content byte inside `SH`.
    pub signer_key_offset: usize,
    /// Offset of the original ID algorithm-name content byte.
    pub original_alg_offset: usize,
}

impl Redacted {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let header = r.signed_header()?;
        let signer_key_offset = sh_key_id_offset(&header);
        let ctx = r.ctx()?;
        let original_at = r.pos();
        let original = r.id()?;
        let original_jseq = r.u64()?;
        let original_header = r.id()?;
        let redaction_authorization = r.id()?;
        let tombstone_generation = r.u64()?;
        let status = r.u64_range(1, 5)?;
        let reason_code = r.u64_range(0, 5)?;
        let region = r.b()?;
        if !region_ok(region.bytes) {
            return Err(err(RecordErrorKind::InvalidValue, region.start));
        }
        r.finish()?;
        Ok(Self {
            header,
            ctx,
            original,
            original_jseq,
            original_header,
            redaction_authorization,
            tombstone_generation,
            status,
            reason_code,
            region: region.bytes.to_vec(),
            signer_key_offset,
            original_alg_offset: original_at.saturating_add(4),
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.original)?;
        put_u64(&mut out, self.original_jseq);
        put_id(&mut out, &self.original_header)?;
        put_id(&mut out, &self.redaction_authorization)?;
        put_u64(&mut out, self.tombstone_generation);
        put_u64(&mut out, self.status);
        put_u64(&mut out, self.reason_code);
        put_b(&mut out, &self.region)?;
        Ok(out)
    }

    /// Admission: inactive profiles are refused by the signed header; usage 0
    /// or unknown high bits is invalid; missing usage bit 2 is a scope mismatch.
    /// Even a correctly scoped active signer is refused in M4 by D-03.
    pub fn admit(&self, active: &ProfileSet, signer_usage: u64) -> Result<(), RecordError> {
        self.header.admit(active)?;
        if signer_usage == 0 || signer_usage & !KNOWN_USAGE_BITS != 0 {
            return Err(err(RecordErrorKind::InvalidValue, self.signer_key_offset));
        }
        if signer_usage & USAGE_REDACTED_MARKER == 0 {
            return Err(err(RecordErrorKind::ScopeMismatch, self.signer_key_offset));
        }
        Err(err(RecordErrorKind::NotEnabled, 0))
    }
}

/// What a capsule item carries for the original object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapsuleVariant {
    /// Variant 1: nonempty canonical CAS bytes.
    CasBytes(Vec<u8>),
    /// Variant 2: a detached redacted-marker package and its sequence links.
    Marker {
        /// Exact `redacted/v1` payload bytes.
        marker: Vec<u8>,
        /// Signature algorithm bytes; nonempty in a valid item.
        sig_alg: Vec<u8>,
        /// Signature bytes; nonempty in a valid item.
        sig: Vec<u8>,
        /// Original object journal sequence, repeated outside the package.
        original_jseq: u64,
        /// Journal sequence of the redaction authorization.
        auth_jseq: u64,
        /// Journal sequence of the latest status marker.
        last_status_jseq: u64,
    },
}

/// One redacted-object capsule item: `ID(original) || U(variant) || B(content)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsuleItem {
    /// Original object named by the item and by a marker variant.
    pub original: TypedId,
    /// Canonical CAS bytes or a marker package.
    pub variant: CapsuleVariant,
}

/// Capsule item view used by verifiers that only need to inspect raw bytes.
#[derive(Debug)]
#[doc(hidden)]
pub struct CapsuleItemRef<'a> {
    pub original: TypedId,
    pub variant: CapsuleVariantRef<'a>,
}

#[derive(Debug)]
#[doc(hidden)]
pub enum CapsuleVariantRef<'a> {
    CasBytes(&'a [u8]),
    Marker(CapsuleVariant),
}

impl<'a> CapsuleItemRef<'a> {
    #[doc(hidden)]
    pub fn decode(input: &'a [u8]) -> Result<Self, RecordError> {
        let mut r = Reader::new(input);
        let original = r.id()?;
        let variant = r.u64_in(&[1, 2])?;
        let content = r.b()?;
        let variant = if variant == 1 {
            if content.bytes.is_empty() {
                return Err(err(RecordErrorKind::InvalidValue, content.prefix()));
            }
            CapsuleVariantRef::CasBytes(content.bytes)
        } else {
            CapsuleVariantRef::Marker(read_marker_content(content, &original)?)
        };
        r.finish()?;
        Ok(Self { original, variant })
    }
}

fn read_signed_package(span: Span<'_>) -> Result<(Span<'_>, Span<'_>, Span<'_>), RecordError> {
    let mut r = Reader::within(span);
    let marker = r.b()?;
    let sig_alg = r.b()?;
    if sig_alg.bytes.is_empty() {
        return Err(err(RecordErrorKind::InvalidValue, sig_alg.prefix()));
    }
    let sig = r.b()?;
    if sig.bytes.is_empty() {
        return Err(err(RecordErrorKind::InvalidValue, sig.prefix()));
    }
    r.finish()?;
    Ok((marker, sig_alg, sig))
}

fn read_marker_content(
    content: Span<'_>,
    original: &TypedId,
) -> Result<CapsuleVariant, RecordError> {
    let mut r = Reader::within(content);
    let signed = r.b()?;
    let (marker, sig_alg, sig) = read_signed_package(signed)?;
    let decoded = Redacted::decode(marker.bytes).map_err(|e| shifted(e, marker.start))?;
    if !decoded.original.eq(original) {
        return Err(err(
            RecordErrorKind::ScopeMismatch,
            marker.start.saturating_add(decoded.original_alg_offset),
        ));
    }

    let original_jseq_at = r.pos();
    let original_jseq = r.u64()?;
    if decoded.original_jseq != original_jseq {
        return Err(err(
            RecordErrorKind::ScopeMismatch,
            original_jseq_at.saturating_add(7),
        ));
    }
    let auth_jseq = r.u64()?;
    let last_status_at = r.pos();
    let last_status_jseq = r.u64()?;
    if auth_jseq > last_status_jseq {
        return Err(err(
            RecordErrorKind::InvalidValue,
            last_status_at.saturating_add(7),
        ));
    }
    r.finish()?;
    Ok(CapsuleVariant::Marker {
        marker: marker.bytes.to_vec(),
        sig_alg: sig_alg.bytes.to_vec(),
        sig: sig.bytes.to_vec(),
        original_jseq,
        auth_jseq,
        last_status_jseq,
    })
}

impl CapsuleItem {
    /// Decodes one capsule item; carrier bounds apply outside this item.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        let decoded = CapsuleItemRef::decode(input)?;
        let original = decoded.original;
        let variant = match decoded.variant {
            CapsuleVariantRef::CasBytes(bytes) => CapsuleVariant::CasBytes(bytes.to_vec()),
            CapsuleVariantRef::Marker(marker) => marker,
        };
        Ok(Self { original, variant })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        put_id(&mut out, &self.original)?;
        match &self.variant {
            CapsuleVariant::CasBytes(bytes) => {
                put_u64(&mut out, 1);
                put_b(&mut out, bytes)?;
            }
            CapsuleVariant::Marker {
                marker,
                sig_alg,
                sig,
                original_jseq,
                auth_jseq,
                last_status_jseq,
            } => {
                put_u64(&mut out, 2);
                let mut signed = Vec::new();
                put_b(&mut signed, marker)?;
                put_b(&mut signed, sig_alg)?;
                put_b(&mut signed, sig)?;
                let mut content = Vec::new();
                put_b(&mut content, &signed)?;
                put_u64(&mut content, *original_jseq);
                put_u64(&mut content, *auth_jseq);
                put_u64(&mut content, *last_status_jseq);
                put_b(&mut out, &content)?;
            }
        }
        Ok(out)
    }
}
