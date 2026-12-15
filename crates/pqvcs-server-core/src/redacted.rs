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

use crate::config::{Profile, ProfileSet};
use crate::rec_codec::{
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
pub(crate) struct CapsuleItemRef<'a> {
    pub original: TypedId,
    pub variant: CapsuleVariantRef<'a>,
}

#[derive(Debug)]
pub(crate) enum CapsuleVariantRef<'a> {
    CasBytes(&'a [u8]),
    Marker(CapsuleVariant),
}

impl<'a> CapsuleItemRef<'a> {
    pub(crate) fn decode(input: &'a [u8]) -> Result<Self, RecordError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rec_codec::testenc as e;

    // Feature: m4-server-core, Property AT-13/AT-C11: redacted/v1 positive and single-field negatives

    /// A record laid out as named fields (local test helper; the shared
    /// `rec_codec.rs` belongs to the W3 lane).
    #[derive(Clone)]
    struct Parts(Vec<(&'static str, Vec<u8>)>);

    impl Parts {
        fn bytes(&self) -> Vec<u8> {
            self.0.iter().flat_map(|(_, v)| v.clone()).collect()
        }
        fn at(&self, name: &str) -> usize {
            self.0
                .iter()
                .take_while(|(n, _)| *n != name)
                .map(|(_, v)| v.len())
                .sum()
        }
        fn with(&self, name: &str, v: Vec<u8>) -> Parts {
            let mut p = self.clone();
            p.0.iter_mut().find(|(n, _)| *n == name).unwrap().1 = v;
            p
        }
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            ("ctx", e::ctx(3)),
            ("original", e::id384(6)),
            ("originalJSeq", e::u(42)),
            ("originalHeader", e::id384(7)),
            ("redactionAuthorization", e::id384(8)),
            ("tombstoneGeneration", e::u(9)),
            ("status", e::u(1)),
            ("reasonCode", e::u(0)),
            ("region", e::b(b"eu-west-1")),
        ])
    }

    fn fail(kind: RecordErrorKind, offset: usize) -> Result<Redacted, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    fn dec(p: &Parts) -> Result<Redacted, RecordError> {
        Redacted::decode(&p.bytes())
    }

    #[test]
    fn positives_match_offsets_and_roundtrip() {
        let p = parts();
        assert_eq!(TAG.len(), 18);
        assert_eq!(p.bytes().len(), 433);
        let marker = dec(&p).unwrap();
        assert_eq!(marker.signer_key_offset, 66);
        assert_eq!(marker.original_alg_offset, p.at("original") + 4);
        assert_eq!(marker.encode().unwrap(), p.bytes());
        for status in 1..=5 {
            let q = p.with("status", e::u(status));
            assert_eq!(dec(&q).unwrap().encode().unwrap(), q.bytes());
        }
        for reason in 0..=5 {
            assert!(dec(&p.with("reasonCode", e::u(reason))).is_ok());
        }
        let default = p.with("sh", e::sh_default());
        let default_marker = dec(&default).unwrap();
        assert_eq!(default_marker.signer_key_offset, 86);
        assert_eq!(default_marker.encode().unwrap(), default.bytes());
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error() {
        let p = parts();
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/redacted/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );
        let mut sh = e::sh_strict();
        sh[4] ^= 1;
        assert_eq!(
            dec(&p.with("sh", sh)),
            fail(RecordErrorKind::InvalidValue, p.at("sh") + 4)
        );
        let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(3)].concat();
        let q = p.with("ctx", bad_ctx);
        assert_eq!(dec(&q), fail(RecordErrorKind::Malformed, q.at("ctx") + 40));
        for name in ["original", "originalHeader", "redactionAuthorization"] {
            let bad_alg = [e::b(b"md5"), e::b(&[6; 48])].concat();
            let q = p.with(name, bad_alg);
            assert_eq!(
                dec(&q),
                fail(RecordErrorKind::InvalidValue, q.at(name) + 4),
                "{name} algorithm"
            );
            let bad_width = [e::b(b"sha512"), e::b(&[6; 48])].concat();
            let q = p.with(name, bad_width);
            assert_eq!(
                dec(&q),
                fail(RecordErrorKind::Malformed, q.at(name) + 10),
                "{name} width"
            );
        }
        for status in [0u64, 6] {
            let q = p.with("status", e::u(status));
            assert_eq!(
                dec(&q),
                fail(RecordErrorKind::InvalidValue, q.at("status") + 7)
            );
        }
        let q = p.with("reasonCode", e::u(6));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("reasonCode") + 7)
        );
        for bad_region in [
            e::b(b""),
            e::b(b"x"),
            e::b(&[b'a'; 33]),
            e::b(b"Bad-region"),
        ] {
            let q = p.with("region", bad_region);
            assert_eq!(
                dec(&q),
                fail(RecordErrorKind::InvalidValue, q.at("region") + 4)
            );
        }
        let mut trailing = p.bytes();
        trailing.push(0);
        assert_eq!(
            Redacted::decode(&trailing),
            fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
        );
    }

    #[test]
    fn every_truncation_is_refused_at_or_before_the_cut() {
        let ok = parts().bytes();
        for cut in 0..ok.len() {
            let err = Redacted::decode(&ok[..cut]).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn admission_checks_profile_and_usage_then_always_refuses_execution() {
        let p = parts();
        let marker = dec(&p).unwrap();
        let strict = ProfileSet::singleton(Profile::Strict);
        let key_at = 66;
        assert_eq!(
            marker.admit(&ProfileSet::singleton(Profile::Default), 4),
            Err(RecordError::new(
                RecordErrorKind::NotEnabled,
                p.at("sh") + 4
            ))
        );
        assert_eq!(
            marker.admit(&strict, 1),
            Err(RecordError::new(RecordErrorKind::ScopeMismatch, key_at))
        );
        for usage in [0u64, 8, 4 | 8, u64::MAX] {
            assert_eq!(
                marker.admit(&strict, usage),
                Err(RecordError::new(RecordErrorKind::InvalidValue, key_at)),
                "usage {usage}"
            );
        }
        for usage in [4u64, 5, 6, 7] {
            assert_eq!(
                marker.admit(&strict, usage),
                Err(RecordError::new(RecordErrorKind::NotEnabled, 0)),
                "usage {usage}"
            );
        }
    }

    fn signed_package(marker: &[u8], sig_alg: &[u8], sig: &[u8]) -> Vec<u8> {
        [e::b(marker), e::b(sig_alg), e::b(sig)].concat()
    }

    fn marker_content(
        marker: &[u8],
        sig_alg: &[u8],
        sig: &[u8],
        original_jseq: u64,
        auth_jseq: u64,
        last_status_jseq: u64,
    ) -> Vec<u8> {
        [
            e::b(&signed_package(marker, sig_alg, sig)),
            e::u(original_jseq),
            e::u(auth_jseq),
            e::u(last_status_jseq),
        ]
        .concat()
    }

    fn valid_marker() -> Vec<u8> {
        parts().bytes()
    }

    fn valid_marker_content() -> Vec<u8> {
        marker_content(&valid_marker(), b"ML-DSA-87", &[7; 64], 42, 50, 60)
    }

    fn capsule_parts(variant: u64, content: &[u8]) -> Parts {
        capsule_parts_for_original(e::id384(6), variant, content)
    }

    fn capsule_parts_for_original(original: Vec<u8>, variant: u64, content: &[u8]) -> Parts {
        Parts(vec![
            ("original", original),
            ("variant", e::u(variant)),
            ("content", e::b(content)),
        ])
    }

    fn valid_capsule() -> Parts {
        capsule_parts(2, &valid_marker_content())
    }

    fn dec_capsule(p: &Parts) -> Result<CapsuleItem, RecordError> {
        CapsuleItem::decode(&p.bytes())
    }

    fn cap_fail(kind: RecordErrorKind, offset: usize) -> Result<CapsuleItem, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    #[test]
    fn capsule_positive_variants_roundtrip() {
        let cas = capsule_parts(1, b"canonical-cas-bytes");
        assert_eq!(dec_capsule(&cas).unwrap().encode().unwrap(), cas.bytes());
        let marker = valid_capsule();
        let item = dec_capsule(&marker).unwrap();
        assert_eq!(item.encode().unwrap(), marker.bytes());
        match item.variant {
            CapsuleVariant::Marker {
                original_jseq,
                auth_jseq,
                last_status_jseq,
                ..
            } => assert_eq!((original_jseq, auth_jseq, last_status_jseq), (42, 50, 60)),
            CapsuleVariant::CasBytes(_) => panic!("wrong variant"),
        }
    }

    #[test]
    fn capsule_outer_field_negatives_assert_the_exact_error() {
        let p = valid_capsule();
        for variant in [0u64, 3] {
            let q = capsule_parts(variant, &valid_marker_content());
            assert_eq!(
                dec_capsule(&q),
                cap_fail(RecordErrorKind::InvalidValue, q.at("variant") + 7)
            );
        }
        let empty_cas = capsule_parts(1, b"");
        assert_eq!(
            dec_capsule(&empty_cas),
            cap_fail(RecordErrorKind::InvalidValue, empty_cas.at("content"))
        );
        let huge = [e::id384(6), e::u(1), vec![0xff; 4]].concat();
        assert_eq!(
            CapsuleItem::decode(&huge),
            cap_fail(RecordErrorKind::Malformed, 70)
        );
        let mut trailing = p.bytes();
        trailing.push(0);
        assert_eq!(
            CapsuleItem::decode(&trailing),
            cap_fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
        );
    }

    #[test]
    fn capsule_signature_package_negatives_use_absolute_offsets() {
        let marker = valid_marker();
        let content_base = valid_capsule().at("content") + 4;
        let full_sig = [7u8; 64];
        for (sig_alg, sig, prefix) in [
            (
                b"".as_slice(),
                full_sig.as_slice(),
                content_base + 8 + marker.len(),
            ),
            (
                b"ML-DSA-87".as_slice(),
                &[][..],
                content_base + 8 + marker.len() + 4 + 9,
            ),
        ] {
            let content = marker_content(&marker, sig_alg, sig, 42, 50, 60);
            let q = capsule_parts(2, &content);
            assert_eq!(
                dec_capsule(&q),
                cap_fail(RecordErrorKind::InvalidValue, prefix)
            );
        }

        let bad_marker = parts().with("tag", b"pqvcs/redacted/v2\0".to_vec()).bytes();
        let content = marker_content(&bad_marker, b"ML-DSA-87", &[7; 64], 42, 50, 60);
        let q = capsule_parts(2, &content);
        assert_eq!(
            dec_capsule(&q),
            cap_fail(RecordErrorKind::UnknownRecord, content_base + 8)
        );
    }

    #[test]
    fn capsule_marker_binding_and_sequence_negatives_are_exact() {
        let marker = valid_marker();
        let sig_alg = b"ML-DSA-87";
        let sig = [7; 64];
        let content = valid_marker_content();
        let q = valid_capsule();
        let content_base = q.at("content") + 4;
        let signed_len = 4 + marker.len() + 4 + sig_alg.len() + 4 + sig.len();
        let original_jseq_at = content_base + 4 + signed_len;
        let last_status_at = original_jseq_at + 16;

        let wrong_original = capsule_parts_for_original(e::id384(9), 2, &content);
        let marker_original_alg_at = content_base + 8 + parts().at("original") + 4;
        assert_eq!(
            dec_capsule(&wrong_original),
            cap_fail(RecordErrorKind::ScopeMismatch, marker_original_alg_at)
        );

        let wrong_jseq_content = marker_content(&marker, sig_alg, &sig, 43, 50, 60);
        let wrong_jseq = capsule_parts(2, &wrong_jseq_content);
        assert_eq!(
            dec_capsule(&wrong_jseq),
            cap_fail(RecordErrorKind::ScopeMismatch, original_jseq_at + 7)
        );

        let bad_order_content = marker_content(&marker, sig_alg, &sig, 42, 61, 60);
        let bad_order = capsule_parts(2, &bad_order_content);
        assert_eq!(
            dec_capsule(&bad_order),
            cap_fail(RecordErrorKind::InvalidValue, last_status_at + 7)
        );

        let mut extra_content = content;
        let inside_end = content_base + extra_content.len();
        extra_content.push(0);
        let extra = capsule_parts(2, &extra_content);
        assert_eq!(
            dec_capsule(&extra),
            cap_fail(RecordErrorKind::TrailingBytes, inside_end)
        );
    }

    #[test]
    fn capsule_every_truncation_is_refused_at_or_before_the_cut() {
        let ok = valid_capsule().bytes();
        for cut in 0..ok.len() {
            let err = CapsuleItem::decode(&ok[..cut]).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }
}
