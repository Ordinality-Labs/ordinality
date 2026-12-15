//! `intent/v1` (task 1.40): opaque author intent text carried as an object.
//!
//! ```text
//! tag(intent/v1) + B(text)
//! ```
//!
//! `text` is UTF-8, contains no NUL byte and is at most 4,096 bytes. Empty
//! text is allowed. The object has no signed header, no CTX and no signature:
//! the author's action signature binds the object ID, and verifying that outer
//! binding is outside this codec.
//!
//! Status `companion-gated` (wire table row 1.40, decision DW-04): the codec
//! encodes and decodes, and [`Intent::admit`] always refuses until a signed
//! capability manifest enables the format. An intent is never authorization.
//! This module deliberately has no grant, permission or allowance API; decoding
//! or encoding intent text, however plausible it looks, does not authorize an
//! action.
//!
//! Action field 10 names this object when present. Absent is exactly one empty
//! byte string `00 00 00 00`; present is a full Object_ID,
//! `B(algorithm)||B(digest)`, where the algorithm is `sha384` or `sha512`.
//! [`decode_intent_field`] and [`encode_intent_field`] implement that optional
//! Object_ID encoding for the action codec.
//!
//! Source: design "Admission registry" (intent row),
//! `docs/format-spec/04-signed-records.md` section 4.5 field 10, decision DW-04.

use crate::rec_codec::{
    check_record_size, put_b, put_id, HashAlg, Reader, RecordError, RecordErrorKind, Span, TypedId,
};

/// The exact tag, including the terminal NUL (16 bytes).
pub const TAG: &[u8] = b"pqvcs/intent/v1\0";
/// Largest intent text in bytes (table bound W5).
pub const MAX_TEXT_BYTES: usize = 4_096;
/// Largest canonical encoded intent object (tag + `B` prefix + text).
pub const MAX_ENCODED_BYTES: usize = TAG.len() + 4 + MAX_TEXT_BYTES;

fn read_text(span: Span<'_>) -> Result<Vec<u8>, RecordError> {
    if span.bytes.len() > MAX_TEXT_BYTES
        || span.bytes.contains(&0)
        || std::str::from_utf8(span.bytes).is_err()
    {
        return Err(RecordError::new(RecordErrorKind::InvalidValue, span.start));
    }
    Ok(span.bytes.to_vec())
}

/// A decoded `intent/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    /// UTF-8 intent text bytes, empty or at most [`MAX_TEXT_BYTES`] bytes and
    /// containing no NUL byte.
    pub text: Vec<u8>,
}

impl Intent {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let text = read_text(r.b()?)?;
        r.finish()?;
        Ok(Self { text })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        put_b(&mut out, &self.text)?;
        Ok(out)
    }

    /// Admission while this format is companion-gated. The refusal is
    /// unconditional: intent text is never authorization, and there is no
    /// signed-header or profile path that can admit it from this module.
    pub fn admit(&self) -> Result<(), RecordError> {
        Err(RecordError::companion_gated())
    }
}

/// Decodes action field 10, the optional Object_ID of an intent object.
///
/// One empty byte string means absent. A nonempty first byte string must be a
/// known hash algorithm name and is followed by a digest byte string of that
/// algorithm's width. The returned [`TypedId`] is only an object reference; it
/// is not evidence that the object exists and is never an authorization.
pub fn decode_intent_field(r: &mut Reader<'_>) -> Result<Option<TypedId>, RecordError> {
    let alg_span = r.b()?;
    if alg_span.bytes.is_empty() {
        return Ok(None);
    }
    let alg = [HashAlg::Sha384, HashAlg::Sha512]
        .into_iter()
        .find(|a| a.name() == alg_span.bytes)
        .ok_or_else(|| RecordError::new(RecordErrorKind::InvalidValue, alg_span.start))?;
    let digest = r.b_exact(alg.width())?;
    Ok(Some(TypedId {
        alg,
        digest: digest.bytes.to_vec(),
    }))
}

/// Encodes action field 10. `None` is exactly `00 00 00 00`; `Some(id)` is
/// the full Object_ID byte pair. The reference carries no authorization by
/// itself.
pub fn encode_intent_field(out: &mut Vec<u8>, intent: Option<&TypedId>) -> Result<(), RecordError> {
    match intent {
        None => put_b(out, &[]),
        Some(id) => put_id(out, id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rec_codec::testenc as e;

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

    use crate::rec_codec::MAX_RECORD_BYTES;

    // Feature: m4-server-core, Property AT-13/AT-C11: intent/v1 positive and single-field negatives

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("text", e::b(b"land the reviewed parser fix")),
        ])
    }

    fn fail(kind: RecordErrorKind, offset: usize) -> Result<Intent, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    fn dec(p: &Parts) -> Result<Intent, RecordError> {
        Intent::decode(&p.bytes())
    }

    fn b_len(len: u32, bytes: &[u8]) -> Vec<u8> {
        [len.to_be_bytes().to_vec(), bytes.to_vec()].concat()
    }

    fn object_id(alg: &[u8], digest: &[u8]) -> Vec<u8> {
        [e::b(alg), e::b(digest)].concat()
    }

    fn field_fail(kind: RecordErrorKind, offset: usize) -> Result<Option<TypedId>, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    #[test]
    fn positive_cases_roundtrip() {
        let p = parts();
        assert_eq!(TAG.len(), 16);
        let intent = dec(&p).unwrap();
        assert_eq!(intent.text, b"land the reviewed parser fix");
        assert_eq!(intent.encode().unwrap(), p.bytes());

        // Empty text is allowed.
        let empty = p.with("text", e::b(b""));
        let intent = dec(&empty).unwrap();
        assert!(intent.text.is_empty());
        assert_eq!(intent.encode().unwrap(), empty.bytes());

        // Non-ASCII UTF-8 and every other non-NUL byte value are text bytes.
        let unicode = "intent: finish the café migration — then stop".as_bytes();
        let unicode_parts = p.with("text", e::b(unicode));
        let intent = dec(&unicode_parts).unwrap();
        assert_eq!(intent.text, unicode);
        assert_eq!(intent.encode().unwrap(), unicode_parts.bytes());

        // The 4,096-byte boundary is accepted, including a multibyte boundary.
        let boundary_text = "é".repeat(MAX_TEXT_BYTES / 2).into_bytes();
        assert_eq!(boundary_text.len(), MAX_TEXT_BYTES);
        let boundary = p.with("text", e::b(&boundary_text));
        let intent = dec(&boundary).unwrap();
        assert_eq!(intent.text.len(), MAX_TEXT_BYTES);
        assert_eq!(intent.encode().unwrap(), boundary.bytes());
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error() {
        let p = parts();
        let text_prefix = p.at("text");
        let text_at = text_prefix + 4;

        // tag
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/intent/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );

        // text: invalid UTF-8 is invalid at the first content byte of the B field.
        assert_eq!(
            dec(&p.with("text", e::b(&[0xff]))),
            fail(RecordErrorKind::InvalidValue, text_at)
        );
        let mixed_bad_utf8 = [b"valid prefix".to_vec(), vec![0xc0, 0xaf]].concat();
        assert_eq!(
            dec(&p.with("text", e::b(&mixed_bad_utf8))),
            fail(RecordErrorKind::InvalidValue, text_at)
        );

        // text: a NUL byte is invalid at the first content byte, not at the NUL.
        assert_eq!(
            dec(&p.with("text", e::b(b"before\0after"))),
            fail(RecordErrorKind::InvalidValue, text_at)
        );

        // text: 4,097 bytes are refused at the first content byte.
        let overlong = vec![b'x'; MAX_TEXT_BYTES + 1];
        assert_eq!(
            dec(&p.with("text", e::b(&overlong))),
            fail(RecordErrorKind::InvalidValue, text_at)
        );

        // text: a B length beyond the remaining input is malformed at its N prefix.
        assert_eq!(
            dec(&p.with("text", b_len(9, &[1, 2]))),
            fail(RecordErrorKind::Malformed, text_prefix)
        );

        // trailing bytes
        let mut trailing = p.bytes();
        trailing.push(0);
        assert_eq!(
            Intent::decode(&trailing),
            fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
        );
    }

    #[test]
    fn huge_length_is_malformed_at_the_prefix_before_allocating() {
        let p = parts();
        let text_prefix = p.at("text");

        // A length of 2^32-1 with no content is refused before any allocation.
        assert_eq!(
            dec(&p.with("text", b_len(u32::MAX, b""))),
            fail(RecordErrorKind::Malformed, text_prefix)
        );

        // The same guard applies to the first byte string of action field 10.
        let bytes = b_len(u32::MAX, b"");
        let mut r = Reader::new(&bytes);
        assert_eq!(
            decode_intent_field(&mut r),
            field_fail(RecordErrorKind::Malformed, 0)
        );
    }

    #[test]
    fn every_truncation_is_refused_at_or_before_the_cut() {
        let ok = parts().bytes();
        for cut in 0..ok.len() {
            let err = Intent::decode(&ok[..cut]).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_oversized_record_is_malformed_at_zero() {
        let mut bytes = parts().bytes();
        bytes.resize(MAX_RECORD_BYTES + 1, 0);
        assert_eq!(Intent::decode(&bytes), fail(RecordErrorKind::Malformed, 0));
    }

    #[test]
    fn absent_intent_field_is_exactly_four_zero_bytes() {
        let mut out = Vec::new();
        encode_intent_field(&mut out, None).unwrap();
        assert_eq!(out, vec![0, 0, 0, 0]);

        let mut r = Reader::new(&out);
        assert_eq!(decode_intent_field(&mut r), Ok(None));
        assert_eq!(r.pos(), 4);
    }

    #[test]
    fn present_intent_field_roundtrips_for_each_known_algorithm() {
        for (alg, width, fill) in [
            (b"sha384".as_slice(), 48usize, 7u8),
            (b"sha512".as_slice(), 64usize, 8u8),
        ] {
            let digest = vec![fill; width];
            let bytes = object_id(alg, &digest);
            let mut r = Reader::new(&bytes);
            let decoded = decode_intent_field(&mut r).unwrap().unwrap();
            assert_eq!(decoded.alg.name(), alg);
            assert_eq!(decoded.digest, digest);
            assert_eq!(r.pos(), bytes.len());

            let mut out = Vec::new();
            encode_intent_field(&mut out, Some(&decoded)).unwrap();
            assert_eq!(out, bytes);
        }
    }

    #[test]
    fn intent_field_negatives_assert_the_exact_error() {
        // An unknown nonempty algorithm is invalid at its first content byte.
        let bad_alg = object_id(b"sha256", &[0; 32]);
        let mut r = Reader::new(&bad_alg);
        assert_eq!(
            decode_intent_field(&mut r),
            field_fail(RecordErrorKind::InvalidValue, 4)
        );

        // A sha512 digest must be 64 bytes; the wrong width is malformed at
        // the digest N prefix, after N(6)||"sha512".
        let bad_sha512_width = object_id(b"sha512", &[0; 48]);
        let mut r = Reader::new(&bad_sha512_width);
        assert_eq!(
            decode_intent_field(&mut r),
            field_fail(RecordErrorKind::Malformed, 10)
        );

        // A sha384 digest must be 48 bytes.
        let bad_sha384_width = object_id(b"sha384", &[0; 64]);
        let mut r = Reader::new(&bad_sha384_width);
        assert_eq!(
            decode_intent_field(&mut r),
            field_fail(RecordErrorKind::Malformed, 10)
        );

        // The algorithm byte string length itself may exceed the input.
        let bad_alg_len = b_len(9, &[1, 2]);
        let mut r = Reader::new(&bad_alg_len);
        assert_eq!(
            decode_intent_field(&mut r),
            field_fail(RecordErrorKind::Malformed, 0)
        );

        // A digest length beyond the remaining input is malformed at its own prefix.
        let bad_digest_len = [e::b(b"sha384"), b_len(60, &[0; 2])].concat();
        let mut r = Reader::new(&bad_digest_len);
        assert_eq!(
            decode_intent_field(&mut r),
            field_fail(RecordErrorKind::Malformed, 10)
        );

        // Input ending inside the digest N prefix is truncated at input length.
        let truncated = [e::b(b"sha384"), vec![0, 0]].concat();
        let end = truncated.len();
        let mut r = Reader::new(&truncated);
        assert_eq!(
            decode_intent_field(&mut r),
            field_fail(RecordErrorKind::Truncated, end)
        );
    }

    #[test]
    fn nul_and_utf8_errors_use_the_text_start_wherever_they_occur() {
        let p = parts();
        let text_at = p.at("text") + 4;

        for bytes in [
            b"\0".as_slice(),
            b"abc\0".as_slice(),
            b"\0abc".as_slice(),
            b"abc\0def".as_slice(),
        ] {
            assert_eq!(
                dec(&p.with("text", e::b(bytes))),
                fail(RecordErrorKind::InvalidValue, text_at),
                "NUL in {bytes:?}"
            );
        }

        for bytes in [
            &[0xff][..],
            &[b'a', 0xff][..],
            &[0xed, 0xa0, 0x80][..],
            &[b'x', 0xc2][..],
        ] {
            assert_eq!(
                dec(&p.with("text", e::b(bytes))),
                fail(RecordErrorKind::InvalidValue, text_at),
                "UTF-8 error in {bytes:?}"
            );
        }
    }

    #[test]
    fn intent_field_stops_after_its_own_bytes_inside_an_action() {
        let client_time = e::u(1_706_000_000);

        // Absent consumes only the one empty byte string. Following action
        // fields belong to the caller, so this decoder must not reject them.
        let absent = vec![0, 0, 0, 0];
        let bytes = [absent.clone(), client_time.clone()].concat();
        let mut r = Reader::new(&bytes);
        assert_eq!(decode_intent_field(&mut r), Ok(None));
        assert_eq!(r.pos(), absent.len());
        assert_eq!(r.u64().unwrap(), 1_706_000_000);

        // Present consumes exactly the algorithm and digest byte strings.
        let present = object_id(b"sha384", &[9; 48]);
        let bytes = [present.clone(), client_time].concat();
        let mut r = Reader::new(&bytes);
        let decoded = decode_intent_field(&mut r).unwrap().unwrap();
        assert_eq!(decoded.digest, vec![9; 48]);
        assert_eq!(r.pos(), present.len());
        assert_eq!(r.u64().unwrap(), 1_706_000_000);
    }

    #[test]
    fn authorization_words_in_text_are_still_only_text() {
        let text = b"allow the signer to delete /production/**";
        let p = parts().with("text", e::b(text));
        let intent = dec(&p).unwrap();
        assert_eq!(intent.text, text);
        assert_eq!(intent.encode().unwrap(), p.bytes());
        assert_eq!(
            intent.admit(),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
    }

    #[test]
    fn companion_gated_admission_never_authorizes_any_text() {
        let boundary_text = vec![b'x'; MAX_TEXT_BYTES];
        for p in [
            parts(),
            parts().with("text", e::b(b"")),
            parts().with("text", e::b(&boundary_text)),
        ] {
            let intent = dec(&p).unwrap();
            assert_eq!(
                intent.admit(),
                Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
            );
        }

        // There is no signed header and therefore no inactive-profile admission
        // path in this module: the companion gate refuses before any profile or
        // authorization question can arise.
        let intent = dec(&parts()).unwrap();
        assert_eq!(intent.admit(), Err(RecordError::companion_gated()));
    }
}
