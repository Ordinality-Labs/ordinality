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

use pqvcs_server_foundation::rec_codec::{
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
