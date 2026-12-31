use std::collections::BTreeSet;

use aws_lc_rs::digest;

use pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;
use pqvcs_wire::base64::decode_canonical;

use super::codec::SHA256_LEN;
use super::types::NoteTimeError;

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
        let Some(signature) = decode_canonical(encoded_signature) else {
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
    let Some(root_bytes) = decode_canonical(root_line) else {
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
