//! Zero-dependency RFC 4648 standard Base64 encoder and canonical decoder.
//!
//! This module provides standard padded Base64 encoding (`+`, `/`, `=`) and
//! strict canonical decoding shared across wire, proof, hosted-service, and
//! test crates.

fn encode_sextet(value: u8) -> u8 {
    let sextet = value & 0x3f;
    match sextet {
        0..=25 => b'A'.saturating_add(sextet),
        26..=51 => b'a'.saturating_add(sextet.saturating_sub(26)),
        52..=61 => b'0'.saturating_add(sextet.saturating_sub(52)),
        62 => b'+',
        _ => b'/',
    }
}

fn decode_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte.saturating_sub(b'A')),
        b'a'..=b'z' => Some(byte.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(byte.saturating_sub(b'0').saturating_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encodes `input` as standard padded RFC 4648 Base64 ASCII bytes.
#[must_use]
pub fn encode_standard_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let Some(&b0) = chunk.first() else {
            continue;
        };
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(encode_sextet(b0 >> 2));
        out.push(encode_sextet(((b0 & 0x03) << 4) | (b1 >> 4)));
        if chunk.len() > 1 {
            out.push(encode_sextet(((b1 & 0x0f) << 2) | (b2 >> 6)));
        } else {
            out.push(b'=');
        }
        if chunk.len() > 2 {
            out.push(encode_sextet(b2 & 0x3f));
        } else {
            out.push(b'=');
        }
    }
    out
}

/// Encodes `input` as a standard padded RFC 4648 Base64 string.
#[must_use]
pub fn encode_standard(input: &[u8]) -> String {
    let bytes = encode_standard_bytes(input);
    let mut out = String::with_capacity(bytes.len());
    for byte in bytes {
        out.push(char::from(byte));
    }
    out
}

/// Decodes a non-empty canonical padded RFC 4648 standard Base64 string.
///
/// Returns `None` if `input` is empty, its length is not a multiple of 4,
/// padding (`=`) appears outside the final 4-byte chunk or exceeds two bytes,
/// any byte is outside the standard Base64 alphabet, or unused trailing bits
/// before padding are non-zero.
#[must_use]
pub fn decode_canonical(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len().checked_div(4)?.saturating_mul(3));
    let mut chunks = bytes.as_chunks::<4>().0.iter().peekable();
    while let Some(chunk) = chunks.next() {
        let is_last = chunks.peek().is_none();
        let c0 = *chunk.first()?;
        let c1 = *chunk.get(1)?;
        let c2 = *chunk.get(2)?;
        let c3 = *chunk.get(3)?;
        let v0 = decode_sextet(c0)?;
        let v1 = decode_sextet(c1)?;
        if c2 == b'=' {
            if !is_last || c3 != b'=' || (v1 & 0x0f) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if c3 == b'=' {
            if !is_last {
                return None;
            }
            let v2 = decode_sextet(c2)?;
            if (v2 & 0x03) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = decode_sextet(c2)?;
            let v3 = decode_sextet(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests;
