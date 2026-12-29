//! DIRC v4 prefix-compressed path encoding and decoding helpers.

use std::ops::Range;

/// Decodes a Git offset-encoded varint (`varint.c`) from `buf[start..end]`,
/// returning `(value, next_pos)`.
pub(super) fn decode_git_varint(buf: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    if start >= end {
        return None;
    }
    let mut pos = start;
    let mut byte = *buf.get(pos)?;
    pos = pos.checked_add(1)?;
    let mut val = u64::from(byte & 0x7F);
    while (byte & 0x80) != 0 {
        if pos >= end {
            return None;
        }
        val = val.checked_add(1)?.checked_mul(128)?;
        byte = *buf.get(pos)?;
        pos = pos.checked_add(1)?;
        val |= u64::from(byte & 0x7F);
    }
    let decoded = usize::try_from(val).ok()?;
    Some((decoded, pos))
}

/// Encodes `value` using Git's offset-encoded varint format (`varint.c`).
pub(super) fn encode_git_varint(mut value: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 10];
    let mut len = 0usize;
    if let Some(slot) = buf.get_mut(len) {
        *slot = (value & 0x7F) as u8;
        len = len.saturating_add(1);
    }
    value >>= 7;
    while value != 0 {
        value = value.saturating_sub(1);
        if let Some(slot) = buf.get_mut(len) {
            *slot = 0x80 | ((value & 0x7F) as u8);
            len = len.saturating_add(1);
        }
        value >>= 7;
    }
    if let Some(slice) = buf.get(..len) {
        for &byte in slice.iter().rev() {
            out.push(byte);
        }
    }
}

/// Decodes one DIRC v4 prefix-compressed entry path starting at `name_start`
/// within `buf[..body_end]`, appending the reconstructed full path to
/// `path_arena` and returning `(arena_range, next_pos)`.
pub(super) fn decode_v4_path(
    buf: &[u8],
    name_start: usize,
    body_end: usize,
    flag_name_len: usize,
    prev_path_range: &Range<usize>,
    path_arena: &mut Vec<u8>,
) -> Option<(Range<usize>, usize)> {
    let (strip_len, suffix_start) = decode_git_varint(buf, name_start, body_end)?;
    let keep_len = prev_path_range.len().checked_sub(strip_len)?;
    let tail = buf.get(suffix_start..body_end)?;
    let rel_nul = tail.iter().position(|&b| b == 0)?;
    let nul_pos = suffix_start.checked_add(rel_nul)?;
    let suffix = buf.get(suffix_start..nul_pos)?;
    let full_len = keep_len.checked_add(suffix.len())?;
    if full_len == 0 || full_len.min(0x0FFF) != flag_name_len {
        return None;
    }
    let first_byte = if keep_len > 0 {
        path_arena.get(prev_path_range.start).copied()
    } else {
        suffix.first().copied()
    };
    if first_byte == Some(b'/') {
        return None;
    }
    let keep_end = prev_path_range.start.checked_add(keep_len)?;
    let arena_start = path_arena.len();
    path_arena.reserve(full_len);
    path_arena.extend_from_within(prev_path_range.start..keep_end);
    path_arena.extend_from_slice(suffix);
    let arena_end = path_arena.len();
    let next_pos = nul_pos.checked_add(1)?;
    Some((arena_start..arena_end, next_pos))
}

/// Encodes one DIRC v4 prefix-compressed entry path relative to `prev_path`
/// into `out` as `<strip_len varint><suffix><NUL>`.
pub(super) fn encode_v4_path(prev_path: &[u8], path: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let prefix_len = prev_path
        .iter()
        .zip(path.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let strip_len = prev_path.len().checked_sub(prefix_len)?;
    let suffix = path.get(prefix_len..)?;
    encode_git_varint(u64::try_from(strip_len).ok()?, out);
    out.extend_from_slice(suffix);
    out.push(0);
    Some(())
}
