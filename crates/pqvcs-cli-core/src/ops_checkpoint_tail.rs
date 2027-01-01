//! Wire primitive helpers and bounded recent-ops tail window codec for
//! `.ord/opindex.cache` v4 lazy read-only reads.

use std::fs::File;
use std::io;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom};

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use crate::ops::IndexedOp;
use crate::ops_checkpoint_codec::{
    CheckpointHeader, CRC_TRAILER_LEN, MAX_CHECKPOINT_BYTES, RECENT_OPS_WINDOW,
};

pub(crate) fn alg_to_tag(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha384 => 0,
        HashAlgorithm::Sha512 => 1,
    }
}

pub(crate) fn tag_to_alg(tag: u8) -> Option<HashAlgorithm> {
    match tag {
        0 => Some(HashAlgorithm::Sha384),
        1 => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

pub(crate) fn encode_object_id(out: &mut Vec<u8>, id: &ObjectId) {
    out.push(alg_to_tag(id.alg()));
    out.extend_from_slice(id.digest());
}

pub(crate) fn encode_opt_object_id(out: &mut Vec<u8>, id: Option<&ObjectId>) {
    match id {
        Some(id) => {
            out.push(1);
            encode_object_id(out, id);
        }
        None => out.push(0),
    }
}

pub(crate) fn encode_fixed_opt_object_id(
    out: &mut Vec<u8>,
    alg: HashAlgorithm,
    id: Option<&ObjectId>,
) -> bool {
    match id {
        Some(id) => {
            if id.alg() != alg {
                return false;
            }
            out.push(1);
            encode_object_id(out, id);
            true
        }
        None => {
            out.push(0);
            out.push(alg_to_tag(alg));
            out.resize(out.len().saturating_add(alg.len()), 0);
            true
        }
    }
}

pub(crate) fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, rest) = cursor.split_at_checked(len)?;
    *cursor = rest;
    Some(head)
}

pub(crate) fn take_u8(cursor: &mut &[u8]) -> Option<u8> {
    take_bytes(cursor, 1)?.first().copied()
}

pub(crate) fn take_bool(cursor: &mut &[u8]) -> Option<bool> {
    match take_u8(cursor)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

pub(crate) fn take_u32(cursor: &mut &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = take_bytes(cursor, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

pub(crate) fn take_u64(cursor: &mut &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = take_bytes(cursor, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

pub(crate) fn take_object_id(cursor: &mut &[u8]) -> Option<ObjectId> {
    let alg = tag_to_alg(take_u8(cursor)?)?;
    let digest = take_bytes(cursor, alg.len())?;
    ObjectId::from_digest(alg, digest).ok()
}

pub(crate) fn take_opt_object_id(cursor: &mut &[u8]) -> Option<Option<ObjectId>> {
    match take_u8(cursor)? {
        0 => Some(None),
        1 => Some(Some(take_object_id(cursor)?)),
        _ => None,
    }
}

pub(crate) fn take_fixed_opt_object_id(
    cursor: &mut &[u8],
    expected_alg: HashAlgorithm,
) -> Option<Option<ObjectId>> {
    let present = take_u8(cursor)?;
    let alg = tag_to_alg(take_u8(cursor)?)?;
    let digest = take_bytes(cursor, expected_alg.len())?;
    if alg != expected_alg {
        return None;
    }
    match present {
        0 => Some(None),
        1 => Some(Some(ObjectId::from_digest(alg, digest).ok()?)),
        _ => None,
    }
}

pub(crate) fn read_exact_at_offset(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(not(unix))]
    {
        let mut reader = file;
        reader.seek(SeekFrom::Start(offset))?;
        reader.read_exact(buf)
    }
}

fn encode_indexed_op(out: &mut Vec<u8>, op: &IndexedOp) -> Option<()> {
    let pos = u64::try_from(op.position).ok()?;
    out.extend_from_slice(&pos.to_le_bytes());
    encode_object_id(out, &op.op_id);
    out.extend_from_slice(&op.signer.0);
    out.extend_from_slice(&op.op_type.to_le_bytes());
    match &op.run {
        Some(run) => {
            out.push(1);
            let run_len = u32::try_from(run.len()).ok()?;
            out.extend_from_slice(&run_len.to_le_bytes());
            out.extend_from_slice(run);
        }
        None => out.push(0),
    }
    encode_opt_object_id(out, op.input_view.as_ref());
    encode_opt_object_id(out, op.second_input.as_ref());
    encode_object_id(out, &op.output_view);
    let created_len = u32::try_from(op.created.len()).ok()?;
    out.extend_from_slice(&created_len.to_le_bytes());
    for rev in &op.created {
        encode_object_id(out, rev);
    }
    out.extend_from_slice(&op.client_time.to_le_bytes());
    out.push(u8::from(op.undone));
    Some(())
}

fn decode_indexed_op(cursor: &mut &[u8], expected_pos: usize) -> Option<IndexedOp> {
    let position = usize::try_from(take_u64(cursor)?).ok()?;
    if position != expected_pos {
        return None;
    }
    let op_id = take_object_id(cursor)?;
    let signer = KeyId::from_slice(take_bytes(cursor, KeyId::LEN)?)?;
    let op_type = take_u64(cursor)?;
    let run = match take_u8(cursor)? {
        0 => None,
        1 => {
            let run_len = usize::try_from(take_u32(cursor)?).ok()?;
            Some(take_bytes(cursor, run_len)?.to_vec())
        }
        _ => return None,
    };
    let input_view = take_opt_object_id(cursor)?;
    let second_input = take_opt_object_id(cursor)?;
    let output_view = take_object_id(cursor)?;
    let created_len = usize::try_from(take_u32(cursor)?).ok()?;
    let mut created = Vec::new();
    created.try_reserve_exact(created_len).ok()?;
    for _ in 0..created_len {
        created.push(take_object_id(cursor)?);
    }
    let client_time = take_u64(cursor)?;
    let undone = match take_u8(cursor)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    Some(IndexedOp {
        position,
        op_id,
        signer,
        op_type,
        run,
        input_view,
        second_input,
        output_view,
        created,
        client_time,
        undone,
    })
}

pub(crate) fn encode_recent_window(ops: &[IndexedOp]) -> Option<(usize, Vec<u8>)> {
    let count = ops.len().min(RECENT_OPS_WINDOW);
    let start = ops.len().checked_sub(count)?;
    let slice = ops.get(start..)?;
    let offsets_bytes = count.checked_mul(8)?;
    let mut buf = Vec::with_capacity(
        offsets_bytes
            .saturating_add(count.saturating_mul(224))
            .saturating_add(CRC_TRAILER_LEN),
    );
    buf.resize(offsets_bytes, 0);
    let mut offsets = Vec::with_capacity(count);
    for op in slice {
        offsets.push(u64::try_from(buf.len()).ok()?);
        encode_indexed_op(&mut buf, op)?;
    }
    let offset_slice = buf.get_mut(..offsets_bytes)?;
    for (slot, off) in offset_slice.as_chunks_mut::<8>().0.iter_mut().zip(offsets) {
        *slot = off.to_le_bytes();
    }
    let crc = pqvcs_kernel::crc32c(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    Some((count, buf))
}

/// Decodes at most the last `count` [`IndexedOp`] entries directly from the
/// uncompressed recent-ops tail window in `file`, returning them in
/// oldest-to-newest order without decompressing the main body.
///
/// Returns `None` if `count` exceeds `header.recent_window_count` or the
/// window fails CRC32C or structural validation (signaling the caller to fall
/// back to full body hydration).
pub(crate) fn decode_checkpoint_tail_ops(
    header: &CheckpointHeader,
    file: &File,
    count: usize,
) -> Option<Vec<IndexedOp>> {
    let take = count.min(header.op_count);
    if take == 0 {
        return Some(Vec::new());
    }
    if take > header.recent_window_count || header.recent_window_len > MAX_CHECKPOINT_BYTES {
        return None;
    }
    let window_offset = header.header_len.checked_add(header.compressed_body_len)?;
    let window_len = usize::try_from(header.recent_window_len).ok()?;
    let mut window = vec![0u8; window_len];
    read_exact_at_offset(file, window_offset, &mut window).ok()?;

    let payload_len = window.len().checked_sub(CRC_TRAILER_LEN)?;
    let (payload, crc_bytes) = window.split_at_checked(payload_len)?;
    let expected_crc = u32::from_le_bytes(crc_bytes.try_into().ok()?);
    if pqvcs_kernel::crc32c(payload) != expected_crc {
        return None;
    }

    let offsets_bytes = header.recent_window_count.checked_mul(8)?;
    let offsets_slice = payload.get(..offsets_bytes)?;
    let window_skip = header.recent_window_count.checked_sub(take)?;
    let op_start_pos = header.op_count.checked_sub(take)?;

    let mut offsets = Vec::with_capacity(take);
    let mut prev: Option<usize> = None;
    for chunk in offsets_slice.as_chunks::<8>().0.iter().skip(window_skip) {
        let off = usize::try_from(u64::from_le_bytes(*chunk)).ok()?;
        if off < offsets_bytes || off >= payload_len {
            return None;
        }
        if let Some(p) = prev
            && off <= p
        {
            return None;
        }
        prev = Some(off);
        offsets.push(off);
    }

    let first_off = *offsets.first()?;
    let mut cursor = payload.get(first_off..payload_len)?;
    let mut ops = Vec::with_capacity(take);
    for (i, &off) in offsets.iter().enumerate() {
        let expected_consumed = off.checked_sub(first_off)?;
        let actual_consumed = payload_len
            .checked_sub(first_off)?
            .checked_sub(cursor.len())?;
        if actual_consumed != expected_consumed {
            return None;
        }
        let expected_pos = op_start_pos.checked_add(i)?;
        ops.push(decode_indexed_op(&mut cursor, expected_pos)?);
    }
    if !cursor.is_empty() {
        return None;
    }
    let last_op = ops.last()?;
    if last_op.op_id != header.last_op_id || last_op.output_view != header.last_output_view {
        return None;
    }
    Some(ops)
}
