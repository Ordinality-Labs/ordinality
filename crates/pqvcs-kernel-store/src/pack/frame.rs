//! Positional packframe reading and decoding with speculative 4 KiB stack reads
//! and a bounded thread-local scratch buffer.

use std::cell::RefCell;
use std::fs::File;
use std::io;

use super::{
    invalid_data, read_u32_be, read_u64_be, LookupHit, PackVersion, VerifiedPackFile, COMP_LZ4,
    COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW, COMP_OFS_DELTA_ZSTD, COMP_RAW, COMP_ZSTD,
    ENTRY_CRC_LEN, ENTRY_HEADER_LEN, HEADER_LEN, OFS_DELTA_HEADER_LEN, OFS_DELTA_LZ4_HEADER_LEN,
};
use crate::zstd_codec;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::MAX_OBJECT_LEN;

/// Stack buffer size for speculative single-`pread` uncached ancestor frame reads (4 KiB).
const SPECULATIVE_FRAME_READ_BYTES: usize = 4096;

/// Maximum retained capacity of the per-thread frame scratch buffer (4 MiB).
const MAX_THREAD_SCRATCH_BYTES: usize = 4 * 1024 * 1024;

thread_local! {
    static FRAME_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub(super) enum DecodedFrame {
    Full(Vec<u8>),
    Delta {
        base_offset: u64,
        expected_len: usize,
        delta_bytes: Vec<u8>,
    },
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

fn read_at_least_with<R>(
    buf: &mut [u8],
    offset: u64,
    min_bytes: usize,
    mut read_fn: R,
) -> io::Result<usize>
where
    R: FnMut(&mut [u8], u64) -> io::Result<usize>,
{
    let mut total = 0usize;
    while total < min_bytes {
        let dst = buf
            .get_mut(total..)
            .ok_or_else(|| invalid_data("pack read slice overflow"))?;
        let cur_offset = offset
            .checked_add(
                u64::try_from(total).map_err(|_| invalid_data("pack read length overflow"))?,
            )
            .ok_or_else(|| invalid_data("pack read offset overflow"))?;
        match read_fn(dst, cur_offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                total = total
                    .checked_add(n)
                    .ok_or_else(|| invalid_data("pack read length overflow"))?;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn read_at_least(file: &File, buf: &mut [u8], offset: u64, min_bytes: usize) -> io::Result<usize> {
    read_at_least_with(buf, offset, min_bytes, |dst, off| read_at(file, dst, off))
}

#[cfg(unix)]
pub(super) fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
pub(super) fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    read_at_least(file, buf, offset, buf.len()).map(|_| ())
}

#[cfg(any(unix, debug_assertions))]
#[doc(hidden)]
pub fn read_exact_vectored_at_with<const N: usize, R>(
    mut bufs: [&mut [u8]; N],
    mut offset: u64,
    mut read_fn: R,
) -> io::Result<()>
where
    R: FnMut(&mut [io::IoSliceMut<'_>], u64) -> io::Result<usize>,
{
    let mut start = 0usize;
    loop {
        while let Some(buf) = bufs.get(start) {
            if buf.is_empty() {
                start = start
                    .checked_add(1)
                    .ok_or_else(|| invalid_data("pack vectored read index overflow"))?;
            } else {
                break;
            }
        }
        if start >= N {
            return Ok(());
        }

        let mut iov = bufs.each_mut().map(|buf| io::IoSliceMut::new(buf));
        let active = iov
            .get_mut(start..)
            .ok_or_else(|| invalid_data("pack vectored read slice overflow"))?;
        let n = match read_fn(active, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };

        offset = offset
            .checked_add(u64::try_from(n).map_err(|_| invalid_data("pack read length overflow"))?)
            .ok_or_else(|| invalid_data("pack read offset overflow"))?;

        let mut remaining = n;
        while remaining > 0 {
            let slot = bufs
                .get_mut(start)
                .ok_or_else(|| invalid_data("pack vectored read exceeded buffers"))?;
            let take = remaining.min(slot.len());
            let full = std::mem::take(slot);
            let (_, rest) = full
                .split_at_mut_checked(take)
                .ok_or_else(|| invalid_data("pack vectored read split overflow"))?;
            *slot = rest;
            remaining = remaining
                .checked_sub(take)
                .ok_or_else(|| invalid_data("pack vectored read remaining underflow"))?;
            if slot.is_empty() {
                start = start
                    .checked_add(1)
                    .ok_or_else(|| invalid_data("pack vectored read index overflow"))?;
            }
        }
    }
}

#[cfg(unix)]
fn read_exact_vectored_at<const N: usize>(
    file: &File,
    bufs: [&mut [u8]; N],
    offset: u64,
) -> io::Result<()> {
    read_exact_vectored_at_with(bufs, offset, |iov, off| {
        rustix::io::preadv(file, iov, off).map_err(io::Error::from)
    })
}

#[cfg(windows)]
fn read_exact_vectored_at<const N: usize>(
    file: &File,
    bufs: [&mut [u8]; N],
    mut offset: u64,
) -> io::Result<()> {
    for buf in bufs {
        if buf.is_empty() {
            continue;
        }
        read_exact_at(file, buf, offset)?;
        offset = offset
            .checked_add(
                u64::try_from(buf.len()).map_err(|_| invalid_data("pack read length overflow"))?,
            )
            .ok_or_else(|| invalid_data("pack read offset overflow"))?;
    }
    Ok(())
}

const ZERO_CHUNK: [u8; 4096] = [0u8; 4096];

fn extend_with_zeros(buf: &mut Vec<u8>, target_len: usize) -> Result<(), KernelError> {
    let mut remaining = target_len.saturating_sub(buf.len());
    while remaining > 0 {
        let chunk_len = remaining.min(ZERO_CHUNK.len());
        let chunk = ZERO_CHUNK
            .get(..chunk_len)
            .ok_or_else(|| io::Error::other("zero chunk slice overflow"))?;
        buf.extend_from_slice(chunk);
        remaining = remaining.saturating_sub(chunk_len);
    }
    Ok(())
}

pub(super) fn alloc_zeroed_vec(len: usize) -> Result<Vec<u8>, KernelError> {
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    extend_with_zeros(&mut out, len)?;
    Ok(out)
}

fn with_frame_scratch<T, F>(frame_len: usize, f: F) -> Result<T, KernelError>
where
    F: FnOnce(&mut [u8]) -> Result<T, KernelError>,
{
    if frame_len > MAX_THREAD_SCRATCH_BYTES {
        let mut scratch = alloc_zeroed_vec(frame_len)?;
        return f(&mut scratch);
    }
    FRAME_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        if scratch.len() < frame_len {
            let additional = frame_len.saturating_sub(scratch.len());
            scratch
                .try_reserve(additional)
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            extend_with_zeros(&mut scratch, frame_len)?;
        }
        let slice = scratch
            .get_mut(..frame_len)
            .ok_or_else(|| io::Error::other("scratch slice overflow"))?;
        let result = f(slice);
        if scratch.capacity() > MAX_THREAD_SCRATCH_BYTES {
            *scratch = Vec::new();
        }
        result
    })
}

fn parse_frame_lengths(
    id: &ObjectId,
    uncompressed_len: u32,
    stored_len: u32,
) -> Result<(usize, usize, usize), KernelError> {
    if u64::from(uncompressed_len) > MAX_OBJECT_LEN || u64::from(stored_len) > MAX_OBJECT_LEN {
        return Err(KernelError::Integrity(id.clone()));
    }
    let stored_usize =
        usize::try_from(stored_len).map_err(|_| KernelError::Integrity(id.clone()))?;
    let uncompressed_usize =
        usize::try_from(uncompressed_len).map_err(|_| KernelError::Integrity(id.clone()))?;
    let frame_len = ENTRY_HEADER_LEN
        .checked_add(stored_usize)
        .and_then(|n| n.checked_add(ENTRY_CRC_LEN))
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    Ok((stored_usize, uncompressed_usize, frame_len))
}

fn copy_slice_to_vec(src: &[u8]) -> Result<Vec<u8>, KernelError> {
    let mut out = Vec::new();
    out.try_reserve_exact(src.len())
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    out.extend_from_slice(src);
    Ok(out)
}

fn verify_entry_header(
    id: &ObjectId,
    header: &[u8],
    expected_hit: Option<LookupHit>,
) -> Result<u8, KernelError> {
    let comp = *header
        .first()
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_uncompressed = header
        .get(1..5)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_stored = header
        .get(5..9)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if let Some(hit) = expected_hit
        && (entry_uncompressed != hit.uncompressed_len || entry_stored != hit.stored_len)
    {
        return Err(KernelError::Integrity(id.clone()));
    }
    Ok(comp)
}

fn decode_non_raw_payload(
    pack: &VerifiedPackFile,
    id: &ObjectId,
    offset: u64,
    comp: u8,
    payload: &[u8],
    uncompressed_usize: usize,
) -> Result<DecodedFrame, KernelError> {
    match comp {
        COMP_LZ4 => {
            let decompressed = lz4_flex::block::decompress(payload, uncompressed_usize)
                .map_err(|_| KernelError::Integrity(id.clone()))?;
            if decompressed.len() != uncompressed_usize {
                return Err(KernelError::Integrity(id.clone()));
            }
            Ok(DecodedFrame::Full(decompressed))
        }
        COMP_ZSTD => {
            if pack.version != PackVersion::V3 {
                return Err(KernelError::Integrity(id.clone()));
            }
            let decompressed = zstd_codec::decompress_exact(id, payload, uncompressed_usize)?;
            Ok(DecodedFrame::Full(decompressed))
        }
        COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_LZ4 | COMP_OFS_DELTA_ZSTD => {
            if comp == COMP_OFS_DELTA_ZSTD {
                if pack.version != PackVersion::V3 {
                    return Err(KernelError::Integrity(id.clone()));
                }
            } else if !matches!(pack.version, PackVersion::V2 | PackVersion::V3) {
                return Err(KernelError::Integrity(id.clone()));
            }
            let rel_offset = payload
                .get(..OFS_DELTA_HEADER_LEN)
                .and_then(read_u64_be)
                .ok_or_else(|| KernelError::Integrity(id.clone()))?;
            let header_len_u64 = u64::try_from(HEADER_LEN).unwrap_or(16);
            if rel_offset == 0 {
                return Err(KernelError::Integrity(id.clone()));
            }
            let base_offset = offset
                .checked_sub(rel_offset)
                .ok_or_else(|| KernelError::Integrity(id.clone()))?;
            if base_offset < header_len_u64 {
                return Err(KernelError::Integrity(id.clone()));
            }

            let delta_bytes = if comp == COMP_OFS_DELTA_RAW {
                let raw_delta = payload
                    .get(OFS_DELTA_HEADER_LEN..)
                    .ok_or_else(|| KernelError::Integrity(id.clone()))?;
                copy_slice_to_vec(raw_delta)?
            } else {
                let raw_delta_len_u32 = payload
                    .get(OFS_DELTA_HEADER_LEN..OFS_DELTA_LZ4_HEADER_LEN)
                    .and_then(read_u32_be)
                    .ok_or_else(|| KernelError::Integrity(id.clone()))?;
                if u64::from(raw_delta_len_u32) > MAX_OBJECT_LEN {
                    return Err(KernelError::Integrity(id.clone()));
                }
                let raw_delta_len = usize::try_from(raw_delta_len_u32)
                    .map_err(|_| KernelError::Integrity(id.clone()))?;
                let compressed_delta = payload
                    .get(OFS_DELTA_LZ4_HEADER_LEN..)
                    .ok_or_else(|| KernelError::Integrity(id.clone()))?;
                if comp == COMP_OFS_DELTA_LZ4 {
                    let decompressed = lz4_flex::block::decompress(compressed_delta, raw_delta_len)
                        .map_err(|_| KernelError::Integrity(id.clone()))?;
                    if decompressed.len() != raw_delta_len {
                        return Err(KernelError::Integrity(id.clone()));
                    }
                    decompressed
                } else {
                    zstd_codec::decompress_exact(id, compressed_delta, raw_delta_len)?
                }
            };

            Ok(DecodedFrame::Delta {
                base_offset,
                expected_len: uncompressed_usize,
                delta_bytes,
            })
        }
        _ => Err(KernelError::Integrity(id.clone())),
    }
}

fn decode_frame_slice(
    pack: &VerifiedPackFile,
    id: &ObjectId,
    offset: u64,
    expected_hit: Option<LookupHit>,
    frame: &[u8],
    stored_usize: usize,
    uncompressed_usize: usize,
) -> Result<DecodedFrame, KernelError> {
    let crc_start = ENTRY_HEADER_LEN
        .checked_add(stored_usize)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_body = frame
        .get(..crc_start)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let expected_crc = frame
        .get(crc_start..)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if crc32c::crc32c(entry_body) != expected_crc {
        return Err(KernelError::Integrity(id.clone()));
    }

    let comp = verify_entry_header(id, entry_body, expected_hit)?;
    let payload = entry_body
        .get(ENTRY_HEADER_LEN..)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if comp == COMP_RAW {
        if stored_usize != uncompressed_usize {
            return Err(KernelError::Integrity(id.clone()));
        }
        return Ok(DecodedFrame::Full(copy_slice_to_vec(payload)?));
    }
    decode_non_raw_payload(pack, id, offset, comp, payload, uncompressed_usize)
}

fn read_and_decode_direct_frame(
    pack: &VerifiedPackFile,
    id: &ObjectId,
    offset: u64,
    hit: LookupHit,
    stored_usize: usize,
    uncompressed_usize: usize,
) -> Result<DecodedFrame, KernelError> {
    let mut header_buf = [0u8; ENTRY_HEADER_LEN];
    let mut payload = alloc_zeroed_vec(stored_usize)?;
    let mut crc_buf = [0u8; ENTRY_CRC_LEN];
    read_exact_vectored_at(
        &pack.file,
        [
            &mut header_buf[..],
            payload.as_mut_slice(),
            &mut crc_buf[..],
        ],
        offset,
    )
    .map_err(|_| KernelError::Integrity(id.clone()))?;

    let expected_crc = read_u32_be(&crc_buf).ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let actual_crc = crc32c::crc32c_append(crc32c::crc32c(&header_buf), &payload);
    if actual_crc != expected_crc {
        return Err(KernelError::Integrity(id.clone()));
    }

    let comp = verify_entry_header(id, &header_buf, Some(hit))?;
    if comp == COMP_RAW {
        return Ok(DecodedFrame::Full(payload));
    }
    decode_non_raw_payload(pack, id, offset, comp, &payload, uncompressed_usize)
}

pub(super) fn read_and_decode_frame(
    pack: &VerifiedPackFile,
    id: &ObjectId,
    offset: u64,
    expected_hit: Option<LookupHit>,
) -> Result<DecodedFrame, KernelError> {
    if let Some(hit) = expected_hit {
        let (stored_usize, uncompressed_usize, frame_len) =
            parse_frame_lengths(id, hit.uncompressed_len, hit.stored_len)?;
        if frame_len <= SPECULATIVE_FRAME_READ_BYTES {
            let mut stack_buf = [0u8; SPECULATIVE_FRAME_READ_BYTES];
            let frame = stack_buf
                .get_mut(..frame_len)
                .ok_or_else(|| KernelError::Integrity(id.clone()))?;
            read_exact_at(&pack.file, frame, offset)
                .map_err(|_| KernelError::Integrity(id.clone()))?;
            return decode_frame_slice(
                pack,
                id,
                offset,
                expected_hit,
                frame,
                stored_usize,
                uncompressed_usize,
            );
        }
        if stored_usize == uncompressed_usize {
            return read_and_decode_direct_frame(
                pack,
                id,
                offset,
                hit,
                stored_usize,
                uncompressed_usize,
            );
        }
        return with_frame_scratch(frame_len, |frame| {
            read_exact_at(&pack.file, frame, offset)
                .map_err(|_| KernelError::Integrity(id.clone()))?;
            decode_frame_slice(
                pack,
                id,
                offset,
                expected_hit,
                frame,
                stored_usize,
                uncompressed_usize,
            )
        });
    }

    let mut stack_buf = [0u8; SPECULATIVE_FRAME_READ_BYTES];
    let n_read = read_at_least(&pack.file, &mut stack_buf, offset, ENTRY_HEADER_LEN)
        .map_err(|_| KernelError::Integrity(id.clone()))?;
    let entry_uncompressed = stack_buf
        .get(1..5)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_stored = stack_buf
        .get(5..9)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let (stored_usize, uncompressed_usize, frame_len) =
        parse_frame_lengths(id, entry_uncompressed, entry_stored)?;

    if frame_len <= n_read {
        let frame = stack_buf
            .get(..frame_len)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        return decode_frame_slice(
            pack,
            id,
            offset,
            None,
            frame,
            stored_usize,
            uncompressed_usize,
        );
    }

    let tail_offset = offset
        .checked_add(u64::try_from(n_read).map_err(|_| KernelError::Integrity(id.clone()))?)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if frame_len <= SPECULATIVE_FRAME_READ_BYTES {
        let tail_slice = stack_buf
            .get_mut(n_read..frame_len)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        read_exact_at(&pack.file, tail_slice, tail_offset)
            .map_err(|_| KernelError::Integrity(id.clone()))?;
        let frame = stack_buf
            .get(..frame_len)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        return decode_frame_slice(
            pack,
            id,
            offset,
            None,
            frame,
            stored_usize,
            uncompressed_usize,
        );
    }

    let comp = *stack_buf
        .first()
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if comp == COMP_RAW && stored_usize == uncompressed_usize {
        let header = stack_buf
            .get(..ENTRY_HEADER_LEN)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let payload_end = ENTRY_HEADER_LEN
            .checked_add(stored_usize)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let payload_prefix_end = n_read.min(payload_end);
        let payload_in_stack = payload_prefix_end
            .checked_sub(ENTRY_HEADER_LEN)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let crc_in_stack = n_read.saturating_sub(payload_end);

        let mut payload = alloc_zeroed_vec(stored_usize)?;
        let payload_src = stack_buf
            .get(ENTRY_HEADER_LEN..payload_prefix_end)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let payload_head = payload
            .get_mut(..payload_in_stack)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        payload_head.copy_from_slice(payload_src);

        let mut crc_buf = [0u8; ENTRY_CRC_LEN];
        if crc_in_stack > 0 {
            let crc_src = stack_buf
                .get(payload_end..n_read)
                .ok_or_else(|| KernelError::Integrity(id.clone()))?;
            let crc_head = crc_buf
                .get_mut(..crc_in_stack)
                .ok_or_else(|| KernelError::Integrity(id.clone()))?;
            crc_head.copy_from_slice(crc_src);
        }

        let payload_tail = payload
            .get_mut(payload_in_stack..)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let crc_tail = crc_buf
            .get_mut(crc_in_stack..)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        read_exact_vectored_at(&pack.file, [payload_tail, crc_tail], tail_offset)
            .map_err(|_| KernelError::Integrity(id.clone()))?;

        let expected_crc =
            read_u32_be(&crc_buf).ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let actual_crc = crc32c::crc32c_append(crc32c::crc32c(header), &payload);
        if actual_crc != expected_crc {
            return Err(KernelError::Integrity(id.clone()));
        }
        return Ok(DecodedFrame::Full(payload));
    }

    let prefix = stack_buf
        .get(..n_read)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    with_frame_scratch(frame_len, |frame| {
        let head_dst = frame
            .get_mut(..n_read)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        head_dst.copy_from_slice(prefix);
        let tail_dst = frame
            .get_mut(n_read..)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        read_exact_at(&pack.file, tail_dst, tail_offset)
            .map_err(|_| KernelError::Integrity(id.clone()))?;
        decode_frame_slice(
            pack,
            id,
            offset,
            None,
            frame,
            stored_usize,
            uncompressed_usize,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_at_least_with_retries_short_reads_and_interrupted() {
        let data = b"0123456789abcdef";
        let mut step = 0usize;
        let mut buf = [0u8; 32];
        let n = read_at_least_with(&mut buf, 0, ENTRY_HEADER_LEN, |dst, off| {
            step += 1;
            let off_usize = usize::try_from(off).unwrap();
            match step {
                1 => {
                    dst[..3].copy_from_slice(&data[off_usize..off_usize + 3]);
                    Ok(3)
                }
                2 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                3 => {
                    dst[..4].copy_from_slice(&data[off_usize..off_usize + 4]);
                    Ok(4)
                }
                4 => {
                    dst[..5].copy_from_slice(&data[off_usize..off_usize + 5]);
                    Ok(5)
                }
                _ => Ok(0),
            }
        })
        .unwrap();
        assert_eq!(n, 12);
        assert_eq!(&buf[..12], &data[..12]);
    }

    #[test]
    fn read_at_least_with_rejects_premature_eof() {
        let mut buf = [0u8; 32];
        let mut calls = 0usize;
        let err = read_at_least_with(&mut buf, 0, ENTRY_HEADER_LEN, |dst, _| {
            calls += 1;
            if calls == 1 {
                dst[..4].copy_from_slice(b"abcd");
                Ok(4)
            } else {
                Ok(0)
            }
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
