//! Durable single-frame and batch-frame append helpers for [`super::frames`].

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};

use super::frames::{encode_frame, frame_size, AppendState, Frame, SCAN_READ_BUF_CAPACITY};
use crate::error::KernelError;

/// Zero-fills `len` bytes starting at `offset` through an [`AppendIo`] handle.
fn zero_range_with(file: &mut (impl AppendIo + ?Sized), offset: u64, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    static ZERO_BUF: [u8; SCAN_READ_BUF_CAPACITY] = [0u8; SCAN_READ_BUF_CAPACITY];
    file.seek_to(offset)?;
    let mut remaining = len;
    while remaining > 0 {
        let chunk_len = usize::try_from(remaining)
            .unwrap_or(ZERO_BUF.len())
            .min(ZERO_BUF.len());
        let chunk = ZERO_BUF.get(..chunk_len).unwrap_or(&ZERO_BUF);
        file.write_frame(chunk)?;
        remaining = remaining.saturating_sub(u64::try_from(chunk_len).unwrap_or(u64::MAX));
    }
    Ok(())
}

/// The small file interface an append needs. Tests implement it with fault
/// injection; production uses [`File`].
#[doc(hidden)]
pub trait AppendIo {
    fn seek_to(&mut self, offset: u64) -> io::Result<()>;
    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()>;
    fn sync_data(&mut self) -> io::Result<()>;
    fn truncate(&mut self, len: u64) -> io::Result<()>;

    /// Zeroes `len` bytes starting at `offset` without shrinking `i_size`.
    fn zero_range(&mut self, offset: u64, len: u64) -> io::Result<()> {
        zero_range_with(self, offset, len)
    }

    /// Pre-allocates and zero-fills `grow_bytes` starting at `current_len`,
    /// then flushes the new extent with `sync_data`.
    fn extend_zeroed(&mut self, current_len: u64, grow_bytes: u64) -> io::Result<()> {
        self.zero_range(current_len, grow_bytes)?;
        self.sync_data()
    }
}

impl AppendIo for File {
    fn seek_to(&mut self, offset: u64) -> io::Result<()> {
        self.seek(SeekFrom::Start(offset)).map(|_| ())
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        self.write_all(frame)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        crate::sync_policy::sync_file_data(self)
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.set_len(len)
    }
}

impl AppendIo for &File {
    fn seek_to(&mut self, offset: u64) -> io::Result<()> {
        (*self).seek(SeekFrom::Start(offset)).map(|_| ())
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        (*self).write_all(frame)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        crate::sync_policy::sync_file_data(self)
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.set_len(len)
    }
}

/// Writes `frame` at `offset` and flushes it to stable storage.
fn write_durably(file: &mut impl AppendIo, offset: u64, frame: &[u8]) -> io::Result<()> {
    file.seek_to(offset)?;
    file.write_frame(frame)?;
    file.sync_data()
}

/// Restores the acknowledged prefix after a failed append. Both the
/// truncation and its flush must succeed: without the first the tail is still
/// visible, and without the second a power cut can still expose it.
fn rollback_append(file: &mut impl AppendIo, start: u64) -> io::Result<()> {
    file.truncate(start)?;
    file.sync_data()
}

/// Restores a clean zero tail after a failed append inside a preallocated
/// extent without shrinking `i_size`. Both zero-overwrite and its `sync_data`
/// must succeed.
fn rollback_append_zeroed(file: &mut impl AppendIo, start: u64, len: u64) -> io::Result<()> {
    file.zero_range(start, len)?;
    file.sync_data()
}

/// Appends a frame holding `body` at `end` and `sync_data`s it before
/// returning, then records it in `frames` and moves `end` past it. If the
/// write or the sync fails, the file is cut back to `end` and the rollback is
/// flushed. A rollback failure poisons `state`: the in-memory prefix is still
/// valid, but whether the failed frame is present on disk is unknown, so no
/// later append is safe until the log is reopened and replayed.
#[doc(hidden)]
pub fn append(
    file: &mut impl AppendIo,
    frames: &mut Vec<Frame>,
    end: &mut u64,
    state: &mut AppendState,
    body: &[u8],
) -> Result<(), KernelError> {
    state.refuse_if_uncertain()?;
    let (frame, len) = encode_frame(body)?;
    let start = *end;
    let frame_len =
        u64::try_from(frame.len()).map_err(|_| KernelError::InvalidParams("frame is too long"))?;
    let new_end = start
        .checked_add(frame_len)
        .ok_or(KernelError::InvalidParams("log file is too long"))?;
    if let Err(source) = write_durably(file, start, &frame) {
        if let Err(rollback) = rollback_append(file, start) {
            state.mark_uncertain();
            return Err(KernelError::AppendRollbackUncertain { source, rollback });
        }
        return Err(source.into());
    }
    frames.push(Frame { offset: start, len });
    *end = new_end;
    Ok(())
}

/// Encodes `items` into one contiguous frame buffer starting at `batch_start`,
/// returning `(encoded_bytes, pending_frames, new_end)`.
fn encode_batch_into<T>(
    batch_start: u64,
    items: &[T],
    estimated_body_len: impl Fn(&T) -> usize,
    encode_body: impl Fn(&T, &mut Vec<u8>) -> Result<(), KernelError>,
) -> Result<(Vec<u8>, Vec<Frame>, u64), KernelError> {
    let mut total_bytes: usize = 0;
    for item in items {
        let frame_bytes = estimated_body_len(item).saturating_add(8);
        total_bytes = total_bytes.saturating_add(frame_bytes);
    }
    let mut buf = Vec::with_capacity(total_bytes);
    let mut pending_frames = Vec::with_capacity(items.len());
    let mut offset = batch_start;
    for item in items {
        let prefix_pos = buf.len();
        buf.extend_from_slice(&[0u8; 4]);
        let body_start = buf.len();
        encode_body(item, &mut buf)?;
        let body_len = buf
            .len()
            .checked_sub(body_start)
            .ok_or(KernelError::InvalidParams("frame body length underflow"))?;
        let len = u32::try_from(body_len)
            .map_err(|_| KernelError::InvalidParams("frame body is longer than u32::MAX bytes"))?;
        let frame_len = frame_size(len);
        let next_offset = offset
            .checked_add(frame_len)
            .ok_or(KernelError::InvalidParams("log file is too long"))?;
        let crc = {
            let body = buf
                .get(body_start..)
                .ok_or(KernelError::InvalidParams("frame body slice out of bounds"))?;
            crate::crc32c(body)
        };
        let prefix = buf
            .get_mut(prefix_pos..body_start)
            .ok_or(KernelError::InvalidParams(
                "frame prefix slice out of bounds",
            ))?;
        prefix.copy_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&crc.to_be_bytes());
        pending_frames.push(Frame { offset, len });
        offset = next_offset;
    }
    Ok((buf, pending_frames, offset))
}

/// Encodes every item in `items` as contiguous frames starting at `batch_start`,
/// writes them with one `seek_to`, one `write_frame`, and one `sync_data` call,
/// and returns `(pending_frames, new_end)` only after `sync_data` succeeds.
///
/// This phase-separated helper does not borrow any caller frame table during
/// encoding, durable I/O, or rollback, allowing concurrent readers to inspect
/// committed frames while `sync_data` is in flight. If the write or sync fails,
/// the file is cut back to `batch_start` and that rollback is flushed; a
/// rollback failure poisons `state` exactly as in [`append`].
pub(crate) fn write_batch_with<T>(
    file: &mut impl AppendIo,
    batch_start: u64,
    state: &mut AppendState,
    items: &[T],
    estimated_body_len: impl Fn(&T) -> usize,
    encode_body: impl Fn(&T, &mut Vec<u8>) -> Result<(), KernelError>,
) -> Result<(Vec<Frame>, u64), KernelError> {
    state.refuse_if_uncertain()?;
    if items.is_empty() {
        return Ok((Vec::new(), batch_start));
    }
    let (buf, pending_frames, offset) =
        encode_batch_into(batch_start, items, estimated_body_len, encode_body)?;
    if let Err(source) = write_durably(file, batch_start, &buf) {
        if let Err(rollback) = rollback_append(file, batch_start) {
            state.mark_uncertain();
            return Err(KernelError::AppendRollbackUncertain { source, rollback });
        }
        return Err(source.into());
    }
    Ok((pending_frames, offset))
}

/// Like [`write_batch_with`], but writes inside pre-zeroed fixed-size extents
/// tracked by `allocated_len`.
///
/// Whenever `new_end > *allocated_len`, extends the file by whole multiples of
/// `extent_size` filled with zeros and flushes once via `extend_zeroed` before
/// writing the batch in place. On a failed batch write or sync, zeroes the
/// attempted write range and calls `sync_data` without shrinking `i_size`,
/// poisoning `state` if rollback fails.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_batch_preallocated_with<T>(
    file: &mut impl AppendIo,
    batch_start: u64,
    allocated_len: &mut u64,
    extent_size: u64,
    state: &mut AppendState,
    items: &[T],
    estimated_body_len: impl Fn(&T) -> usize,
    encode_body: impl Fn(&T, &mut Vec<u8>) -> Result<(), KernelError>,
) -> Result<(Vec<Frame>, u64), KernelError> {
    state.refuse_if_uncertain()?;
    if items.is_empty() {
        return Ok((Vec::new(), batch_start));
    }
    let (buf, pending_frames, new_end) =
        encode_batch_into(batch_start, items, estimated_body_len, encode_body)?;
    if new_end > *allocated_len {
        let chunk = extent_size.max(1);
        let deficit = new_end.saturating_sub(*allocated_len);
        let extents = deficit.div_ceil(chunk).max(1);
        let grow_bytes = extents
            .checked_mul(chunk)
            .ok_or(KernelError::InvalidParams("log file is too long"))?;
        let new_allocated_len = allocated_len
            .checked_add(grow_bytes)
            .ok_or(KernelError::InvalidParams("log file is too long"))?;
        file.extend_zeroed(*allocated_len, grow_bytes)?;
        *allocated_len = new_allocated_len;
    }
    if let Err(source) = write_durably(file, batch_start, &buf) {
        let write_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if let Err(rollback) = rollback_append_zeroed(file, batch_start, write_len) {
            state.mark_uncertain();
            return Err(KernelError::AppendRollbackUncertain { source, rollback });
        }
        return Err(source.into());
    }
    Ok((pending_frames, new_end))
}

/// Appends every item in `items` as contiguous frames starting at `end` by
/// encoding each body directly into one contiguous frame buffer with one
/// `seek_to`, one `write_frame`, and one `sync_data` call. `frames` and `end`
/// are updated only after `sync_data` succeeds. If the write or sync fails,
/// the file is cut back to the pre-batch offset and that rollback is flushed;
/// a rollback failure poisons `state` exactly as in [`append`].
#[doc(hidden)]
pub fn append_batch_with<T>(
    file: &mut impl AppendIo,
    frames: &mut Vec<Frame>,
    end: &mut u64,
    state: &mut AppendState,
    items: &[T],
    estimated_body_len: impl Fn(&T) -> usize,
    encode_body: impl Fn(&T, &mut Vec<u8>) -> Result<(), KernelError>,
) -> Result<(), KernelError> {
    let (pending_frames, new_end) =
        write_batch_with(file, *end, state, items, estimated_body_len, encode_body)?;
    frames.extend(pending_frames);
    *end = new_end;
    Ok(())
}

/// Appends every body in `bodies` as contiguous frames starting at `end` with
/// one `seek_to`, one `write_frame`, and one `sync_data` call. `frames` and
/// `end` are updated only after `sync_data` succeeds. If the write or sync
/// fails, the file is cut back to the pre-batch offset and that rollback is
/// flushed; a rollback failure poisons `state` exactly as in [`append`].
#[doc(hidden)]
pub fn append_batch(
    file: &mut impl AppendIo,
    frames: &mut Vec<Frame>,
    end: &mut u64,
    state: &mut AppendState,
    bodies: &[impl AsRef<[u8]>],
) -> Result<(), KernelError> {
    append_batch_with(
        file,
        frames,
        end,
        state,
        bodies,
        |body| body.as_ref().len(),
        |body, buf| {
            buf.extend_from_slice(body.as_ref());
            Ok(())
        },
    )
}
