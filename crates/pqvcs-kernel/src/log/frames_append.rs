//! Durable single-frame and batch-frame append helpers for [`super::frames`].

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};

use super::frames::{encode_frame, frame_size, AppendState, Frame};
use crate::error::KernelError;

/// The small file interface an append needs. Tests implement it with fault
/// injection; production uses [`File`].
#[doc(hidden)]
pub trait AppendIo {
    fn seek_to(&mut self, offset: u64) -> io::Result<()>;
    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()>;
    fn sync_data(&mut self) -> io::Result<()>;
    fn truncate(&mut self, len: u64) -> io::Result<()>;
}

impl AppendIo for File {
    fn seek_to(&mut self, offset: u64) -> io::Result<()> {
        self.seek(SeekFrom::Start(offset)).map(|_| ())
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        self.write_all(frame)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        File::sync_data(self)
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
        File::sync_data(self)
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

/// Encodes every item in `items` as contiguous frames starting at `batch_start`,
/// writes them with one `seek_to`, one `write_frame`, and one `sync_data` call,
/// and returns `(pending_frames, new_end)` only after `sync_data` succeeds.
///
/// This phase-separated helper does not borrow any caller frame table during
/// encoding, durable I/O, or rollback, allowing concurrent readers to inspect
/// committed frames while `sync_data` is in flight. If the write or sync fails,
/// the file is cut back to `batch_start` and that rollback is flushed; a
/// rollback failure poisons `state` exactly as in [`append`].
#[doc(hidden)]
pub fn write_batch_with<T>(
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
            crc32c::crc32c(body)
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
    if let Err(source) = write_durably(file, batch_start, &buf) {
        if let Err(rollback) = rollback_append(file, batch_start) {
            state.mark_uncertain();
            return Err(KernelError::AppendRollbackUncertain { source, rollback });
        }
        return Err(source.into());
    }
    Ok((pending_frames, offset))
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
