//! Streaming frame scanner and offset-based append helpers for [`super::frames`].
//!
//! Unlike [`super::frames::open`] and [`super::frames::read`], these helpers
//! start at a caller-supplied byte offset, reuse a single decode buffer, and
//! stream validated frame bodies to a callback without retaining `Vec<Frame>`
//! or decoded bodies in memory.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use super::frames::{
    all_zero_from, frame_size, read_report, rollback_append, save_tail, strict_tail_ok,
    write_durably, AppendIo, AppendState, OpenReport, ReadReport, TailRule, FRAME_OVERHEAD,
    PREFIX_LEN, SCAN_READ_BUF_CAPACITY,
};
use crate::error::KernelError;

/// Error returned by streaming frame scans when either the kernel detects I/O
/// or log corruption, or the caller's frame visitor aborts with `E`.
#[derive(Debug)]
pub enum StreamError<E> {
    /// Kernel I/O or frame corruption error.
    Kernel(KernelError),
    /// Caller-supplied visitor error.
    Visitor(E),
}

impl<E> From<KernelError> for StreamError<E> {
    fn from(err: KernelError) -> Self {
        Self::Kernel(err)
    }
}

impl<E> From<io::Error> for StreamError<E> {
    fn from(err: io::Error) -> Self {
        Self::Kernel(KernelError::Io(err))
    }
}

/// Result of scanning frames starting at a caller-supplied offset.
#[derive(Debug)]
pub(crate) struct StreamScan {
    /// The end of the last good frame. Everything after it is tail or damage.
    pub(crate) end: u64,
    /// Total frame count (`start_index` + newly scanned good frames).
    pub(crate) frame_count: u64,
    /// Start byte offset of the last good frame scanned in this pass, if any.
    pub(crate) last_frame_offset: Option<u64>,
    /// The first damaged frame index, if one stopped the scan.
    pub(crate) corruption: Option<u64>,
}

/// Result of a write-mode streaming open after tail recovery.
#[derive(Debug)]
pub(crate) struct OpenedStream {
    pub(crate) file: File,
    pub(crate) end: u64,
    pub(crate) frame_count: u64,
    pub(crate) last_frame_offset: Option<u64>,
    pub(crate) report: OpenReport,
}

/// Result of a read-only streaming scan.
#[derive(Debug)]
pub(crate) struct ReadStream {
    pub(crate) end: u64,
    pub(crate) frame_count: u64,
    pub(crate) last_frame_offset: Option<u64>,
    pub(crate) report: ReadReport,
}

/// Reads and CRC32C-validates the single frame occupying `[offset..expected_end)`
/// in `file`. Returns `Ok(None)` if the bounds are invalid, the frame does not
/// fit in `file_len`, the length prefix disagrees with `expected_end - offset`,
/// or the CRC32C fails.
pub(crate) fn read_single_frame(
    file: &File,
    file_len: u64,
    offset: u64,
    expected_end: u64,
    max_frame_bytes: u64,
) -> io::Result<Option<Vec<u8>>> {
    if expected_end > file_len || expected_end <= offset {
        return Ok(None);
    }
    let total_len = expected_end.saturating_sub(offset);
    if total_len < FRAME_OVERHEAD || total_len > max_frame_bytes {
        return Ok(None);
    }
    let Ok(buf_len) = usize::try_from(total_len) else {
        return Ok(None);
    };
    let mut buf = vec![0u8; buf_len];
    let mut reader = file;
    reader.seek(SeekFrom::Start(offset))?;
    if let Err(err) = reader.read_exact(&mut buf) {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(err);
    }
    let Some((prefix, rest)) = buf.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let Some((body, crc)) = rest.split_last_chunk::<4>() else {
        return Ok(None);
    };
    let declared_len = usize::try_from(u32::from_be_bytes(*prefix)).unwrap_or(usize::MAX);
    if declared_len != body.len() {
        return Ok(None);
    }
    if crc32c::crc32c(body) != u32::from_be_bytes(*crc) {
        return Ok(None);
    }
    let body_len = body.len();
    let Some(body_end) = body_len.checked_add(4) else {
        return Ok(None);
    };
    buf.copy_within(4..body_end, 0);
    buf.truncate(body_len);
    Ok(Some(buf))
}

/// Streams frames from `start_offset` (numbered from `start_index`) using a
/// single reusable decode buffer, stopping at an unacknowledged tail or damage.
///
/// `on_frame` receives `(index, frame_start_offset, frame_end_offset, body)`.
/// Returning `Ok(true)` accepts the frame, `Ok(false)` rejects the frame body
/// (triggering the zero-tail or corruption check), and `Err(e)` aborts
/// immediately with [`StreamError::Visitor`].
pub(crate) fn scan_from_stream<E>(
    file: &File,
    file_len: u64,
    start_offset: u64,
    start_index: u64,
    on_frame: &mut impl FnMut(u64, u64, u64, &[u8]) -> Result<bool, E>,
) -> Result<StreamScan, StreamError<E>> {
    let mut reader = BufReader::with_capacity(SCAN_READ_BUF_CAPACITY, file);
    reader.seek(SeekFrom::Start(start_offset))?;
    let mut scratch = Vec::new();
    let mut corruption = None;
    let mut pos = start_offset;
    let mut index = start_index;
    let mut last_frame_offset = None;

    loop {
        let remaining = file_len.saturating_sub(pos);
        if remaining < PREFIX_LEN {
            break;
        }
        let mut prefix = [0u8; 4];
        reader.read_exact(&mut prefix)?;
        let len = u32::from_be_bytes(prefix);
        let size = frame_size(len);
        if size > remaining {
            break;
        }
        let body_len = usize::try_from(len).map_err(|_| KernelError::Corrupt { index })?;
        let body_and_crc_len = body_len
            .checked_add(4)
            .ok_or(KernelError::Corrupt { index })?;
        scratch.resize(body_and_crc_len, 0);
        reader.read_exact(&mut scratch)?;
        let (body, crc) = scratch
            .split_last_chunk::<4>()
            .ok_or(KernelError::Corrupt { index })?;
        let end = pos.saturating_add(size);
        let crc_ok = crc32c::crc32c(body) == u32::from_be_bytes(*crc);
        if !crc_ok && end == file_len {
            break;
        }
        let accepted = if crc_ok {
            on_frame(index, pos, end, body).map_err(StreamError::Visitor)?
        } else {
            false
        };
        if accepted {
            last_frame_offset = Some(pos);
            pos = end;
            index = index.saturating_add(1);
        } else if all_zero_from(&mut reader, pos)? {
            break;
        } else {
            corruption = Some(index);
            break;
        }
    }

    Ok(StreamScan {
        end: pos,
        frame_count: index,
        last_frame_offset,
        corruption,
    })
}

/// Scans `file` from `start_offset` and applies `rule`'s corruption boundary
/// without modifying the file.
pub(crate) fn scan_checked_from_stream<E>(
    file: &File,
    file_len: u64,
    start_offset: u64,
    start_index: u64,
    rule: TailRule,
    on_frame: &mut impl FnMut(u64, u64, u64, &[u8]) -> Result<bool, E>,
) -> Result<StreamScan, StreamError<E>> {
    let mut scanned = scan_from_stream(file, file_len, start_offset, start_index, on_frame)?;
    if scanned.corruption.is_none() {
        if let TailRule::Strict {
            max_tail,
            body_prefix,
        } = rule
        {
            if file_len > scanned.end
                && !strict_tail_ok(file, scanned.end, file_len, max_tail, body_prefix)?
            {
                scanned.corruption = Some(scanned.frame_count);
            }
        }
    }
    Ok(scanned)
}

/// Completes a write-mode streaming open on an already-opened `file`: scans
/// from `start_offset`, enforces `rule`, and recovers any accepted tail into a
/// sidecar before truncating and syncing.
pub(crate) fn finish_open_stream<E>(
    file: File,
    path: &Path,
    file_len: u64,
    start_offset: u64,
    start_index: u64,
    rule: TailRule,
    on_frame: &mut impl FnMut(u64, u64, u64, &[u8]) -> Result<bool, E>,
) -> Result<OpenedStream, StreamError<E>> {
    let scanned =
        scan_checked_from_stream(&file, file_len, start_offset, start_index, rule, on_frame)?;
    if let Some(index) = scanned.corruption {
        return Err(StreamError::Kernel(KernelError::Corrupt { index }));
    }
    let discarded_tail_bytes = file_len.saturating_sub(scanned.end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(&file, path, scanned.end, discarded_tail_bytes)?;
        file.set_len(scanned.end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok(OpenedStream {
        file,
        end: scanned.end,
        frame_count: scanned.frame_count,
        last_frame_offset: scanned.last_frame_offset,
        report: OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: scanned.end,
            sidecar,
        },
    })
}

/// Completes a read-only streaming scan on an already-opened `file`.
pub(crate) fn finish_read_stream<E>(
    file: &File,
    file_len: u64,
    start_offset: u64,
    start_index: u64,
    rule: TailRule,
    on_frame: &mut impl FnMut(u64, u64, u64, &[u8]) -> Result<bool, E>,
) -> Result<ReadStream, StreamError<E>> {
    let scanned =
        scan_checked_from_stream(file, file_len, start_offset, start_index, rule, on_frame)?;
    if let Some(index) = scanned.corruption {
        return Err(StreamError::Kernel(KernelError::Corrupt { index }));
    }
    Ok(ReadStream {
        end: scanned.end,
        frame_count: scanned.frame_count,
        last_frame_offset: scanned.last_frame_offset,
        report: read_report(scanned.end, file_len, None),
    })
}

/// Appends every body in `bodies` as contiguous frames starting at `*end` with
/// one `seek_to`, one `write_frame`, and one `sync_data` call, returning the
/// start offset of the last frame appended without maintaining a `Vec<Frame>`.
pub(crate) fn append_batch_stream(
    file: &mut impl AppendIo,
    end: &mut u64,
    state: &mut AppendState,
    bodies: &[impl AsRef<[u8]>],
) -> Result<Option<u64>, KernelError> {
    state.refuse_if_uncertain()?;
    if bodies.is_empty() {
        return Ok(None);
    }
    let batch_start = *end;
    let mut total_bytes: usize = 0;
    for body in bodies {
        let frame_bytes = body.as_ref().len().saturating_add(8);
        total_bytes = total_bytes.saturating_add(frame_bytes);
    }
    let mut buf = Vec::with_capacity(total_bytes);
    let mut offset = batch_start;
    let mut last_offset = None;
    for body in bodies {
        let body = body.as_ref();
        let len = u32::try_from(body.len())
            .map_err(|_| KernelError::InvalidParams("frame body is longer than u32::MAX bytes"))?;
        let frame_len = frame_size(len);
        let next_offset = offset
            .checked_add(frame_len)
            .ok_or(KernelError::InvalidParams("log file is too long"))?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(body);
        buf.extend_from_slice(&crc32c::crc32c(body).to_be_bytes());
        last_offset = Some(offset);
        offset = next_offset;
    }
    if let Err(source) = write_durably(file, batch_start, &buf) {
        if let Err(rollback) = rollback_append(file, batch_start) {
            state.mark_uncertain();
            return Err(KernelError::AppendRollbackUncertain { source, rollback });
        }
        return Err(source.into());
    }
    *end = offset;
    Ok(last_offset)
}
