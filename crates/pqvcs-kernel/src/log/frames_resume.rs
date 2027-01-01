//! Offset-resumable frame scanning and refresh helpers for [`super::frames`].

use std::fs::{File, Metadata};
use std::io::{self, BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::KernelError;
use crate::regular_file;

use super::frames::{
    all_zero_from_buffered, frame_index, frame_size, read_report, recover_tail, scan_checked_from,
    scan_checked_from_parallel, scan_checked_from_raw, strict_tail_ok, Frame, Opened, OpenedFrames,
    ReadOnly, Scan, TailRule, PREFIX_LEN, SCAN_READ_BUF_CAPACITY,
};
use super::frames_scan::ScanBufGuard;

/// Minimum read size in bytes before fanning out Unix `pread` calls on `StoreBatchPool`.
#[cfg(unix)]
pub(super) const PARALLEL_READ_MIN_BYTES: usize = 256 * 1024;

/// Minimum frames in one batch before running CRC32C and `process_body` on `StoreBatchPool`.
pub(super) const PARALLEL_PROCESS_THRESHOLD: usize = 64;

#[derive(Clone, Copy)]
pub(super) struct RawFrameSpan {
    pub(super) offset: u64,
    pub(super) len: u32,
    pub(super) body_start: usize,
    pub(super) body_end: usize,
    pub(super) expected_crc: u32,
    pub(super) frame_end: u64,
}

enum BatchOutcome<T> {
    Valid(T),
    BadCrc,
    BadDecode,
    Err(KernelError),
}

enum FoldControl {
    Continue,
    StopTail {
        known_all_zero: bool,
        tail_limit: u64,
    },
}

#[cfg(unix)]
fn read_chunk_parallel(
    file: &File,
    file_offset: u64,
    dest: &mut [u8],
    workers: usize,
) -> io::Result<()> {
    use std::os::unix::fs::FileExt;

    let total_bytes = dest.len();
    let worker_count = workers.max(1);
    let chunk_size = total_bytes.div_ceil(worker_count).max(1);
    let mut chunks: Vec<(u64, &mut [u8])> = Vec::with_capacity(worker_count);
    let mut offset = file_offset;
    for slice in dest.chunks_mut(chunk_size) {
        let slice_offset = offset;
        let slice_len = u64::try_from(slice.len()).unwrap_or(u64::MAX);
        offset = offset.saturating_add(slice_len);
        chunks.push((slice_offset, slice));
    }

    crate::store::StoreBatchPool::global()
        .try_map_slice_mut_with_bytes(&mut chunks, total_bytes, |(slice_offset, slice)| {
            file.read_exact_at(slice, *slice_offset)
                .map_err(KernelError::Io)
        })
        .map(|_| ())
        .map_err(|err| match err {
            KernelError::Io(io_err) => io_err,
            other => io::Error::other(other.to_string()),
        })
}

fn read_chunk_into(
    file: &File,
    seq_reader: &mut Option<BufReader<&File>>,
    file_offset: u64,
    dest: &mut [u8],
    workers: usize,
) -> io::Result<()> {
    if dest.is_empty() {
        return Ok(());
    }
    if let Some(reader) = seq_reader.as_mut() {
        return reader.read_exact(dest);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        if dest.len() >= PARALLEL_READ_MIN_BYTES && workers > 1 {
            read_chunk_parallel(file, file_offset, dest, workers)
        } else {
            file.read_exact_at(dest, file_offset)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, file_offset, workers);
        Err(io::Error::other("sequential reader missing on non-Unix"))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn refill_chunk_buf(
    file: &File,
    seq_reader: &mut Option<BufReader<&File>>,
    file_len: u64,
    pos: u64,
    target_bytes: usize,
    workers: usize,
    buf: &mut Vec<u8>,
    buf_cursor: &mut usize,
    buf_len: &mut usize,
) -> io::Result<()> {
    let leftover = buf_len.saturating_sub(*buf_cursor);
    if leftover > 0 && *buf_cursor > 0 {
        buf.copy_within(*buf_cursor..*buf_len, 0);
    }
    *buf_cursor = 0;
    *buf_len = leftover;

    let remaining_file = file_len.saturating_sub(pos);
    let max_available = usize::try_from(remaining_file).unwrap_or(usize::MAX);
    let desired_total = target_bytes.min(max_available);
    if desired_total <= leftover {
        return Ok(());
    }
    let read_offset = pos.saturating_add(u64::try_from(leftover).unwrap_or(u64::MAX));
    if buf.len() < desired_total {
        buf.resize(desired_total, 0);
    }
    if let Some(dest) = buf.get_mut(leftover..desired_total) {
        read_chunk_into(file, seq_reader, read_offset, dest, workers)?;
    }
    *buf_len = desired_total;
    Ok(())
}

fn eval_frame<T>(
    buf: &[u8],
    span: RawFrameSpan,
    index: u64,
    process_body: &(impl Fn(u64, &[u8]) -> Result<Option<T>, KernelError> + Sync),
) -> BatchOutcome<T> {
    let Some(body) = buf.get(span.body_start..span.body_end) else {
        return BatchOutcome::Err(KernelError::Corrupt { index });
    };
    if crc32c::crc32c(body) != span.expected_crc {
        return BatchOutcome::BadCrc;
    }
    match process_body(index, body) {
        Ok(Some(val)) => BatchOutcome::Valid(val),
        Ok(None) => BatchOutcome::BadDecode,
        Err(err) => BatchOutcome::Err(err),
    }
}

fn eval_batch_parallel<T: Send>(
    buf: &[u8],
    raw_batch: &[RawFrameSpan],
    batch_bytes: usize,
    base_index: u64,
    workers: usize,
    process_body: &(impl Fn(u64, &[u8]) -> Result<Option<T>, KernelError> + Sync),
) -> Result<Vec<Vec<Option<BatchOutcome<T>>>>, KernelError> {
    let chunk_size = raw_batch.len().div_ceil(workers).max(1);
    let chunks: Vec<(usize, &[RawFrameSpan])> = raw_batch
        .chunks(chunk_size)
        .enumerate()
        .map(|(chunk_idx, spans)| (chunk_idx.saturating_mul(chunk_size), spans))
        .collect();
    let first_err_idx = AtomicUsize::new(usize::MAX);

    crate::store::try_map_parallel_with_bytes(&chunks, batch_bytes, |&(start_idx, spans)| {
        let mut out: Vec<Option<BatchOutcome<T>>> = Vec::with_capacity(spans.len());
        for (offset, &span) in spans.iter().enumerate() {
            let idx = start_idx.saturating_add(offset);
            if idx >= first_err_idx.load(Ordering::Relaxed) {
                break;
            }
            let index = u64::try_from(idx)
                .ok()
                .and_then(|d| base_index.checked_add(d))
                .unwrap_or(u64::MAX);
            let outcome = eval_frame(buf, span, index, process_body);
            let failed = !matches!(outcome, BatchOutcome::Valid(_));
            out.push(Some(outcome));
            if failed {
                first_err_idx.fetch_min(idx, Ordering::Relaxed);
                break;
            }
        }
        out.resize_with(spans.len(), || None);
        Ok(out)
    })
}

#[allow(clippy::too_many_arguments)]
fn fold_outcome<T>(
    file: &File,
    file_len: u64,
    rule: TailRule,
    buf: &[u8],
    span: RawFrameSpan,
    index: u64,
    outcome: BatchOutcome<T>,
    frames: &mut Vec<Frame>,
    good_end: &mut u64,
    fold_frame: &mut impl FnMut(u64, &[u8], T) -> Result<(), KernelError>,
) -> Result<FoldControl, KernelError> {
    match outcome {
        BatchOutcome::Valid(val) => {
            let body = buf
                .get(span.body_start..span.body_end)
                .ok_or(KernelError::Corrupt { index })?;
            fold_frame(index, body, val)?;
            frames.push(Frame {
                offset: span.offset,
                len: span.len,
            });
            *good_end = span.frame_end;
            Ok(FoldControl::Continue)
        }
        BatchOutcome::BadCrc => {
            let raw_start = span.body_start.saturating_sub(4);
            let crc_end = span.body_end.saturating_add(4);
            if span.frame_end == file_len {
                Ok(FoldControl::StopTail {
                    known_all_zero: false,
                    tail_limit: file_len,
                })
            } else if rule.is_preallocated()
                && all_zero_from_buffered(
                    file,
                    file_len,
                    span.frame_end,
                    buf.get(crc_end..).unwrap_or(&[]),
                )?
            {
                Ok(FoldControl::StopTail {
                    known_all_zero: false,
                    tail_limit: span.frame_end,
                })
            } else if all_zero_from_buffered(
                file,
                file_len,
                span.offset,
                buf.get(raw_start..).unwrap_or(&[]),
            )? {
                Ok(FoldControl::StopTail {
                    known_all_zero: true,
                    tail_limit: file_len,
                })
            } else {
                Err(KernelError::Corrupt { index })
            }
        }
        BatchOutcome::BadDecode => {
            let raw_start = span.body_start.saturating_sub(4);
            if all_zero_from_buffered(
                file,
                file_len,
                span.offset,
                buf.get(raw_start..).unwrap_or(&[]),
            )? {
                Ok(FoldControl::StopTail {
                    known_all_zero: true,
                    tail_limit: file_len,
                })
            } else {
                Err(KernelError::Corrupt { index })
            }
        }
        BatchOutcome::Err(err) => Err(err),
    }
}

/// Opens the frame file at `path`, calls `verify_file`, and streams frames in
/// bounded batches capped by `max_batch_entries` and `max_batch_bytes`.
///
/// For each batch, CRC32C and `process_body` run in parallel across scoped
/// worker threads when the batch meets [`PARALLEL_PROCESS_THRESHOLD`], and
/// `fold_frame` runs sequentially in exact index order. Torn-tail sidecar
/// creation, truncation, and `sync_data` run only after all batches scan and
/// fold cleanly, so any frame or replay error leaves the file untouched.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_verified_chunked<T: Send + Sync>(
    path: &Path,
    rule: TailRule,
    max_batch_entries: usize,
    max_batch_bytes: usize,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    process_body: impl Fn(u64, &[u8]) -> Result<Option<T>, KernelError> + Sync,
    mut fold_frame: impl FnMut(u64, &[u8], T) -> Result<(), KernelError>,
) -> Result<OpenedFrames, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, true)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();

    let max_entries = max_batch_entries.max(1);
    let max_bytes = max_batch_bytes.max(1);
    let max_workers = crate::store::worker_budget(max_entries);

    let mut seq_reader = {
        #[cfg(unix)]
        {
            if file_len < PARALLEL_READ_MIN_BYTES as u64 || max_workers <= 1 {
                Some(BufReader::with_capacity(SCAN_READ_BUF_CAPACITY, &file))
            } else {
                None
            }
        }
        #[cfg(not(unix))]
        {
            Some(BufReader::with_capacity(SCAN_READ_BUF_CAPACITY, &file))
        }
    };

    let mut frames = Vec::new();
    let mut buf_guard = ScanBufGuard::take();
    let mut buf_cursor: usize = 0;
    let mut buf_len: usize = 0;
    let mut scan_pos: u64 = 0;
    let mut good_end: u64 = 0;
    let mut tail_known_all_zero = false;
    let mut tail_limit = file_len;
    let mut raw_batch: Vec<RawFrameSpan> = Vec::with_capacity(max_entries.min(1024));

    'outer: loop {
        raw_batch.clear();
        let mut batch_bytes: usize = 0;
        let base_index = frame_index(&frames);

        while raw_batch.len() < max_entries {
            let remaining_file = file_len.saturating_sub(scan_pos);
            if remaining_file < PREFIX_LEN {
                if remaining_file == 0 && raw_batch.is_empty() {
                    tail_known_all_zero = true;
                }
                break;
            }
            if buf_len.saturating_sub(buf_cursor) < 4 {
                if !raw_batch.is_empty() {
                    break;
                }
                refill_chunk_buf(
                    &file,
                    &mut seq_reader,
                    file_len,
                    scan_pos,
                    max_bytes,
                    max_workers,
                    &mut buf_guard.buf,
                    &mut buf_cursor,
                    &mut buf_len,
                )?;
            }

            let cur_index = base_index.saturating_add(u64::try_from(raw_batch.len()).unwrap_or(0));
            let prefix_end = buf_cursor.saturating_add(4);
            let prefix_bytes = buf_guard
                .buf
                .get(buf_cursor..prefix_end)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .ok_or(KernelError::Corrupt { index: cur_index })?;
            let len = u32::from_be_bytes(prefix_bytes);
            if len == 0 && !raw_batch.is_empty() {
                break;
            }
            let size = frame_size(len);
            if size > remaining_file {
                break;
            }
            let frame_len_usize =
                usize::try_from(size).map_err(|_| KernelError::Corrupt { index: cur_index })?;
            let body_len =
                usize::try_from(len).map_err(|_| KernelError::Corrupt { index: cur_index })?;

            if !raw_batch.is_empty() && batch_bytes.saturating_add(frame_len_usize) > max_bytes {
                break;
            }

            if buf_len.saturating_sub(buf_cursor) < frame_len_usize {
                if !raw_batch.is_empty() {
                    break;
                }
                let target = max_bytes.max(frame_len_usize);
                refill_chunk_buf(
                    &file,
                    &mut seq_reader,
                    file_len,
                    scan_pos,
                    target,
                    max_workers,
                    &mut buf_guard.buf,
                    &mut buf_cursor,
                    &mut buf_len,
                )?;
            }

            let body_start = buf_cursor.saturating_add(4);
            let body_end = body_start.saturating_add(body_len);
            let crc_end = body_end.saturating_add(4);
            let crc_bytes = buf_guard
                .buf
                .get(body_end..crc_end)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .ok_or(KernelError::Corrupt { index: cur_index })?;
            let expected_crc = u32::from_be_bytes(crc_bytes);
            let frame_end = scan_pos.saturating_add(size);

            raw_batch.push(RawFrameSpan {
                offset: scan_pos,
                len,
                body_start,
                body_end,
                expected_crc,
                frame_end,
            });
            batch_bytes = batch_bytes.saturating_add(frame_len_usize);
            buf_cursor = crc_end;
            scan_pos = frame_end;

            if len == 0 || batch_bytes >= max_bytes {
                break;
            }
        }

        if raw_batch.is_empty() {
            break;
        }

        let batch_workers = if raw_batch.len() < PARALLEL_PROCESS_THRESHOLD {
            1
        } else {
            crate::store::worker_budget(raw_batch.len())
        };

        let active_buf = buf_guard.buf.get(..buf_len).unwrap_or(&[]);
        if batch_workers <= 1 {
            for (i, &span) in raw_batch.iter().enumerate() {
                let index = base_index.saturating_add(u64::try_from(i).unwrap_or(0));
                let outcome = eval_frame(active_buf, span, index, &process_body);
                if let FoldControl::StopTail {
                    known_all_zero,
                    tail_limit: limit,
                } = fold_outcome(
                    &file,
                    file_len,
                    rule,
                    active_buf,
                    span,
                    index,
                    outcome,
                    &mut frames,
                    &mut good_end,
                    &mut fold_frame,
                )? {
                    tail_known_all_zero = known_all_zero;
                    tail_limit = limit;
                    break 'outer;
                }
            }
        } else {
            let outcome_chunks = eval_batch_parallel(
                active_buf,
                &raw_batch,
                batch_bytes,
                base_index,
                batch_workers,
                &process_body,
            )?;
            for (i, (&span, outcome)) in raw_batch
                .iter()
                .zip(outcome_chunks.into_iter().flatten())
                .enumerate()
            {
                let index = base_index.saturating_add(u64::try_from(i).unwrap_or(0));
                let outcome = outcome.ok_or(KernelError::Corrupt { index })?;
                if let FoldControl::StopTail {
                    known_all_zero,
                    tail_limit: limit,
                } = fold_outcome(
                    &file,
                    file_len,
                    rule,
                    active_buf,
                    span,
                    index,
                    outcome,
                    &mut frames,
                    &mut good_end,
                    &mut fold_frame,
                )? {
                    tail_known_all_zero = known_all_zero;
                    tail_limit = limit;
                    break 'outer;
                }
            }
        }

        // Release excess capacity if an oversized single frame grew `buf` above `max_bytes`.
        if buf_cursor == buf_len && buf_guard.buf.capacity() > max_bytes {
            buf_guard.buf.clear();
            buf_guard.buf.shrink_to(max_bytes);
            buf_cursor = 0;
            buf_len = 0;
        }
    }

    if let TailRule::Strict {
        max_tail,
        body_prefix,
    } = rule
        && file_len > good_end
        && !strict_tail_ok(&file, good_end, file_len, max_tail, body_prefix)?
    {
        return Err(KernelError::Corrupt {
            index: frame_index(&frames),
        });
    }

    let (report, allocated_len) = recover_tail(
        &file,
        path,
        rule,
        good_end,
        file_len,
        tail_limit,
        tail_known_all_zero,
    )?;

    Ok(OpenedFrames {
        file,
        frames,
        end: good_end,
        allocated_len,
        report,
    })
}

/// Opens the frame file at `path`, calls `verify_file` on the opened handle
/// and its metadata before reading any frames, and scans every frame from byte 0.
pub(crate) fn open_verified<T>(
    path: &Path,
    rule: TailRule,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Opened<T>, KernelError> {
    open_verified_raw(path, rule, verify_file, |_raw, body| decode(body))
}

/// Like [`open_verified`], exposing each frame's raw on-disk bytes alongside
/// its body slice to `decode`.
pub(crate) fn open_verified_raw<T>(
    path: &Path,
    rule: TailRule,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    mut decode: impl FnMut(&[u8], &[u8]) -> Option<T>,
) -> Result<Opened<T>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, true)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();
    let scanned = scan_checked_from_raw(&file, file_len, rule, 0, 0, Vec::new(), &mut decode)?;
    finish_open(file, path, rule, file_len, scanned)
}

/// Opens the frame file at `path` and scans every frame from byte 0 using
/// zero-copy chunked reads and parallel CRC32C + `decode` verification when
/// the batch exceeds the parallel threshold.
pub(crate) fn open_parallel<T: Send>(
    path: &Path,
    rule: TailRule,
    decode: impl Fn(&[u8]) -> Option<T> + Sync,
) -> Result<Opened<T>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, true)?;
    let file_len = metadata.len();
    let scanned = scan_checked_from_parallel(&file, file_len, rule, 0, Vec::new(), &decode)?;
    finish_open(file, path, rule, file_len, scanned)
}

fn finish_open<T>(
    file: File,
    path: &Path,
    rule: TailRule,
    file_len: u64,
    scanned: Scan<T>,
) -> Result<Opened<T>, KernelError> {
    let Scan {
        frames,
        end,
        bodies,
        corruption,
        tail_known_all_zero,
        tail_limit,
    } = scanned;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let (report, allocated_len) = recover_tail(
        &file,
        path,
        rule,
        end,
        file_len,
        tail_limit,
        tail_known_all_zero,
    )?;
    Ok(Opened {
        file,
        frames,
        end,
        allocated_len,
        bodies,
        report,
    })
}

/// Opens `path` read-only and scans from byte 0 with parallel CRC32C + `decode`.
pub(crate) fn read_parallel<T: Send>(
    path: &Path,
    rule: TailRule,
    decode: impl Fn(&[u8]) -> Option<T> + Sync,
) -> Result<ReadOnly<T>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    let file_len = metadata.len();
    let scan = scan_checked_from_parallel(&file, file_len, rule, 0, Vec::new(), &decode)?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    })
}

/// Opens the existing frame file at `path` for reading only, calls
/// `verify_file` on the opened handle and its metadata before reading any
/// frames, and scans every frame from byte 0.
pub(crate) fn read_verified<T>(
    path: &Path,
    rule: TailRule,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<ReadOnly<T>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();
    let scan = scan_checked_from(&file, file_len, rule, 0, 0, Vec::new(), &mut decode)?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    })
}

/// Opens the frame file at `path`, calls `verify_file` on the opened handle
/// and its metadata before reading any frames, and scans only frames at or
/// after `start_offset` once `file_len >= start_offset` and `verify_boundary`
/// returns `Ok(true)`. Returns `Ok(None)` if the file is shorter than
/// `start_offset` or `verify_boundary` rejects the prefix, signaling the
/// caller to fall back to a full byte-0 [`super::frames::open`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_from<T>(
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    verify_boundary: impl FnOnce(&File, u64) -> Result<bool, KernelError>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<Opened<T>>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, true)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();
    if file_len < start_offset || !verify_boundary(&file, file_len)? {
        return Ok(None);
    }
    let Scan {
        frames,
        end,
        bodies,
        corruption,
        tail_known_all_zero,
        tail_limit,
    } = scan_checked_from(
        &file,
        file_len,
        rule,
        start_offset,
        0,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let (report, allocated_len) = recover_tail(
        &file,
        path,
        rule,
        end,
        file_len,
        tail_limit,
        tail_known_all_zero,
    )?;
    Ok(Some(Opened {
        file,
        frames,
        end,
        allocated_len,
        bodies,
        report,
    }))
}

/// Scans newly appended frames on an already-open writable `file` starting at
/// `start_offset`, applying `rule`'s torn-tail recovery identically to
/// [`super::frames::open`].
pub(crate) fn refresh_from<T>(
    file: &File,
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<(Vec<Frame>, u64, super::frames::OpenReport), KernelError> {
    let file_len = file.metadata()?.len();
    let Scan {
        frames,
        end,
        bodies: _,
        corruption,
        tail_known_all_zero,
        tail_limit,
    } = scan_checked_from(
        file,
        file_len,
        rule,
        start_offset,
        0,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let (report, _allocated_len) = recover_tail(
        file,
        path,
        rule,
        end,
        file_len,
        tail_limit,
        tail_known_all_zero,
    )?;
    Ok((frames, end, report))
}

/// Opens the existing frame file at `path` for reading only, calls
/// `verify_file` on the opened handle and its metadata before reading any
/// frames, and scans only frames at or after `start_offset` once
/// `file_len >= start_offset` and `verify_boundary` returns `Ok(true)`. Never
/// creates, writes, copies, or truncates the file. Returns `Ok(None)` if the
/// prefix check fails, signaling the caller to fall back to a full byte-0
/// [`super::frames::read`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_from<T>(
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    verify_boundary: impl FnOnce(&File, u64) -> Result<bool, KernelError>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<ReadOnly<T>>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();
    if file_len < start_offset || !verify_boundary(&file, file_len)? {
        return Ok(None);
    }
    let scan = scan_checked_from(
        &file,
        file_len,
        rule,
        start_offset,
        0,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(Some(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    }))
}

/// Like [`read_from`], but avoids requiring a preloaded `prefix_frames` vector.
/// Returns only the trailing frames at or after `start_offset`, preserving
/// exact corruption indices starting at `prefix_len`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_from_boundary<T>(
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_len: usize,
    verify_file: impl FnOnce(&File, &Metadata) -> io::Result<()>,
    verify_boundary: impl FnOnce(&File, u64) -> Result<bool, KernelError>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<ReadOnly<T>>, KernelError> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    verify_file(&file, &metadata)?;
    let file_len = metadata.len();
    if file_len < start_offset || !verify_boundary(&file, file_len)? {
        return Ok(None);
    }
    let base_index = u64::try_from(prefix_len).unwrap_or(u64::MAX);
    let scan = scan_checked_from(
        &file,
        file_len,
        rule,
        start_offset,
        base_index,
        Vec::new(),
        &mut decode,
    )?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(Some(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    }))
}

/// Scans an already-opened read-only `file` from byte 0 without reopening its
/// path.
pub(crate) fn read_from_open_file<T>(
    file: File,
    rule: TailRule,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<ReadOnly<T>, KernelError> {
    let file_len = file.metadata()?.len();
    let scan = scan_checked_from(&file, file_len, rule, 0, 0, Vec::new(), &mut decode)?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    })
}
