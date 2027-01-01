//! Zero-copy chunked frame scanning and parallel CRC32C verification for [`super::frames`].

use std::cell::Cell;
use std::fs::File;
use std::io::{self, BufReader};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::KernelError;

#[cfg(not(unix))]
use super::frames::SCAN_READ_BUF_CAPACITY;
use super::frames::{
    all_zero_from_buffered, frame_index, frame_size, Frame, Scan, TailRule, PREFIX_LEN,
};
use super::frames_resume::{refill_chunk_buf, RawFrameSpan, PARALLEL_PROCESS_THRESHOLD};

/// Target chunk size for zero-copy sequential log scans (2 MiB).
const SCAN_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Minimum remaining bytes before two-pass chunked parallel scan (above 1 MiB extents).
const PARALLEL_CRC_MIN_BYTES: usize = 2 * 1024 * 1024;
/// Minimum batch bytes inside a `SCAN_CHUNK_BYTES` chunk before fanning out.
const PARALLEL_CRC_BATCH_MIN_BYTES: usize = 1024 * 1024;

thread_local! {
    /// Reusable chunk read buffer to avoid repeated >128 KiB `mmap`/`munmap`
    /// page-fault overhead across sequential log scans on the same thread.
    static SCAN_CHUNK_BUF: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

pub(super) struct ScanBufGuard {
    pub(super) buf: Vec<u8>,
}

impl ScanBufGuard {
    pub(super) fn take() -> Self {
        let buf = SCAN_CHUNK_BUF.with(Cell::take);
        Self { buf }
    }
}

impl Drop for ScanBufGuard {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.buf);
        if buf.capacity() > SCAN_CHUNK_BYTES {
            buf.clear();
            buf.shrink_to(SCAN_CHUNK_BYTES);
        }
        SCAN_CHUNK_BUF.with(|cell| {
            let prev = cell.replace(buf);
            if prev.capacity() > cell.with_capacity_hint() {
                cell.set(prev);
            }
        });
    }
}

trait CellBufExt {
    fn with_capacity_hint(&self) -> usize;
}

impl CellBufExt for Cell<Vec<u8>> {
    fn with_capacity_hint(&self) -> usize {
        let buf = self.take();
        let cap = buf.capacity();
        self.set(buf);
        cap
    }
}

fn init_scan_reader(
    file: &File,
    file_len: u64,
    start_offset: u64,
) -> io::Result<Option<BufReader<&File>>> {
    #[cfg(unix)]
    {
        let _ = (file, file_len, start_offset);
        Ok(None)
    }
    #[cfg(not(unix))]
    {
        let mut reader = BufReader::with_capacity(SCAN_READ_BUF_CAPACITY, file);
        if start_offset < file_len {
            reader.seek(SeekFrom::Start(start_offset))?;
        }
        Ok(Some(reader))
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_chunk_spans(
    file: &File,
    seq_reader: &mut Option<BufReader<&File>>,
    file_len: u64,
    base_index: u64,
    buf: &mut Vec<u8>,
    buf_cursor: &mut usize,
    buf_len: &mut usize,
    scan_pos: &mut u64,
    raw_batch: &mut Vec<RawFrameSpan>,
) -> Result<usize, KernelError> {
    raw_batch.clear();
    let mut batch_bytes: usize = 0;

    loop {
        let remaining_file = file_len.saturating_sub(*scan_pos);
        if remaining_file < PREFIX_LEN {
            break;
        }
        if buf_len.saturating_sub(*buf_cursor) < 4 {
            if !raw_batch.is_empty() {
                break;
            }
            refill_chunk_buf(
                file,
                seq_reader,
                file_len,
                *scan_pos,
                SCAN_CHUNK_BYTES,
                1,
                buf,
                buf_cursor,
                buf_len,
            )?;
        }

        let cur_index = base_index.saturating_add(u64::try_from(raw_batch.len()).unwrap_or(0));
        let prefix_end = buf_cursor.saturating_add(4);
        let prefix_bytes = buf
            .get(*buf_cursor..prefix_end)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .ok_or(KernelError::Corrupt { index: cur_index })?;
        let len = u32::from_be_bytes(prefix_bytes);
        if len == 0 && !raw_batch.is_empty() {
            break;
        }
        let size = frame_size(len);
        // The declared size is checked against the file before anything is
        // allocated, so a hostile prefix can't ask for more than the file holds.
        if size > remaining_file {
            break;
        }
        let Ok(frame_len_usize) = usize::try_from(size) else {
            if !raw_batch.is_empty() {
                break;
            }
            return Err(KernelError::Corrupt { index: cur_index });
        };
        let Ok(body_len) = usize::try_from(len) else {
            if !raw_batch.is_empty() {
                break;
            }
            return Err(KernelError::Corrupt { index: cur_index });
        };

        if buf_len.saturating_sub(*buf_cursor) < frame_len_usize {
            if !raw_batch.is_empty() {
                break;
            }
            let target = SCAN_CHUNK_BYTES.max(frame_len_usize);
            refill_chunk_buf(
                file, seq_reader, file_len, *scan_pos, target, 1, buf, buf_cursor, buf_len,
            )?;
        }

        let body_start = buf_cursor.saturating_add(4);
        let body_end = body_start.saturating_add(body_len);
        let crc_end = body_end.saturating_add(4);
        let crc_bytes = buf
            .get(body_end..crc_end)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .ok_or(KernelError::Corrupt { index: cur_index })?;
        let expected_crc = u32::from_be_bytes(crc_bytes);
        let frame_end = scan_pos.saturating_add(size);

        raw_batch.push(RawFrameSpan {
            offset: *scan_pos,
            len,
            body_start,
            body_end,
            expected_crc,
            frame_end,
        });
        batch_bytes = batch_bytes.saturating_add(frame_len_usize);
        *buf_cursor = crc_end;
        *scan_pos = frame_end;

        if len == 0 {
            break;
        }
    }

    Ok(batch_bytes)
}

fn shrink_oversized_chunk_buf(buf: &mut Vec<u8>, buf_cursor: &mut usize, buf_len: &mut usize) {
    if *buf_cursor == *buf_len && buf.capacity() > SCAN_CHUNK_BYTES {
        buf.clear();
        buf.shrink_to(SCAN_CHUNK_BYTES);
        *buf_cursor = 0;
        *buf_len = 0;
    }
}

fn scan_batch_workers(frame_count: usize, batch_bytes: usize) -> usize {
    if frame_count >= PARALLEL_PROCESS_THRESHOLD && batch_bytes >= PARALLEL_CRC_BATCH_MIN_BYTES {
        crate::store::worker_budget(frame_count)
    } else {
        1
    }
}

/// Single-pass zero-copy chunked scan used when the remaining file is below
/// `PARALLEL_CRC_MIN_BYTES` or only 1 worker is available. Avoids collecting
/// an intermediate `RawFrameSpan` vector and keeps each frame hot in L1/L2
/// cache between header parse, CRC32C, and `decode`.
fn scan_from_single_pass<T>(
    file: &File,
    file_len: u64,
    rule: TailRule,
    start_offset: u64,
    base_index: u64,
    mut frames: Vec<Frame>,
    decode: &mut impl FnMut(&[u8], &[u8]) -> Option<T>,
) -> Result<Scan<T>, KernelError> {
    let mut seq_reader = init_scan_reader(file, file_len, start_offset)?;
    let mut bodies = Vec::new();
    let mut corruption = None;
    let mut tail_known_all_zero = false;
    let mut tail_limit = file_len;
    let mut buf_guard = ScanBufGuard::take();
    let mut buf_cursor: usize = 0;
    let mut buf_len: usize = 0;
    let mut pos: u64 = start_offset;
    let mut reserved = false;

    loop {
        let remaining_file = file_len.saturating_sub(pos);
        if remaining_file < PREFIX_LEN {
            if remaining_file == 0 {
                tail_known_all_zero = true;
            }
            break;
        }
        if buf_len.saturating_sub(buf_cursor) < 4 {
            refill_chunk_buf(
                file,
                &mut seq_reader,
                file_len,
                pos,
                SCAN_CHUNK_BYTES,
                1,
                &mut buf_guard.buf,
                &mut buf_cursor,
                &mut buf_len,
            )?;
        }

        let index = base_index.saturating_add(frame_index(&frames));
        let prefix_end = buf_cursor.saturating_add(4);
        let prefix_bytes = buf_guard
            .buf
            .get(buf_cursor..prefix_end)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .ok_or(KernelError::Corrupt { index })?;
        let len = u32::from_be_bytes(prefix_bytes);
        let size = frame_size(len);
        if size > remaining_file {
            break;
        }
        let frame_len_usize = usize::try_from(size).map_err(|_| KernelError::Corrupt { index })?;
        let body_len = usize::try_from(len).map_err(|_| KernelError::Corrupt { index })?;

        if buf_len.saturating_sub(buf_cursor) < frame_len_usize {
            let target = SCAN_CHUNK_BYTES.max(frame_len_usize);
            refill_chunk_buf(
                file,
                &mut seq_reader,
                file_len,
                pos,
                target,
                1,
                &mut buf_guard.buf,
                &mut buf_cursor,
                &mut buf_len,
            )?;
        }

        let body_start = buf_cursor.saturating_add(4);
        let body_end = body_start.saturating_add(body_len);
        let crc_end = body_end.saturating_add(4);
        let raw_frame = buf_guard
            .buf
            .get(buf_cursor..crc_end)
            .ok_or(KernelError::Corrupt { index })?;
        let body = buf_guard
            .buf
            .get(body_start..body_end)
            .ok_or(KernelError::Corrupt { index })?;
        let crc_bytes = buf_guard
            .buf
            .get(body_end..crc_end)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .ok_or(KernelError::Corrupt { index })?;
        let expected_crc = u32::from_be_bytes(crc_bytes);
        let frame_end = pos.saturating_add(size);

        let crc_ok = crc32c::crc32c(body) == expected_crc;
        if !crc_ok {
            if frame_end == file_len {
                break;
            }
            if rule.is_preallocated()
                && all_zero_from_buffered(
                    file,
                    file_len,
                    frame_end,
                    buf_guard.buf.get(crc_end..buf_len).unwrap_or(&[]),
                )?
            {
                tail_limit = frame_end;
                break;
            }
        }
        match crc_ok.then(|| decode(raw_frame, body)).flatten() {
            Some(decoded) => {
                if !reserved {
                    let est = usize::try_from(remaining_file.checked_div(size).unwrap_or(1))
                        .unwrap_or(1)
                        .min(4096);
                    frames.reserve(est);
                    bodies.reserve(est);
                    reserved = true;
                }
                bodies.push(decoded);
                frames.push(Frame { offset: pos, len });
                pos = frame_end;
                buf_cursor = crc_end;
                shrink_oversized_chunk_buf(&mut buf_guard.buf, &mut buf_cursor, &mut buf_len);
            }
            None if all_zero_from_buffered(
                file,
                file_len,
                pos,
                buf_guard.buf.get(buf_cursor..buf_len).unwrap_or(&[]),
            )? =>
            {
                tail_known_all_zero = true;
                break;
            }
            None => {
                corruption = Some(index);
                break;
            }
        }
    }

    Ok(Scan {
        frames,
        end: pos,
        bodies,
        corruption,
        tail_known_all_zero,
        tail_limit,
    })
}

enum BatchStep {
    Continue,
    Stop,
}

#[allow(clippy::too_many_arguments)]
fn process_batch_sequential<T>(
    file: &File,
    file_len: u64,
    rule: TailRule,
    buf: &[u8],
    raw_batch: &[RawFrameSpan],
    base_index: u64,
    frames: &mut Vec<Frame>,
    bodies: &mut Vec<T>,
    good_end: &mut u64,
    corruption: &mut Option<u64>,
    tail_known_all_zero: &mut bool,
    tail_limit: &mut u64,
    decode: &mut impl FnMut(&[u8], &[u8]) -> Option<T>,
) -> Result<BatchStep, KernelError> {
    for (i, &span) in raw_batch.iter().enumerate() {
        let index = base_index.saturating_add(u64::try_from(i).unwrap_or(0));
        let raw_start = span
            .body_start
            .checked_sub(4)
            .ok_or(KernelError::Corrupt { index })?;
        let crc_end = span
            .body_end
            .checked_add(4)
            .ok_or(KernelError::Corrupt { index })?;
        let raw_frame = buf
            .get(raw_start..crc_end)
            .ok_or(KernelError::Corrupt { index })?;
        let body = buf
            .get(span.body_start..span.body_end)
            .ok_or(KernelError::Corrupt { index })?;
        let crc_ok = crc32c::crc32c(body) == span.expected_crc;
        if !crc_ok {
            if span.frame_end == file_len {
                return Ok(BatchStep::Stop);
            }
            if rule.is_preallocated()
                && all_zero_from_buffered(
                    file,
                    file_len,
                    span.frame_end,
                    buf.get(crc_end..).unwrap_or(&[]),
                )?
            {
                *tail_limit = span.frame_end;
                return Ok(BatchStep::Stop);
            }
        }
        match crc_ok.then(|| decode(raw_frame, body)).flatten() {
            Some(decoded) => {
                bodies.push(decoded);
                frames.push(Frame {
                    offset: span.offset,
                    len: span.len,
                });
                *good_end = span.frame_end;
            }
            None if all_zero_from_buffered(
                file,
                file_len,
                span.offset,
                buf.get(raw_start..).unwrap_or(&[]),
            )? =>
            {
                *tail_known_all_zero = true;
                return Ok(BatchStep::Stop);
            }
            None => {
                *corruption = Some(index);
                return Ok(BatchStep::Stop);
            }
        }
    }
    Ok(BatchStep::Continue)
}

fn verify_crc_batch_parallel(
    buf: &[u8],
    raw_batch: &[RawFrameSpan],
    batch_bytes: usize,
    workers: usize,
) -> Result<Vec<Vec<bool>>, KernelError> {
    let chunk_size = raw_batch.len().div_ceil(workers).max(1);
    let chunks: Vec<(usize, &[RawFrameSpan])> = raw_batch
        .chunks(chunk_size)
        .enumerate()
        .map(|(chunk_idx, spans)| (chunk_idx.saturating_mul(chunk_size), spans))
        .collect();
    let first_bad = AtomicUsize::new(usize::MAX);

    crate::store::try_map_parallel_with_bytes(&chunks, batch_bytes, |&(start_idx, spans)| {
        let mut out = vec![false; spans.len()];
        for (offset, (&span, slot)) in spans.iter().zip(out.iter_mut()).enumerate() {
            let idx = start_idx.saturating_add(offset);
            if idx >= first_bad.load(Ordering::Relaxed) {
                break;
            }
            let ok = buf
                .get(span.body_start..span.body_end)
                .is_some_and(|body| crc32c::crc32c(body) == span.expected_crc);
            *slot = ok;
            if !ok {
                first_bad.fetch_min(idx, Ordering::Relaxed);
                break;
            }
        }
        Ok(out)
    })
}

enum ParallelDecodeOutcome<T> {
    Valid(T),
    BadCrc,
    BadDecode,
}

fn eval_decode_batch_parallel<T: Send>(
    buf: &[u8],
    raw_batch: &[RawFrameSpan],
    batch_bytes: usize,
    workers: usize,
    decode: &(impl Fn(&[u8]) -> Option<T> + Sync),
) -> Result<Vec<Vec<Option<ParallelDecodeOutcome<T>>>>, KernelError> {
    let chunk_size = raw_batch.len().div_ceil(workers).max(1);
    let chunks: Vec<(usize, &[RawFrameSpan])> = raw_batch
        .chunks(chunk_size)
        .enumerate()
        .map(|(chunk_idx, spans)| (chunk_idx.saturating_mul(chunk_size), spans))
        .collect();
    let first_bad = AtomicUsize::new(usize::MAX);

    crate::store::try_map_parallel_with_bytes(&chunks, batch_bytes, |&(start_idx, spans)| {
        let mut out: Vec<Option<ParallelDecodeOutcome<T>>> = Vec::with_capacity(spans.len());
        for (offset, &span) in spans.iter().enumerate() {
            let idx = start_idx.saturating_add(offset);
            if idx >= first_bad.load(Ordering::Relaxed) {
                break;
            }
            let outcome = match buf.get(span.body_start..span.body_end) {
                Some(body) if crc32c::crc32c(body) == span.expected_crc => match decode(body) {
                    Some(val) => ParallelDecodeOutcome::Valid(val),
                    None => ParallelDecodeOutcome::BadDecode,
                },
                _ => ParallelDecodeOutcome::BadCrc,
            };
            let failed = !matches!(outcome, ParallelDecodeOutcome::Valid(_));
            out.push(Some(outcome));
            if failed {
                first_bad.fetch_min(idx, Ordering::Relaxed);
                break;
            }
        }
        out.resize_with(spans.len(), || None);
        Ok(out)
    })
}

/// Reads every frame from `start_offset`, stopping at an unacknowledged tail.
/// A frame is good when its CRC is valid and `decode` returns `Some`.
/// Passes each frame's raw on-disk bytes (`u32 BE len || body || u32 BE CRC32C`)
/// alongside its body slice to `decode`.
///
/// CRC32C verification fans out across worker threads when a chunk batch
/// exceeds the parallel threshold while `decode` stays sequential in exact
/// index order for stateful `FnMut` callers.
pub(super) fn scan_from_raw<T>(
    file: &File,
    file_len: u64,
    rule: TailRule,
    start_offset: u64,
    base_index: u64,
    mut frames: Vec<Frame>,
    decode: &mut impl FnMut(&[u8], &[u8]) -> Option<T>,
) -> Result<Scan<T>, KernelError> {
    let remaining = file_len.saturating_sub(start_offset);
    if remaining < u64::try_from(PARALLEL_CRC_MIN_BYTES).unwrap_or(u64::MAX)
        || crate::store::available_parallel_workers() <= 1
    {
        return scan_from_single_pass(
            file,
            file_len,
            rule,
            start_offset,
            base_index,
            frames,
            decode,
        );
    }

    let mut seq_reader = init_scan_reader(file, file_len, start_offset)?;
    let mut bodies = Vec::new();
    let mut corruption = None;
    let mut tail_known_all_zero = false;
    let mut tail_limit = file_len;
    let mut buf_guard = ScanBufGuard::take();
    let mut buf_cursor: usize = 0;
    let mut buf_len: usize = 0;
    let mut scan_pos: u64 = start_offset;
    let mut good_end: u64 = start_offset;
    let mut raw_batch: Vec<RawFrameSpan> = Vec::new();

    'outer: loop {
        let batch_base_index = base_index.saturating_add(frame_index(&frames));
        let batch_bytes = collect_chunk_spans(
            file,
            &mut seq_reader,
            file_len,
            batch_base_index,
            &mut buf_guard.buf,
            &mut buf_cursor,
            &mut buf_len,
            &mut scan_pos,
            &mut raw_batch,
        )?;
        if raw_batch.is_empty() {
            if good_end == file_len {
                tail_known_all_zero = true;
            }
            break;
        }

        frames.reserve(raw_batch.len());
        bodies.reserve(raw_batch.len());

        let active_buf = buf_guard.buf.get(..buf_len).unwrap_or(&[]);
        let workers = scan_batch_workers(raw_batch.len(), batch_bytes);
        if workers <= 1 {
            if matches!(
                process_batch_sequential(
                    file,
                    file_len,
                    rule,
                    active_buf,
                    &raw_batch,
                    batch_base_index,
                    &mut frames,
                    &mut bodies,
                    &mut good_end,
                    &mut corruption,
                    &mut tail_known_all_zero,
                    &mut tail_limit,
                    decode,
                )?,
                BatchStep::Stop
            ) {
                break 'outer;
            }
        } else {
            let crc_chunks =
                verify_crc_batch_parallel(active_buf, &raw_batch, batch_bytes, workers)?;
            for (i, (&span, crc_ok)) in raw_batch
                .iter()
                .zip(crc_chunks.into_iter().flatten())
                .enumerate()
            {
                let index = batch_base_index.saturating_add(u64::try_from(i).unwrap_or(0));
                if !crc_ok {
                    if span.frame_end == file_len {
                        break 'outer;
                    }
                    let crc_end = span.body_end.saturating_add(4);
                    if rule.is_preallocated()
                        && all_zero_from_buffered(
                            file,
                            file_len,
                            span.frame_end,
                            active_buf.get(crc_end..).unwrap_or(&[]),
                        )?
                    {
                        tail_limit = span.frame_end;
                        break 'outer;
                    }
                }
                let decoded = if crc_ok {
                    let raw_start = span
                        .body_start
                        .checked_sub(4)
                        .ok_or(KernelError::Corrupt { index })?;
                    let crc_end = span
                        .body_end
                        .checked_add(4)
                        .ok_or(KernelError::Corrupt { index })?;
                    let raw_frame = active_buf
                        .get(raw_start..crc_end)
                        .ok_or(KernelError::Corrupt { index })?;
                    let body = active_buf
                        .get(span.body_start..span.body_end)
                        .ok_or(KernelError::Corrupt { index })?;
                    decode(raw_frame, body)
                } else {
                    None
                };
                match decoded {
                    Some(val) => {
                        bodies.push(val);
                        frames.push(Frame {
                            offset: span.offset,
                            len: span.len,
                        });
                        good_end = span.frame_end;
                    }
                    None if all_zero_from_buffered(
                        file,
                        file_len,
                        span.offset,
                        active_buf
                            .get(span.body_start.saturating_sub(4)..)
                            .unwrap_or(&[]),
                    )? =>
                    {
                        tail_known_all_zero = true;
                        break 'outer;
                    }
                    None => {
                        corruption = Some(index);
                        break 'outer;
                    }
                }
            }
        }

        shrink_oversized_chunk_buf(&mut buf_guard.buf, &mut buf_cursor, &mut buf_len);
    }

    Ok(Scan {
        frames,
        end: good_end,
        bodies,
        corruption,
        tail_known_all_zero,
        tail_limit,
    })
}

/// Like [`scan_from_raw`], but runs both CRC32C verification and pure `decode`
/// calls in parallel across worker threads when a chunk batch exceeds the
/// parallel threshold.
pub(super) fn scan_from_parallel<T: Send>(
    file: &File,
    file_len: u64,
    rule: TailRule,
    start_offset: u64,
    mut frames: Vec<Frame>,
    decode: &(impl Fn(&[u8]) -> Option<T> + Sync),
) -> Result<Scan<T>, KernelError> {
    let remaining = file_len.saturating_sub(start_offset);
    if remaining < u64::try_from(PARALLEL_CRC_MIN_BYTES).unwrap_or(u64::MAX)
        || crate::store::available_parallel_workers() <= 1
    {
        let mut seq_decode = |_raw: &[u8], body: &[u8]| decode(body);
        return scan_from_single_pass(
            file,
            file_len,
            rule,
            start_offset,
            0,
            frames,
            &mut seq_decode,
        );
    }

    let mut seq_reader = init_scan_reader(file, file_len, start_offset)?;
    let mut bodies = Vec::new();
    let mut corruption = None;
    let mut tail_known_all_zero = false;
    let mut tail_limit = file_len;
    let mut buf_guard = ScanBufGuard::take();
    let mut buf_cursor: usize = 0;
    let mut buf_len: usize = 0;
    let mut scan_pos: u64 = start_offset;
    let mut good_end: u64 = start_offset;
    let mut raw_batch: Vec<RawFrameSpan> = Vec::new();

    'outer: loop {
        let base_index = frame_index(&frames);
        let batch_bytes = collect_chunk_spans(
            file,
            &mut seq_reader,
            file_len,
            base_index,
            &mut buf_guard.buf,
            &mut buf_cursor,
            &mut buf_len,
            &mut scan_pos,
            &mut raw_batch,
        )?;
        if raw_batch.is_empty() {
            if good_end == file_len {
                tail_known_all_zero = true;
            }
            break;
        }

        frames.reserve(raw_batch.len());
        bodies.reserve(raw_batch.len());

        let active_buf = buf_guard.buf.get(..buf_len).unwrap_or(&[]);
        let workers = scan_batch_workers(raw_batch.len(), batch_bytes);
        if workers <= 1 {
            let mut seq_decode = |_raw: &[u8], body: &[u8]| decode(body);
            if matches!(
                process_batch_sequential(
                    file,
                    file_len,
                    rule,
                    active_buf,
                    &raw_batch,
                    base_index,
                    &mut frames,
                    &mut bodies,
                    &mut good_end,
                    &mut corruption,
                    &mut tail_known_all_zero,
                    &mut tail_limit,
                    &mut seq_decode,
                )?,
                BatchStep::Stop
            ) {
                break 'outer;
            }
        } else {
            let outcome_chunks =
                eval_decode_batch_parallel(active_buf, &raw_batch, batch_bytes, workers, decode)?;
            for (i, (&span, outcome)) in raw_batch
                .iter()
                .zip(outcome_chunks.into_iter().flatten())
                .enumerate()
            {
                let index = base_index.saturating_add(u64::try_from(i).unwrap_or(0));
                match outcome {
                    Some(ParallelDecodeOutcome::Valid(val)) => {
                        bodies.push(val);
                        frames.push(Frame {
                            offset: span.offset,
                            len: span.len,
                        });
                        good_end = span.frame_end;
                    }
                    Some(ParallelDecodeOutcome::BadCrc) => {
                        let raw_start = span.body_start.saturating_sub(4);
                        let crc_end = span.body_end.saturating_add(4);
                        if span.frame_end == file_len {
                            break 'outer;
                        }
                        if rule.is_preallocated()
                            && all_zero_from_buffered(
                                file,
                                file_len,
                                span.frame_end,
                                active_buf.get(crc_end..).unwrap_or(&[]),
                            )?
                        {
                            tail_limit = span.frame_end;
                            break 'outer;
                        }
                        if all_zero_from_buffered(
                            file,
                            file_len,
                            span.offset,
                            active_buf.get(raw_start..).unwrap_or(&[]),
                        )? {
                            tail_known_all_zero = true;
                            break 'outer;
                        }
                        corruption = Some(index);
                        break 'outer;
                    }
                    Some(ParallelDecodeOutcome::BadDecode) => {
                        let raw_start = span.body_start.saturating_sub(4);
                        if all_zero_from_buffered(
                            file,
                            file_len,
                            span.offset,
                            active_buf.get(raw_start..).unwrap_or(&[]),
                        )? {
                            tail_known_all_zero = true;
                            break 'outer;
                        }
                        corruption = Some(index);
                        break 'outer;
                    }
                    None => {
                        corruption = Some(index);
                        break 'outer;
                    }
                }
            }
        }

        shrink_oversized_chunk_buf(&mut buf_guard.buf, &mut buf_cursor, &mut buf_len);
    }

    Ok(Scan {
        frames,
        end: good_end,
        bodies,
        corruption,
        tail_known_all_zero,
        tail_limit,
    })
}
