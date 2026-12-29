//! Fast word-wide and parallel zero-tail verification for [`super::frames`].

use std::fs::File;
use std::io;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
use super::frames_resume::PARALLEL_READ_MIN_BYTES;

/// Read buffer size for disk-backed zero-tail scans (256 KiB).
const ZERO_SCAN_BUF_BYTES: usize = 256 * 1024;

/// Returns `true` if every byte in `bytes` is zero, using word-wide
/// `u128`/`u64` accumulation so LLVM auto-vectorizes the scan without `unsafe`.
pub(super) fn is_all_zero(bytes: &[u8]) -> bool {
    let (blocks, tail) = bytes.as_chunks::<64>();
    for block in blocks {
        let (words, _) = block.as_chunks::<16>();
        let mut acc = 0u128;
        for &w in words {
            acc |= u128::from_ne_bytes(w);
        }
        if acc != 0 {
            return false;
        }
    }
    let (words, rem) = tail.as_chunks::<8>();
    for &w in words {
        if u64::from_ne_bytes(w) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b == 0)
}

#[cfg(unix)]
fn all_zero_range_unix(
    file: &File,
    start: u64,
    end: u64,
    stop: Option<&AtomicBool>,
) -> io::Result<bool> {
    use std::os::unix::fs::FileExt;

    if start >= end {
        return Ok(true);
    }
    let total = end.saturating_sub(start);
    let buf_cap = usize::try_from(total)
        .unwrap_or(ZERO_SCAN_BUF_BYTES)
        .min(ZERO_SCAN_BUF_BYTES);
    let mut buf = vec![0u8; buf_cap];
    let mut pos = start;
    while pos < end {
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Ok(false);
        }
        let remaining = end.saturating_sub(pos);
        let to_read = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let Some(slice) = buf.get_mut(..to_read) else {
            break;
        };
        let n = match file.read_at(slice, pos) {
            Ok(0) => return Ok(true),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if let Some(read_slice) = buf.get(..n)
            && !is_all_zero(read_slice)
        {
            if let Some(flag) = stop {
                flag.store(true, Ordering::Relaxed);
            }
            return Ok(false);
        }
        pos = pos.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok(true)
}

#[cfg(unix)]
fn all_zero_parallel_unix(file: &File, start: u64, end: u64, workers: usize) -> io::Result<bool> {
    let total = end.saturating_sub(start);
    let worker_count = workers.max(1);
    let worker_count_u64 = u64::try_from(worker_count).unwrap_or(u64::MAX);
    let chunk_size = total.div_ceil(worker_count_u64).max(1);
    let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(worker_count);
    let mut cur = start;
    while cur < end {
        let next = cur.saturating_add(chunk_size).min(end);
        ranges.push((cur, next));
        cur = next;
    }
    let last_range = ranges.pop();
    let found_non_zero = AtomicBool::new(false);
    let mut first_err: Option<io::Error> = None;

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(ranges.len());
        let stop_ref = &found_non_zero;
        for (range_start, range_end) in ranges {
            handles.push(
                scope.spawn(move || {
                    all_zero_range_unix(file, range_start, range_end, Some(stop_ref))
                }),
            );
        }
        if let Some((range_start, range_end)) = last_range
            && let Err(err) = all_zero_range_unix(file, range_start, range_end, Some(stop_ref))
        {
            first_err = Some(err);
        }
        for handle in handles {
            match handle.join() {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(io::Error::other("parallel zero-tail scanner panicked"));
                    }
                }
            }
        }
    });

    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(!found_non_zero.load(Ordering::Relaxed))
}

#[cfg(not(unix))]
fn all_zero_from_non_unix(file: &File, file_len: u64, pos: u64) -> io::Result<bool> {
    if pos >= file_len {
        return Ok(true);
    }
    let mut reader = file;
    reader.seek(SeekFrom::Start(pos))?;
    let total = file_len.saturating_sub(pos);
    let buf_cap = usize::try_from(total)
        .unwrap_or(ZERO_SCAN_BUF_BYTES)
        .min(ZERO_SCAN_BUF_BYTES);
    let mut buf = vec![0u8; buf_cap];
    let mut cur = pos;
    while cur < file_len {
        let remaining = file_len.saturating_sub(cur);
        let to_read = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let Some(slice) = buf.get_mut(..to_read) else {
            break;
        };
        let n = match reader.read(slice) {
            Ok(0) => return Ok(true),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if let Some(read_slice) = buf.get(..n)
            && !is_all_zero(read_slice)
        {
            return Ok(false);
        }
        cur = cur.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok(true)
}

/// Whether every byte of `file` in `pos..file_len` is zero.
pub(super) fn all_zero_from_file_with_len(
    file: &File,
    file_len: u64,
    pos: u64,
) -> io::Result<bool> {
    if pos >= file_len {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        let remaining = file_len.saturating_sub(pos);
        let min_parallel = u64::try_from(PARALLEL_READ_MIN_BYTES).unwrap_or(u64::MAX);
        if remaining > min_parallel {
            let chunk_budget = usize::try_from(
                remaining.div_ceil(u64::try_from(ZERO_SCAN_BUF_BYTES).unwrap_or(u64::MAX)),
            )
            .unwrap_or(usize::MAX);
            let workers = crate::store::worker_budget(chunk_budget);
            if workers > 1 {
                return all_zero_parallel_unix(file, pos, file_len, workers);
            }
        }
        all_zero_range_unix(file, pos, file_len, None)
    }
    #[cfg(not(unix))]
    {
        all_zero_from_non_unix(file, file_len, pos)
    }
}

/// Checks already-buffered bytes starting at `pos` first, and only reads
/// `pos + buffered.len() .. file_len` from `file` if bytes remain.
pub(super) fn all_zero_from_buffered(
    file: &File,
    file_len: u64,
    pos: u64,
    buffered: &[u8],
) -> io::Result<bool> {
    if !is_all_zero(buffered) {
        return Ok(false);
    }
    let next_pos = pos.saturating_add(u64::try_from(buffered.len()).unwrap_or(u64::MAX));
    if next_pos >= file_len {
        return Ok(true);
    }
    all_zero_from_file_with_len(file, file_len, next_pos)
}
