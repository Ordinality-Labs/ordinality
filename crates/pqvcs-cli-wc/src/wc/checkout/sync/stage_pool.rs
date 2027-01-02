//! Bounded scoped worker pool and shared file-staging helpers for parallel
//! working-copy temp-file staging and tree materialization.

#[cfg(not(unix))]
use std::fs;
use std::fs::File;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::object::{decode_content_slice, Blob};
use pqvcs_kernel::KernelError;
#[cfg(unix)]
use rustix::fs::{openat, unlinkat, AtFlags, Mode as FsMode, OFlags};

use super::SYNC_INLINE_THRESHOLD;
use crate::wc::checkout::set_exec;

/// Upper bound on concurrent scoped staging worker threads so simultaneous open
/// file descriptors remain well within `DIR_FD_HEADROOM`.
pub(in crate::wc) const STAGE_WORKERS_MAX: usize = 8;

/// Computes the bounded worker count for a staging batch of `task_count` items.
pub(in crate::wc) fn stage_worker_count(task_count: usize) -> usize {
    let avail = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    avail.min(STAGE_WORKERS_MAX).min(task_count).max(1)
}

/// Executes `f` over `tasks` either inline (when `tasks.len() <=
/// SYNC_INLINE_THRESHOLD` or only one worker is available) or concurrently in a
/// bounded `std::thread::scope` pool, returning outcomes in original index
/// order.
///
/// Once any task returns `Err`, workers stop claiming higher-index tasks so
/// callers can clean up every completed `Ok` item and report the lowest-index
/// error deterministically.
pub(in crate::wc) fn run_scoped_stage<T, O, E, F>(tasks: &[T], f: F) -> Vec<Option<Result<O, E>>>
where
    T: Sync,
    O: Send,
    E: Send,
    F: Fn(&T) -> Result<O, E> + Sync,
{
    if tasks.is_empty() {
        return Vec::new();
    }
    let workers = stage_worker_count(tasks.len());
    if tasks.len() <= SYNC_INLINE_THRESHOLD || workers <= 1 {
        let mut results: Vec<Option<Result<O, E>>> = (0..tasks.len()).map(|_| None).collect();
        for (idx, task) in tasks.iter().enumerate() {
            let res = f(task);
            let is_err = res.is_err();
            if let Some(slot) = results.get_mut(idx) {
                *slot = Some(res);
            }
            if is_err {
                break;
            }
        }
        return results;
    }

    let next_idx = AtomicUsize::new(0);
    let first_err_idx = AtomicUsize::new(usize::MAX);
    let run_worker = || -> Vec<(usize, Result<O, E>)> {
        let mut local = Vec::new();
        loop {
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            let Some(task) = tasks.get(idx) else {
                break;
            };
            if idx > first_err_idx.load(Ordering::Acquire) {
                break;
            }
            let res = f(task);
            if res.is_err() {
                first_err_idx.fetch_min(idx, Ordering::AcqRel);
            }
            local.push((idx, res));
        }
        local
    };

    let mut worker_outputs: Vec<Vec<(usize, Result<O, E>)>> = Vec::with_capacity(workers);
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 1..workers {
            if let Ok(handle) = std::thread::Builder::new().spawn_scoped(s, run_worker) {
                handles.push(handle);
            }
        }
        worker_outputs.push(run_worker());
        for handle in handles {
            if let Ok(out) = handle.join() {
                worker_outputs.push(out);
            }
        }
    });

    let mut results: Vec<Option<Result<O, E>>> = (0..tasks.len()).map(|_| None).collect();
    for batch in worker_outputs {
        for (idx, res) in batch {
            if let Some(slot) = results.get_mut(idx) {
                *slot = Some(res);
            }
        }
    }
    results
}

/// Borrowed payload passed to a scoped staging worker.
#[derive(Clone, Copy)]
pub(in crate::wc) enum StagePayload<'a> {
    /// Already decoded bytes (e.g. borrowed from `Rc<[u8]>` in `TreeCache`).
    Raw(&'a [u8]),
    /// Canonical encoded `Blob` bytes from `ObjectStore::get_batch`.
    EncodedBlob(&'a [u8]),
}

impl<'a> StagePayload<'a> {
    pub(in crate::wc) fn decode(self) -> Result<&'a [u8], KernelError> {
        match self {
            Self::Raw(bytes) => Ok(bytes),
            Self::EncodedBlob(encoded) => {
                decode_content_slice(encoded, Blob::TAG).map_err(KernelError::from)
            }
        }
    }

    pub(in crate::wc) fn byte_len_hint(self) -> usize {
        match self {
            Self::Raw(bytes) => bytes.len(),
            Self::EncodedBlob(encoded) => decode_content_slice(encoded, Blob::TAG)
                .map(<[u8]>::len)
                .unwrap_or(encoded.len()),
        }
    }
}

/// Error returned by [`write_staged_temp_file`].
pub(in crate::wc) enum StageTempError {
    Io(io::Error),
    Kernel(KernelError),
}

/// Creates a unique temporary file, decodes `payload`, writes all bytes, and
/// applies the execute bit when `exec` is true. Cleans up the temporary file
/// via `unlinkat` (Unix) or `fs::remove_file` (non-Unix) on write or permission
/// failure.
pub(in crate::wc) fn write_staged_temp_file(
    #[cfg(unix)] parent_fd: BorrowedFd<'_>,
    temp: &Path,
    payload: StagePayload<'_>,
    exec: bool,
    keep_open: bool,
) -> Result<(Option<File>, usize), StageTempError> {
    let bytes = payload.decode().map_err(StageTempError::Kernel)?;

    #[cfg(unix)]
    {
        let temp_name = temp.file_name().ok_or_else(|| {
            StageTempError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing temp name",
            ))
        })?;
        let fd = openat(
            parent_fd,
            temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            FsMode::RUSR | FsMode::WUSR | FsMode::RGRP | FsMode::WGRP | FsMode::ROTH | FsMode::WOTH,
        )
        .map_err(|e| StageTempError::Io(io::Error::from(e)))?;
        let mut file = File::from(fd);
        let write_res =
            file.write_all(bytes)
                .and_then(|()| if exec { set_exec(&file, true) } else { Ok(()) });
        if let Err(err) = write_res {
            drop(file);
            let _ = unlinkat(parent_fd, temp_name, AtFlags::empty());
            return Err(StageTempError::Io(err));
        }
        if keep_open {
            Ok((Some(file), bytes.len()))
        } else {
            drop(file);
            Ok((None, bytes.len()))
        }
    }

    #[cfg(not(unix))]
    {
        let mut file = File::create_new(temp).map_err(StageTempError::Io)?;
        let write_res = file.write_all(bytes).and_then(|()| set_exec(&file, exec));
        if let Err(err) = write_res {
            drop(file);
            let _ = fs::remove_file(temp);
            return Err(StageTempError::Io(err));
        }
        if keep_open {
            Ok((Some(file), bytes.len()))
        } else {
            drop(file);
            Ok((None, bytes.len()))
        }
    }
}
