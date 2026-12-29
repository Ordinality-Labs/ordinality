//! Mount-grouped two-phase Linux `syncfs(2)` barriers and bounded-parallel
//! `sync_all` / `sync_dir` fallbacks for `pqvcs-sign` batch publication.

#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::keys::sync_dir;

/// Minimum number of staged items on Linux before batch publication switches
/// from per-file `sync_all` + `sync_dir` to two-phase `syncfs(2)`.
#[cfg(target_os = "linux")]
pub(super) const LINUX_SYNCFS_THRESHOLD: usize = 2;

/// Maximum worker threads used for bounded-parallel `sync_all` or `sync_dir`
/// fallbacks.
const MAX_FALLBACK_SYNC_WORKERS: usize = 8;

/// Which barrier phase is executing (used by test hooks).
#[cfg(all(test, target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum SyncPhase {
    Phase1,
    Phase2,
}

/// Returns whether a batch of `item_count` staged files should use Linux
/// two-phase `syncfs(2)`.
pub(super) fn use_linux_syncfs(item_count: usize) -> bool {
    #[cfg(target_os = "linux")]
    {
        item_count >= LINUX_SYNCFS_THRESHOLD
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = item_count;
        false
    }
}

/// Phase 1 barrier: makes all staged temporary files durable before any link or
/// rename into final paths.
///
/// Each entry in `items` is `(output_dir, temp_file_path)`.
///
/// Returns `Ok(true)` when Linux `syncfs(2)` flushed every unique mount,
/// `Ok(false)` when bounded-parallel `File::sync_all` was used (non-Linux,
/// `try_syncfs == false`, or `ENOSYS`/`EPERM` fallback), or
/// `Err((item_index, path, source))` on a real I/O failure.
pub(super) fn sync_staged_files_phase1(
    items: &[(&Path, &Path)],
    try_syncfs: bool,
) -> Result<bool, (usize, PathBuf, io::Error)> {
    if items.is_empty() {
        return Ok(try_syncfs);
    }

    #[cfg(target_os = "linux")]
    if try_syncfs {
        let mut mounts: BTreeMap<u64, (usize, &Path)> = BTreeMap::new();
        for (idx, (dir, _tmp)) in items.iter().enumerate() {
            let dev = dir_dev(dir).map_err(|source| (idx, (*dir).to_path_buf(), source))?;
            mounts.entry(dev).or_insert((idx, *dir));
        }
        let mut unsupported = false;
        for (&dev, &(first_idx, dir)) in &mounts {
            let handle =
                File::open(dir).map_err(|source| (first_idx, dir.to_path_buf(), source))?;
            match syncfs_dir(
                &handle,
                #[cfg(test)]
                SyncPhase::Phase1,
                #[cfg(test)]
                dev,
                #[cfg(test)]
                dir,
            ) {
                Ok(()) => {}
                Err(err) if is_syncfs_unsupported(&err) => {
                    let _ = dev;
                    unsupported = true;
                    break;
                }
                Err(source) => return Err((first_idx, dir.to_path_buf(), source)),
            }
        }
        if !unsupported {
            return Ok(true);
        }
    }

    #[cfg(not(target_os = "linux"))]
    let _ = try_syncfs;

    fallback_sync_files(items)?;
    Ok(false)
}

/// Phase 2 barrier: flushes each unique output directory after placement.
///
/// Checks thread-local `DIR_SYNC_FAULTS` on the main thread for every entry in
/// `dirs` first, then flushes remaining entries via mount-grouped Linux
/// `syncfs(2)` (when `try_syncfs` is true) or bounded-parallel `sync_dir`.
///
/// Returns one `Option<io::Error>` per entry in `dirs`, preserving input order.
/// A failure on one mount only populates errors for entries on that mount.
pub(super) fn sync_published_dirs_phase2(
    dirs: &[&Path],
    try_syncfs: bool,
) -> Vec<Option<io::Error>> {
    let mut errors: Vec<Option<io::Error>> =
        std::iter::repeat_with(|| None).take(dirs.len()).collect();
    if dirs.is_empty() {
        return errors;
    }

    let mut remaining: Vec<usize> = Vec::with_capacity(dirs.len());
    for (idx, dir) in dirs.iter().enumerate() {
        if let Some(err) = take_injected_dir_sync_fault(dir) {
            if let Some(slot) = errors.get_mut(idx) {
                *slot = Some(err);
            }
        } else {
            remaining.push(idx);
        }
    }
    if remaining.is_empty() {
        return errors;
    }

    #[cfg(target_os = "linux")]
    if try_syncfs {
        let mut mounts: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for idx in remaining {
            let Some(&dir) = dirs.get(idx) else {
                continue;
            };
            match dir_dev(dir) {
                Ok(dev) => mounts.entry(dev).or_default().push(idx),
                Err(err) => {
                    if let Some(slot) = errors.get_mut(idx) {
                        *slot = Some(err);
                    }
                }
            }
        }

        let mut fallback_indices: Vec<usize> = Vec::new();
        let mut mounts_iter = mounts.into_iter();
        while let Some((dev, group_indices)) = mounts_iter.next() {
            let Some(&first_idx) = group_indices.first() else {
                continue;
            };
            let Some(&rep_dir) = dirs.get(first_idx) else {
                continue;
            };
            let sync_result = File::open(rep_dir).and_then(|handle| {
                syncfs_dir(
                    &handle,
                    #[cfg(test)]
                    SyncPhase::Phase2,
                    #[cfg(test)]
                    dev,
                    #[cfg(test)]
                    rep_dir,
                )
            });
            match sync_result {
                Ok(()) => {
                    let _ = dev;
                }
                Err(err) if is_syncfs_unsupported(&err) => {
                    fallback_indices.extend(group_indices);
                    for (_, rest_indices) in mounts_iter {
                        fallback_indices.extend(rest_indices);
                    }
                    break;
                }
                Err(err) => {
                    record_mount_error(&mut errors, &group_indices, err);
                }
            }
        }

        if !fallback_indices.is_empty() {
            fallback_sync_dirs(dirs, &fallback_indices, &mut errors);
        }
        return errors;
    }

    #[cfg(not(target_os = "linux"))]
    let _ = try_syncfs;

    fallback_sync_dirs(dirs, &remaining, &mut errors);
    errors
}

#[cfg(target_os = "linux")]
fn record_mount_error(errors: &mut [Option<io::Error>], indices: &[usize], err: io::Error) {
    let kind = err.kind();
    let msg = err.to_string();
    let mut first_err = Some(err);
    for &idx in indices {
        if let Some(slot) = errors.get_mut(idx) {
            *slot = Some(
                first_err
                    .take()
                    .unwrap_or_else(|| io::Error::new(kind, msg.clone())),
            );
        }
    }
}

fn fallback_worker_count(item_count: usize) -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_FALLBACK_SYNC_WORKERS)
        .min(item_count)
        .max(1)
}

fn sync_staged_file(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let file = File::open(path)?;
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.sync_all()
}

fn fallback_sync_files(items: &[(&Path, &Path)]) -> Result<(), (usize, PathBuf, io::Error)> {
    let workers = fallback_worker_count(items.len());
    if workers <= 1 {
        let mut synced = 0usize;
        for (idx, (_dir, tmp)) in items.iter().enumerate() {
            synced = synced.saturating_add(1);
            if let Err(source) = sync_staged_file(tmp) {
                record_fallback_file_syncs(synced);
                return Err((idx, (*tmp).to_path_buf(), source));
            }
        }
        record_fallback_file_syncs(synced);
        return Ok(());
    }

    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let worker_results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.saturating_sub(1))
            .map(|_| {
                let next = &next;
                let failed = &failed;
                scope.spawn(move || run_file_sync_worker(items, next, failed))
            })
            .collect();
        let mut all = Vec::with_capacity(workers);
        all.push(run_file_sync_worker(items, &next, &failed));
        for handle in handles {
            match handle.join() {
                Ok(res) => all.push(res),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        all
    });

    let mut total_synced = 0usize;
    let mut first_err: Option<(usize, PathBuf, io::Error)> = None;
    for (count, err) in worker_results {
        total_synced = total_synced.saturating_add(count);
        if let Some(candidate) = err {
            let replace = match &first_err {
                None => true,
                Some((best_idx, _, _)) => candidate.0 < *best_idx,
            };
            if replace {
                first_err = Some(candidate);
            }
        }
    }
    record_fallback_file_syncs(total_synced);
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn run_file_sync_worker(
    items: &[(&Path, &Path)],
    next: &AtomicUsize,
    failed: &AtomicBool,
) -> (usize, Option<(usize, PathBuf, io::Error)>) {
    let mut synced = 0usize;
    loop {
        if failed.load(Ordering::Relaxed) {
            return (synced, None);
        }
        let idx = next.fetch_add(1, Ordering::Relaxed);
        let Some(&(_dir, tmp)) = items.get(idx) else {
            return (synced, None);
        };
        synced = synced.saturating_add(1);
        if let Err(source) = sync_staged_file(tmp) {
            failed.store(true, Ordering::Relaxed);
            return (synced, Some((idx, tmp.to_path_buf(), source)));
        }
    }
}

fn fallback_sync_dirs(dirs: &[&Path], indices: &[usize], errors: &mut [Option<io::Error>]) {
    if indices.is_empty() {
        return;
    }
    let workers = fallback_worker_count(indices.len());
    if workers <= 1 {
        let mut synced = 0usize;
        for &idx in indices {
            let Some(&dir) = dirs.get(idx) else {
                continue;
            };
            synced = synced.saturating_add(1);
            if let Err(err) = sync_dir(dir)
                && let Some(slot) = errors.get_mut(idx)
            {
                *slot = Some(err);
            }
        }
        record_fallback_dir_syncs(synced);
        return;
    }

    let next = AtomicUsize::new(0);
    let worker_results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.saturating_sub(1))
            .map(|_| {
                let next = &next;
                scope.spawn(move || run_dir_sync_worker(dirs, indices, next))
            })
            .collect();
        let mut all = Vec::with_capacity(workers);
        all.push(run_dir_sync_worker(dirs, indices, &next));
        for handle in handles {
            match handle.join() {
                Ok(res) => all.push(res),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        all
    });

    let mut total_synced = 0usize;
    for (count, worker_errs) in worker_results {
        total_synced = total_synced.saturating_add(count);
        for (idx, err) in worker_errs {
            if let Some(slot) = errors.get_mut(idx) {
                *slot = Some(err);
            }
        }
    }
    record_fallback_dir_syncs(total_synced);
}

fn run_dir_sync_worker(
    dirs: &[&Path],
    indices: &[usize],
    next: &AtomicUsize,
) -> (usize, Vec<(usize, io::Error)>) {
    let mut synced = 0usize;
    let mut errs = Vec::new();
    loop {
        let pos = next.fetch_add(1, Ordering::Relaxed);
        let Some(&idx) = indices.get(pos) else {
            return (synced, errs);
        };
        let Some(&dir) = dirs.get(idx) else {
            continue;
        };
        synced = synced.saturating_add(1);
        if let Err(err) = sync_dir(dir) {
            errs.push((idx, err));
        }
    }
}

#[cfg(target_os = "linux")]
fn is_syncfs_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code)
            if code == rustix::io::Errno::NOSYS.raw_os_error()
                || code == rustix::io::Errno::PERM.raw_os_error()
    )
}

#[cfg(target_os = "linux")]
fn dir_dev(dir: &Path) -> io::Result<u64> {
    #[cfg(test)]
    if let Some(dev) = super::backend_tests::syncfs_tests::hook::override_dev(dir) {
        return Ok(dev);
    }
    Ok(fs::metadata(dir)?.dev())
}

#[cfg(target_os = "linux")]
fn syncfs_dir(
    dir: &File,
    #[cfg(test)] phase: SyncPhase,
    #[cfg(test)] dev: u64,
    #[cfg(test)] path: &Path,
) -> io::Result<()> {
    #[cfg(test)]
    super::backend_tests::syncfs_tests::hook::before_syncfs(phase, dev, path)?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

#[cfg(all(test, unix))]
fn take_injected_dir_sync_fault(dir: &Path) -> Option<io::Error> {
    super::backend_tests::take_dir_sync_fault(dir).map(|fault| match fault {
        super::backend_tests::DirSyncFault::Open => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "injected directory open failure",
        ),
        super::backend_tests::DirSyncFault::Flush => {
            io::Error::other("injected directory flush failure")
        }
    })
}

#[cfg(not(all(test, unix)))]
fn take_injected_dir_sync_fault(_dir: &Path) -> Option<io::Error> {
    None
}

#[cfg(all(test, target_os = "linux"))]
fn record_fallback_file_syncs(count: usize) {
    super::backend_tests::syncfs_tests::hook::record_fallback_file_syncs(count);
}

#[cfg(not(all(test, target_os = "linux")))]
fn record_fallback_file_syncs(_count: usize) {}

#[cfg(all(test, target_os = "linux"))]
fn record_fallback_dir_syncs(count: usize) {
    super::backend_tests::syncfs_tests::hook::record_fallback_dir_syncs(count);
}

#[cfg(not(all(test, target_os = "linux")))]
fn record_fallback_dir_syncs(_count: usize) {}
