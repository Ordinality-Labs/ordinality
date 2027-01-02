//! Durability barriers and reusable fallback sync worker pool for working-copy
//! checkout.
//!
//! On Linux, checkout batches shallowest-first writes across directory depths
//! into waves bounded by [`SYNCFS_WAVE_MAX_BYTES`] and
//! [`SYNCFS_WAVE_MAX_FILES`] (flushing early before any path whose ancestor is
//! already in the current wave), issuing one `syncfs(2)` barrier per unique
//! filesystem device (`st_dev`) before renaming and one per unique surviving
//! dirty directory device at the end of Step 4. If `syncfs(2)` returns
//! `ENOSYS` or `EPERM`, checkout builds fallback temp paths lazily from the
//! staged wave and falls back cleanly to per-file `File::sync_all()` and
//! per-directory `flush_dir_raw()` via [`SyncPool`].

use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(any(unix, test))]
use std::fs;
use std::fs::File;
#[cfg(any(unix, test))]
use std::io;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;

use crate::wc::state::Entry;
#[cfg(target_os = "linux")]
use crate::wc::state::PathState;
use pqvcs_cli_core::error::CliError;
#[cfg(target_os = "linux")]
use pqvcs_kernel::atomic_rename::is_syncfs_unsupported;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;

#[cfg(any(unix, test))]
use super::is_real_dir;
#[cfg(target_os = "linux")]
use super::{ancestors, split_last, NameFolding, Staged};
use super::{depth, Action, BatchGuard, Ctx, PreparedWrite};

mod pool;
pub(super) use self::pool::SyncPool;

/// Maximum number of same-depth write entries staged before running parallel
/// `File::sync_all()` calls on the fallback / non-Linux path, capping open file
/// descriptors and temporary files.
pub(super) const WRITE_BATCH_SIZE: usize = 64;

/// Maximum number of reusable worker threads used to overlap `sync_all()` and
/// `flush_dir_raw()` calls on non-Linux platforms and the Linux fallback path.
pub(super) const SYNC_WORKERS: usize = 16;

/// Maximum number of sync tasks executed inline on the calling thread before
/// dispatching to the shared worker pool. Keeps tiny checkouts free of worker
/// wakeups, queue contention, and lazy thread creation.
pub(super) const SYNC_INLINE_THRESHOLD: usize = 4;

/// Maximum total staged bytes per Linux `syncfs` wave before issuing pre-rename
/// `syncfs` barriers and committing renames, keeping temporary disk usage
/// bounded during large checkouts.
#[cfg(target_os = "linux")]
pub(super) const SYNCFS_WAVE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of staged temporary files per Linux `syncfs` wave before
/// issuing pre-rename `syncfs` barriers and committing renames, limiting
/// temporary file fanout during large checkouts.
#[cfg(target_os = "linux")]
pub(super) const SYNCFS_WAVE_MAX_FILES: usize = 1_024;

/// Minimum number of pending file writes on Linux before `write_entries`
/// switches from [`SyncPool`] per-file `File::sync_all()` to whole-filesystem
/// `syncfs(2)` barriers.
#[cfg(target_os = "linux")]
pub(super) const LINUX_SYNCFS_WRITE_THRESHOLD: usize = 32;

/// Minimum number of surviving dirty directories on Linux before
/// `flush_dirty_dirs` switches from `flush_dir_raw()` / [`SyncPool::flush_dirs`]
/// to whole-filesystem `syncfs(2)` barriers.
#[cfg(target_os = "linux")]
pub(super) const LINUX_SYNCFS_DIR_THRESHOLD: usize = 4;

/// Maximum distinct parent directories staged in a single Linux `syncfs` wave,
/// sized to three-quarters of `DirFdCache` capacity (floor 1) so wave parent
/// FDs stay hot between staging and commit without intra-wave LRU evictions.
#[cfg(target_os = "linux")]
pub(super) fn syncfs_wave_max_dirs(dir_cache_cap: usize) -> usize {
    (dir_cache_cap.saturating_mul(3) / 4).max(1)
}

#[cfg(all(debug_assertions, target_os = "linux"))]
pub(super) fn configured_syncfs_wave_limits() -> (usize, usize) {
    syncfs_hook::wave_limits().unwrap_or((SYNCFS_WAVE_MAX_BYTES, SYNCFS_WAVE_MAX_FILES))
}

#[cfg(all(not(debug_assertions), target_os = "linux"))]
pub(super) fn configured_syncfs_wave_limits() -> (usize, usize) {
    (SYNCFS_WAVE_MAX_BYTES, SYNCFS_WAVE_MAX_FILES)
}

/// Flushes the filesystem containing an already-open directory handle via
/// `syncfs(2)` on Linux.
#[cfg(target_os = "linux")]
pub(super) fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    syncfs_hook::before_call()?;
    if crate::wc::sync_policy::wc_skip_os_fsync() {
        return Ok(());
    }
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

/// Thread-local test hook for counting and injecting [`syncfs_dir`] failures.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub mod syncfs_hook;

#[cfg(target_os = "linux")]
pub(super) enum SyncFsOutcome {
    Synced,
    Unsupported,
}

#[derive(Default)]
pub(super) enum PendingSync {
    #[default]
    None,
    File(File),
    #[cfg(target_os = "linux")]
    SyncFs {
        dev: u64,
        bytes: usize,
    },
}

/// Tracks paths already included in the active Linux `syncfs` wave so any
/// descendant (or name-folding alias) flushes the wave before staging.
#[cfg(target_os = "linux")]
enum WavePaths<'w> {
    Exact(HashSet<&'w [u8]>),
    Folded(HashSet<Vec<u8>>),
}

#[cfg(target_os = "linux")]
impl<'w> WavePaths<'w> {
    fn new(folding: NameFolding) -> Self {
        if folding.any() {
            Self::Folded(HashSet::new())
        } else {
            Self::Exact(HashSet::new())
        }
    }

    fn conflicts_with(&self, path: &[u8], folding: NameFolding) -> bool {
        match self {
            Self::Exact(set) => ancestors(path).any(|anc| set.contains(anc)),
            Self::Folded(set) => {
                ancestors(path).any(|anc| set.contains(&folding.key(anc)))
                    || set.contains(&folding.key(path))
            }
        }
    }

    fn insert(&mut self, path: &'w [u8], folding: NameFolding) {
        match self {
            Self::Exact(set) => {
                set.insert(path);
            }
            Self::Folded(set) => {
                set.insert(folding.key(path));
            }
        }
    }
}

impl<'a> Ctx<'a> {
    /// Flushes every working-copy directory whose entries changed. Until this
    /// barrier and the WC_State write both succeed, the checkout marker stays
    /// in place and recovery remains responsible for the materialization.
    pub(super) fn flush_dirty_dirs(&mut self) -> Result<(), CliError> {
        #[cfg(all(not(unix), not(test)))]
        {
            Ok(())
        }
        #[cfg(any(unix, test))]
        {
            #[cfg(target_os = "linux")]
            use std::os::unix::fs::MetadataExt;

            let mut surviving: Vec<PathBuf> = Vec::with_capacity(self.dirty_dirs.len());
            #[cfg(target_os = "linux")]
            let mut unique_devs: HashSet<u64> = HashSet::new();
            #[cfg(target_os = "linux")]
            let mut syncfs_dirs: Vec<PathBuf> = Vec::new();

            for dir in &self.dirty_dirs {
                match fs::symlink_metadata(dir) {
                    Ok(metadata) if is_real_dir(&metadata) => {
                        #[cfg(target_os = "linux")]
                        if unique_devs.insert(metadata.dev()) {
                            syncfs_dirs.push(dir.clone());
                        }
                        surviving.push(dir.clone());
                    }
                    // A later checkout step can replace or remove a directory
                    // whose entries changed earlier. Its own parent is recorded
                    // for that later mutation, so only still-existing directories
                    // need a barrier here.
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(e) => return Err(CliError::io(dir, e)),
                }
            }
            if surviving.is_empty() {
                return Ok(());
            }
            #[cfg(test)]
            for dir in &surviving {
                pqvcs_cli_core::repo::dir_flush_log::record(dir);
            }
            #[cfg(not(unix))]
            {
                Ok(())
            }
            #[cfg(unix)]
            {
                #[cfg(target_os = "linux")]
                if self.syncfs_enabled && surviving.len() >= LINUX_SYNCFS_DIR_THRESHOLD {
                    match self.syncfs_barrier(&syncfs_dirs)? {
                        SyncFsOutcome::Synced => return Ok(()),
                        SyncFsOutcome::Unsupported => {}
                    }
                }
                if let [only] = surviving.as_slice() {
                    return pqvcs_cli_core::repo::flush_dir_raw(only);
                }
                self.sync_pool.flush_dirs(surviving)
            }
        }
    }

    /// Runs one `syncfs(2)` barrier per unique target filesystem directory on
    /// Linux. If `syncfs` returns `ENOSYS` or `EPERM`, disables `syncfs` for
    /// the remainder of this checkout and returns [`SyncFsOutcome::Unsupported`]
    /// so the caller can fall back cleanly to `sync_all()` / `flush_dir_raw()`.
    #[cfg(target_os = "linux")]
    pub(super) fn syncfs_barrier(&mut self, dirs: &[PathBuf]) -> Result<SyncFsOutcome, CliError> {
        for dir in dirs {
            let handle = File::open(dir).map_err(|e| CliError::io(dir, e))?;
            if let Err(err) = syncfs_dir(&handle) {
                if is_syncfs_unsupported(&err) {
                    self.syncfs_enabled = false;
                    return Ok(SyncFsOutcome::Unsupported);
                }
                return Err(CliError::io(dir, err));
            }
        }
        Ok(SyncFsOutcome::Synced)
    }

    /// Writes shallowest-first target entries.
    ///
    /// On Linux (while `syncfs` is enabled), batches writes across directory
    /// depths into waves bounded by [`SYNCFS_WAVE_MAX_BYTES`] and
    /// [`SYNCFS_WAVE_MAX_FILES`], flushing early before any path whose ancestor
    /// (or folded alias) is already in the current wave. Issues one pre-rename
    /// `syncfs` barrier per unique filesystem `st_dev` and commits renames in
    /// shallowest-first order. On `ENOSYS` or `EPERM`, builds fallback temp
    /// paths lazily from the staged wave, syncs them via [`SyncPool`], and
    /// switches remaining writes to per-depth [`WRITE_BATCH_SIZE`] fallback
    /// batches.
    ///
    /// On non-Linux platforms (and the Linux fallback path), partitions writes
    /// by depth, chunks each depth slice by [`WRITE_BATCH_SIZE`], and flushes
    /// staged `File` handles concurrently via the reusable [`SyncPool`].
    pub(super) fn write_entries(
        &mut self,
        writes: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        #[cfg(target_os = "linux")]
        if self.syncfs_enabled
            && pending_file_writes(writes, actions) >= LINUX_SYNCFS_WRITE_THRESHOLD
        {
            return self.write_entries_syncfs(writes, actions);
        }
        self.write_entries_fallback(writes, actions)
    }

    /// Writes a slice of same-depth entries (used by unit tests and callers
    /// that already hold a single-depth slice).
    #[cfg(test)]
    pub(super) fn write_same_depth(
        &mut self,
        same_depth: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        self.write_entries(same_depth, actions)
    }

    fn write_entries_fallback(
        &mut self,
        writes: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        for same_depth in writes.chunk_by(|a, b| depth(&a.0) == depth(&b.0)) {
            for batch in same_depth.chunks(WRITE_BATCH_SIZE) {
                self.write_batch_fallback(batch, actions)?;
            }
        }
        Ok(())
    }

    /// Prefetches up to [`WRITE_BATCH_SIZE`] unique uncached target objects for
    /// eligible upcoming writes (`Action::Proceed`, kind `File`/`Executable`/
    /// `Symlink`, absent from `TreeCache`) via [`ObjectStore::get_batch`]. On
    /// any batch error or length mismatch, returns an empty map so staging
    /// falls back cleanly to per-entry reads.
    fn prefetch_write_batch<'w>(
        &self,
        writes: &'w [(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> HashMap<&'w ObjectId, Vec<u8>> {
        let mut miss_ids: Vec<&'w ObjectId> = Vec::new();
        let mut seen_ids: HashSet<&'w ObjectId> = HashSet::new();
        for (path, entry) in writes {
            if !matches!(actions.get(path), Some(Action::Proceed)) {
                continue;
            }
            if !matches!(
                entry.kind,
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink
            ) {
                continue;
            }
            if self.cache.get_blob(&entry.target).is_some() {
                continue;
            }
            if seen_ids.insert(&entry.target) {
                miss_ids.push(&entry.target);
                if miss_ids.len() >= WRITE_BATCH_SIZE {
                    break;
                }
            }
        }
        if miss_ids.is_empty() {
            return HashMap::new();
        }
        match self.store().get_batch(&miss_ids) {
            Ok(payloads) if payloads.len() == miss_ids.len() => {
                miss_ids.into_iter().zip(payloads).collect()
            }
            _ => HashMap::new(),
        }
    }

    #[cfg(target_os = "linux")]
    fn write_entries_syncfs(
        &mut self,
        writes: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        let (max_bytes, max_files) = configured_syncfs_wave_limits();
        let mut remaining = writes;
        while !remaining.is_empty() {
            if !self.syncfs_enabled {
                return self.write_entries_fallback(remaining, actions);
            }

            let mut guard = BatchGuard(VecDeque::new());
            let mut wave_items: Vec<&(Vec<u8>, Entry)> = Vec::new();
            let mut wave_paths = WavePaths::new(self.folding);
            let mut wave_parents: HashSet<&[u8]> = HashSet::new();
            let mut wave_bytes: usize = 0;
            let mut wave_files: usize = 0;
            let mut syncfs_devs: HashSet<u64> = HashSet::new();
            let mut syncfs_dirs: Vec<PathBuf> = Vec::new();
            let mut prefetched: HashMap<&ObjectId, Vec<u8>> = HashMap::new();
            let mut prefetch_remaining: usize = 0;

            while let Some((item, rest)) = remaining.split_first() {
                let (path, e) = item;
                if !wave_items.is_empty() && wave_paths.conflicts_with(path, self.folding) {
                    break;
                }
                let action = actions.get(path);
                let (parent, _) = split_last(path);
                if !wave_items.is_empty()
                    && matches!(action, Some(Action::Proceed))
                    && !parent.is_empty()
                    && !wave_parents.contains(parent)
                    && wave_parents.len() >= syncfs_wave_max_dirs(self.dir_cache.cap())
                {
                    break;
                }
                if prefetch_remaining == 0 {
                    drop(std::mem::take(&mut prefetched));
                    let window_len = WRITE_BATCH_SIZE
                        .min(remaining.len())
                        .min(max_files.saturating_sub(wave_files).max(1));
                    let window = remaining.get(..window_len).unwrap_or(remaining);
                    prefetched = self.prefetch_write_batch(window, actions);
                    prefetch_remaining = window.len();
                }
                prefetch_remaining = prefetch_remaining.saturating_sub(1);
                remaining = rest;
                let mut prepared = match action {
                    Some(Action::Proceed) => {
                        self.stage_write_with_mode(path, e, true, &prefetched)?
                    }
                    Some(Action::Left) => PreparedWrite::Leave,
                    _ => PreparedWrite::Skip,
                };
                if let PreparedWrite::Staged {
                    abs,
                    staged,
                    pending_sync,
                } = &mut prepared
                {
                    if !parent.is_empty() {
                        wave_parents.insert(parent);
                    }
                    if matches!(staged, Staged::Temp { .. }) {
                        wave_files = wave_files.saturating_add(1);
                    }
                    if let PendingSync::SyncFs { dev, bytes } = std::mem::take(pending_sync) {
                        wave_bytes = wave_bytes.saturating_add(bytes);
                        if syncfs_devs.insert(dev) {
                            let dir = abs
                                .parent()
                                .map(Path::to_path_buf)
                                .unwrap_or_else(|| self.root().to_path_buf());
                            syncfs_dirs.push(dir);
                        }
                    }
                }
                wave_paths.insert(path, self.folding);
                guard.0.push_back(prepared);
                wave_items.push(item);
                if wave_bytes >= max_bytes || wave_files >= max_files {
                    break;
                }
            }
            drop(prefetched);

            if !syncfs_dirs.is_empty() {
                match self.syncfs_barrier(&syncfs_dirs)? {
                    SyncFsOutcome::Synced => {}
                    SyncFsOutcome::Unsupported => {
                        let fallback_temps = guard
                            .0
                            .iter()
                            .enumerate()
                            .filter_map(|(wave_idx, prepared)| match prepared {
                                PreparedWrite::Staged {
                                    abs,
                                    staged: Staged::Temp { temp, state, .. },
                                    ..
                                } if !matches!(
                                    state,
                                    PathState::Normal(Entry {
                                        kind: EntryKind::Symlink,
                                        ..
                                    })
                                ) =>
                                {
                                    Some((wave_idx, abs.clone(), temp.clone()))
                                }
                                _ => None,
                            })
                            .collect();
                        self.sync_pool.sync_temp_paths(fallback_temps)?;
                    }
                }
            }

            for (path, e) in wave_items {
                if let Some(prepared) = guard.0.pop_front() {
                    self.commit_prepared_write(path, e, prepared)?;
                }
                self.path_done()?;
            }
        }
        Ok(())
    }

    /// Stages a bounded batch of same-depth writes on the main thread, runs
    /// `File::sync_all()` concurrently across the batch via the reusable
    /// [`SyncPool`], and commits each item in deterministic order on the main
    /// thread. Any early error cleans up all remaining staged temporary files
    /// in the batch.
    fn write_batch_fallback(
        &mut self,
        batch: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        let mut guard = BatchGuard(VecDeque::with_capacity(batch.len()));
        let mut pending_syncs: Vec<(usize, PathBuf, File)> = Vec::new();
        let prefetched = self.prefetch_write_batch(batch, actions);

        for (idx, (path, e)) in batch.iter().enumerate() {
            let mut prepared = match actions.get(path) {
                Some(Action::Proceed) => self.stage_write_with_mode(path, e, false, &prefetched)?,
                Some(Action::Left) => PreparedWrite::Leave,
                _ => PreparedWrite::Skip,
            };
            if let PreparedWrite::Staged {
                abs, pending_sync, ..
            } = &mut prepared
                && let PendingSync::File(file) = std::mem::take(pending_sync)
            {
                pending_syncs.push((idx, abs.clone(), file));
            }
            guard.0.push_back(prepared);
        }
        drop(prefetched);

        #[cfg(windows)]
        let mut synced_metadata = self.sync_pool.sync_files(pending_syncs)?;
        #[cfg(not(windows))]
        self.sync_pool.sync_files(pending_syncs)?;

        for (idx, (path, e)) in batch.iter().enumerate() {
            if let Some(prepared) = guard.0.pop_front() {
                #[cfg(windows)]
                let captured_metadata = synced_metadata.remove(&idx);
                #[cfg(not(windows))]
                let _ = idx;
                self.commit_prepared_write(
                    path,
                    e,
                    prepared,
                    #[cfg(windows)]
                    captured_metadata,
                )?;
            }
            self.path_done()?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn pending_file_writes(writes: &[(Vec<u8>, Entry)], actions: &HashMap<Vec<u8>, Action>) -> usize {
    writes
        .iter()
        .filter(|(path, entry)| {
            matches!(actions.get(path), Some(Action::Proceed))
                && matches!(
                    entry.kind,
                    EntryKind::File | EntryKind::Executable | EntryKind::Conflict
                )
        })
        .count()
}
