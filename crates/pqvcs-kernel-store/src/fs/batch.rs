//! Batched writer for [`FsStore`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use super::super::pack::StreamingPackWriter;
use super::super::pack_cache::PackIndexSnapshot;
#[cfg(target_os = "linux")]
pub(super) use super::batch_linux::sync_staged_file;
#[cfg(target_os = "linux")]
pub use super::batch_linux::PublishedLooseBatch;
#[cfg(target_os = "linux")]
use super::batch_linux::{
    cleanup_staged, finish_linux, finish_phase1_with_pack_linux, finish_two_phase_same_mount_linux,
    finish_with_same_mount_publish_linux, publish_without_sync_linux,
};
#[cfg(not(target_os = "linux"))]
use super::batch_pack::publish_pack_writer;
use super::batch_pack::{
    flush_pack_pending, lookup_in_state, materialize_mem_staged, read_staged_or_store_lookup,
    stage_direct_pack_slice, try_stage_single_direct_pack, BatchPackConfig, StagedLookup,
};
#[cfg(debug_assertions)]
use super::stage_write_hook;
use super::{
    check_object_len, create_temp, existing_loose_object_is_valid, object_too_large,
    record_missing_parents, FsStore,
};
#[cfg(not(target_os = "linux"))]
use super::{publish_immutable_object, run_fs_sync_tasks, sync_dir, sync_dirs, FsSyncTask};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::check_object;
#[cfg(debug_assertions)]
use pqvcs_kernel::store::StoreBatchPool;
use pqvcs_kernel::store::{
    try_map_parallel, try_map_parallel_with_bytes, ObjectStore, ObjectWriteBatch, PreparedObject,
    PARALLEL_MIN_BYTES,
};

/// Maximum number of temporary files held open per staging chunk on non-Linux
/// platforms.
///
/// Keeps open file descriptors well below common OS limits (such as `ulimit -n`
/// of 256 or 1024) even when a batch writes tens of thousands of objects.
#[cfg(any(debug_assertions, not(target_os = "linux")))]
#[doc(hidden)]
pub const BATCH_CHUNK_SIZE: usize = 64;

/// Minimum number of staged objects on Linux before [`FsStoreBatch::finish`]
/// switches from parallel per-file [`File::sync_data`] + targeted `sync_dir`
/// to two-phase `syncfs(2)`.
///
/// Single-object batches use per-file `sync_data` + targeted `sync_dir` (2
/// sync barriers), while batches of 2 or more objects (such as `ord init` and
/// single-file `ord save`) coalesce into two-phase `syncfs(2)` (2 sync
/// barriers total) and hold zero open per-object file descriptors.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const LINUX_SYNCFS_THRESHOLD: usize = 2;

/// A staged temporary file waiting to be flushed and renamed into place.
#[derive(Debug)]
#[doc(hidden)]
pub struct StagedWrite {
    pub(super) id: ObjectId,
    /// Temporary file path before rename.
    pub temp: PathBuf,
    /// Final object path after rename.
    pub target: PathBuf,
    pub(super) dir: PathBuf,
    /// Encoded payload size in bytes, tracked to avoid re-statting on publish.
    pub(super) len: u64,
    /// Retained open file handle for small batches.
    pub file: Option<File>,
    /// Keep this object as a loose file even if the batch promotes to a packfile.
    pub(super) preserve_loose: bool,
}

/// Internal staging state for [`FsStoreBatch`].
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct BatchState {
    /// Staged writes awaiting durability flush and rename.
    pub staged: Vec<StagedWrite>,
    pub(super) staged_paths: HashMap<ObjectId, PathBuf>,
    pub(super) non_preserved_loose_count: u64,
    pub(super) mem_staged_order: Vec<ObjectId>,
    pub(super) mem_staged: HashMap<ObjectId, Arc<Vec<u8>>>,
    pub(super) mem_staged_bytes: u64,
    pub(super) pack_pending_order: Vec<ObjectId>,
    pub(super) pack_pending: HashMap<ObjectId, Arc<Vec<u8>>>,
    pub(super) pack_pending_bytes: usize,
    pub(super) in_flight_pack: HashMap<ObjectId, Arc<Vec<u8>>>,
    pub(super) promoted: bool,
    pub(super) known_dirs: HashSet<PathBuf>,
    pub(super) missing_dirs: HashSet<PathBuf>,
    pub(super) touched_dirs: HashSet<PathBuf>,
    pub(super) created_parents: HashSet<PathBuf>,
    pub(super) pack_snapshot: Option<PackIndexSnapshot>,
    pub(super) pack_config: BatchPackConfig,
    pub(super) pack_writer: Option<StreamingPackWriter>,
    pub(super) staged_raw_bytes: u64,
    #[cfg(not(target_os = "linux"))]
    published_loose_count: u64,
    #[cfg(not(target_os = "linux"))]
    published_loose_bytes: u64,
}

impl BatchState {
    pub(super) fn non_preserved_count(&self) -> u64 {
        self.non_preserved_loose_count
            .saturating_add(u64::try_from(self.mem_staged.len()).unwrap_or(u64::MAX))
    }

    pub(super) fn contains_staged_or_packed(&self, id: &ObjectId) -> bool {
        self.staged_paths.contains_key(id)
            || self.mem_staged.contains_key(id)
            || self.pack_pending.contains_key(id)
            || self.in_flight_pack.contains_key(id)
            || self.pack_writer.as_ref().is_some_and(|pw| pw.contains(id))
    }

    pub(super) fn lookup_in_memory(&self, id: &ObjectId) -> Option<Arc<Vec<u8>>> {
        self.mem_staged
            .get(id)
            .or_else(|| self.pack_pending.get(id))
            .or_else(|| self.in_flight_pack.get(id))
            .cloned()
    }
}

/// A batched writer for [`FsStore`] that defers durability barriers until
/// [`finish`](Self::finish) before the commit point.
///
/// On Linux, batches with fewer than `LINUX_SYNCFS_THRESHOLD` staged objects
/// retain open file handles and flush each file with [`File::sync_data`]
/// before renaming and syncing touched shard directories and newly created
/// parent directories deepest-first. Once a batch reaches
/// `LINUX_SYNCFS_THRESHOLD`, all retained file handles are dropped immediately
/// and [`finish`](Self::finish) executes a two-phase `syncfs` protocol on the
/// store's `objects` directory descriptor: one `syncfs` before renaming any
/// staged file (making all payloads durable before publication) and one
/// `syncfs` after all renames (making all directory entries and lazily created
/// parent directories durable).
///
/// On non-Linux platforms (non-Linux Unix and Windows), each staged object is
/// flushed with [`File::sync_data`] using bounded parallel workers before
/// rename; on non-Linux Unix, touched directories are also synced with bounded
/// parallel workers.
///
/// Dropping a batch without calling [`finish`](Self::finish) removes any
/// uncommitted temporary files still in the staging buffer.
#[must_use = "call finish() to flush staged objects before the commit point"]
pub struct FsStoreBatch<'a> {
    pub(super) store: &'a FsStore,
    /// Mutex-protected staging state (test seam).
    #[doc(hidden)]
    pub state: Mutex<BatchState>,
}

impl fmt::Debug for FsStoreBatch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("FsStoreBatch")
            .field("store", self.store)
            .field("staged", &state.staged.len())
            .field("touched_dirs", &state.touched_dirs.len())
            .finish()
    }
}

impl<'a> FsStoreBatch<'a> {
    pub(super) fn new(store: &'a FsStore, pack_config: BatchPackConfig) -> Self {
        Self {
            store,
            state: Mutex::new(BatchState {
                pack_config,
                ..BatchState::default()
            }),
        }
    }

    /// Stages canonical object bytes explicitly as a loose file on disk,
    /// keeping it loose even if the batch promotes to direct packfile streaming.
    pub fn put_loose(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        check_object_len(u64::try_from(encoded.len()).map_err(|_| object_too_large())?)?;
        check_object(encoded)?;
        let id = ObjectId::of_encoded(self.store.alg, encoded);
        let target = self.store.object_path(&id);
        self.stage_prepared_with_options(id, target, encoded, true)
    }

    /// Test seam returning the number of background worker threads spawned by
    /// the shared store batch worker pool.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn worker_count(&self) -> usize {
        StoreBatchPool::global().active_workers()
    }

    /// Test seam returning `(staged.len(), staged_paths.len())`.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn staged_counts(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (state.staged.len(), state.staged_paths.len())
    }

    fn prepare_for_publish(&self) -> Result<(), KernelError> {
        flush_pack_pending(self, self.store)?;
        materialize_mem_staged(self, self.store)
    }

    #[cfg(target_os = "linux")]
    fn take_staged_linux(
        &self,
    ) -> (
        Option<StreamingPackWriter>,
        Vec<StagedWrite>,
        HashSet<PathBuf>,
        Vec<PathBuf>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let pack_writer = state.pack_writer.take();
        if pack_writer.is_none() && state.staged.is_empty() {
            return (None, Vec::new(), HashSet::new(), Vec::new());
        }
        state.staged_paths.clear();
        state.non_preserved_loose_count = 0;
        (
            pack_writer,
            std::mem::take(&mut state.staged),
            std::mem::take(&mut state.touched_dirs),
            state.created_parents.drain().collect::<Vec<_>>(),
        )
    }

    /// Flushes any remaining staged objects and makes all renamed entries and
    /// lazily created parent directories durable.
    ///
    /// Call this before appending the commit-point operation that references
    /// the stored objects.
    #[cfg(target_os = "linux")]
    pub fn finish(self) -> Result<(), KernelError> {
        self.prepare_for_publish()?;
        let (pack_writer, staged, touched_dirs, parents) = self.take_staged_linux();
        if pack_writer.is_none() && staged.is_empty() {
            return Ok(());
        }
        finish_linux(self.store, pack_writer, staged, touched_dirs, parents)
    }

    /// Renames all staged loose objects into `.ord/objects` on Linux without
    /// issuing any `syncfs(2)`, `sync_data`, or `sync_dir` barrier, deferring
    /// durability to the caller's immediately following same-filesystem
    /// `syncfs(2)` (for example, `record_batch_coalesced_with_op_ids`).
    ///
    /// When the batch promoted to a direct packfile, this method runs a single
    /// Phase 1 `syncfs(2)` barrier after renaming `.pack` (or targeted
    /// `.pack`-before-`.idx` fallback on `ENOSYS`/`EPERM`) to preserve the
    /// `.pack`-before-`.idx` crash-safety invariant, renames `.idx` without
    /// extra syncs, and tracks `.idx` and `packs_dir` in the returned
    /// [`PublishedLooseBatch`] so the caller's Phase 2 `syncfs(2)` completes
    /// durability.
    ///
    /// Call [`PublishedLooseBatch::mark_synced`] if that `syncfs(2)` succeeds,
    /// or [`PublishedLooseBatch::sync_targeted`] if it returns `ENOSYS`/`EPERM`.
    #[cfg(target_os = "linux")]
    pub fn publish_without_sync(self) -> Result<PublishedLooseBatch, KernelError> {
        self.prepare_for_publish()?;
        let (pack_writer, staged, touched_dirs, parents) = self.take_staged_linux();
        publish_without_sync_linux(self.store, pack_writer, staged, touched_dirs, parents)
    }

    /// Flushes this batch together with an external same-filesystem staging
    /// publisher (such as Git loose objects on the same mount) using a single
    /// `syncfs(2)` barrier on Linux (or two coalesced `syncfs(2)` barriers when
    /// the batch promoted to a packfile).
    ///
    /// Returns `Ok(true)` if both this batch and `publish_extra` were flushed
    /// via `syncfs(2)`, or `Ok(false)` if `syncfs(2)` is unsupported
    /// (`ENOSYS`/`EPERM`), in which case `publish_extra` has already run and
    /// this batch's published objects and directories have been flushed via
    /// targeted `sync_data` + `sync_dir` (the caller must flush its own
    /// published items independently).
    #[cfg(target_os = "linux")]
    pub fn finish_with_same_mount_publish<E, F>(
        self,
        has_extra: bool,
        publish_extra: F,
    ) -> Result<bool, E>
    where
        E: From<KernelError>,
        F: FnOnce() -> Result<(), E>,
    {
        self.prepare_for_publish().map_err(E::from)?;
        let (pack_writer, staged, touched_dirs, parents) = self.take_staged_linux();
        if pack_writer.is_none() && staged.is_empty() && !has_extra {
            return Ok(true);
        }
        finish_with_same_mount_publish_linux(
            self.store,
            pack_writer,
            staged,
            touched_dirs,
            parents,
            has_extra,
            publish_extra,
        )
    }

    /// Runs Phase 1 `syncfs(2)` on Linux, publishes all staged objects (and any
    /// promoted packfile `.idx`) and calls `publish_extra` (such as renaming a
    /// same-mount marker), and defers the Phase 2 directory-entry barrier to
    /// the caller's immediately following coalesced `syncfs(2)` (e.g.
    /// `record_batch_coalesced`).
    ///
    /// Returns `Ok(true)` if Phase 1 `syncfs(2)` succeeded and both staged
    /// objects and `publish_extra` were published, or `Ok(false)` if
    /// `syncfs(2)` returned `ENOSYS`/`EPERM` (in which case staged objects
    /// were flushed via targeted `sync_data` + `sync_dir` and `publish_extra`
    /// was not called).
    #[cfg(target_os = "linux")]
    pub fn finish_phase1_with_same_mount_publish<E, F>(
        self,
        has_extra: bool,
        publish_extra: F,
    ) -> Result<bool, E>
    where
        E: From<KernelError>,
        F: FnOnce() -> Result<(), E>,
    {
        self.prepare_for_publish().map_err(E::from)?;
        let (pack_writer, staged, touched_dirs, parents) = self.take_staged_linux();
        let finalized = match pack_writer {
            Some(pw) => match pw.finalize_and_rename_pack(false) {
                Ok(finalized) => finalized,
                Err(err) => {
                    cleanup_staged(staged);
                    return Err(err.into());
                }
            },
            None => None,
        };
        if finalized.is_none() && staged.is_empty() && !has_extra {
            return Ok(true);
        }

        finish_phase1_with_pack_linux(
            self.store,
            finalized,
            staged,
            touched_dirs,
            parents,
            has_extra,
            publish_extra,
        )
    }

    /// Runs a two-barrier Linux same-mount publish: Phase 1 `syncfs(2)` before
    /// renaming Ordinality and external loose objects (and any promoted
    /// packfile `.idx`), then Phase 2 `syncfs(2)` to persist loose object
    /// directory entries (and `.idx`) before `publish_marker_extra`.
    #[cfg(target_os = "linux")]
    pub fn finish_two_phase_with_same_mount_publish<E, F1, F2>(
        self,
        has_phase1_extra: bool,
        publish_objects_extra: F1,
        has_phase2_extra: bool,
        publish_marker_extra: F2,
    ) -> Result<bool, E>
    where
        E: From<KernelError>,
        F1: FnOnce() -> Result<(), E>,
        F2: FnOnce() -> Result<(), E>,
    {
        self.prepare_for_publish().map_err(E::from)?;
        let (pack_writer, staged, touched_dirs, parents) = self.take_staged_linux();
        finish_two_phase_same_mount_linux(
            self.store,
            pack_writer,
            staged,
            touched_dirs,
            parents,
            has_phase1_extra,
            publish_objects_extra,
            has_phase2_extra,
            publish_marker_extra,
        )
    }

    /// Flushes any remaining staged objects (`sync_data` + `rename`) and syncs
    /// each touched 2-hex shard directory once, along with any parent
    /// directories whose entries were lazily created during the batch.
    ///
    /// Call this before appending the commit-point operation that references
    /// the stored objects.
    #[cfg(not(target_os = "linux"))]
    pub fn finish(self) -> Result<(), KernelError> {
        self.prepare_for_publish()?;
        let pack_writer = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.pack_writer.take()
        };
        publish_pack_writer(self.store, pack_writer)?;
        self.flush_staged()?;
        let (dirs, mut parents, published_count, published_bytes) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            (
                state.touched_dirs.drain().collect::<Vec<_>>(),
                state.created_parents.drain().collect::<Vec<_>>(),
                state.published_loose_count,
                state.published_loose_bytes,
            )
        };

        sync_dirs(dirs)?;
        // Sync lazily created directory parents deepest-first so each new
        // subdirectory entry is durable in its parent after its own entries.
        parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
        for parent in &parents {
            sync_dir(parent)?;
        }
        self.store
            .record_loose_objects_added(published_count, published_bytes);
        Ok(())
    }

    pub(super) fn stage_prepared_with_options(
        &self,
        id: ObjectId,
        target: PathBuf,
        encoded: &[u8],
        force_loose: bool,
    ) -> Result<ObjectId, KernelError> {
        let dir = target
            .parent()
            .ok_or_else(|| io::Error::other("object path has no parent directory"))?
            .to_path_buf();

        let (known_dir, missing_dir, cached_snapshot) = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.staged_paths.contains_key(&id) {
                return Ok(id);
            }
            if !force_loose && state.contains_staged_or_packed(&id) {
                return Ok(id);
            }
            (
                state.known_dirs.contains(&dir),
                !force_loose && state.missing_dirs.contains(&dir),
                state.pack_snapshot.clone(),
            )
        };

        let dir_existed = if known_dir {
            true
        } else if missing_dir {
            false
        } else {
            dir.try_exists()?
        };
        let mut replacing_corrupt_loose = false;
        if dir_existed && target.try_exists()? {
            if existing_loose_object_is_valid(&target, &id)? {
                if !known_dir {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.missing_dirs.remove(&dir);
                    state.known_dirs.insert(dir);
                }
                return Ok(id);
            }
            replacing_corrupt_loose = true;
        }

        let (pack_snapshot, loaded_snapshot) = match cached_snapshot {
            Some(snapshot) => (snapshot, false),
            None => (self.store.pack_index_snapshot()?, true),
        };
        if !replacing_corrupt_loose && !force_loose && pack_snapshot.contains(&id)? {
            if loaded_snapshot || (dir_existed && !known_dir) || (!dir_existed && !missing_dir) {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.pack_snapshot.is_none() {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                if dir_existed {
                    state.missing_dirs.remove(&dir);
                    state.known_dirs.insert(dir);
                } else {
                    state.missing_dirs.insert(dir);
                }
            }
            return Ok(id);
        }

        if !force_loose
            && !replacing_corrupt_loose
            && try_stage_single_direct_pack(
                self,
                self.store,
                &id,
                &dir,
                dir_existed,
                loaded_snapshot.then_some(&pack_snapshot),
                encoded,
            )?
        {
            return Ok(id);
        }

        self.stage_loose_to_disk(
            id.clone(),
            target,
            dir,
            dir_existed,
            encoded,
            force_loose,
            loaded_snapshot.then_some(pack_snapshot),
        )?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn stage_loose_to_disk(
        &self,
        id: ObjectId,
        target: PathBuf,
        dir: PathBuf,
        dir_existed: bool,
        encoded: &[u8],
        force_loose: bool,
        snapshot_to_cache: Option<PackIndexSnapshot>,
    ) -> Result<(), KernelError> {
        let raw_len = u64::try_from(encoded.len()).unwrap_or(u64::MAX);
        let mut created_parents = HashSet::new();
        if !dir_existed {
            record_missing_parents(&dir, &mut created_parents)?;
            fs::create_dir_all(&dir)?;
        }

        let (temp, mut file) = create_temp(&dir)?;
        #[cfg(debug_assertions)]
        stage_write_hook::run();
        let disk_bytes = super::loose::encode_loose_bytes(encoded);
        if let Err(e) = file.write_all(&disk_bytes) {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(e.into());
        }

        let encoded_len = u64::try_from(disk_bytes.len()).unwrap_or(u64::MAX);
        #[cfg(target_os = "linux")]
        {
            let mut files_to_drop = Vec::new();
            let mut duplicate_temp: Option<PathBuf> = None;
            {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(pack_snapshot) = snapshot_to_cache
                    && state.pack_snapshot.is_none()
                {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                state.missing_dirs.remove(&dir);
                state.known_dirs.insert(dir.clone());
                state.created_parents.extend(created_parents);
                if force_loose && let Some(removed) = state.mem_staged.remove(&id) {
                    let removed_len = u64::try_from(removed.len()).unwrap_or(u64::MAX);
                    state.mem_staged_bytes = state.mem_staged_bytes.saturating_sub(removed_len);
                    state.staged_raw_bytes = state.staged_raw_bytes.saturating_sub(removed_len);
                }
                if state.staged_paths.contains_key(&id) {
                    files_to_drop.push(file);
                    duplicate_temp = Some(temp);
                } else {
                    let next_len = state.staged.len().saturating_add(1);
                    let retained_file = if next_len < LINUX_SYNCFS_THRESHOLD {
                        Some(file)
                    } else {
                        files_to_drop.push(file);
                        if next_len == LINUX_SYNCFS_THRESHOLD {
                            for item in &mut state.staged {
                                if let Some(retained) = item.file.take() {
                                    files_to_drop.push(retained);
                                }
                            }
                        }
                        None
                    };
                    state.staged_paths.insert(id.clone(), temp.clone());
                    if !force_loose {
                        state.non_preserved_loose_count =
                            state.non_preserved_loose_count.saturating_add(1);
                        state.staged_raw_bytes = state.staged_raw_bytes.saturating_add(raw_len);
                    }
                    state.staged.push(StagedWrite {
                        id,
                        temp,
                        target,
                        dir,
                        len: encoded_len,
                        file: retained_file,
                        preserve_loose: force_loose,
                    });
                }
            }
            drop(files_to_drop);
            if let Some(dup) = duplicate_temp {
                let _ = fs::remove_file(&dup);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut duplicate: Option<(File, PathBuf)> = None;
            let should_flush = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(pack_snapshot) = snapshot_to_cache
                    && state.pack_snapshot.is_none()
                {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                state.missing_dirs.remove(&dir);
                state.known_dirs.insert(dir.clone());
                state.created_parents.extend(created_parents);
                if force_loose && let Some(removed) = state.mem_staged.remove(&id) {
                    let removed_len = u64::try_from(removed.len()).unwrap_or(u64::MAX);
                    state.mem_staged_bytes = state.mem_staged_bytes.saturating_sub(removed_len);
                    state.staged_raw_bytes = state.staged_raw_bytes.saturating_sub(removed_len);
                }
                if state.staged_paths.contains_key(&id) {
                    duplicate = Some((file, temp));
                    false
                } else {
                    state.staged_paths.insert(id.clone(), temp.clone());
                    if !force_loose {
                        state.non_preserved_loose_count =
                            state.non_preserved_loose_count.saturating_add(1);
                        state.staged_raw_bytes = state.staged_raw_bytes.saturating_add(raw_len);
                    }
                    state.staged.push(StagedWrite {
                        id,
                        temp,
                        target,
                        dir,
                        len: encoded_len,
                        file: Some(file),
                        preserve_loose: force_loose,
                    });
                    state.staged.len() >= BATCH_CHUNK_SIZE
                }
            };
            if let Some((dup_file, dup_temp)) = duplicate {
                drop(dup_file);
                let _ = fs::remove_file(&dup_temp);
            } else if should_flush {
                self.flush_staged()?;
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn flush_staged(&self) -> io::Result<()> {
        let mut staged = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.staged.is_empty() {
                return Ok(());
            }
            state.non_preserved_loose_count = 0;
            std::mem::take(&mut state.staged)
        };

        let sync_tasks: Vec<FsSyncTask> = staged
            .iter_mut()
            .filter_map(|item| item.file.take().map(FsSyncTask::File))
            .collect();
        let sync_result = run_fs_sync_tasks(sync_tasks);

        if let Err(e) = sync_result {
            {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                for item in &staged {
                    if state.staged_paths.get(&item.id) == Some(&item.temp) {
                        state.staged_paths.remove(&item.id);
                    }
                }
            }
            for item in staged {
                drop(item.file);
                let _ = fs::remove_file(&item.temp);
            }
            return Err(e);
        }

        let mut touched_dirs = Vec::with_capacity(staged.len());
        let mut flushed_keys = Vec::with_capacity(staged.len());
        let mut published_count: u64 = 0;
        let mut published_bytes: u64 = 0;
        let mut iter = staged.into_iter();
        while let Some(item) = iter.next() {
            let StagedWrite {
                id,
                temp,
                target,
                dir,
                len,
                file,
                preserve_loose: _,
            } = item;
            drop(file);
            if let Err(e) = publish_immutable_object(&temp, &target) {
                flushed_keys.push((id, temp));
                let mut remaining_files = Vec::new();
                for rest in iter {
                    flushed_keys.push((rest.id, rest.temp.clone()));
                    remaining_files.push((rest.file, rest.temp));
                }
                {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.touched_dirs.extend(touched_dirs);
                    state.published_loose_count =
                        state.published_loose_count.saturating_add(published_count);
                    state.published_loose_bytes =
                        state.published_loose_bytes.saturating_add(published_bytes);
                    for (flushed_id, flushed_temp) in &flushed_keys {
                        if state.staged_paths.get(flushed_id) == Some(flushed_temp) {
                            state.staged_paths.remove(flushed_id);
                        }
                    }
                }
                for (rest_file, rest_temp) in remaining_files {
                    drop(rest_file);
                    let _ = fs::remove_file(&rest_temp);
                }
                return Err(e);
            }
            published_count = published_count.saturating_add(1);
            published_bytes = published_bytes.saturating_add(len);
            flushed_keys.push((id, temp));
            touched_dirs.push(dir);
        }

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.touched_dirs.extend(touched_dirs);
        state.published_loose_count = state.published_loose_count.saturating_add(published_count);
        state.published_loose_bytes = state.published_loose_bytes.saturating_add(published_bytes);
        for (flushed_id, flushed_temp) in &flushed_keys {
            if state.staged_paths.get(flushed_id) == Some(flushed_temp) {
                state.staged_paths.remove(flushed_id);
            }
        }
        Ok(())
    }

    fn should_use_direct_pack_for_batch(
        &self,
        incoming_count: usize,
        incoming_bytes: usize,
    ) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.promoted || state.pack_writer.is_some() {
            return true;
        }
        let next_count = state
            .non_preserved_count()
            .saturating_add(u64::try_from(incoming_count).unwrap_or(u64::MAX));
        let next_bytes = state
            .staged_raw_bytes
            .saturating_add(u64::try_from(incoming_bytes).unwrap_or(u64::MAX));
        state.pack_config.should_promote(next_count, next_bytes)
    }
}

impl Drop for FsStoreBatch<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pw) = state.pack_writer.take() {
            pw.abort();
        }
        state.mem_staged.clear();
        state.mem_staged_order.clear();
        state.mem_staged_bytes = 0;
        state.pack_pending.clear();
        state.pack_pending_order.clear();
        state.pack_pending_bytes = 0;
        state.in_flight_pack.clear();
        state.non_preserved_loose_count = 0;
        state.staged_paths.clear();
        for item in state.staged.drain(..) {
            drop(item.file);
            let _ = fs::remove_file(&item.temp);
        }
    }
}

impl ObjectWriteBatch for FsStoreBatch<'_> {
    fn finish(self: Box<Self>) -> Result<(), KernelError> {
        (*self).finish()
    }
}

impl FsStoreBatch<'_> {
    fn stage_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
        mut reclaim: Option<&mut Vec<Vec<u8>>>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        if objects.is_empty() {
            return Ok(Vec::new());
        }
        let mut total_bytes: usize = 0;
        for obj in &objects {
            if obj.id().alg() != self.store.alg {
                return Err(KernelError::InvalidParams(
                    "the store's hash algorithm differs from the one requested",
                ));
            }
            check_object_len(u64::try_from(obj.as_bytes().len()).map_err(|_| object_too_large())?)?;
            total_bytes = total_bytes.saturating_add(obj.as_bytes().len());
        }
        if let Some(bufs) = reclaim.as_deref_mut() {
            bufs.reserve(objects.len());
        }
        if self.should_use_direct_pack_for_batch(objects.len(), total_bytes) {
            let items: Vec<(ObjectId, &[u8])> = objects
                .iter()
                .map(|obj| (obj.id().clone(), obj.as_bytes()))
                .collect();
            stage_direct_pack_slice(self, self.store, &items)?;
            let mut ids = Vec::with_capacity(objects.len());
            for obj in objects {
                let (id, mut bytes) = obj.into_parts();
                ids.push(id);
                if let Some(bufs) = reclaim.as_deref_mut() {
                    bytes.clear();
                    bufs.push(bytes);
                }
            }
            return Ok(ids);
        }
        let mut ids = Vec::with_capacity(objects.len());
        for obj in objects {
            let (id, mut bytes) = obj.into_parts();
            let target = self.store.object_path(&id);
            ids.push(self.stage_prepared_with_options(id, target, &bytes, false)?);
            if let Some(bufs) = reclaim.as_deref_mut() {
                bytes.clear();
                bufs.push(bytes);
            }
        }
        Ok(ids)
    }
}

impl ObjectStore for FsStoreBatch<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        check_object_len(u64::try_from(encoded.len()).map_err(|_| object_too_large())?)?;
        check_object(encoded)?;
        let id = ObjectId::of_encoded(self.store.alg, encoded);
        let target = self.store.object_path(&id);

        self.stage_prepared_with_options(id, target, encoded, false)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let lookup = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            lookup_in_state(&mut state, id)?
        };
        read_staged_or_store_lookup(self.store, id, lookup, None)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.contains_staged_or_packed(id) {
                return Ok(true);
            }
        }
        self.store.contains(id)
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        match encoded {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.put(single)?]),
            _ => {}
        }
        let mut total_bytes: usize = 0;
        for bytes in encoded {
            check_object_len(u64::try_from(bytes.len()).map_err(|_| object_too_large())?)?;
            total_bytes = total_bytes.saturating_add(bytes.len());
        }

        if self.should_use_direct_pack_for_batch(encoded.len(), total_bytes) {
            let prepared = try_map_parallel_with_bytes(encoded, total_bytes, |bytes| {
                check_object(bytes)?;
                Ok(ObjectId::of_encoded(self.store.alg, bytes))
            })?;
            let items: Vec<(ObjectId, &[u8])> = prepared
                .iter()
                .cloned()
                .zip(encoded.iter().copied())
                .collect();
            stage_direct_pack_slice(self, self.store, &items)?;
            return Ok(prepared);
        }

        let prepared = try_map_parallel_with_bytes(encoded, total_bytes, |bytes| {
            check_object(bytes)?;
            let id = ObjectId::of_encoded(self.store.alg, bytes);
            let target = self.store.object_path(&id);
            Ok((id, target))
        })?;

        let mut ids = Vec::with_capacity(prepared.len());
        for ((id, target), bytes) in prepared.into_iter().zip(encoded.iter()) {
            ids.push(self.stage_prepared_with_options(id, target, bytes, false)?);
        }
        Ok(ids)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        self.stage_prepared_batch(objects, None)
    }

    fn put_prepared_batch_reclaim(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
        let mut reclaimed = Vec::new();
        let ids = self.stage_prepared_batch(objects, Some(&mut reclaimed))?;
        Ok((ids, reclaimed))
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.get_batch_with_bytes(ids, 0)
    }

    fn get_batch_with_bytes(
        &self,
        ids: &[&ObjectId],
        total_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, KernelError> {
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.get(single)?]),
            _ => {}
        }
        let lookups: Vec<(&ObjectId, StagedLookup)> = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut out = Vec::with_capacity(ids.len());
            for &id in ids {
                out.push((id, lookup_in_state(&mut state, id)?));
            }
            out
        };
        let pack_snapshot = self.store.pack_cache.read_snapshot()?;
        let fetch = |(id, lookup): &(&ObjectId, StagedLookup)| {
            let owned_lookup = match lookup {
                StagedLookup::InMemory(bytes) => StagedLookup::InMemory(Arc::clone(bytes)),
                StagedLookup::Loose(p) => StagedLookup::Loose(p.clone()),
                StagedLookup::Packed(pack, hit) => StagedLookup::Packed(Arc::clone(pack), *hit),
                StagedLookup::None => StagedLookup::None,
            };
            read_staged_or_store_lookup(self.store, id, owned_lookup, Some(&pack_snapshot))
        };
        if total_bytes >= PARALLEL_MIN_BYTES {
            try_map_parallel_with_bytes(&lookups, total_bytes, fetch)
        } else {
            try_map_parallel(&lookups, fetch)
        }
    }
}
