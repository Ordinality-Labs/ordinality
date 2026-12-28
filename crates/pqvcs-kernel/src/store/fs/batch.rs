//! Batched writer for [`FsStore`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use super::super::pack_cache::{PackIndexSnapshot, PackReadSnapshot};
#[cfg(debug_assertions)]
use super::super::StoreBatchPool;
use super::super::{
    try_map_parallel, try_map_parallel_with_bytes, verified, ObjectStore, ObjectWriteBatch,
    PreparedObject,
};
#[cfg(debug_assertions)]
use super::{batch_get_hook, stage_write_hook};
use super::{
    check_object_len, create_temp, existing_loose_object_is_valid, object_too_large,
    publish_immutable_object, read_object, record_missing_parents, run_fs_sync_tasks, sync_dir,
    sync_dirs, FsStore, FsSyncTask,
};
#[cfg(all(debug_assertions, target_os = "linux"))]
use super::{sync_data_hook, syncfs_hook};
use crate::error::KernelError;
use crate::hash::ObjectId;
use crate::object::check_object;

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
    #[cfg(not(target_os = "linux"))]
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
}

/// Internal staging state for [`FsStoreBatch`].
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct BatchState {
    /// Staged writes awaiting durability flush and rename.
    pub staged: Vec<StagedWrite>,
    pub(super) staged_paths: HashMap<ObjectId, PathBuf>,
    known_dirs: HashSet<PathBuf>,
    touched_dirs: HashSet<PathBuf>,
    created_parents: HashSet<PathBuf>,
    pack_snapshot: Option<PackIndexSnapshot>,
    #[cfg(not(target_os = "linux"))]
    published_loose_count: u64,
    #[cfg(not(target_os = "linux"))]
    published_loose_bytes: u64,
}

/// Loose objects already renamed into `.ord/objects` on Linux whose durability
/// barrier is deferred to a caller's immediately following coalesced
/// `syncfs(2)` (for example, `record_batch_coalesced_with_op_ids`).
///
/// If the caller's `syncfs(2)` succeeds, call [`mark_synced`](Self::mark_synced).
/// If `syncfs(2)` returns `ENOSYS` or `EPERM`, call
/// [`sync_targeted`](Self::sync_targeted) to flush each published file and
/// directory via targeted `sync_data` + `sync_dir`.
#[cfg(target_os = "linux")]
#[derive(Debug)]
#[must_use = "call mark_synced() after syncfs succeeds or sync_targeted() on ENOSYS/EPERM"]
pub struct PublishedLooseBatch {
    published_targets: Vec<PathBuf>,
    touched_dirs: HashSet<PathBuf>,
    parents: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
impl PublishedLooseBatch {
    /// Marks this published batch as durable after a same-filesystem `syncfs(2)`.
    pub fn mark_synced(self) {}

    /// Flushes every published loose object file, touched shard directory, and
    /// lazily created parent directory via targeted `sync_data` + `sync_dir`.
    pub fn sync_targeted(self) -> Result<(), KernelError> {
        sync_published_targeted_linux(self.published_targets, self.touched_dirs, self.parents)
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
    store: &'a FsStore,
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
    pub(super) fn new(store: &'a FsStore) -> Self {
        Self {
            store,
            state: Mutex::new(BatchState::default()),
        }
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

    #[cfg(target_os = "linux")]
    fn take_staged_linux(&self) -> (Vec<StagedWrite>, HashSet<PathBuf>, Vec<PathBuf>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.staged.is_empty() {
            return (Vec::new(), HashSet::new(), Vec::new());
        }
        state.staged_paths.clear();
        (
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
        let (staged, mut touched_dirs, parents) = self.take_staged_linux();
        if staged.is_empty() {
            return Ok(());
        }

        if staged.len() < LINUX_SYNCFS_THRESHOLD {
            let (published_count, published_bytes) =
                finish_targeted_linux(staged, touched_dirs, parents)?;
            self.store
                .record_loose_objects_added(published_count, published_bytes);
            return Ok(());
        }

        let objects_dir = match File::open(self.store.root.join("objects")) {
            Ok(dir) => dir,
            Err(e) => {
                cleanup_staged(staged);
                return Err(e.into());
            }
        };

        // Publish all staged files and flush their payloads, directory entries,
        // and lazily created parent directories in a single syncfs barrier.
        let (published_targets, published_count, published_bytes) =
            publish_staged_objects_linux(staged, &mut touched_dirs)?;

        match syncfs_dir(&objects_dir) {
            Ok(()) => {
                self.store
                    .record_loose_objects_added(published_count, published_bytes);
                Ok(())
            }
            Err(e) if is_syncfs_unsupported(&e) => {
                sync_published_targeted_linux(published_targets, touched_dirs, parents)?;
                self.store
                    .record_loose_objects_added(published_count, published_bytes);
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Renames all staged loose objects into `.ord/objects` on Linux without
    /// issuing any `syncfs(2)`, `sync_data`, or `sync_dir` barrier, deferring
    /// durability to the caller's immediately following same-filesystem
    /// `syncfs(2)` (for example, `record_batch_coalesced_with_op_ids`).
    ///
    /// Call [`PublishedLooseBatch::mark_synced`] if that `syncfs(2)` succeeds,
    /// or [`PublishedLooseBatch::sync_targeted`] if it returns `ENOSYS`/`EPERM`.
    #[cfg(target_os = "linux")]
    pub fn publish_without_sync(self) -> Result<PublishedLooseBatch, KernelError> {
        let (staged, mut touched_dirs, parents) = self.take_staged_linux();
        if staged.is_empty() {
            return Ok(PublishedLooseBatch {
                published_targets: Vec::new(),
                touched_dirs,
                parents,
            });
        }
        let (published_targets, published_count, published_bytes) =
            publish_staged_objects_linux(staged, &mut touched_dirs)?;
        self.store
            .record_loose_objects_added(published_count, published_bytes);
        Ok(PublishedLooseBatch {
            published_targets,
            touched_dirs,
            parents,
        })
    }

    /// Flushes this batch together with an external same-filesystem staging
    /// publisher (such as Git loose objects on the same mount) using a single
    /// `syncfs(2)` barrier on Linux.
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
        let (staged, mut touched_dirs, parents) = self.take_staged_linux();
        if staged.is_empty() && !has_extra {
            return Ok(true);
        }

        let objects_path = self.store.root.join("objects");
        let sync_dir_handle = File::open(&objects_path).or_else(|_| File::open(&self.store.root));
        let objects_dir = match sync_dir_handle {
            Ok(dir) => dir,
            Err(e) => {
                cleanup_staged(staged);
                return Err(KernelError::from(e).into());
            }
        };

        // Publish all staged native objects and external same-mount items,
        // then issue one syncfs barrier to make all payloads, directory
        // entries, and created parent directories durable together.
        let (published_targets, published_count, published_bytes) =
            publish_staged_objects_linux(staged, &mut touched_dirs)?;

        if has_extra {
            publish_extra()?;
        }

        match syncfs_dir(&objects_dir) {
            Ok(()) => {
                self.store
                    .record_loose_objects_added(published_count, published_bytes);
                Ok(true)
            }
            Err(e) if is_syncfs_unsupported(&e) => {
                sync_published_targeted_linux(published_targets, touched_dirs, parents)?;
                self.store
                    .record_loose_objects_added(published_count, published_bytes);
                Ok(false)
            }
            Err(e) => Err(KernelError::from(e).into()),
        }
    }

    /// Runs Phase 1 `syncfs(2)` on Linux, publishes all staged objects and
    /// calls `publish_extra` (such as renaming a same-mount marker), and
    /// defers the Phase 2 directory-entry barrier to the caller's immediately
    /// following coalesced `syncfs(2)` (e.g. `record_batch_coalesced`).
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
        let (staged, touched_dirs, parents) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.staged.is_empty() && !has_extra {
                return Ok(true);
            }
            state.staged_paths.clear();
            (
                std::mem::take(&mut state.staged),
                std::mem::take(&mut state.touched_dirs),
                state.created_parents.drain().collect::<Vec<_>>(),
            )
        };

        let objects_path = self.store.root.join("objects");
        let sync_dir_handle = File::open(&objects_path).or_else(|_| File::open(&self.store.root));
        let objects_dir = match sync_dir_handle {
            Ok(dir) => dir,
            Err(e) => {
                cleanup_staged(staged);
                return Err(KernelError::from(e).into());
            }
        };

        // Phase 1: make all staged object payloads and any same-mount staged
        // temp files durable before renaming any entry into place.
        match syncfs_dir(&objects_dir) {
            Ok(()) => {}
            Err(e) if is_syncfs_unsupported(&e) => {
                if !staged.is_empty() {
                    let (published_count, published_bytes) =
                        finish_targeted_linux(staged, touched_dirs, parents)?;
                    self.store
                        .record_loose_objects_added(published_count, published_bytes);
                }
                return Ok(false);
            }
            Err(e) => {
                cleanup_staged(staged);
                return Err(KernelError::from(e).into());
            }
        }

        let mut published_count: u64 = 0;
        let mut published_bytes: u64 = 0;
        let mut iter = staged.into_iter();
        while let Some(item) = iter.next() {
            let StagedWrite {
                temp,
                target,
                dir: _,
                len,
                file,
            } = item;
            drop(file);
            if let Err(e) = publish_immutable_object(&temp, &target) {
                cleanup_staged(iter);
                return Err(KernelError::from(e).into());
            }
            published_count = published_count.saturating_add(1);
            published_bytes = published_bytes.saturating_add(len);
        }

        if has_extra {
            publish_extra()?;
        }
        self.store
            .record_loose_objects_added(published_count, published_bytes);
        Ok(true)
    }

    /// Flushes any remaining staged objects (`sync_data` + `rename`) and syncs
    /// each touched 2-hex shard directory once, along with any parent
    /// directories whose entries were lazily created during the batch.
    ///
    /// Call this before appending the commit-point operation that references
    /// the stored objects.
    #[cfg(not(target_os = "linux"))]
    pub fn finish(self) -> Result<(), KernelError> {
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

    fn stage_prepared(
        &self,
        id: ObjectId,
        target: PathBuf,
        encoded: &[u8],
    ) -> Result<ObjectId, KernelError> {
        let dir = target
            .parent()
            .ok_or_else(|| io::Error::other("object path has no parent directory"))?
            .to_path_buf();

        let (known_dir, cached_snapshot) = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.staged_paths.contains_key(&id) {
                return Ok(id);
            }
            (state.known_dirs.contains(&dir), state.pack_snapshot.clone())
        };

        let dir_existed = if known_dir { true } else { dir.try_exists()? };
        let mut replacing_corrupt_loose = false;
        if dir_existed && target.try_exists()? {
            if existing_loose_object_is_valid(&target, &id)? {
                if !known_dir {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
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
        if !replacing_corrupt_loose && pack_snapshot.contains(&id)? {
            if loaded_snapshot || (dir_existed && !known_dir) {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.pack_snapshot.is_none() {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                if dir_existed {
                    state.known_dirs.insert(dir);
                }
            }
            return Ok(id);
        }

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
                if loaded_snapshot && state.pack_snapshot.is_none() {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                state.known_dirs.insert(dir.clone());
                state.created_parents.extend(created_parents);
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
                    state.staged.push(StagedWrite {
                        temp,
                        target,
                        dir,
                        len: encoded_len,
                        file: retained_file,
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
                if loaded_snapshot && state.pack_snapshot.is_none() {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                state.known_dirs.insert(dir.clone());
                state.created_parents.extend(created_parents);
                if state.staged_paths.contains_key(&id) {
                    duplicate = Some((file, temp));
                    false
                } else {
                    state.staged_paths.insert(id.clone(), temp.clone());
                    state.staged.push(StagedWrite {
                        id: id.clone(),
                        temp,
                        target,
                        dir,
                        len: encoded_len,
                        file: Some(file),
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
        Ok(id)
    }

    #[cfg(not(target_os = "linux"))]
    fn flush_staged(&self) -> io::Result<()> {
        let mut staged = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.staged.is_empty() {
                return Ok(());
            }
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

    fn read_staged_or_store(
        &self,
        id: &ObjectId,
        staged_path: Option<&Path>,
        snapshot: Option<&PackReadSnapshot<'_>>,
    ) -> Result<Vec<u8>, KernelError> {
        read_staged_or_store_with(self.store, id, staged_path, snapshot)
    }
}

fn read_staged_or_store_with(
    store: &FsStore,
    id: &ObjectId,
    staged_path: Option<&Path>,
    snapshot: Option<&PackReadSnapshot<'_>>,
) -> Result<Vec<u8>, KernelError> {
    let read_store = || match snapshot {
        Some(snap) => store.get_with_snapshot(id, snap),
        None => store.get(id),
    };
    if let Some(temp) = staged_path {
        #[cfg(debug_assertions)]
        batch_get_hook::run();
        let bytes = match read_object(temp) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return read_store(),
            Err(e) => return Err(e.into()),
        };
        let canonical = super::loose::decode_loose_bytes(id, bytes)?;
        return verified(id, canonical);
    }
    read_store()
}

impl Drop for FsStoreBatch<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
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
        for obj in &objects {
            if obj.id().alg() != self.store.alg {
                return Err(KernelError::InvalidParams(
                    "the store's hash algorithm differs from the one requested",
                ));
            }
            check_object_len(u64::try_from(obj.as_bytes().len()).map_err(|_| object_too_large())?)?;
        }
        if let Some(bufs) = reclaim.as_deref_mut() {
            bufs.reserve(objects.len());
        }
        let mut ids = Vec::with_capacity(objects.len());
        for obj in objects {
            let (id, mut bytes) = obj.into_parts();
            let target = self.store.object_path(&id);
            ids.push(self.stage_prepared(id, target, &bytes)?);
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

        self.stage_prepared(id, target, encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let staged_path = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .staged_paths
            .get(id)
            .cloned();
        self.read_staged_or_store(id, staged_path.as_deref(), None)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .staged_paths
            .contains_key(id)
        {
            return Ok(true);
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

        let prepared = try_map_parallel_with_bytes(encoded, total_bytes, |bytes| {
            check_object(bytes)?;
            let id = ObjectId::of_encoded(self.store.alg, bytes);
            let target = self.store.object_path(&id);
            Ok((id, target))
        })?;

        let mut ids = Vec::with_capacity(prepared.len());
        for ((id, target), bytes) in prepared.into_iter().zip(encoded.iter()) {
            ids.push(self.stage_prepared(id, target, bytes)?);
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
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.get(single)?]),
            _ => {}
        }
        let lookups: Vec<(&ObjectId, Option<PathBuf>)> = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            ids.iter()
                .map(|id| (*id, state.staged_paths.get(*id).cloned()))
                .collect()
        };
        let pack_snapshot = self.store.pack_cache.read_snapshot()?;
        try_map_parallel(&lookups, |(id, staged_path)| {
            self.read_staged_or_store(id, staged_path.as_deref(), Some(&pack_snapshot))
        })
    }
}

#[cfg(target_os = "linux")]
fn publish_staged_objects_linux(
    staged: Vec<StagedWrite>,
    touched_dirs: &mut HashSet<PathBuf>,
) -> Result<(Vec<PathBuf>, u64, u64), KernelError> {
    let mut published_targets = Vec::with_capacity(staged.len());
    let mut published_count: u64 = 0;
    let mut published_bytes: u64 = 0;
    let mut iter = staged.into_iter();
    while let Some(item) = iter.next() {
        let StagedWrite {
            temp,
            target,
            dir,
            len,
            file,
        } = item;
        drop(file);
        if let Err(e) = publish_immutable_object(&temp, &target) {
            cleanup_staged(iter);
            return Err(e.into());
        }
        published_targets.push(target);
        published_count = published_count.saturating_add(1);
        published_bytes = published_bytes.saturating_add(len);
        touched_dirs.insert(dir);
    }
    Ok((published_targets, published_count, published_bytes))
}

#[cfg(target_os = "linux")]
fn sync_published_targeted_linux(
    published_targets: Vec<PathBuf>,
    touched_dirs: HashSet<PathBuf>,
    mut parents: Vec<PathBuf>,
) -> Result<(), KernelError> {
    if !published_targets.is_empty() {
        let sync_tasks: Vec<FsSyncTask> = published_targets
            .into_iter()
            .map(FsSyncTask::TempPath)
            .collect();
        run_fs_sync_tasks(sync_tasks)?;
    }
    let dirs: Vec<PathBuf> = touched_dirs.into_iter().collect();
    sync_dirs(dirs)?;
    parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
    for parent in &parents {
        sync_dir(parent)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn finish_targeted_linux(
    mut staged: Vec<StagedWrite>,
    mut touched_dirs: HashSet<PathBuf>,
    mut parents: Vec<PathBuf>,
) -> Result<(u64, u64), KernelError> {
    // Phase 1: make all staged file payloads durable in parallel before
    // publishing any content-addressed entry via rename.
    let sync_tasks: Vec<FsSyncTask> = staged
        .iter_mut()
        .map(|item| match item.file.take() {
            Some(file) => FsSyncTask::File(file),
            None => FsSyncTask::TempPath(item.temp.clone()),
        })
        .collect();
    let sync_res = run_fs_sync_tasks(sync_tasks);
    if let Err(e) = sync_res {
        cleanup_staged(staged);
        return Err(e.into());
    }

    // Phase 2: publish all staged files, then sync each unique touched
    // shard directory in parallel and any newly created parent
    // directories deepest-first.
    let mut published_count: u64 = 0;
    let mut published_bytes: u64 = 0;
    let mut iter = staged.into_iter();
    while let Some(item) = iter.next() {
        let StagedWrite {
            temp,
            target,
            dir,
            len,
            file,
        } = item;
        drop(file);
        if let Err(e) = publish_immutable_object(&temp, &target) {
            cleanup_staged(iter);
            return Err(e.into());
        }
        published_count = published_count.saturating_add(1);
        published_bytes = published_bytes.saturating_add(len);
        touched_dirs.insert(dir);
    }
    let dirs: Vec<PathBuf> = touched_dirs.into_iter().collect();

    sync_dirs(dirs)?;
    parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
    for parent in &parents {
        sync_dir(parent)?;
    }
    Ok((published_count, published_bytes))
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
fn cleanup_staged(staged: impl IntoIterator<Item = StagedWrite>) {
    for item in staged {
        drop(item.file);
        let _ = fs::remove_file(&item.temp);
    }
}

#[cfg(target_os = "linux")]
pub(super) fn sync_staged_file(file: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    sync_data_hook::before_call()?;
    file.sync_data()
}

#[cfg(target_os = "linux")]
fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}
