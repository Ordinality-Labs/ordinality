//! Batched writer for [`FsStore`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io;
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
    finish_with_same_mount_publish_linux, finish_without_sync_linux, publish_without_sync_linux,
};
use super::batch_pack::{
    flush_pack_pending, lookup_in_state, materialize_mem_staged, read_staged_or_store_lookup,
    should_use_direct_pack_for_batch, stage_direct_pack_slice, try_stage_single_direct_pack,
    BatchPackConfig, StagedLookup,
};
use super::{check_object_len, existing_loose_object_is_valid, object_too_large, FsStore};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::check_object;
#[cfg(debug_assertions)]
use pqvcs_kernel::store::StoreBatchPool;
use pqvcs_kernel::store::{
    try_map_parallel, try_map_parallel_with_bytes, ObjectStore, ObjectWriteBatch, PreparedObject,
    PARALLEL_MIN_BYTES,
};

mod loose;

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
/// Small batches (such as `ord init` and single- to small-multi-file `ord save`)
/// use parallel per-file `sync_data` + targeted `sync_dir` without flushing
/// unrelated dirty pages across the entire filesystem, while batches of 32 or
/// more objects drop retained file descriptors and coalesce into two-phase
/// `syncfs(2)`.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const LINUX_SYNCFS_THRESHOLD: usize = 32;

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
    /// Uncompressed canonical payload size in bytes, used to bound migration chunks.
    pub(super) raw_len: u64,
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
    pub(super) hinted_expected_objects: u64,
    pub(super) hinted_expected_bytes: u64,
    #[cfg(not(target_os = "linux"))]
    pub(super) published_loose_count: u64,
    #[cfg(not(target_os = "linux"))]
    pub(super) published_loose_bytes: u64,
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

    /// Returns `true` when the batch has not promoted to a direct packfile
    /// and the number of staged loose objects is strictly below
    /// [`LINUX_SYNCFS_THRESHOLD`], so [`finish`](Self::finish) will use
    /// targeted per-file `sync_data` and `sync_dir` instead of `syncfs(2)`.
    #[cfg(target_os = "linux")]
    pub fn below_syncfs_threshold(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !state.promoted
            && state.pack_writer.is_none()
            && state.staged.len().saturating_add(state.mem_staged.len()) < LINUX_SYNCFS_THRESHOLD
    }

    /// Publishes staged objects without per-file or per-directory durability
    /// barriers, for callers (such as `ord init` staging) that flush the
    /// entire staging directory in one pass before publishing via atomic
    /// rename.
    #[cfg(target_os = "linux")]
    #[doc(hidden)]
    pub fn finish_without_sync(self) -> Result<(), KernelError> {
        self.prepare_for_publish()?;
        let (pack_writer, staged, _, _) = self.take_staged_linux();
        if pack_writer.is_none() && staged.is_empty() {
            return Ok(());
        }
        finish_without_sync_linux(self.store, pack_writer, staged)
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
    /// `syncfs(2)` barrier on Linux when this batch reaches
    /// [`LINUX_SYNCFS_THRESHOLD`] (or two coalesced `syncfs(2)` barriers when
    /// the batch promoted to a packfile).
    ///
    /// Returns `Ok(true)` if both this batch and `publish_extra` were flushed
    /// via `syncfs(2)` (or both were empty), or `Ok(false)` if this batch has
    /// no promoted packfile and is below [`LINUX_SYNCFS_THRESHOLD`] (in which
    /// case `publish_extra` was not called and only this batch was flushed via
    /// targeted `sync_data` + `sync_dir`) or `syncfs(2)` is unsupported
    /// (`ENOSYS`/`EPERM`, in which case `publish_extra` has already run and
    /// this batch's published objects and directories have been flushed via
    /// targeted `sync_data` + `sync_dir` and the caller must flush its own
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
        self.finish_non_linux()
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
        if should_use_direct_pack_for_batch(self, objects.len(), total_bytes) {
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

    fn get_if_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        max_uncompressed_len_hint: Option<u64>,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        let lookup = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            lookup_in_state(&mut state, id)?
        };
        match lookup {
            StagedLookup::InMemory(bytes) => {
                if bytes.starts_with(prefix) {
                    pqvcs_kernel::store::verified(id, bytes.as_ref().clone()).map(Some)
                } else {
                    Ok(None)
                }
            }
            StagedLookup::Loose(ref path) => {
                match super::loose::probe_loose_prefix(path, prefix, max_uncompressed_len_hint) {
                    Ok(false) => Ok(None),
                    Ok(true) => {
                        let raw = read_staged_or_store_lookup(self.store, id, lookup, None)?;
                        Ok(raw.starts_with(prefix).then_some(raw))
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        self.store
                            .get_if_prefix(id, prefix, max_uncompressed_len_hint)
                    }
                    Err(e) => Err(e.into()),
                }
            }
            StagedLookup::Packed(_, hit) => {
                if max_uncompressed_len_hint
                    .is_some_and(|limit| u64::from(hit.uncompressed_len()) > limit)
                {
                    return Ok(None);
                }
                let raw = read_staged_or_store_lookup(self.store, id, lookup, None)?;
                Ok(raw.starts_with(prefix).then_some(raw))
            }
            StagedLookup::None => self
                .store
                .get_if_prefix(id, prefix, max_uncompressed_len_hint),
        }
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

        if should_use_direct_pack_for_batch(self, encoded.len(), total_bytes) {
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

    fn hint_expected_size(&self, expected_objects: u64, expected_bytes: u64) {
        FsStoreBatch::hint_expected_size(self, expected_objects, expected_bytes);
    }
}
