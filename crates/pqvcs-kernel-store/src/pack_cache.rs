//! In-process cache for verified `.idx` tables and open `.pack` file handles.

mod handle_pool;
mod merged_index;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(debug_assertions)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::SystemTime;

use self::handle_pool::{PackHandlePool, PackHandleSlot};
use self::merged_index::MergedPackSnapshot;
use super::pack::{
    self, DeltaBaseCache, LoadedPackIndex, LookupHit, VerifiedPackFile, DEFAULT_DELTA_CACHE_BYTES,
};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;

/// Default maximum number of simultaneously open `.pack` file handles cached per store.
const DEFAULT_MAX_OPEN_HANDLES: usize = 32;

/// Minimum number of `.idx` files to load before fanning out across worker threads.
const PARALLEL_INDEX_LOAD_THRESHOLD: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MetadataStamp {
    modified: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

fn read_metadata_stamp(path: &Path) -> io::Result<Option<MetadataStamp>> {
    match fs::metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                Ok(Some(MetadataStamp {
                    modified: meta.modified().ok(),
                    len: meta.len(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    ctime: meta.ctime(),
                    ctime_nsec: meta.ctime_nsec(),
                }))
            }
            #[cfg(not(unix))]
            {
                Ok(Some(MetadataStamp {
                    modified: meta.modified().ok(),
                    len: meta.len(),
                }))
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Immutable snapshot of verified in-memory pack indexes for lock-free,
/// zero-syscall membership checks across a batch.
#[derive(Debug, Clone)]
pub struct PackIndexSnapshot {
    merged: Arc<MergedPackSnapshot>,
}

impl PackIndexSnapshot {
    fn empty() -> Self {
        Self {
            merged: Arc::new(MergedPackSnapshot::empty()),
        }
    }

    /// Returns whether `id` exists in any pack index captured by this snapshot.
    pub fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.merged.contains(id))
    }

    /// Returns the number of pack indexes captured by this snapshot.
    pub fn pack_count(&self) -> usize {
        self.merged.pack_count()
    }

    /// Counts how many packed index entries across this snapshot are absent
    /// from `reachable`.
    pub fn count_unreachable(&self, reachable: &HashSet<ObjectId>) -> Result<u64, KernelError> {
        self.merged.count_unreachable(reachable)
    }

    /// Returns the uncompressed byte length recorded for `id` in the first
    /// matching pack index, or `Ok(None)` if absent.
    pub fn lookup_uncompressed_len(&self, id: &ObjectId) -> Result<Option<u32>, KernelError> {
        Ok(self.merged.lookup_uncompressed_len(id))
    }

    /// Returns every object ID in `reachable` that appears in at least one pack
    /// listed in `superseded_pack_paths` and does not appear in any pack listed
    /// in `retained_pack_paths`.
    pub fn reachable_objects_exclusive_to_packs(
        &self,
        superseded_pack_paths: &HashSet<&Path>,
        retained_pack_paths: &HashSet<&Path>,
        reachable: &HashSet<ObjectId>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        self.merged.reachable_objects_exclusive_to_packs(
            superseded_pack_paths,
            retained_pack_paths,
            reachable,
        )
    }
}

/// Validated read snapshot of published pack indexes bound to a [`PackCache`].
///
/// Enables parallel batch readers to search pack indexes and read verified
/// pack entries without per-object `stat(2)` calls or `RwLock` contention on
/// index state.
#[derive(Debug)]
#[doc(hidden)]
pub struct PackReadSnapshot<'a> {
    cache: &'a PackCache,
    merged: Arc<MergedPackSnapshot>,
}

impl PackReadSnapshot<'_> {
    /// Looks up `id` in the captured snapshot and reads its verified payload
    /// through the parent cache's bounded handle pool, or returns `Ok(None)`
    /// if `id` is not present in this snapshot.
    #[doc(hidden)]
    pub fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, KernelError> {
        let Some((slot, hit)) = self.merged.lookup(id) else {
            return Ok(None);
        };
        let pack = self.cache.get_or_open_pack(slot, id)?;
        let bytes = pack::read_pack_entry_from_file(&pack, id, hit, Some(&self.cache.delta_cache))?;
        Ok(Some(bytes))
    }
}

#[derive(Debug, Clone)]
struct CachedPackIndex {
    stamp: MetadataStamp,
    index: Arc<LoadedPackIndex>,
}

#[derive(Debug)]
struct PackIndexState {
    initialized: bool,
    dir_stamp: Option<MetadataStamp>,
    cached_generation: u64,
    last_rescanned: Option<(MetadataStamp, u64)>,
    indexes: Vec<CachedPackIndex>,
    merged: Arc<MergedPackSnapshot>,
}

impl PackIndexState {
    fn empty() -> Self {
        Self {
            initialized: false,
            dir_stamp: None,
            cached_generation: 0,
            last_rescanned: None,
            indexes: Vec::new(),
            merged: Arc::new(MergedPackSnapshot::empty()),
        }
    }

    fn is_fresh(&self, dir_stamp: MetadataStamp, generation: u64) -> bool {
        self.initialized
            && self.dir_stamp == Some(dir_stamp)
            && self.cached_generation == generation
    }

    fn lookup(&self, id: &ObjectId) -> Option<(Arc<PackHandleSlot>, LookupHit)> {
        let (slot, hit) = self.merged.lookup(id)?;
        Some((Arc::clone(slot), hit))
    }
}

struct LookupMatch {
    state: Arc<PackIndexState>,
    slot: Arc<PackHandleSlot>,
    hit: LookupHit,
}

#[derive(Debug, Default)]
struct RefreshState {
    last_rescanned: Option<(MetadataStamp, u64)>,
}

enum RefreshMode<'a> {
    Incremental,
    ForceRescan {
        observed_epoch: u64,
        observed_state: &'a Arc<PackIndexState>,
    },
    ForceRescanOnNotFound {
        observed_state: &'a Arc<PackIndexState>,
    },
    Revalidate,
}

/// Thread-safe in-process cache of verified pack indexes and bounded open `.pack` handles.
#[doc(hidden)]
pub struct PackCache {
    packs_dir: PathBuf,
    generation: AtomicU64,
    rescan_epoch: AtomicU64,
    max_open_handles: usize,
    refresh_lock: Mutex<RefreshState>,
    index_state: RwLock<Arc<PackIndexState>>,
    handle_pool: PackHandlePool,
    delta_cache: DeltaBaseCache,
    #[cfg(debug_assertions)]
    index_loads: AtomicUsize,
    #[cfg(debug_assertions)]
    pack_opens: AtomicUsize,
    #[cfg(debug_assertions)]
    metadata_stats: AtomicUsize,
    #[cfg(debug_assertions)]
    dir_stats: AtomicUsize,
    #[cfg(debug_assertions)]
    index_stats: AtomicUsize,
    #[cfg(debug_assertions)]
    dir_rescans: AtomicUsize,
}

impl fmt::Debug for PackCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let index_state = self.current_index_state();
        f.debug_struct("PackCache")
            .field("packs_dir", &self.packs_dir)
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .field("cached_indexes", &index_state.indexes.len())
            .field("open_handles", &self.handle_pool.open_count())
            .field("max_open_handles", &self.max_open_handles)
            .finish()
    }
}

impl PackCache {
    #[doc(hidden)]
    pub fn new(packs_dir: PathBuf) -> Self {
        Self::with_max_open_handles(packs_dir, DEFAULT_MAX_OPEN_HANDLES)
    }

    #[doc(hidden)]
    pub fn with_max_open_handles(packs_dir: PathBuf, max_open_handles: usize) -> Self {
        Self {
            packs_dir,
            generation: AtomicU64::new(0),
            rescan_epoch: AtomicU64::new(0),
            max_open_handles,
            refresh_lock: Mutex::new(RefreshState::default()),
            index_state: RwLock::new(Arc::new(PackIndexState::empty())),
            handle_pool: PackHandlePool::new(max_open_handles),
            delta_cache: DeltaBaseCache::new(DEFAULT_DELTA_CACHE_BYTES),
            #[cfg(debug_assertions)]
            index_loads: AtomicUsize::new(0),
            #[cfg(debug_assertions)]
            pack_opens: AtomicUsize::new(0),
            #[cfg(debug_assertions)]
            metadata_stats: AtomicUsize::new(0),
            #[cfg(debug_assertions)]
            dir_stats: AtomicUsize::new(0),
            #[cfg(debug_assertions)]
            index_stats: AtomicUsize::new(0),
            #[cfg(debug_assertions)]
            dir_rescans: AtomicUsize::new(0),
        }
    }

    /// Signals that a packfile was published or removed in `packs_dir` by this process.
    pub(super) fn notify_pack_published(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// Drops any cached `.pack` file handles and delta base cache entries for
    /// `pack_paths` so the caller can safely unlink them on all platforms.
    pub(super) fn evict_pack_handles(&self, pack_paths: &[PathBuf]) {
        let evicted_ids = self.handle_pool.evict_paths(pack_paths);
        for pack_id in evicted_ids {
            self.delta_cache.evict_pack(pack_id);
        }
    }

    fn read_dir_stamp(&self) -> io::Result<Option<MetadataStamp>> {
        #[cfg(debug_assertions)]
        {
            self.metadata_stats.fetch_add(1, Ordering::Relaxed);
            self.dir_stats.fetch_add(1, Ordering::Relaxed);
        }
        read_metadata_stamp(&self.packs_dir)
    }

    fn read_index_stamp(&self, path: &Path) -> io::Result<Option<MetadataStamp>> {
        #[cfg(debug_assertions)]
        {
            self.metadata_stats.fetch_add(1, Ordering::Relaxed);
            self.index_stats.fetch_add(1, Ordering::Relaxed);
        }
        read_metadata_stamp(path)
    }

    fn current_index_state(&self) -> Arc<PackIndexState> {
        let state = self
            .index_state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&state)
    }

    /// Returns an immutable snapshot of all verified pack indexes currently
    /// published under `packs_dir`, refreshing incrementally if needed.
    #[doc(hidden)]
    pub fn snapshot(&self) -> Result<PackIndexSnapshot, KernelError> {
        let Some(current_stamp) = self.read_dir_stamp()? else {
            self.clear_if_nonempty();
            return Ok(PackIndexSnapshot::empty());
        };
        let current_gen = self.generation.load(Ordering::Acquire);

        let index_state = self.current_index_state();
        if index_state.is_fresh(current_stamp, current_gen) {
            return Ok(PackIndexSnapshot {
                merged: Arc::clone(&index_state.merged),
            });
        }

        self.refresh_incremental(current_stamp, current_gen, RefreshMode::Incremental)?;
        let updated = self.current_index_state();
        Ok(PackIndexSnapshot {
            merged: Arc::clone(&updated.merged),
        })
    }

    /// Returns a validated read-capable snapshot of all published pack indexes
    /// for parallel batch reads without per-object metadata checks.
    #[doc(hidden)]
    pub fn read_snapshot(&self) -> Result<PackReadSnapshot<'_>, KernelError> {
        let snapshot = self.snapshot()?;
        Ok(PackReadSnapshot {
            cache: self,
            merged: snapshot.merged,
        })
    }

    /// Re-stats every `.idx` file in `packs_dir` and reloads any that changed on disk.
    ///
    /// Intended for explicit integrity verification; steady-state lookups trust
    /// immutable content-addressed `.idx` files until `packs_dir` metadata or
    /// `generation` changes.
    #[doc(hidden)]
    pub fn revalidate(&self) -> Result<(), KernelError> {
        let Some(current_stamp) = self.read_dir_stamp()? else {
            self.clear_if_nonempty();
            return Ok(());
        };
        let current_gen = self.generation.load(Ordering::Acquire);
        self.refresh_incremental(current_stamp, current_gen, RefreshMode::Revalidate)?;
        Ok(())
    }

    /// Returns whether `id` exists in any published packfile.
    #[doc(hidden)]
    pub fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        let current_gen = self.generation.load(Ordering::Acquire);
        let index_state = self.current_index_state();
        if index_state.initialized
            && index_state.cached_generation == current_gen
            && index_state.merged.contains(id)
        {
            return Ok(true);
        }
        Ok(self.lookup_hit(id, false)?.is_some())
    }

    /// Checks whether `id` exists in fresh cached pack indexes without calling
    /// `read_dir_stamp` or forcing a directory rescan on a miss.
    pub(super) fn contains_cached(&self, id: &ObjectId) -> Result<bool, KernelError> {
        let current_gen = self.generation.load(Ordering::Acquire);
        let index_state = self.current_index_state();
        if index_state.initialized && index_state.cached_generation == current_gen {
            return Ok(index_state.merged.contains(id));
        }
        if current_gen == 0 {
            return Ok(false);
        }
        Ok(self.lookup_hit(id, false)?.is_some())
    }

    /// Reads and verifies `id` from fresh cached pack indexes without calling
    /// `read_dir_stamp` or forcing a directory rescan on a miss.
    pub(super) fn get_cached(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, KernelError> {
        let current_gen = self.generation.load(Ordering::Acquire);
        let index_state = self.current_index_state();
        if index_state.initialized && index_state.cached_generation == current_gen {
            let Some((slot, hit)) = index_state.lookup(id) else {
                return Ok(None);
            };
            return self.read_matched_or_refresh(
                LookupMatch {
                    state: index_state,
                    slot,
                    hit,
                },
                id,
            );
        }
        if current_gen == 0 {
            return Ok(None);
        }
        self.get_with_rescan(id, false)
    }

    /// Reads and verifies `id` from the cached packfiles, or returns `Ok(None)` if absent.
    #[doc(hidden)]
    pub fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, KernelError> {
        self.get_with_rescan(id, true)
    }

    fn get_with_rescan(
        &self,
        id: &ObjectId,
        rescan_on_miss: bool,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        let Some(matched) = self.lookup_hit(id, rescan_on_miss)? else {
            return Ok(None);
        };
        self.read_matched_or_refresh(matched, id)
    }

    fn read_matched_or_refresh(
        &self,
        matched: LookupMatch,
        id: &ObjectId,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        match self.read_from_slot(&matched.slot, id, matched.hit) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::NotFound => {
                // Tolerate concurrent external pack removal: evict the stale handle,
                // refresh the index state once, and retry the lookup.
                if let Some(pack_id) = self.handle_pool.evict_slot(&matched.slot) {
                    self.delta_cache.evict_pack(pack_id);
                }
                let Some(current_stamp) = self.read_dir_stamp()? else {
                    self.clear_if_nonempty();
                    return Ok(None);
                };
                let current_gen = self.generation.load(Ordering::Acquire);
                self.refresh_incremental(
                    current_stamp,
                    current_gen,
                    RefreshMode::ForceRescanOnNotFound {
                        observed_state: &matched.state,
                    },
                )?;
                let updated = self.current_index_state();
                let Some((retry_slot, retry_hit)) = updated.lookup(id) else {
                    return Ok(None);
                };
                let bytes = self.read_from_slot(&retry_slot, id, retry_hit)?;
                Ok(Some(bytes))
            }
            Err(e) => Err(e),
        }
    }

    fn read_from_slot(
        &self,
        slot: &Arc<PackHandleSlot>,
        id: &ObjectId,
        hit: LookupHit,
    ) -> Result<Vec<u8>, KernelError> {
        let pack = self.get_or_open_pack(slot, id)?;
        pack::read_pack_entry_from_file(&pack, id, hit, Some(&self.delta_cache))
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn index_load_count(&self) -> usize {
        self.index_loads.load(Ordering::Relaxed)
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn pack_open_count(&self) -> usize {
        self.pack_opens.load(Ordering::Relaxed)
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn metadata_stat_count(&self) -> usize {
        self.metadata_stats.load(Ordering::Relaxed)
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn dir_stat_count(&self) -> usize {
        self.dir_stats.load(Ordering::Relaxed)
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn index_stat_count(&self) -> usize {
        self.index_stats.load(Ordering::Relaxed)
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn dir_rescan_count(&self) -> usize {
        self.dir_rescans.load(Ordering::Relaxed)
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn open_handle_count(&self) -> usize {
        self.handle_pool.open_count()
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn delta_cache_bytes(&self) -> usize {
        self.delta_cache.total_bytes()
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn delta_cache_entries(&self) -> usize {
        self.delta_cache.entry_count()
    }

    fn clear_if_nonempty(&self) {
        let needs_clear = {
            let state = self.current_index_state();
            state.initialized
                || state.dir_stamp.is_some()
                || !state.indexes.is_empty()
                || self.handle_pool.open_count() > 0
        };
        if needs_clear {
            {
                let mut state = self
                    .index_state
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                *state = Arc::new(PackIndexState::empty());
            }
            self.handle_pool.clear_all();
            self.delta_cache.clear();
        }
    }

    fn lookup_hit(
        &self,
        id: &ObjectId,
        rescan_on_miss: bool,
    ) -> Result<Option<LookupMatch>, KernelError> {
        let current_gen = self.generation.load(Ordering::Acquire);
        let index_state = self.current_index_state();

        // Fast path: when initialized and in-process generation matches, probe the
        // merged index directly with zero `stat(2)` calls.
        if index_state.initialized
            && index_state.cached_generation == current_gen
            && let Some((slot, hit)) = index_state.lookup(id)
        {
            return Ok(Some(LookupMatch {
                state: index_state,
                slot,
                hit,
            }));
        }

        // Slow path: miss, cold cache, or in-process generation change.
        let Some(current_stamp) = self.read_dir_stamp()? else {
            self.clear_if_nonempty();
            return Ok(None);
        };
        let current_gen = self.generation.load(Ordering::Acquire);
        let observed_epoch = self.rescan_epoch.load(Ordering::Acquire);
        let index_state = self.current_index_state();

        if index_state.is_fresh(current_stamp, current_gen) {
            if let Some((slot, hit)) = index_state.lookup(id) {
                return Ok(Some(LookupMatch {
                    state: index_state,
                    slot,
                    hit,
                }));
            }
            if !rescan_on_miss || index_state.last_rescanned == Some((current_stamp, current_gen)) {
                return Ok(None);
            }
            // On a `get` miss when directory metadata appears unchanged, rescan once per
            // timestamp tick in case an external writer published a pack within the same tick.
            let changed = self.refresh_incremental(
                current_stamp,
                current_gen,
                RefreshMode::ForceRescan {
                    observed_epoch,
                    observed_state: &index_state,
                },
            )?;
            if changed {
                let updated = self.current_index_state();
                return Ok(updated.lookup(id).map(|(slot, hit)| LookupMatch {
                    state: updated,
                    slot,
                    hit,
                }));
            }
            return Ok(None);
        }

        self.refresh_incremental(current_stamp, current_gen, RefreshMode::Incremental)?;
        let updated = self.current_index_state();
        Ok(updated.lookup(id).map(|(slot, hit)| LookupMatch {
            state: updated,
            slot,
            hit,
        }))
    }

    /// Incrementally loads newly published (or, during `Revalidate`, modified) `.idx` files
    /// and drops removed ones.
    ///
    /// Performs all directory listing, metadata checks, file reads, and CRC32C verification
    /// outside any `RwLock` guard so concurrent readers are never blocked on disk I/O.
    /// Returns `Ok(true)` if the caller should re-search the updated index snapshot.
    fn refresh_incremental(
        &self,
        target_stamp: MetadataStamp,
        target_gen: u64,
        mode: RefreshMode<'_>,
    ) -> Result<bool, KernelError> {
        let mut refresh_state = self
            .refresh_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let current_state = self.current_index_state();
        match mode {
            RefreshMode::Incremental => {
                if current_state.is_fresh(target_stamp, target_gen) {
                    return Ok(false);
                }
            }
            RefreshMode::ForceRescan {
                observed_epoch,
                observed_state,
            } => {
                let already_rescanned = (self.rescan_epoch.load(Ordering::Acquire)
                    != observed_epoch
                    && refresh_state.last_rescanned == Some((target_stamp, target_gen)))
                    || current_state.last_rescanned == Some((target_stamp, target_gen));
                if already_rescanned {
                    return Ok(!Arc::ptr_eq(&current_state.merged, &observed_state.merged));
                }
            }
            RefreshMode::ForceRescanOnNotFound { observed_state } => {
                if !Arc::ptr_eq(&current_state.merged, &observed_state.merged) {
                    return Ok(true);
                }
            }
            RefreshMode::Revalidate => {}
        }

        let existing_stamps: HashMap<PathBuf, MetadataStamp> = current_state
            .indexes
            .iter()
            .map(|entry| (entry.index.idx_path().to_path_buf(), entry.stamp))
            .collect();

        let latest_gen = self.generation.load(Ordering::Acquire);
        let Some(latest_stamp) = self.read_dir_stamp()? else {
            self.clear_if_nonempty();
            refresh_state.last_rescanned = None;
            return Ok(false);
        };
        #[cfg(debug_assertions)]
        self.dir_rescans.fetch_add(1, Ordering::Relaxed);
        let disk_paths = pack::list_index_files(&self.packs_dir)?;

        let revalidate_files = matches!(mode, RefreshMode::Revalidate);
        let mut to_load: Vec<(&Path, MetadataStamp)> = Vec::new();
        let mut disk_set: HashSet<PathBuf> = HashSet::with_capacity(disk_paths.len());
        for path in &disk_paths {
            if !revalidate_files && existing_stamps.contains_key(path) {
                disk_set.insert(path.clone());
                continue;
            }
            let Some(disk_stamp) = self.read_index_stamp(path)? else {
                continue;
            };
            disk_set.insert(path.clone());
            if existing_stamps.get(path) == Some(&disk_stamp) {
                continue;
            }
            to_load.push((path.as_path(), disk_stamp));
        }

        let mut newly_loaded = self.load_indexes_batch(&to_load)?;
        let mut replaced_paths: HashSet<PathBuf> = HashSet::new();
        for entry in &newly_loaded {
            let idx_path = entry.index.idx_path();
            if existing_stamps.contains_key(idx_path) {
                replaced_paths.insert(idx_path.to_path_buf());
            }
        }
        let added_or_modified = !newly_loaded.is_empty();
        let is_force_rescan = matches!(mode, RefreshMode::ForceRescan { .. });
        let last_rescanned = if is_force_rescan {
            Some((latest_stamp, latest_gen))
        } else {
            None
        };

        let mut removed_packs: Vec<PathBuf> = Vec::new();
        let mut kept_indexes: Vec<CachedPackIndex> =
            Vec::with_capacity(current_state.indexes.len());
        for entry in &current_state.indexes {
            let idx_path = entry.index.idx_path();
            if disk_set.contains(idx_path) && !replaced_paths.contains(idx_path) {
                kept_indexes.push(entry.clone());
            } else {
                removed_packs.push(entry.index.pack_path().to_path_buf());
            }
        }
        let removed_any = !removed_packs.is_empty();

        let evicted_pack_ids = if removed_any {
            self.handle_pool.evict_paths(&removed_packs)
        } else {
            Vec::new()
        };

        let (next_indexes, next_merged) = if added_or_modified || removed_any {
            let can_append = added_or_modified && !removed_any && !current_state.indexes.is_empty();
            if can_append {
                newly_loaded.sort_by(|a, b| a.index.idx_path().cmp(b.index.idx_path()));
                let total_packs = kept_indexes.len().saturating_add(newly_loaded.len());
                let mut next_indexes = Vec::with_capacity(total_packs);
                let mut slot_remap = Vec::with_capacity(kept_indexes.len());
                let mut added_slots = Vec::with_capacity(newly_loaded.len());

                let mut old_iter = kept_indexes.into_iter();
                let mut new_iter = newly_loaded.into_iter();
                let mut old_cur = old_iter.next();
                let mut new_cur = new_iter.next();

                while let (Some(old_entry), Some(new_entry)) = (old_cur.as_ref(), new_cur.as_ref())
                {
                    if old_entry.index.idx_path() <= new_entry.index.idx_path() {
                        if let Some(entry) = old_cur.take() {
                            slot_remap.push(next_indexes.len());
                            next_indexes.push(entry);
                            old_cur = old_iter.next();
                        }
                    } else if let Some(entry) = new_cur.take() {
                        added_slots.push((next_indexes.len(), Arc::clone(&entry.index)));
                        next_indexes.push(entry);
                        new_cur = new_iter.next();
                    }
                }
                if let Some(entry) = old_cur {
                    slot_remap.push(next_indexes.len());
                    next_indexes.push(entry);
                    for entry in old_iter {
                        slot_remap.push(next_indexes.len());
                        next_indexes.push(entry);
                    }
                }
                if let Some(entry) = new_cur {
                    added_slots.push((next_indexes.len(), Arc::clone(&entry.index)));
                    next_indexes.push(entry);
                    for entry in new_iter {
                        added_slots.push((next_indexes.len(), Arc::clone(&entry.index)));
                        next_indexes.push(entry);
                    }
                }

                let index_arc: Arc<[Arc<LoadedPackIndex>]> = Arc::from(
                    next_indexes
                        .iter()
                        .map(|entry| Arc::clone(&entry.index))
                        .collect::<Vec<_>>(),
                );
                let pack_paths: Vec<&Path> = next_indexes
                    .iter()
                    .map(|entry| entry.index.pack_path())
                    .collect();
                let slots = self.handle_pool.get_or_create_slots(&pack_paths);
                let merged = Arc::new(current_state.merged.append_packs(
                    index_arc,
                    slots,
                    &slot_remap,
                    &added_slots,
                )?);
                (next_indexes, merged)
            } else {
                let mut next_indexes = kept_indexes;
                if added_or_modified {
                    next_indexes.extend(newly_loaded);
                    next_indexes.sort_by(|a, b| a.index.idx_path().cmp(b.index.idx_path()));
                }
                let index_arc: Arc<[Arc<LoadedPackIndex>]> = Arc::from(
                    next_indexes
                        .iter()
                        .map(|entry| Arc::clone(&entry.index))
                        .collect::<Vec<_>>(),
                );
                let pack_paths: Vec<&Path> = next_indexes
                    .iter()
                    .map(|entry| entry.index.pack_path())
                    .collect();
                let slots = self.handle_pool.get_or_create_slots(&pack_paths);
                (
                    next_indexes,
                    Arc::new(MergedPackSnapshot::build(index_arc, slots)?),
                )
            }
        } else {
            (kept_indexes, Arc::clone(&current_state.merged))
        };

        let next_state = Arc::new(PackIndexState {
            initialized: true,
            dir_stamp: Some(latest_stamp),
            cached_generation: latest_gen,
            last_rescanned,
            indexes: next_indexes,
            merged: next_merged,
        });

        {
            let mut state = self
                .index_state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            *state = next_state;
        }
        for pack_id in evicted_pack_ids {
            self.delta_cache.evict_pack(pack_id);
        }

        if is_force_rescan {
            refresh_state.last_rescanned = Some((latest_stamp, latest_gen));
            self.rescan_epoch.fetch_add(1, Ordering::Release);
        }

        Ok(added_or_modified || removed_any)
    }

    fn load_indexes_batch(
        &self,
        to_load: &[(&Path, MetadataStamp)],
    ) -> Result<Vec<CachedPackIndex>, KernelError> {
        if to_load.is_empty() {
            return Ok(Vec::new());
        }
        let parallelism = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        let newly_loaded = if to_load.len() >= PARALLEL_INDEX_LOAD_THRESHOLD && parallelism > 1 {
            let worker_count = parallelism.min(to_load.len());
            let chunk_size = to_load.len().div_ceil(worker_count);
            let chunk_results: Vec<Result<Vec<CachedPackIndex>, KernelError>> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = to_load
                        .chunks(chunk_size)
                        .map(|chunk| {
                            scope.spawn(move || -> Result<Vec<CachedPackIndex>, KernelError> {
                                let mut loaded_chunk = Vec::with_capacity(chunk.len());
                                for &(path, disk_stamp) in chunk {
                                    let loaded = pack::load_index(path)?;
                                    loaded_chunk.push(CachedPackIndex {
                                        stamp: disk_stamp,
                                        index: Arc::new(loaded),
                                    });
                                }
                                Ok(loaded_chunk)
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|handle| {
                            handle.join().map_err(|_| {
                                KernelError::Io(io::Error::other(
                                    "pack index loader thread panicked",
                                ))
                            })?
                        })
                        .collect()
                });

            let mut combined = Vec::with_capacity(to_load.len());
            for chunk_result in chunk_results {
                combined.extend(chunk_result?);
            }
            combined
        } else {
            let mut combined = Vec::with_capacity(to_load.len());
            for &(path, disk_stamp) in to_load {
                let loaded = pack::load_index(path)?;
                combined.push(CachedPackIndex {
                    stamp: disk_stamp,
                    index: Arc::new(loaded),
                });
            }
            combined
        };

        #[cfg(debug_assertions)]
        self.index_loads
            .fetch_add(newly_loaded.len(), Ordering::Relaxed);

        Ok(newly_loaded)
    }

    fn get_or_open_pack(
        &self,
        slot: &Arc<PackHandleSlot>,
        id: &ObjectId,
    ) -> Result<Arc<VerifiedPackFile>, KernelError> {
        if let Some(pack) = slot.try_get_cached() {
            return Ok(pack);
        }

        // Open and verify the `.pack` header outside all locks.
        let opened = Arc::new(pack::open_verified_pack(slot.pack_path(), id)?);
        #[cfg(debug_assertions)]
        self.pack_opens.fetch_add(1, Ordering::Relaxed);

        if self.max_open_handles == 0 {
            return Ok(opened);
        }

        let (installed, evicted_ids) = self.handle_pool.install_or_get(slot, opened);
        for pack_id in evicted_ids {
            self.delta_cache.evict_pack(pack_id);
        }
        Ok(installed)
    }
}
