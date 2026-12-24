//! In-process cache for verified `.idx` tables and open `.pack` file handles.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard};
use std::time::SystemTime;

use super::pack::{self, LoadedPackIndex, LookupHit, VerifiedPackFile};
use crate::error::KernelError;
use crate::hash::ObjectId;

/// Default maximum number of simultaneously open `.pack` file handles cached per store.
const DEFAULT_MAX_OPEN_HANDLES: usize = 32;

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
    indexes: Arc<[Arc<LoadedPackIndex>]>,
}

impl PackIndexSnapshot {
    fn empty() -> Self {
        Self {
            indexes: Arc::from([]),
        }
    }

    /// Returns whether `id` exists in any pack index captured by this snapshot.
    pub fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.lookup(id)?.is_some())
    }

    /// Looks up `id` in the pack indexes captured by this snapshot, returning
    /// the matching `.pack` path and entry location without filesystem metadata calls.
    pub(super) fn lookup(
        &self,
        id: &ObjectId,
    ) -> Result<Option<(PathBuf, LookupHit)>, KernelError> {
        for idx in self.indexes.iter() {
            if let Some(hit) = idx.lookup(id)? {
                return Ok(Some((idx.pack_path().to_path_buf(), hit)));
            }
        }
        Ok(None)
    }
}

#[derive(Debug, Clone)]
struct CachedPackIndex {
    stamp: MetadataStamp,
    index: Arc<LoadedPackIndex>,
}

#[cfg(test)]
mod read_lock_tracker {
    use std::cell::Cell;
    use std::ops::Deref;
    use std::sync::RwLockReadGuard;

    thread_local! {
        static READ_LOCK_DEPTH: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) struct TrackedReadGuard<'a, T> {
        guard: RwLockReadGuard<'a, T>,
    }

    impl<'a, T> TrackedReadGuard<'a, T> {
        pub(super) fn new(guard: RwLockReadGuard<'a, T>) -> Self {
            READ_LOCK_DEPTH.with(|d| d.set(d.get().saturating_add(1)));
            Self { guard }
        }
    }

    impl<T> Deref for TrackedReadGuard<'_, T> {
        type Target = T;

        fn deref(&self) -> &Self::Target {
            &self.guard
        }
    }

    impl<T> Drop for TrackedReadGuard<'_, T> {
        fn drop(&mut self) {
            READ_LOCK_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        }
    }

    pub(super) fn is_read_locked() -> bool {
        READ_LOCK_DEPTH.with(|d| d.get() > 0)
    }
}

#[derive(Debug)]
struct CachedPackHandle {
    pack: Arc<VerifiedPackFile>,
    last_used: AtomicU64,
}

#[derive(Debug)]
struct PackCacheState {
    initialized: bool,
    dir_stamp: Option<MetadataStamp>,
    cached_generation: u64,
    indexes: Arc<[CachedPackIndex]>,
    snapshot: Arc<[Arc<LoadedPackIndex>]>,
    handles: HashMap<PathBuf, CachedPackHandle>,
}

impl Default for PackCacheState {
    fn default() -> Self {
        Self {
            initialized: false,
            dir_stamp: None,
            cached_generation: 0,
            indexes: Arc::from([]),
            snapshot: Arc::from([]),
            handles: HashMap::new(),
        }
    }
}

/// Thread-safe in-process cache of verified pack indexes and bounded open `.pack` handles.
pub(super) struct PackCache {
    packs_dir: PathBuf,
    generation: AtomicU64,
    use_clock: AtomicU64,
    max_open_handles: usize,
    refresh_lock: Mutex<()>,
    state: RwLock<PackCacheState>,
    #[cfg(test)]
    index_loads: AtomicUsize,
    #[cfg(test)]
    pack_opens: AtomicUsize,
    #[cfg(test)]
    snapshot_calls: AtomicUsize,
    #[cfg(test)]
    metadata_stat_paths: Mutex<Vec<PathBuf>>,
    #[cfg(test)]
    metadata_stats_while_read_locked: AtomicUsize,
}

impl fmt::Debug for PackCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.read_state();
        f.debug_struct("PackCache")
            .field("packs_dir", &self.packs_dir)
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .field("cached_indexes", &state.indexes.len())
            .field("open_handles", &state.handles.len())
            .field("max_open_handles", &self.max_open_handles)
            .finish()
    }
}

impl PackCache {
    pub(super) fn new(packs_dir: PathBuf) -> Self {
        Self::with_max_open_handles(packs_dir, DEFAULT_MAX_OPEN_HANDLES)
    }

    pub(super) fn with_max_open_handles(packs_dir: PathBuf, max_open_handles: usize) -> Self {
        Self {
            packs_dir,
            generation: AtomicU64::new(0),
            use_clock: AtomicU64::new(1),
            max_open_handles,
            refresh_lock: Mutex::new(()),
            state: RwLock::new(PackCacheState::default()),
            #[cfg(test)]
            index_loads: AtomicUsize::new(0),
            #[cfg(test)]
            pack_opens: AtomicUsize::new(0),
            #[cfg(test)]
            snapshot_calls: AtomicUsize::new(0),
            #[cfg(test)]
            metadata_stat_paths: Mutex::new(Vec::new()),
            #[cfg(test)]
            metadata_stats_while_read_locked: AtomicUsize::new(0),
        }
    }

    #[cfg(not(test))]
    fn read_state(&self) -> RwLockReadGuard<'_, PackCacheState> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    fn read_state(&self) -> read_lock_tracker::TrackedReadGuard<'_, PackCacheState> {
        let guard: RwLockReadGuard<'_, PackCacheState> =
            self.state.read().unwrap_or_else(PoisonError::into_inner);
        read_lock_tracker::TrackedReadGuard::new(guard)
    }

    fn read_metadata_stamp(&self, path: &Path) -> io::Result<Option<MetadataStamp>> {
        #[cfg(test)]
        {
            if read_lock_tracker::is_read_locked() {
                self.metadata_stats_while_read_locked
                    .fetch_add(1, Ordering::Relaxed);
            }
            self.metadata_stat_paths
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(path.to_path_buf());
        }
        read_metadata_stamp(path)
    }

    fn file_stamps_match(&self, indexes: &[CachedPackIndex]) -> io::Result<bool> {
        for entry in indexes {
            if self.read_metadata_stamp(entry.index.idx_path())? != Some(entry.stamp) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Signals that a packfile was published or removed in `packs_dir` by this process.
    pub(super) fn notify_pack_published(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// Returns an immutable snapshot of all verified pack indexes currently
    /// published under `packs_dir`, refreshing incrementally if needed.
    pub(super) fn snapshot(&self) -> Result<PackIndexSnapshot, KernelError> {
        #[cfg(test)]
        self.snapshot_calls.fetch_add(1, Ordering::Relaxed);

        let Some(current_stamp) = self.read_metadata_stamp(&self.packs_dir)? else {
            self.clear_if_nonempty();
            return Ok(PackIndexSnapshot::empty());
        };
        let current_gen = self.generation.load(Ordering::Acquire);

        let cached = {
            let state = self.read_state();
            if state.initialized
                && state.dir_stamp == Some(current_stamp)
                && state.cached_generation == current_gen
            {
                Some((Arc::clone(&state.indexes), Arc::clone(&state.snapshot)))
            } else {
                None
            }
        };

        if let Some((cached_indexes, snapshot)) = cached {
            if self.file_stamps_match(&cached_indexes)? {
                return Ok(PackIndexSnapshot { indexes: snapshot });
            }
        }

        self.refresh_incremental(current_stamp, current_gen, false)?;
        let state = self.read_state();
        Ok(PackIndexSnapshot {
            indexes: Arc::clone(&state.snapshot),
        })
    }

    /// Returns whether `id` exists in any published packfile.
    pub(super) fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.lookup_hit(id, false)?.is_some())
    }

    /// Reads and verifies `id` from a previously resolved snapshot hit.
    pub(super) fn read_hit(
        &self,
        id: &ObjectId,
        pack_path: &Path,
        hit: LookupHit,
    ) -> Result<Vec<u8>, KernelError> {
        let pack = self.get_or_open_pack(pack_path, id)?;
        pack::read_pack_entry_from_file(&pack, id, hit)
    }

    /// Reads and verifies `id` from the cached packfiles, or returns `Ok(None)` if absent.
    pub(super) fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, KernelError> {
        let Some((pack_path, hit)) = self.lookup_hit(id, true)? else {
            return Ok(None);
        };
        self.read_hit(id, &pack_path, hit).map(Some)
    }

    #[cfg(test)]
    pub(super) fn index_load_count(&self) -> usize {
        self.index_loads.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn pack_open_count(&self) -> usize {
        self.pack_opens.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn open_handle_count(&self) -> usize {
        self.read_state().handles.len()
    }

    #[cfg(test)]
    pub(super) fn snapshot_call_count(&self) -> usize {
        self.snapshot_calls.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn metadata_stat_paths(&self) -> Vec<PathBuf> {
        self.metadata_stat_paths
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(super) fn metadata_stats_while_read_locked(&self) -> usize {
        self.metadata_stats_while_read_locked
            .load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn reset_metadata_stats(&self) {
        self.snapshot_calls.store(0, Ordering::Relaxed);
        self.metadata_stats_while_read_locked
            .store(0, Ordering::Relaxed);
        self.metadata_stat_paths
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn clear_if_nonempty(&self) {
        let needs_clear = {
            let state = self.read_state();
            state.initialized
                || state.dir_stamp.is_some()
                || !state.indexes.is_empty()
                || !state.handles.is_empty()
        };
        if needs_clear {
            let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
            state.initialized = false;
            state.dir_stamp = None;
            state.indexes = Arc::from([]);
            state.snapshot = Arc::from([]);
            state.handles.clear();
        }
    }

    fn search_cached_indexes(&self, id: &ObjectId) -> io::Result<Option<(PathBuf, LookupHit)>> {
        let indexes = {
            let state = self.read_state();
            Arc::clone(&state.indexes)
        };
        for entry in indexes.iter() {
            if let Some(hit) = entry.index.lookup(id)? {
                return Ok(Some((entry.index.pack_path().to_path_buf(), hit)));
            }
        }
        Ok(None)
    }

    fn lookup_hit(
        &self,
        id: &ObjectId,
        rescan_on_miss: bool,
    ) -> Result<Option<(PathBuf, LookupHit)>, KernelError> {
        let Some(current_stamp) = self.read_metadata_stamp(&self.packs_dir)? else {
            self.clear_if_nonempty();
            return Ok(None);
        };
        let current_gen = self.generation.load(Ordering::Acquire);

        let cached = {
            let state = self.read_state();
            if state.initialized
                && state.dir_stamp == Some(current_stamp)
                && state.cached_generation == current_gen
            {
                Some(Arc::clone(&state.indexes))
            } else {
                None
            }
        };

        if let Some(cached_indexes) = cached {
            let mut matched: Option<(&CachedPackIndex, LookupHit)> = None;
            for entry in cached_indexes.iter() {
                if let Some(hit) = entry.index.lookup(id)? {
                    matched = Some((entry, hit));
                    break;
                }
            }

            if let Some((entry, hit)) = matched {
                if self.read_metadata_stamp(entry.index.idx_path())? == Some(entry.stamp) {
                    return Ok(Some((entry.index.pack_path().to_path_buf(), hit)));
                }
                self.refresh_incremental(current_stamp, current_gen, false)?;
                return Ok(self.search_cached_indexes(id)?);
            }

            // On a `get` miss when directory metadata appears unchanged, rescan once in case
            // an external writer published a pack within the same filesystem timestamp tick
            // or a cached `.idx` changed in place.
            if rescan_on_miss {
                if self.refresh_incremental(current_stamp, current_gen, true)? {
                    return Ok(self.search_cached_indexes(id)?);
                }
                return Ok(None);
            }

            // On a `contains` miss, validate all cached `.idx` stamps outside the read lock
            // so in-place `.idx` corruption is detected even when directory mtime is unchanged.
            if !self.file_stamps_match(&cached_indexes)? {
                self.refresh_incremental(current_stamp, current_gen, false)?;
                return Ok(self.search_cached_indexes(id)?);
            }
            return Ok(None);
        }

        self.refresh_incremental(current_stamp, current_gen, false)?;
        Ok(self.search_cached_indexes(id)?)
    }

    /// Incrementally loads newly published or modified `.idx` files and drops removed ones.
    ///
    /// Performs all directory listing, file reads, and CRC32C verification outside
    /// the `RwLock` write guard so concurrent readers are not blocked on disk I/O.
    /// Returns `Ok(true)` if at least one new or modified index was loaded.
    fn refresh_incremental(
        &self,
        target_stamp: MetadataStamp,
        target_gen: u64,
        force_rescan: bool,
    ) -> Result<bool, KernelError> {
        let _refresh_guard = self
            .refresh_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let (candidate_fresh, cached_indexes) = {
            let state = self.read_state();
            let fresh = !force_rescan
                && state.initialized
                && state.dir_stamp == Some(target_stamp)
                && state.cached_generation == target_gen;
            (fresh, Arc::clone(&state.indexes))
        };

        if candidate_fresh && self.file_stamps_match(&cached_indexes)? {
            return Ok(false);
        }

        let existing_stamps: HashMap<PathBuf, MetadataStamp> = cached_indexes
            .iter()
            .map(|entry| (entry.index.idx_path().to_path_buf(), entry.stamp))
            .collect();

        let latest_gen = self.generation.load(Ordering::Acquire);
        let Some(latest_stamp) = self.read_metadata_stamp(&self.packs_dir)? else {
            self.clear_if_nonempty();
            return Ok(false);
        };
        let disk_paths = pack::list_index_files(&self.packs_dir)?;

        // Load and verify only newly discovered or modified `.idx` files outside any RwLock guard.
        let mut newly_loaded: Vec<CachedPackIndex> = Vec::new();
        let mut replaced_paths: HashSet<PathBuf> = HashSet::new();
        let mut disk_set: HashSet<PathBuf> = HashSet::with_capacity(disk_paths.len());
        for path in &disk_paths {
            let Some(disk_stamp) = self.read_metadata_stamp(path)? else {
                continue;
            };
            disk_set.insert(path.clone());
            if existing_stamps.get(path) == Some(&disk_stamp) {
                continue;
            }
            let loaded = pack::load_index(path)?;
            #[cfg(test)]
            self.index_loads.fetch_add(1, Ordering::Relaxed);
            if existing_stamps.contains_key(path) {
                replaced_paths.insert(path.clone());
            }
            newly_loaded.push(CachedPackIndex {
                stamp: disk_stamp,
                index: Arc::new(loaded),
            });
        }
        let added_or_modified = !newly_loaded.is_empty();

        if force_rescan
            && !added_or_modified
            && disk_set.len() == existing_stamps.len()
            && disk_set.iter().all(|p| existing_stamps.contains_key(p))
            && latest_stamp == target_stamp
            && latest_gen == target_gen
        {
            return Ok(false);
        }

        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let mut next_indexes: Vec<CachedPackIndex> =
            Vec::with_capacity(state.indexes.len().saturating_add(newly_loaded.len()));
        let mut removed_packs: Vec<PathBuf> = Vec::new();
        for entry in state.indexes.iter() {
            let idx_path = entry.index.idx_path();
            let keep = disk_set.contains(idx_path) && !replaced_paths.contains(idx_path);
            if keep {
                next_indexes.push(entry.clone());
            } else {
                removed_packs.push(entry.index.pack_path().to_path_buf());
            }
        }
        for pack_path in removed_packs {
            state.handles.remove(&pack_path);
        }
        if added_or_modified {
            next_indexes.extend(newly_loaded);
            next_indexes.sort_by(|a, b| a.index.idx_path().cmp(b.index.idx_path()));
        }
        state.snapshot = Arc::from(
            next_indexes
                .iter()
                .map(|entry| Arc::clone(&entry.index))
                .collect::<Vec<_>>(),
        );
        state.indexes = Arc::from(next_indexes);
        state.initialized = true;
        state.dir_stamp = Some(latest_stamp);
        state.cached_generation = latest_gen;

        Ok(added_or_modified)
    }

    fn get_or_open_pack(
        &self,
        pack_path: &Path,
        id: &ObjectId,
    ) -> Result<Arc<VerifiedPackFile>, KernelError> {
        {
            let state = self.read_state();
            if let Some(entry) = state.handles.get(pack_path) {
                let tick = self.use_clock.fetch_add(1, Ordering::Relaxed);
                entry.last_used.store(tick, Ordering::Relaxed);
                return Ok(Arc::clone(&entry.pack));
            }
        }

        // Open and verify the `.pack` header outside the cache write lock.
        let opened = Arc::new(pack::open_verified_pack(pack_path, id)?);
        #[cfg(test)]
        self.pack_opens.fetch_add(1, Ordering::Relaxed);

        if self.max_open_handles == 0 {
            return Ok(opened);
        }

        let tick = self.use_clock.fetch_add(1, Ordering::Relaxed);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = state.handles.get(pack_path) {
            existing.last_used.store(tick, Ordering::Relaxed);
            return Ok(Arc::clone(&existing.pack));
        }

        while state.handles.len() >= self.max_open_handles {
            let evict_key = state
                .handles
                .iter()
                .min_by_key(|(_, h)| h.last_used.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone());
            match evict_key {
                Some(key) => {
                    state.handles.remove(&key);
                }
                None => break,
            }
        }

        state.handles.insert(
            pack_path.to_path_buf(),
            CachedPackHandle {
                pack: Arc::clone(&opened),
                last_used: AtomicU64::new(tick),
            },
        );
        Ok(opened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Canonical;
    use crate::hash::HashAlgorithm;
    use crate::object::Blob;
    use crate::store::test_dir::TestDir;

    fn make_blob(content: &[u8]) -> (ObjectId, Vec<u8>) {
        let encoded = Blob {
            content: content.to_vec(),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        (id, encoded)
    }

    #[test]
    fn repeated_lookups_verify_index_and_open_pack_once() {
        let dir = TestDir::new("pack-cache-reuse");
        let packs = dir.path().join("packs");
        let objects: Vec<(ObjectId, Vec<u8>)> = (0..16)
            .map(|i| make_blob(format!("cached-object-{i}-payload").as_bytes()))
            .collect();
        pack::write_pack(&packs, HashAlgorithm::Sha384, objects.clone()).unwrap();

        let cache = PackCache::new(packs);
        for (id, expected) in &objects {
            assert!(cache.contains(id).unwrap());
            assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
        }
        // Repeat a second pass to confirm hits reuse cached index and handle.
        for (id, expected) in &objects {
            assert!(cache.contains(id).unwrap());
            assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
        }

        assert_eq!(cache.index_load_count(), 1);
        assert_eq!(cache.pack_open_count(), 1);
        assert_eq!(cache.open_handle_count(), 1);
    }

    #[test]
    fn incremental_refresh_discovers_external_pack_without_reloading_existing() {
        let dir = TestDir::new("pack-cache-incremental");
        let packs = dir.path().join("packs");
        let (id1, b1) = make_blob(b"first-pack-blob");
        let (id2, b2) = make_blob(b"second-pack-blob");

        pack::write_pack(
            &packs,
            HashAlgorithm::Sha384,
            vec![(id1.clone(), b1.clone())],
        )
        .unwrap();
        let cache = PackCache::new(packs.clone());
        assert_eq!(cache.get(&id1).unwrap(), Some(b1.clone()));
        assert_eq!(cache.index_load_count(), 1);
        assert_eq!(cache.pack_open_count(), 1);

        // External writer publishes a second pack without calling notify_pack_published.
        pack::write_pack(
            &packs,
            HashAlgorithm::Sha384,
            vec![(id2.clone(), b2.clone())],
        )
        .unwrap();

        assert!(cache.contains(&id2).unwrap());
        assert_eq!(cache.get(&id2).unwrap(), Some(b2));
        assert_eq!(cache.get(&id1).unwrap(), Some(b1));
        // Only the new index was loaded; the first index was reused.
        assert_eq!(cache.index_load_count(), 2);
        assert_eq!(cache.pack_open_count(), 2);
    }

    #[test]
    fn bounded_handle_cache_evicts_lru_handles() {
        let dir = TestDir::new("pack-cache-evict");
        let packs = dir.path().join("packs");

        let mut items = Vec::new();
        for i in 0..4 {
            let (id, bytes) = make_blob(format!("pack-{i}-object").as_bytes());
            pack::write_pack(
                &packs,
                HashAlgorithm::Sha384,
                vec![(id.clone(), bytes.clone())],
            )
            .unwrap();
            items.push((id, bytes));
        }

        let cache = PackCache::with_max_open_handles(packs, 2);
        for (id, expected) in &items {
            assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
            assert!(cache.open_handle_count() <= 2);
        }
        assert_eq!(cache.open_handle_count(), 2);
        assert_eq!(cache.index_load_count(), 4);
        assert_eq!(cache.pack_open_count(), 4);

        // Reading the two most recently used packs hits the handle cache without reopening.
        assert_eq!(cache.get(&items[3].0).unwrap(), Some(items[3].1.clone()));
        assert_eq!(cache.get(&items[2].0).unwrap(), Some(items[2].1.clone()));
        assert_eq!(cache.pack_open_count(), 4);

        // Reading an evicted pack reopens it while keeping open handles bounded at 2.
        assert_eq!(cache.get(&items[0].0).unwrap(), Some(items[0].1.clone()));
        assert_eq!(cache.open_handle_count(), 2);
        assert_eq!(cache.pack_open_count(), 5);
    }

    #[test]
    fn corrupt_index_is_not_cached_and_returns_invalid_data() {
        let dir = TestDir::new("pack-cache-corrupt-idx");
        let packs = dir.path().join("packs");
        let (id, bytes) = make_blob(b"corrupt-idx-blob");
        let summary =
            pack::write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), bytes)]).unwrap();

        let mut idx = fs::read(&summary.idx_path).unwrap();
        idx[17] ^= 0x01;
        fs::write(&summary.idx_path, &idx).unwrap();

        let cache = PackCache::new(packs);
        for _ in 0..2 {
            assert!(matches!(
                cache.get(&id),
                Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
            ));
            assert!(matches!(
                cache.contains(&id),
                Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
            ));
        }
        assert_eq!(cache.index_load_count(), 0);
    }

    #[test]
    fn corrupt_pack_returns_integrity_error() {
        let dir = TestDir::new("pack-cache-corrupt-pack");
        let packs = dir.path().join("packs");
        let (id, bytes) = make_blob(&b"corrupt-pack-payload ".repeat(64));
        let summary =
            pack::write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), bytes)]).unwrap();

        let mut data = fs::read(&summary.pack_path).unwrap();
        let mid = data.len() / 2;
        data[mid] ^= 0xFF;
        fs::write(&summary.pack_path, &data).unwrap();

        let cache = PackCache::new(packs);
        assert!(matches!(
            cache.get(&id),
            Err(KernelError::Integrity(ref got)) if *got == id
        ));
    }

    #[test]
    fn concurrent_reads_share_cached_index_and_pack_handle() {
        let dir = TestDir::new("pack-cache-concurrent");
        let packs = dir.path().join("packs");
        let objects: Vec<(ObjectId, Vec<u8>)> = (0..32)
            .map(|i| make_blob(format!("concurrent-blob-{i}-{}", "x".repeat(256)).as_bytes()))
            .collect();
        pack::write_pack(&packs, HashAlgorithm::Sha384, objects.clone()).unwrap();

        let cache = Arc::new(PackCache::new(packs));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let cache = Arc::clone(&cache);
                let objects = &objects;
                scope.spawn(move || {
                    for (id, expected) in objects {
                        assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
                    }
                });
            }
        });
        assert_eq!(cache.index_load_count(), 1);
        assert_eq!(cache.open_handle_count(), 1);
    }

    #[test]
    fn snapshot_reuses_cached_indexes_for_hits_and_misses() {
        let dir = TestDir::new("pack-cache-snapshot");
        let packs = dir.path().join("packs");
        let cache = PackCache::new(packs.clone());

        // Missing packs directory returns an empty snapshot without loading anything.
        let empty = cache.snapshot().unwrap();
        let (id1, b1) = make_blob(b"snapshot-object-1");
        let (missing_id, _) = make_blob(b"snapshot-missing");
        assert!(!empty.contains(&id1).unwrap());
        assert_eq!(cache.index_load_count(), 0);

        pack::write_pack(&packs, HashAlgorithm::Sha384, vec![(id1.clone(), b1)]).unwrap();
        let snap1 = cache.snapshot().unwrap();
        assert!(snap1.contains(&id1).unwrap());
        assert!(!snap1.contains(&missing_id).unwrap());
        assert_eq!(cache.index_load_count(), 1);

        // Second snapshot reuses the cached index without reloading from disk.
        let snap2 = cache.snapshot().unwrap();
        assert!(snap2.contains(&id1).unwrap());
        assert!(!snap2.contains(&missing_id).unwrap());
        assert_eq!(cache.index_load_count(), 1);
    }

    #[test]
    fn in_place_corrupt_cached_index_returns_invalid_data() {
        let dir = TestDir::new("pack-cache-inplace-corrupt");
        let packs = dir.path().join("packs");
        let (id, bytes) = make_blob(b"in-place-corrupt-blob");
        let summary =
            pack::write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), bytes)]).unwrap();

        let cache = PackCache::new(packs);
        assert!(cache.contains(&id).unwrap());
        assert_eq!(cache.index_load_count(), 1);

        // Corrupt the already-cached .idx file in place (changing its length so
        // per-file metadata changes even on coarse mtime filesystems, without
        // modifying the parent directory's entry list or mtime).
        let mut idx = fs::read(&summary.idx_path).unwrap();
        idx.push(0xAA);
        fs::write(&summary.idx_path, &idx).unwrap();

        for _ in 0..2 {
            assert!(matches!(
                cache.contains(&id),
                Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
            ));
            assert!(matches!(
                cache.get(&id),
                Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
            ));
            assert!(matches!(
                cache.snapshot(),
                Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
            ));
        }
    }

    #[test]
    fn metadata_checks_run_outside_read_lock_and_hits_stat_only_matched_idx() {
        let dir = TestDir::new("pack-cache-hit-stats");
        let packs = dir.path().join("packs");

        let mut packs_info = Vec::new();
        for i in 0..4 {
            let (id, bytes) = make_blob(format!("multi-pack-object-{i}").as_bytes());
            let summary = pack::write_pack(
                &packs,
                HashAlgorithm::Sha384,
                vec![(id.clone(), bytes.clone())],
            )
            .unwrap();
            packs_info.push((id, bytes, summary));
        }
        let (missing_id, _) = make_blob(b"not-in-any-pack");

        let cache = PackCache::new(packs.clone());
        // Warm the cache.
        let snap = cache.snapshot().unwrap();
        assert_eq!(cache.metadata_stats_while_read_locked(), 0);
        assert_eq!(cache.index_load_count(), 4);

        // Single-object get hit: exactly 2 metadata stats (packs_dir + matched .idx), 0 under read lock.
        for (id, expected, summary) in &packs_info {
            cache.reset_metadata_stats();
            assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
            assert_eq!(cache.metadata_stats_while_read_locked(), 0);
            assert_eq!(
                cache.metadata_stat_paths(),
                vec![packs.clone(), summary.idx_path.clone()],
                "single-object get hit should stat only packs_dir and the matched .idx"
            );

            // Single-object contains hit: also exactly 2 metadata stats, 0 under read lock.
            cache.reset_metadata_stats();
            assert!(cache.contains(id).unwrap());
            assert_eq!(cache.metadata_stats_while_read_locked(), 0);
            assert_eq!(
                cache.metadata_stat_paths(),
                vec![packs.clone(), summary.idx_path.clone()],
                "single-object contains hit should stat only packs_dir and the matched .idx"
            );
        }

        // Snapshot lookup + read_hit performs 0 metadata stats.
        cache.reset_metadata_stats();
        for (id, expected, _) in &packs_info {
            let (pack_path, hit) = snap.lookup(id).unwrap().expect("snapshot hit");
            assert_eq!(cache.read_hit(id, &pack_path, hit).unwrap(), *expected);
        }
        assert!(cache.metadata_stat_paths().is_empty());

        // Snapshot validates packs_dir + all P .idx files (1 + 4 = 5), all outside read lock.
        cache.reset_metadata_stats();
        let _ = cache.snapshot().unwrap();
        assert_eq!(cache.metadata_stats_while_read_locked(), 0);
        assert_eq!(cache.metadata_stat_paths().len(), 1 + packs_info.len());

        // contains miss validates packs_dir + all P .idx files (1 + 4 = 5), all outside read lock.
        cache.reset_metadata_stats();
        assert!(!cache.contains(&missing_id).unwrap());
        assert_eq!(cache.metadata_stats_while_read_locked(), 0);
        assert_eq!(cache.metadata_stat_paths().len(), 1 + packs_info.len());

        // get miss also performs zero metadata stats under read lock.
        cache.reset_metadata_stats();
        assert_eq!(cache.get(&missing_id).unwrap(), None);
        assert_eq!(cache.metadata_stats_while_read_locked(), 0);

        // In-place corruption of an unrelated .idx is still detected on contains miss and snapshot.
        let corrupt_idx = &packs_info[2].2.idx_path;
        let mut raw = fs::read(corrupt_idx).unwrap();
        raw.push(0xBB);
        fs::write(corrupt_idx, &raw).unwrap();

        assert!(matches!(
            cache.contains(&missing_id),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            cache.snapshot(),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert_eq!(cache.metadata_stats_while_read_locked(), 0);
    }
}
