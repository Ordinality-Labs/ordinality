//! In-process cache for verified `.idx` tables and open `.pack` file handles.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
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
        for idx in self.indexes.iter() {
            if idx.lookup(id)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Validated read snapshot of published pack indexes bound to a [`PackCache`].
///
/// Enables parallel batch readers to search pack indexes and read verified
/// pack entries without per-object `stat(2)` calls or `RwLock` contention on
/// index state.
#[derive(Debug)]
pub(super) struct PackReadSnapshot<'a> {
    cache: &'a PackCache,
    indexes: Arc<[Arc<LoadedPackIndex>]>,
}

impl PackReadSnapshot<'_> {
    /// Looks up `id` in the captured snapshot and reads its verified payload
    /// through the parent cache's bounded handle pool, or returns `Ok(None)`
    /// if `id` is not present in this snapshot.
    pub(super) fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, KernelError> {
        for idx in self.indexes.iter() {
            if let Some(hit) = idx.lookup(id)? {
                let pack = self.cache.get_or_open_pack(idx.pack_path(), id)?;
                let bytes = pack::read_pack_entry_from_file(&pack, id, hit)?;
                return Ok(Some(bytes));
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

#[derive(Debug)]
struct CachedPackHandle {
    pack: Arc<VerifiedPackFile>,
    last_used: AtomicU64,
}

#[derive(Debug)]
struct PackIndexState {
    initialized: bool,
    dir_stamp: Option<MetadataStamp>,
    cached_generation: u64,
    last_rescanned: Option<(MetadataStamp, u64)>,
    indexes: Vec<CachedPackIndex>,
    snapshot: Arc<[Arc<LoadedPackIndex>]>,
}

impl PackIndexState {
    fn empty() -> Self {
        Self {
            initialized: false,
            dir_stamp: None,
            cached_generation: 0,
            last_rescanned: None,
            indexes: Vec::new(),
            snapshot: Arc::from([]),
        }
    }

    fn is_fresh(&self, dir_stamp: MetadataStamp, generation: u64) -> bool {
        self.initialized
            && self.dir_stamp == Some(dir_stamp)
            && self.cached_generation == generation
    }

    fn lookup(&self, id: &ObjectId) -> io::Result<Option<(PathBuf, LookupHit)>> {
        for entry in &self.indexes {
            if let Some(hit) = entry.index.lookup(id)? {
                return Ok(Some((entry.index.pack_path().to_path_buf(), hit)));
            }
        }
        Ok(None)
    }
}

#[derive(Debug)]
struct PackCacheState {
    index_state: Arc<PackIndexState>,
    handles: HashMap<PathBuf, CachedPackHandle>,
}

impl Default for PackCacheState {
    fn default() -> Self {
        Self {
            index_state: Arc::new(PackIndexState::empty()),
            handles: HashMap::new(),
        }
    }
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
    Revalidate,
}

/// Thread-safe in-process cache of verified pack indexes and bounded open `.pack` handles.
pub(super) struct PackCache {
    packs_dir: PathBuf,
    generation: AtomicU64,
    rescan_epoch: AtomicU64,
    use_clock: AtomicU64,
    max_open_handles: usize,
    refresh_lock: Mutex<RefreshState>,
    state: RwLock<PackCacheState>,
    #[cfg(test)]
    index_loads: AtomicUsize,
    #[cfg(test)]
    pack_opens: AtomicUsize,
    #[cfg(test)]
    metadata_stats: AtomicUsize,
    #[cfg(test)]
    dir_stats: AtomicUsize,
    #[cfg(test)]
    index_stats: AtomicUsize,
    #[cfg(test)]
    dir_rescans: AtomicUsize,
}

impl fmt::Debug for PackCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("PackCache")
            .field("packs_dir", &self.packs_dir)
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .field("cached_indexes", &state.index_state.indexes.len())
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
            rescan_epoch: AtomicU64::new(0),
            use_clock: AtomicU64::new(1),
            max_open_handles,
            refresh_lock: Mutex::new(RefreshState::default()),
            state: RwLock::new(PackCacheState::default()),
            #[cfg(test)]
            index_loads: AtomicUsize::new(0),
            #[cfg(test)]
            pack_opens: AtomicUsize::new(0),
            #[cfg(test)]
            metadata_stats: AtomicUsize::new(0),
            #[cfg(test)]
            dir_stats: AtomicUsize::new(0),
            #[cfg(test)]
            index_stats: AtomicUsize::new(0),
            #[cfg(test)]
            dir_rescans: AtomicUsize::new(0),
        }
    }

    /// Signals that a packfile was published or removed in `packs_dir` by this process.
    pub(super) fn notify_pack_published(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }

    fn read_dir_stamp(&self) -> io::Result<Option<MetadataStamp>> {
        #[cfg(test)]
        {
            self.metadata_stats.fetch_add(1, Ordering::Relaxed);
            self.dir_stats.fetch_add(1, Ordering::Relaxed);
        }
        read_metadata_stamp(&self.packs_dir)
    }

    fn read_index_stamp(&self, path: &Path) -> io::Result<Option<MetadataStamp>> {
        #[cfg(test)]
        {
            self.metadata_stats.fetch_add(1, Ordering::Relaxed);
            self.index_stats.fetch_add(1, Ordering::Relaxed);
        }
        read_metadata_stamp(path)
    }

    fn current_index_state(&self) -> Arc<PackIndexState> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&state.index_state)
    }

    /// Returns an immutable snapshot of all verified pack indexes currently
    /// published under `packs_dir`, refreshing incrementally if needed.
    pub(super) fn snapshot(&self) -> Result<PackIndexSnapshot, KernelError> {
        let Some(current_stamp) = self.read_dir_stamp()? else {
            self.clear_if_nonempty();
            return Ok(PackIndexSnapshot::empty());
        };
        let current_gen = self.generation.load(Ordering::Acquire);

        let index_state = self.current_index_state();
        if index_state.is_fresh(current_stamp, current_gen) {
            return Ok(PackIndexSnapshot {
                indexes: Arc::clone(&index_state.snapshot),
            });
        }

        self.refresh_incremental(current_stamp, current_gen, RefreshMode::Incremental)?;
        let updated = self.current_index_state();
        Ok(PackIndexSnapshot {
            indexes: Arc::clone(&updated.snapshot),
        })
    }

    /// Returns a validated read-capable snapshot of all published pack indexes
    /// for parallel batch reads without per-object metadata checks.
    pub(super) fn read_snapshot(&self) -> Result<PackReadSnapshot<'_>, KernelError> {
        let snapshot = self.snapshot()?;
        Ok(PackReadSnapshot {
            cache: self,
            indexes: snapshot.indexes,
        })
    }

    /// Re-stats every `.idx` file in `packs_dir` and reloads any that changed on disk.
    ///
    /// Intended for explicit integrity verification; steady-state lookups trust
    /// immutable content-addressed `.idx` files until `packs_dir` metadata or
    /// `generation` changes.
    pub(super) fn revalidate(&self) -> Result<(), KernelError> {
        let Some(current_stamp) = self.read_dir_stamp()? else {
            self.clear_if_nonempty();
            return Ok(());
        };
        let current_gen = self.generation.load(Ordering::Acquire);
        self.refresh_incremental(current_stamp, current_gen, RefreshMode::Revalidate)?;
        Ok(())
    }

    /// Returns whether `id` exists in any published packfile.
    pub(super) fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.lookup_hit(id, false)?.is_some())
    }

    /// Reads and verifies `id` from the cached packfiles, or returns `Ok(None)` if absent.
    pub(super) fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, KernelError> {
        let Some((pack_path, hit)) = self.lookup_hit(id, true)? else {
            return Ok(None);
        };
        let pack = self.get_or_open_pack(&pack_path, id)?;
        let bytes = pack::read_pack_entry_from_file(&pack, id, hit)?;
        Ok(Some(bytes))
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
    pub(super) fn metadata_stat_count(&self) -> usize {
        self.metadata_stats.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn dir_stat_count(&self) -> usize {
        self.dir_stats.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn index_stat_count(&self) -> usize {
        self.index_stats.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn dir_rescan_count(&self) -> usize {
        self.dir_rescans.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn open_handle_count(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .handles
            .len()
    }

    fn clear_if_nonempty(&self) {
        let needs_clear = {
            let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
            state.index_state.initialized
                || state.index_state.dir_stamp.is_some()
                || !state.index_state.indexes.is_empty()
                || !state.handles.is_empty()
        };
        if needs_clear {
            let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
            state.index_state = Arc::new(PackIndexState::empty());
            state.handles.clear();
        }
    }

    fn lookup_hit(
        &self,
        id: &ObjectId,
        rescan_on_miss: bool,
    ) -> Result<Option<(PathBuf, LookupHit)>, KernelError> {
        let Some(current_stamp) = self.read_dir_stamp()? else {
            self.clear_if_nonempty();
            return Ok(None);
        };
        let current_gen = self.generation.load(Ordering::Acquire);
        let observed_epoch = self.rescan_epoch.load(Ordering::Acquire);
        let index_state = self.current_index_state();

        if index_state.is_fresh(current_stamp, current_gen) {
            if let Some(hit) = index_state.lookup(id)? {
                return Ok(Some(hit));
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
                return Ok(updated.lookup(id)?);
            }
            return Ok(None);
        }

        self.refresh_incremental(current_stamp, current_gen, RefreshMode::Incremental)?;
        let updated = self.current_index_state();
        Ok(updated.lookup(id)?)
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
                    return Ok(!Arc::ptr_eq(
                        &current_state.snapshot,
                        &observed_state.snapshot,
                    ));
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
        #[cfg(test)]
        self.dir_rescans.fetch_add(1, Ordering::Relaxed);
        let disk_paths = pack::list_index_files(&self.packs_dir)?;

        let revalidate_files = matches!(mode, RefreshMode::Revalidate);
        let mut newly_loaded: Vec<CachedPackIndex> = Vec::new();
        let mut replaced_paths: HashSet<PathBuf> = HashSet::new();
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
        let is_force_rescan = matches!(mode, RefreshMode::ForceRescan { .. });
        let last_rescanned = if is_force_rescan {
            Some((latest_stamp, latest_gen))
        } else {
            None
        };

        let mut removed_packs: Vec<PathBuf> = Vec::new();
        let mut next_indexes: Vec<CachedPackIndex> = Vec::with_capacity(
            current_state
                .indexes
                .len()
                .saturating_add(newly_loaded.len()),
        );
        for entry in &current_state.indexes {
            let idx_path = entry.index.idx_path();
            if disk_set.contains(idx_path) && !replaced_paths.contains(idx_path) {
                next_indexes.push(entry.clone());
            } else {
                removed_packs.push(entry.index.pack_path().to_path_buf());
            }
        }
        let removed_any = !removed_packs.is_empty();
        let next_snapshot = if added_or_modified || removed_any {
            if added_or_modified {
                next_indexes.extend(newly_loaded);
                next_indexes.sort_by(|a, b| a.index.idx_path().cmp(b.index.idx_path()));
            }
            Arc::from(
                next_indexes
                    .iter()
                    .map(|entry| Arc::clone(&entry.index))
                    .collect::<Vec<_>>(),
            )
        } else {
            Arc::clone(&current_state.snapshot)
        };

        let next_state = Arc::new(PackIndexState {
            initialized: true,
            dir_stamp: Some(latest_stamp),
            cached_generation: latest_gen,
            last_rescanned,
            indexes: next_indexes,
            snapshot: next_snapshot,
        });

        {
            let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
            for pack_path in removed_packs {
                state.handles.remove(&pack_path);
            }
            state.index_state = next_state;
        }

        if is_force_rescan {
            refresh_state.last_rescanned = Some((latest_stamp, latest_gen));
            self.rescan_epoch.fetch_add(1, Ordering::Release);
        }

        Ok(added_or_modified)
    }

    fn get_or_open_pack(
        &self,
        pack_path: &Path,
        id: &ObjectId,
    ) -> Result<Arc<VerifiedPackFile>, KernelError> {
        {
            let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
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
    fn in_place_corrupt_cached_index_detected_on_revalidate() {
        let dir = TestDir::new("pack-cache-inplace-corrupt");
        let packs = dir.path().join("packs");
        let (id, bytes) = make_blob(b"in-place-corrupt-blob");
        let summary = pack::write_pack(
            &packs,
            HashAlgorithm::Sha384,
            vec![(id.clone(), bytes.clone())],
        )
        .unwrap();

        let cache = PackCache::new(packs);
        assert!(cache.contains(&id).unwrap());
        assert_eq!(cache.index_load_count(), 1);

        // Corrupt the already-cached .idx file in place (changing its length without
        // modifying the parent directory's entry list or mtime).
        let mut idx = fs::read(&summary.idx_path).unwrap();
        idx.push(0xAA);
        fs::write(&summary.idx_path, &idx).unwrap();

        // Steady-state lookups trust immutable content-addressed `.idx` files
        // and serve from the verified in-memory index without re-stating `.idx`.
        let idx_stats_before = cache.index_stat_count();
        assert!(cache.contains(&id).unwrap());
        assert_eq!(cache.get(&id).unwrap(), Some(bytes));
        assert!(cache.snapshot().unwrap().contains(&id).unwrap());
        assert_eq!(cache.index_stat_count(), idx_stats_before);

        // Explicit revalidation re-stats cached `.idx` files and rejects corruption.
        for _ in 0..2 {
            assert!(matches!(
                cache.revalidate(),
                Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
            ));
        }
    }

    #[test]
    fn single_hits_perform_only_dir_stats_and_zero_index_stats() {
        let dir = TestDir::new("pack-cache-single-hit-stats");
        let packs = dir.path().join("packs");
        let pack_count: usize = 16;
        let total_objects: usize = 64;
        let mut all_objects = Vec::with_capacity(total_objects);

        for p in 0..pack_count {
            let mut batch = Vec::new();
            let mut i = p;
            while i < total_objects {
                let item = make_blob(format!("stat-hit-obj-{i}").as_bytes());
                batch.push(item.clone());
                all_objects.push(item);
                i = i.saturating_add(pack_count);
            }
            pack::write_pack(&packs, HashAlgorithm::Sha384, batch).unwrap();
        }

        let cache = PackCache::new(packs);
        // Warm the cache once.
        let _ = cache.snapshot().unwrap();
        assert_eq!(cache.index_load_count(), pack_count);

        let dir_before = cache.dir_stat_count();
        let idx_before = cache.index_stat_count();
        let total_before = cache.metadata_stat_count();

        for (id, expected) in &all_objects {
            assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
        }

        assert_eq!(
            cache.dir_stat_count().saturating_sub(dir_before),
            total_objects
        );
        assert_eq!(cache.index_stat_count().saturating_sub(idx_before), 0);
        assert_eq!(
            cache.metadata_stat_count().saturating_sub(total_before),
            total_objects
        );
    }

    #[test]
    fn concurrent_misses_on_unchanged_dir_coalesce_to_at_most_one_rescan() {
        let dir = TestDir::new("pack-cache-coalesce-miss");
        let packs = dir.path().join("packs");
        let pack_count: usize = 16;
        for p in 0..pack_count {
            let item = make_blob(format!("coalesce-pack-{p}").as_bytes());
            pack::write_pack(&packs, HashAlgorithm::Sha384, vec![item]).unwrap();
        }

        let cache = Arc::new(PackCache::new(packs));
        let _ = cache.snapshot().unwrap();
        let rescans_before = cache.dir_rescan_count();
        let idx_stats_before = cache.index_stat_count();

        let thread_count: usize = 8;
        let barrier = Arc::new(std::sync::Barrier::new(thread_count));
        std::thread::scope(|scope| {
            for t in 0..thread_count {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    let (missing_id, _) = make_blob(format!("missing-object-{t}").as_bytes());
                    barrier.wait();
                    assert_eq!(cache.get(&missing_id).unwrap(), None);
                });
            }
        });

        assert!(
            cache.dir_rescan_count().saturating_sub(rescans_before) <= 1,
            "expected at most 1 directory rescan, got {}",
            cache.dir_rescan_count().saturating_sub(rescans_before)
        );
        assert_eq!(cache.index_stat_count().saturating_sub(idx_stats_before), 0);
    }
}
