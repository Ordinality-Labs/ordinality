//! In-process cache for verified `.idx` tables and open `.pack` file handles.

use std::cmp::Ordering as CmpOrdering;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(debug_assertions)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::SystemTime;

use super::pack::{
    self, DeltaBaseCache, LoadedPackIndex, LookupHit, VerifiedPackFile, DEFAULT_DELTA_CACHE_BYTES,
};
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};

/// Default maximum number of simultaneously open `.pack` file handles cached per store.
const DEFAULT_MAX_OPEN_HANDLES: usize = 32;

/// Number of entries in the first-byte fanout table (`fanout[b]..fanout[b + 1]`).
const FANOUT_LEN: usize = 257;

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

/// Per-packfile handle slot accessed directly by integer `pack_slot` index
/// from a merged index snapshot without hashing a `PathBuf` or acquiring the
/// index `RwLock`.
#[derive(Debug)]
struct PackHandleSlot {
    pack_path: PathBuf,
    handle: RwLock<Option<Arc<VerifiedPackFile>>>,
    /// Second-chance (CLOCK) reference bit; only written when currently `false`.
    referenced: AtomicBool,
}

impl PackHandleSlot {
    fn new(pack_path: PathBuf) -> Self {
        Self {
            pack_path,
            handle: RwLock::new(None),
            referenced: AtomicBool::new(false),
        }
    }

    fn try_get_cached(&self) -> Option<Arc<VerifiedPackFile>> {
        let guard = self.handle.read().unwrap_or_else(PoisonError::into_inner);
        let pack = guard.as_ref().map(Arc::clone)?;
        if !self.referenced.load(Ordering::Relaxed) {
            self.referenced.store(true, Ordering::Relaxed);
        }
        Some(pack)
    }

    fn clear_handle(&self) -> Option<u64> {
        let mut guard = self.handle.write().unwrap_or_else(PoisonError::into_inner);
        self.referenced.store(false, Ordering::Relaxed);
        guard.take().map(|pack| pack.pack_id())
    }
}

#[derive(Debug, Default)]
struct HandlePoolInner {
    by_path: HashMap<PathBuf, Arc<PackHandleSlot>>,
    open_ring: Vec<Arc<PackHandleSlot>>,
    clock_hand: usize,
}

impl HandlePoolInner {
    fn remove_from_ring(&mut self, slot: &Arc<PackHandleSlot>) {
        if let Some(pos) = self
            .open_ring
            .iter()
            .position(|entry| Arc::ptr_eq(entry, slot))
        {
            self.open_ring.remove(pos);
            if pos < self.clock_hand {
                self.clock_hand = self.clock_hand.saturating_sub(1);
            }
            if self.open_ring.is_empty() || self.clock_hand >= self.open_ring.len() {
                self.clock_hand = 0;
            }
        }
    }

    fn evict_one_clock(&mut self) -> Option<u64> {
        let len = self.open_ring.len();
        if len == 0 {
            self.clock_hand = 0;
            return None;
        }
        if self.clock_hand >= len {
            self.clock_hand = 0;
        }

        // Bound sweeps to at most 2 * len so concurrent readers flipping bits
        // cannot starve eviction.
        let max_steps = len.saturating_mul(2);
        let mut victim_idx = self.clock_hand;
        for _ in 0..max_steps {
            let Some(candidate) = self.open_ring.get(self.clock_hand) else {
                self.clock_hand = 0;
                break;
            };
            if candidate.referenced.swap(false, Ordering::AcqRel) {
                let next = self.clock_hand.saturating_add(1);
                self.clock_hand = if next >= len { 0 } else { next };
                victim_idx = self.clock_hand;
            } else {
                victim_idx = self.clock_hand;
                break;
            }
        }

        let victim = self.open_ring.remove(victim_idx);
        if self.open_ring.is_empty() || victim_idx >= self.open_ring.len() {
            self.clock_hand = 0;
        } else {
            self.clock_hand = victim_idx;
        }
        victim.clear_handle()
    }
}

/// Decoupled, slot-indexed handle pool with bounded second-chance (CLOCK) eviction.
#[derive(Debug)]
struct PackHandlePool {
    max_open_handles: usize,
    inner: Mutex<HandlePoolInner>,
}

impl PackHandlePool {
    fn new(max_open_handles: usize) -> Self {
        Self {
            max_open_handles,
            inner: Mutex::new(HandlePoolInner::default()),
        }
    }

    fn get_or_create_slots(&self, pack_paths: &[&Path]) -> Arc<[Arc<PackHandleSlot>]> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut slots = Vec::with_capacity(pack_paths.len());
        for &path in pack_paths {
            let slot = if let Some(existing) = inner.by_path.get(path) {
                Arc::clone(existing)
            } else {
                let created = Arc::new(PackHandleSlot::new(path.to_path_buf()));
                inner
                    .by_path
                    .insert(path.to_path_buf(), Arc::clone(&created));
                created
            };
            slots.push(slot);
        }
        Arc::from(slots)
    }

    fn install_or_get(
        &self,
        slot: &Arc<PackHandleSlot>,
        opened: Arc<VerifiedPackFile>,
    ) -> (Arc<VerifiedPackFile>, Vec<u64>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = slot.try_get_cached() {
            return (existing, Vec::new());
        }

        let mut evicted_ids = Vec::new();
        while inner.open_ring.len() >= self.max_open_handles {
            if let Some(pack_id) = inner.evict_one_clock() {
                evicted_ids.push(pack_id);
            } else {
                break;
            }
        }

        {
            let mut guard = slot.handle.write().unwrap_or_else(PoisonError::into_inner);
            *guard = Some(Arc::clone(&opened));
        }
        slot.referenced.store(true, Ordering::Release);
        inner.open_ring.push(Arc::clone(slot));
        (opened, evicted_ids)
    }

    fn evict_paths(&self, pack_paths: &[PathBuf]) -> Vec<u64> {
        let mut evicted_ids = Vec::new();
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for path in pack_paths {
            if let Some(slot) = inner.by_path.remove(path) {
                inner.remove_from_ring(&slot);
                if let Some(pack_id) = slot.clear_handle() {
                    evicted_ids.push(pack_id);
                }
            }
        }
        evicted_ids
    }

    fn evict_slot(&self, slot: &Arc<PackHandleSlot>) -> Option<u64> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.remove_from_ring(slot);
        slot.clear_handle()
    }

    fn clear_all(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for slot in inner.open_ring.drain(..) {
            let _ = slot.clear_handle();
        }
        inner.by_path.clear();
        inner.clock_hand = 0;
    }

    fn open_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .open_ring
            .len()
    }
}

#[derive(Debug, Clone, Copy)]
struct MergedLocation {
    pack_slot: usize,
    hit: LookupHit,
}

/// Merged, sorted, fanout-accelerated index table for a single [`HashAlgorithm`].
#[derive(Debug)]
struct MergedAlgIndex {
    digest_len: usize,
    count: usize,
    fanout: [usize; FANOUT_LEN],
    digests: Vec<u8>,
    locations: Vec<MergedLocation>,
}

impl MergedAlgIndex {
    fn empty(alg: HashAlgorithm) -> Self {
        Self {
            digest_len: alg.len(),
            count: 0,
            fanout: [0; FANOUT_LEN],
            digests: Vec::new(),
            locations: Vec::new(),
        }
    }

    fn build(alg: HashAlgorithm, indexes: &[Arc<LoadedPackIndex>]) -> io::Result<Self> {
        let digest_len = alg.len();
        let mut total_entries: usize = 0;
        for idx in indexes {
            if idx.alg() == alg {
                total_entries = total_entries
                    .checked_add(idx.entry_count())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "merged index count overflow")
                    })?;
            }
        }
        if total_entries == 0 {
            return Ok(Self::empty(alg));
        }

        let mut entries: Vec<(&[u8], MergedLocation)> = Vec::with_capacity(total_entries);
        for (pack_slot, idx) in indexes.iter().enumerate() {
            if idx.alg() != alg {
                continue;
            }
            for i in 0..idx.entry_count() {
                let (digest, hit) = idx.entry_at(i)?;
                if digest.len() != digest_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "merged index digest length mismatch",
                    ));
                }
                entries.push((digest, MergedLocation { pack_slot, hit }));
            }
        }

        // Stable run-aware merge sort preserves lowest `pack_slot` order for duplicate digests.
        entries.sort_by(|a, b| a.0.cmp(b.0));

        let digests_cap = entries.len().checked_mul(digest_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "merged digest buffer overflow")
        })?;
        let mut digests = Vec::with_capacity(digests_cap);
        let mut locations = Vec::with_capacity(entries.len());
        let mut counts = [0usize; 256];
        let mut prev_digest: Option<&[u8]> = None;

        for (digest, loc) in entries {
            if prev_digest == Some(digest) {
                continue;
            }
            prev_digest = Some(digest);
            let first_byte = *digest.first().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "empty digest in pack index")
            })?;
            if let Some(bucket) = counts.get_mut(usize::from(first_byte)) {
                *bucket = bucket.saturating_add(1);
            }
            digests.extend_from_slice(digest);
            locations.push(loc);
        }

        let mut fanout = [0usize; FANOUT_LEN];
        let mut running: usize = 0;
        for (i, &c) in counts.iter().enumerate() {
            if let Some(slot) = fanout.get_mut(i) {
                *slot = running;
            }
            running = running.saturating_add(c);
        }
        if let Some(last) = fanout.get_mut(256) {
            *last = running;
        }

        Ok(Self {
            digest_len,
            count: locations.len(),
            fanout,
            digests,
            locations,
        })
    }

    fn lookup(&self, digest: &[u8]) -> Option<MergedLocation> {
        if self.count == 0 || digest.len() != self.digest_len {
            return None;
        }
        let first = usize::from(*digest.first()?);
        let mut lo = *self.fanout.get(first)?;
        let mut hi = *self.fanout.get(first.saturating_add(1))?;
        while lo < hi {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            let rec_start = mid.checked_mul(self.digest_len)?;
            let rec_end = rec_start.checked_add(self.digest_len)?;
            let rec_digest = self.digests.get(rec_start..rec_end)?;
            match rec_digest.cmp(digest) {
                CmpOrdering::Less => lo = mid.saturating_add(1),
                CmpOrdering::Greater => hi = mid,
                CmpOrdering::Equal => return self.locations.get(mid).copied(),
            }
        }
        None
    }
}

/// Immutable merged index snapshot shared by [`PackIndexState`],
/// [`PackIndexSnapshot`], and [`PackReadSnapshot`].
#[derive(Debug)]
struct MergedPackSnapshot {
    indexes: Arc<[Arc<LoadedPackIndex>]>,
    slots: Arc<[Arc<PackHandleSlot>]>,
    sha384: MergedAlgIndex,
    sha512: MergedAlgIndex,
}

impl MergedPackSnapshot {
    fn empty() -> Self {
        Self {
            indexes: Arc::from([]),
            slots: Arc::from([]),
            sha384: MergedAlgIndex::empty(HashAlgorithm::Sha384),
            sha512: MergedAlgIndex::empty(HashAlgorithm::Sha512),
        }
    }

    fn build(
        indexes: Arc<[Arc<LoadedPackIndex>]>,
        slots: Arc<[Arc<PackHandleSlot>]>,
    ) -> io::Result<Self> {
        let sha384 = MergedAlgIndex::build(HashAlgorithm::Sha384, &indexes)?;
        let sha512 = MergedAlgIndex::build(HashAlgorithm::Sha512, &indexes)?;
        Ok(Self {
            indexes,
            slots,
            sha384,
            sha512,
        })
    }

    fn alg_index(&self, alg: HashAlgorithm) -> &MergedAlgIndex {
        match alg {
            HashAlgorithm::Sha384 => &self.sha384,
            HashAlgorithm::Sha512 => &self.sha512,
        }
    }

    fn contains(&self, id: &ObjectId) -> bool {
        self.alg_index(id.alg()).lookup(id.digest()).is_some()
    }

    fn lookup_uncompressed_len(&self, id: &ObjectId) -> Option<u32> {
        self.alg_index(id.alg())
            .lookup(id.digest())
            .map(|loc| loc.hit.uncompressed_len())
    }

    fn lookup(&self, id: &ObjectId) -> Option<(&Arc<PackHandleSlot>, LookupHit)> {
        let loc = self.alg_index(id.alg()).lookup(id.digest())?;
        let slot = self.slots.get(loc.pack_slot)?;
        Some((slot, loc.hit))
    }

    fn pack_count(&self) -> usize {
        self.indexes.len()
    }

    fn count_unreachable(&self, reachable: &HashSet<ObjectId>) -> Result<u64, KernelError> {
        let mut total: u64 = 0;
        for idx in self.indexes.iter() {
            total = total.saturating_add(idx.count_unreachable(reachable)?);
        }
        Ok(total)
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

    /// Reads and verifies `id` from the cached packfiles, or returns `Ok(None)` if absent.
    #[doc(hidden)]
    pub fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, KernelError> {
        let Some(matched) = self.lookup_hit(id, true)? else {
            return Ok(None);
        };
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
            #[cfg(debug_assertions)]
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

        let evicted_pack_ids = if removed_any {
            self.handle_pool.evict_paths(&removed_packs)
        } else {
            Vec::new()
        };

        let next_merged = if added_or_modified || removed_any {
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
            Arc::new(MergedPackSnapshot::build(index_arc, slots)?)
        } else {
            Arc::clone(&current_state.merged)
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

    /// Looks up `id` in `snapshot` and reads its verified payload through this
    /// cache's bounded handle pool, or returns `Ok(None)` if not present.
    pub(crate) fn get_with_index_snapshot(
        &self,
        id: &ObjectId,
        snapshot: &PackIndexSnapshot,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        let Some((slot, hit)) = snapshot.merged.lookup(id) else {
            return Ok(None);
        };
        let pack = self.get_or_open_pack(slot, id)?;
        let bytes = pack::read_pack_entry_from_file(&pack, id, hit, Some(&self.delta_cache))?;
        Ok(Some(bytes))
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
        let opened = Arc::new(pack::open_verified_pack(&slot.pack_path, id)?);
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
