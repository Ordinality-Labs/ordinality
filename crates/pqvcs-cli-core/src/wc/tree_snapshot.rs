//! Owned snapshot tree-state handoff types shared between working-copy scan
//! and downstream command phases (such as `ord status`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::object::ObjectKind;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::wc::state::{Entry, FlatEntries, WcRecords};
use crate::wc::tree::{
    SubtreeConflictSummary, TreeCache, TreeStats, DEFAULT_BLOB_CACHE_BUDGET,
    DEFAULT_CONFLICT_SUMMARY_CACHE_CAPACITY, DEFAULT_MAX_CACHED_BLOB_BYTES,
    DEFAULT_STATS_CACHE_CAPACITY, DEFAULT_TREE_CACHE_CAPACITY,
};

/// Pure-Rust, zero-panic amortized-O(1) entry-capped LRU map.
#[derive(Clone)]
pub(super) struct BoundedLruMap<V> {
    pub(super) max_entries: usize,
    tick: u64,
    pub(super) entries: HashMap<ObjectId, (V, u64)>,
    order: VecDeque<(ObjectId, u64)>,
}

impl<V> BoundedLruMap<V> {
    pub(super) fn new(max_entries: usize) -> Self {
        Self::with_capacity(max_entries, 0)
    }

    pub(super) fn with_capacity(max_entries: usize, initial_capacity: usize) -> Self {
        let cap = initial_capacity.min(max_entries);
        Self {
            max_entries,
            tick: 0,
            entries: HashMap::with_capacity(cap),
            order: VecDeque::with_capacity(cap),
        }
    }

    pub(super) fn reserve(&mut self, additional: usize) {
        let target = additional.min(self.max_entries.saturating_sub(self.entries.len()));
        if target > 0 {
            self.entries.reserve(target);
            self.order.reserve(target);
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    pub(super) fn get(&mut self, id: &ObjectId) -> Option<&V> {
        let tick = self.next_tick();
        if let Some((_, last_used)) = self.entries.get_mut(id) {
            *last_used = tick;
            self.order.push_back((id.clone(), tick));
            self.compact_order_if_needed();
        }
        self.entries.get(id).map(|(value, _)| value)
    }

    pub(super) fn clone_or_with_capacity(&self, additional: usize) -> Self
    where
        V: Clone,
    {
        if self.entries.is_empty() {
            Self::with_capacity(self.max_entries, additional)
        } else {
            let mut cloned = self.clone();
            cloned.reserve(additional);
            cloned
        }
    }

    pub(super) fn insert(&mut self, id: ObjectId, value: V) {
        self.upsert_with(id, |_, _| value);
    }

    pub(super) fn upsert_with(
        &mut self,
        id: ObjectId,
        f: impl FnOnce(&ObjectId, Option<&mut V>) -> V,
    ) {
        if self.max_entries == 0 {
            return;
        }
        let tick = self.next_tick();
        if self.entries.len() < self.max_entries {
            match self.entries.entry(id) {
                std::collections::hash_map::Entry::Occupied(mut occ) => {
                    let key = occ.key().clone();
                    let (slot, last_used) = occ.get_mut();
                    *slot = f(&key, Some(slot));
                    *last_used = tick;
                    self.order.push_back((key, tick));
                }
                std::collections::hash_map::Entry::Vacant(vac) => {
                    let value = f(vac.key(), None);
                    self.order.push_back((vac.key().clone(), tick));
                    vac.insert((value, tick));
                }
            }
            self.compact_order_if_needed();
            return;
        }
        if let Some((slot, last_used)) = self.entries.get_mut(&id) {
            *slot = f(&id, Some(slot));
            *last_used = tick;
            self.order.push_back((id, tick));
            self.compact_order_if_needed();
            return;
        }
        while self.entries.len() >= self.max_entries {
            if !self.evict_one() {
                break;
            }
        }
        let value = f(&id, None);
        self.order.push_back((id.clone(), tick));
        self.entries.insert(id, (value, tick));
        self.compact_order_if_needed();
    }

    fn evict_one(&mut self) -> bool {
        while let Some((cand_id, cand_tick)) = self.order.pop_front() {
            if self
                .entries
                .get(&cand_id)
                .is_some_and(|(_, last_used)| *last_used == cand_tick)
            {
                self.entries.remove(&cand_id);
                return true;
            }
        }
        if let Some(oldest_id) = self
            .entries
            .iter()
            .min_by_key(|(_, (_, last_used))| *last_used)
            .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_id);
            return true;
        }
        false
    }

    fn compact_order_if_needed(&mut self) {
        let threshold = self.entries.len().saturating_mul(4).max(64);
        if self.order.len() <= threshold {
            return;
        }
        let mut live: Vec<(u64, ObjectId)> = self
            .entries
            .iter()
            .map(|(id, (_, last_used))| (*last_used, id.clone()))
            .collect();
        live.sort_unstable_by_key(|(last_used, _)| *last_used);
        self.order.clear();
        for (last_used, id) in live {
            self.order.push_back((id, last_used));
        }
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Owned, LRU-bounded decoded [`Tree`], object-kind probe, [`TreeStats`], and
/// conflict-summary cache exported from [`super::tree::TreeCache`] for reuse
/// across phases of a single command invocation.
#[derive(Clone)]
pub struct CachedTrees {
    pub(super) trees: BoundedLruMap<Option<Rc<Tree>>>,
    pub(super) kinds: BoundedLruMap<Option<ObjectKind>>,
    pub(super) stats: BoundedLruMap<Option<TreeStats>>,
    pub(super) dirty_stats_keys: HashSet<ObjectId>,
    pub(super) conflict_summaries: BoundedLruMap<SubtreeConflictSummary>,
}

impl CachedTrees {
    /// Creates an empty [`CachedTrees`] with default LRU capacities.
    pub fn empty() -> Self {
        Self {
            trees: BoundedLruMap::new(DEFAULT_TREE_CACHE_CAPACITY),
            kinds: BoundedLruMap::new(DEFAULT_TREE_CACHE_CAPACITY),
            stats: BoundedLruMap::new(DEFAULT_STATS_CACHE_CAPACITY),
            dirty_stats_keys: HashSet::new(),
            conflict_summaries: BoundedLruMap::new(DEFAULT_CONFLICT_SUMMARY_CACHE_CAPACITY),
        }
    }

    /// Number of cached [`Tree`] entries currently retained.
    pub fn len(&self) -> usize {
        self.trees.len()
    }

    /// Whether no decoded [`Tree`] entries are currently retained.
    pub fn is_empty(&self) -> bool {
        self.trees.len() == 0
    }

    /// Maximum entry capacity enforced by the underlying LRU map.
    pub fn max_entries(&self) -> usize {
        self.trees.max_entries
    }
}

impl std::fmt::Debug for CachedTrees {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedTrees")
            .field("len", &self.trees.len())
            .field("max_entries", &self.trees.max_entries)
            .field("kinds_len", &self.kinds.len())
            .field("stats_len", &self.stats.len())
            .field("dirty_stats_keys_len", &self.dirty_stats_keys.len())
            .field("conflict_summaries_len", &self.conflict_summaries.len())
            .finish()
    }
}

fn lru_maps_eq<V: PartialEq>(a: &BoundedLruMap<V>, b: &BoundedLruMap<V>) -> bool {
    a.max_entries == b.max_entries
        && a.entries.len() == b.entries.len()
        && a.entries.iter().all(|(id, (value, _))| {
            b.entries
                .get(id)
                .is_some_and(|(other_value, _)| value == other_value)
        })
}

impl PartialEq for CachedTrees {
    fn eq(&self, other: &Self) -> bool {
        lru_maps_eq(&self.trees, &other.trees)
            && lru_maps_eq(&self.kinds, &other.kinds)
            && lru_maps_eq(&self.stats, &other.stats)
            && self.dirty_stats_keys == other.dirty_stats_keys
            && lru_maps_eq(&self.conflict_summaries, &other.conflict_summaries)
    }
}

impl Eq for CachedTrees {}

/// Transaction-scoped decoded [`pqvcs_kernel::object::Blob`] payload cache
/// exported from [`super::tree::TreeCache`] for handoff across checkout
/// transaction barriers without retaining blob payloads in [`CachedTrees`].
#[derive(Clone, Default)]
pub struct CachedBlobs {
    pub(super) blobs: HashMap<ObjectId, Rc<[u8]>>,
    pub(super) blob_bytes: usize,
    pub(super) peak_blob_bytes: usize,
}

impl CachedBlobs {
    /// Creates an empty [`CachedBlobs`] cache.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns a cloned handle to a cached decoded blob payload, if present.
    pub fn get(&self, id: &ObjectId) -> Option<Rc<[u8]>> {
        self.blobs.get(id).cloned()
    }

    /// Number of cached decoded blob payloads currently retained.
    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    /// Whether no decoded blob payloads are currently retained.
    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    /// Current total decoded blob bytes retained.
    pub fn blob_bytes(&self) -> usize {
        self.blob_bytes
    }

    /// Peak total decoded blob bytes observed when this cache was populated.
    pub fn peak_blob_bytes(&self) -> usize {
        self.peak_blob_bytes
    }
}

impl std::fmt::Debug for CachedBlobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedBlobs")
            .field("len", &self.blobs.len())
            .field("blob_bytes", &self.blob_bytes)
            .field("peak_blob_bytes", &self.peak_blob_bytes)
            .finish()
    }
}

/// Policy controlling which optional fields of [`SnapshotTreeState`] a
/// working-copy scan materializes and retains for downstream command phases.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnapshotRetention {
    /// Retain [`SnapshotTreeState`] with [`CachedTrees`] (plus `view_id`,
    /// `view`, and `working_copy`).
    pub cached_trees: bool,
    /// Retain materialized [`FlatEntries`] for `ord status`.
    pub entries: bool,
    /// Compute and retain [`TreeAttrSummary`] entries for colocated Git export.
    pub attr_summaries: bool,
}

impl SnapshotRetention {
    /// Retain nothing (`snapshot_tree` will be `None`).
    pub const NONE: Self = Self {
        cached_trees: false,
        entries: false,
        attr_summaries: false,
    };

    /// Retain only [`CachedTrees`] (plus `view_id`, `view`, and `working_copy`),
    /// skipping both [`FlatEntries`] cloning and [`TreeAttrSummary`] passes.
    pub const CACHED_TREES: Self = Self {
        cached_trees: true,
        entries: false,
        attr_summaries: false,
    };

    /// Retain [`CachedTrees`] and [`FlatEntries`] for `ord status`, skipping
    /// [`TreeAttrSummary`] computation.
    pub const FOR_STATUS: Self = Self {
        cached_trees: true,
        entries: true,
        attr_summaries: false,
    };

    /// Retain [`CachedTrees`] and [`TreeAttrSummary`] for colocated Git export,
    /// skipping [`FlatEntries`] cloning.
    pub const FOR_COLOCATED_EXPORT: Self = Self {
        cached_trees: true,
        entries: false,
        attr_summaries: true,
    };

    /// Returns [`Self::FOR_COLOCATED_EXPORT`] when `colocated` is `true`, or
    /// [`Self::CACHED_TREES`] otherwise.
    #[inline]
    pub const fn for_colocated(colocated: bool) -> Self {
        if colocated {
            Self::FOR_COLOCATED_EXPORT
        } else {
            Self::CACHED_TREES
        }
    }

    /// Returns whether any [`SnapshotTreeState`] should be retained.
    #[inline]
    pub const fn retains_snapshot_tree(self) -> bool {
        self.cached_trees || self.entries || self.attr_summaries
    }

    /// Returns a copy with `attr_summaries` disabled (used on non-colocated repos).
    #[inline]
    pub const fn without_attr_summaries(mut self) -> Self {
        self.attr_summaries = false;
        self
    }
}

/// Precomputed root-level tree budget counts and `.gitattributes` entries
/// derived from a flat working-copy entry map without decoding unchanged
/// sibling directory `Tree` objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeAttrSummary {
    /// Expanded tree counts for budget validation.
    pub stats: TreeStats,
    /// Relative directory paths (empty for root) and blob IDs of
    /// `.gitattributes` files in deterministic DFS pre-order.
    pub attr_files: Vec<(Vec<u8>, ObjectId)>,
}

/// Zero-allocation sorted merge iterator over [`WcRecords`] overlaid with an
/// `entry_delta` (`Some(entry)` upsert, `None` delete).
struct MergedRecordEntries<'a> {
    records: std::iter::Peekable<crate::wc::state::WcRecordsIter<'a>>,
    delta: std::iter::Peekable<std::collections::btree_map::Iter<'a, Vec<u8>, Option<Entry>>>,
}

impl<'a> MergedRecordEntries<'a> {
    fn new(records: &'a WcRecords, delta: &'a BTreeMap<Vec<u8>, Option<Entry>>) -> Self {
        Self {
            records: records.iter().peekable(),
            delta: delta.iter().peekable(),
        }
    }
}

impl<'a> Iterator for MergedRecordEntries<'a> {
    type Item = (&'a [u8], EntryKind, &'a ObjectId);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            while let Some(&(_, rec)) = self.records.peek() {
                if rec.state.entry_ref().is_some() {
                    break;
                }
                let _ = self.records.next();
            }
            let cmp = match (self.records.peek(), self.delta.peek()) {
                (Some(&(rp, _)), Some(&(dp, _))) => rp.cmp(dp.as_slice()),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => return None,
            };
            match cmp {
                Ordering::Less => {
                    let (rp, rec) = self.records.next()?;
                    if let Some((kind, target)) = rec.state.entry_ref() {
                        return Some((rp, kind, target));
                    }
                }
                Ordering::Equal => {
                    let _ = self.records.next();
                    if let Some((dp, Some(entry))) = self.delta.next() {
                        return Some((dp.as_slice(), entry.kind, &entry.target));
                    }
                }
                Ordering::Greater => {
                    if let Some((dp, Some(entry))) = self.delta.next() {
                        return Some((dp.as_slice(), entry.kind, &entry.target));
                    }
                }
            }
        }
    }
}

impl TreeAttrSummary {
    /// Computes [`TreeAttrSummary`] directly from `entries` for a tree with no
    /// empty-directory markers.
    pub fn from_flat_entries(entries: &FlatEntries) -> Result<Self, CliError> {
        Self::from_sorted_entries(
            entries
                .iter()
                .map(|(path, entry)| (path, entry.kind, &entry.target)),
        )
    }

    /// Computes [`TreeAttrSummary`] directly from `records` without
    /// materializing [`FlatEntries`].
    pub fn from_wc_records(records: &WcRecords) -> Result<Self, CliError> {
        Self::from_wc_records_with_delta(records, None)
    }

    /// Computes [`TreeAttrSummary`] directly from `records` overlaid with an
    /// optional `entry_delta` (`Some(entry)` upsert, `None` delete) without
    /// materializing [`FlatEntries`].
    pub fn from_wc_records_with_delta(
        records: &WcRecords,
        entry_delta: Option<&BTreeMap<Vec<u8>, Option<Entry>>>,
    ) -> Result<Self, CliError> {
        match entry_delta {
            Some(delta) if !delta.is_empty() => {
                Self::from_sorted_entries(MergedRecordEntries::new(records, delta))
            }
            _ => Self::from_sorted_entries(
                records
                    .iter()
                    .filter_map(|(path, rec)| rec.state.entry_ref().map(|(k, t)| (path, k, t))),
            ),
        }
    }

    fn from_sorted_entries<'a>(
        entries: impl IntoIterator<Item = (&'a [u8], EntryKind, &'a ObjectId)>,
    ) -> Result<Self, CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        let mut total_entries: usize = 0;
        let mut total_path_bytes: usize = 0;
        let mut max_depth: usize = 0;
        let mut attr_files: Vec<(Vec<u8>, ObjectId)> = Vec::new();
        let mut prev_dir: &[u8] = b"";

        for (path, kind, target) in entries {
            if kind == EntryKind::Directory {
                return Err(exceeded("working-copy tree summary").into());
            }
            let dir_prefix = match path.iter().rposition(|&b| b == b'/') {
                Some(pos) => path.get(..pos).unwrap_or_default(),
                None => b"",
            };
            if dir_prefix != prev_dir && !dir_prefix.is_empty() {
                let mut prev_parts = if prev_dir.is_empty() {
                    None
                } else {
                    Some(prev_dir.split(|&b| b == b'/'))
                };
                let mut diverged = false;
                let mut depth: usize = 0;
                let mut prefix_len: usize = 0;
                for comp in dir_prefix.split(|&b| b == b'/') {
                    depth = depth
                        .checked_add(1)
                        .ok_or_else(|| exceeded("working-copy tree depth limit"))?;
                    if prefix_len > 0 {
                        prefix_len = prefix_len
                            .checked_add(1)
                            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
                    }
                    prefix_len = prefix_len
                        .checked_add(comp.len())
                        .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
                    if !diverged {
                        let prev_comp = prev_parts.as_mut().and_then(Iterator::next);
                        if prev_comp == Some(comp) {
                            continue;
                        }
                        diverged = true;
                    }
                    total_entries = total_entries
                        .checked_add(1)
                        .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
                    total_path_bytes = total_path_bytes
                        .checked_add(prefix_len)
                        .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
                    if depth > max_depth {
                        max_depth = depth;
                    }
                }
            }
            prev_dir = dir_prefix;

            total_entries = total_entries
                .checked_add(1)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            total_path_bytes = total_path_bytes
                .checked_add(path.len())
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;

            if matches!(kind, EntryKind::File | EntryKind::Executable) {
                if path == b".gitattributes" {
                    attr_files.push((Vec::new(), target.clone()));
                } else if let Some(dir) = path.strip_suffix(b"/.gitattributes") {
                    attr_files.push((dir.to_vec(), target.clone()));
                }
            }
        }

        let stats = TreeStats {
            entries: total_entries,
            path_bytes: total_path_bytes,
            max_depth,
            max_depth_exact: true,
        };
        stats.check_at(0, 0)?;

        attr_files.sort_by(|(a, _), (b, _)| {
            let a_parts = (!a.is_empty()).then(|| a.split(|&c| c == b'/'));
            let b_parts = (!b.is_empty()).then(|| b.split(|&c| c == b'/'));
            a_parts
                .into_iter()
                .flatten()
                .cmp(b_parts.into_iter().flatten())
        });

        Ok(Self { stats, attr_files })
    }
}

/// Working-copy tree state retained from a snapshot scan for downstream reuse
/// within the same command invocation (for example, `prepare` -> `status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotTreeState {
    /// Object ID of [`Self::view`] (must match `idx.current_view()` to reuse).
    pub view_id: ObjectId,
    /// Decoded current [`View`].
    pub view: View,
    /// Decoded working-copy [`Change`] (`view.working_copy`).
    pub working_copy: Change,
    /// Flattened working-copy entries under [`super::tree::EmptyDirs::Keep`],
    /// retained only when requested (for example by `ord status`).
    pub entries: Option<FlatEntries>,
    /// Whether [`Self::entries`] is guaranteed to contain no
    /// `EntryKind::Directory` entries (materialized from the directory-free
    /// [`crate::wc::state::WcState`] fast path).
    pub entries_directory_free: bool,
    /// Bounded decoded [`Tree`] cache populated during the snapshot scan.
    pub cached_trees: CachedTrees,
    /// Precomputed root tree stats and `.gitattributes` entries derived from
    /// flat working-copy state without decoding unchanged sibling subtrees.
    pub attr_summaries: Vec<(ObjectId, TreeAttrSummary)>,
}

impl<'a> TreeCache<'a> {
    /// Creates a [`TreeCache`] backed by `store`, seeded with decoded trees,
    /// subtree stats, and conflict summaries previously exported via
    /// [`Self::into_cached_trees`] while preserving their LRU bounds.
    pub fn with_cached_trees(store: &'a dyn ObjectStore, cached: CachedTrees) -> Self {
        Self::with_cached_trees_and_blob_budget(
            store,
            cached,
            DEFAULT_BLOB_CACHE_BUDGET,
            DEFAULT_MAX_CACHED_BLOB_BYTES,
        )
    }

    /// Creates a [`TreeCache`] backed by `store` with explicit decoded-blob
    /// budgets, seeded with decoded trees, object-kind probes, subtree stats,
    /// and conflict summaries previously exported via [`Self::into_cached_trees`]
    /// while preserving their LRU bounds.
    pub fn with_cached_trees_and_blob_budget(
        store: &'a dyn ObjectStore,
        cached: CachedTrees,
        blob_budget: usize,
        max_blob_bytes: usize,
    ) -> Self {
        let mut cache = Self::with_blob_budget(store, blob_budget, max_blob_bytes);
        cache.trees = cached.trees;
        cache.kinds = cached.kinds;
        cache.stats = cached.stats;
        cache.dirty_stats_keys = cached.dirty_stats_keys;
        cache.conflict_summaries = cached.conflict_summaries;
        cache
    }

    /// Creates a [`TreeCache`] backed by `store` with explicit decoded-blob
    /// budgets, seeded with both [`CachedTrees`] and transaction-scoped
    /// [`CachedBlobs`] previously exported via
    /// [`Self::into_cached_trees_and_blobs`].
    pub fn with_cached_trees_and_blobs(
        store: &'a dyn ObjectStore,
        cached_trees: CachedTrees,
        cached_blobs: CachedBlobs,
        blob_budget: usize,
        max_blob_bytes: usize,
    ) -> Self {
        let mut cache = Self::with_cached_trees_and_blob_budget(
            store,
            cached_trees,
            blob_budget,
            max_blob_bytes,
        );
        cache.blobs = cached_blobs.blobs;
        cache.blob_bytes = cached_blobs.blob_bytes;
        cache.peak_blob_bytes = cached_blobs.peak_blob_bytes;
        cache
    }

    /// Exports the bounded decoded [`Tree`], object-kind probe, [`TreeStats`],
    /// and conflict summary caches for reuse in a later phase of the same
    /// command invocation, dropping decoded blob payloads.
    pub fn into_cached_trees(self) -> CachedTrees {
        CachedTrees {
            trees: self.trees,
            kinds: self.kinds,
            stats: self.stats,
            dirty_stats_keys: self.dirty_stats_keys,
            conflict_summaries: self.conflict_summaries,
        }
    }

    /// Exports both [`CachedTrees`] and the transaction-scoped [`CachedBlobs`]
    /// handoff cache for reuse across checkout transaction barriers.
    pub fn into_cached_trees_and_blobs(self) -> (CachedTrees, CachedBlobs) {
        (
            CachedTrees {
                trees: self.trees,
                kinds: self.kinds,
                stats: self.stats,
                dirty_stats_keys: self.dirty_stats_keys,
                conflict_summaries: self.conflict_summaries,
            },
            CachedBlobs {
                blobs: self.blobs,
                blob_bytes: self.blob_bytes,
                peak_blob_bytes: self.peak_blob_bytes,
            },
        )
    }

    /// Returns a cached [`Tree`] without reading from the underlying store,
    /// updating its LRU recency on hit.
    pub fn get_cached(&mut self, id: &ObjectId) -> Option<Rc<Tree>> {
        match self.trees.get(id) {
            Some(Some(tree)) => Some(Rc::clone(tree)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EntryKind, FlatEntries, ObjectId, TreeAttrSummary};
    use crate::wc::state::Entry;
    use pqvcs_kernel::hash::HashAlgorithm;

    fn oid(tag: u8) -> ObjectId {
        ObjectId::from_digest(HashAlgorithm::Sha384, &[tag; 48]).unwrap()
    }

    fn file(tag: u8) -> Entry {
        Entry {
            kind: EntryKind::File,
            target: oid(tag),
        }
    }

    #[test]
    fn tree_attr_summary_matches_tree_stats_and_dfs_preorder() {
        let mut flat = FlatEntries::new();
        flat.insert(b".gitattributes", file(1));
        flat.insert(b"!foo/.gitattributes", file(2));
        flat.insert(b"a-b/.gitattributes", file(3));
        flat.insert(b"a/.gitattributes", file(4));
        flat.insert(b"a/b/.gitattributes", file(5));
        flat.insert(
            b"a/sym/.gitattributes",
            Entry {
                kind: EntryKind::Symlink,
                target: oid(6),
            },
        );
        flat.insert(b"d00/sub/file.txt", file(7));

        let summary = TreeAttrSummary::from_flat_entries(&flat).unwrap();

        // Distinct dirs: "!foo", "a-b", "a", "a/b", "a/sym", "d00", "d00/sub" (7 dirs)
        // Leaf entries: 7 -> total entries = 14, max_depth = 2.
        assert_eq!(summary.stats.entries, 14);
        assert_eq!(summary.stats.max_depth, 2);
        let expected_dirs: &[&[u8]] =
            &[b"!foo", b"a-b", b"a", b"a/b", b"a/sym", b"d00", b"d00/sub"];
        let expected_bytes: usize = flat
            .iter()
            .map(|(p, _)| p.len())
            .sum::<usize>()
            .saturating_add(expected_dirs.iter().map(|d| d.len()).sum::<usize>());
        assert_eq!(summary.stats.path_bytes, expected_bytes);

        // DFS pre-order: root "", then "!foo", then "a", "a/b", then "a-b".
        // Symlink ".gitattributes" under "a/sym" must be ignored.
        let expected_attrs = vec![
            (Vec::new(), oid(1)),
            (b"!foo".to_vec(), oid(2)),
            (b"a".to_vec(), oid(4)),
            (b"a/b".to_vec(), oid(5)),
            (b"a-b".to_vec(), oid(3)),
        ];
        assert_eq!(summary.attr_files, expected_attrs);
    }

    #[test]
    fn tree_attr_summary_rejects_directory_entries() {
        let mut flat = FlatEntries::new();
        flat.insert(
            b"empty",
            Entry {
                kind: EntryKind::Directory,
                target: oid(9),
            },
        );
        assert!(TreeAttrSummary::from_flat_entries(&flat).is_err());
    }
}

#[cfg(test)]
mod record_tests;
