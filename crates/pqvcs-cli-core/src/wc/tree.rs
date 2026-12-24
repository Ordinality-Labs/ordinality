//! Hierarchical tree building, flattening, diffing, and patching.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::{check_object, Blob, ObjectKind};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;

const MAX_ENTRIES: usize = 1_000_000;
const MAX_PATH_BYTES: usize = 128 << 20;
const MAX_DEPTH: usize = 256;
/// Default maximum number of decoded trees (and object-kind probes) retained
/// in a single [`TreeCache`] instance before least-recently-used eviction.
const DEFAULT_TREE_CACHE_CAPACITY: usize = 4_096;
/// Default maximum number of subtree conflict summaries retained in a single
/// [`TreeCache`] instance before least-recently-used eviction.
const DEFAULT_CONFLICT_SUMMARY_CACHE_CAPACITY: usize = 65_536;

/// Entry-count and path-byte budget for bounded Merkle tree traversals.
#[derive(Debug)]
pub struct TreeBudget {
    entries: usize,
    path_bytes: usize,
}

impl Default for TreeBudget {
    fn default() -> Self {
        Self {
            entries: MAX_ENTRIES,
            path_bytes: MAX_PATH_BYTES,
        }
    }
}

impl TreeBudget {
    /// Verifies that `depth` stays within the maximum tree nesting limit.
    pub fn check_depth(&self, depth: usize) -> Result<(), CliError> {
        if depth >= MAX_DEPTH {
            return Err(KernelError::from(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            })
            .into());
        }
        Ok(())
    }

    /// Charges `tree` entries and path bytes against the remaining budget.
    pub fn enter(&mut self, tree: &Tree, prefix: &[u8]) -> Result<(), CliError> {
        let depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        self.enter_raw(
            depth,
            prefix.len(),
            tree.entries().iter().map(|entry| entry.name.len()),
        )
    }

    /// Accounts for raw entry name lengths at `depth` and `prefix_len`.
    pub fn enter_raw<I>(
        &mut self,
        depth: usize,
        prefix_len: usize,
        name_lens: I,
    ) -> Result<(), CliError>
    where
        I: IntoIterator<Item = usize>,
    {
        self.check_depth(depth)?;
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        for name_len in name_lens {
            self.entries = self
                .entries
                .checked_sub(1)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            self.path_bytes = self
                .path_bytes
                .checked_sub(sep_prefix_len.saturating_add(name_len))
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }

    /// Validates and charges aggregated [`TreeStats`] mounted at `depth` and
    /// `prefix_len` against the remaining budget.
    pub fn charge_stats(
        &mut self,
        depth: usize,
        prefix_len: usize,
        stats: TreeStats,
    ) -> Result<(), CliError> {
        self.check_depth(depth.saturating_add(stats.max_depth))?;
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        self.entries = self
            .entries
            .checked_sub(stats.entries)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        let total_path_bytes = stats
            .entries
            .checked_mul(sep_prefix_len)
            .and_then(|extra| extra.checked_add(stats.path_bytes))
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        self.path_bytes = self
            .path_bytes
            .checked_sub(total_path_bytes)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        Ok(())
    }
}

/// Aggregated expanded-tree counts for one tree node, used for O(unique nodes)
/// DAG budget validation before performing per-path I/O.
#[derive(Clone, Copy, Debug, Default)]
pub struct TreeStats {
    entries: usize,
    path_bytes: usize,
    max_depth: usize,
}

impl TreeStats {
    /// Merges one entry (and optional child subtree stats) into this node's stats.
    pub fn add_entry(&mut self, name_len: usize, child: Option<Self>) -> Result<(), CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if let Some(child) = child {
            let child_depth = child
                .max_depth
                .checked_add(1)
                .filter(|&d| d < MAX_DEPTH)
                .ok_or_else(|| exceeded("working-copy tree depth limit"))?;
            if child_depth > self.max_depth {
                self.max_depth = child_depth;
            }
        }
        self.entries = self
            .entries
            .checked_add(1)
            .filter(|&n| n <= MAX_ENTRIES)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        self.path_bytes = self
            .path_bytes
            .checked_add(name_len)
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        if let Some(child) = child {
            self.entries = self
                .entries
                .checked_add(child.entries)
                .filter(|&n| n <= MAX_ENTRIES)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            self.path_bytes = child
                .entries
                .checked_mul(name_len.saturating_add(1))
                .and_then(|extra| extra.checked_add(child.path_bytes))
                .and_then(|total| self.path_bytes.checked_add(total))
                .filter(|&n| n <= MAX_PATH_BYTES)
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }

    /// Validates these stats when mounted at `depth` and `prefix_len`.
    pub fn check_at(self, depth: usize, prefix_len: usize) -> Result<(), CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if depth.saturating_add(self.max_depth) >= MAX_DEPTH {
            return Err(exceeded("working-copy tree depth limit").into());
        }
        if self.entries > MAX_ENTRIES {
            return Err(exceeded("working-copy tree entry limit").into());
        }
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        self.entries
            .checked_mul(sep_prefix_len)
            .and_then(|extra| extra.checked_add(self.path_bytes))
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        Ok(())
    }
}

/// Validates that the expanded Ordinality tree rooted at `root_id` fits within
/// [`TreeBudget`] in O(unique trees) using post-order DAG memoization, caching
/// decoded [`Tree`] objects in `cache` for subsequent traversals.
pub fn validate_ord_tree_budget_cached(
    cache: &mut TreeCache<'_>,
    root_id: &ObjectId,
    prefix: &[u8],
) -> Result<(), CliError> {
    struct Frame {
        id: ObjectId,
        parent_name_len: Option<usize>,
        depth: usize,
        stats: TreeStats,
        pending_dirs: Vec<(usize, ObjectId)>,
    }

    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    let budget = TreeBudget::default();
    let enter = |cache: &mut TreeCache<'_>,
                 id: ObjectId,
                 parent_name_len: Option<usize>,
                 depth: usize|
     -> Result<Frame, CliError> {
        budget.check_depth(depth)?;
        let tree = cache.load(&id)?;
        let mut stats = TreeStats::default();
        let mut pending_dirs = Vec::new();
        for entry in tree.entries() {
            if entry.kind == EntryKind::Directory {
                pending_dirs.push((entry.name.len(), entry.target.clone()));
            } else {
                stats.add_entry(entry.name.len(), None)?;
            }
        }
        pending_dirs.reverse();
        Ok(Frame {
            id,
            parent_name_len,
            depth,
            stats,
            pending_dirs,
        })
    };

    let mut memo: HashMap<ObjectId, TreeStats> = HashMap::new();
    let mut stack = vec![enter(cache, root_id.clone(), None, initial_depth)?];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Ok(());
            };
            while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                if let Some(&child_stats) = memo.get(&child_id) {
                    frame.stats.add_entry(name_len, Some(child_stats))?;
                    continue;
                }
                next_child = Some((name_len, child_id, child_depth));
                break;
            }
        }
        if let Some((name_len, child_id, child_depth)) = next_child {
            stack.push(enter(cache, child_id, Some(name_len), child_depth)?);
            continue;
        }
        let Some(frame) = stack.pop() else {
            return Ok(());
        };
        memo.insert(frame.id, frame.stats);
        if let Some(parent) = stack.last_mut() {
            if let Some(name_len) = frame.parent_name_len {
                parent.stats.add_entry(name_len, Some(frame.stats))?;
            }
        } else {
            frame.stats.check_at(initial_depth, prefix.len())?;
            return Ok(());
        }
    }
}

/// Controls whether empty directories are omitted or kept during tree flattening.
#[derive(Debug, Clone, Copy)]
pub enum EmptyDirs {
    /// Omit empty directory entries.
    Omit,
    /// Preserve empty directory entries.
    Keep,
}

/// The Tree's entries by path, directories expanded. Submodules and directory
/// entries that do not target a Tree stay single entries and can be marked opaque.
pub fn flatten(
    store: &dyn ObjectStore,
    tree: &Tree,
    out: &mut BTreeMap<Vec<u8>, Entry>,
    opaque: Option<&mut Vec<Vec<u8>>>,
    empty_dirs: EmptyDirs,
) -> Result<(), CliError> {
    flatten_at(
        store,
        tree,
        b"",
        Some(out),
        opaque,
        empty_dirs,
        &mut TreeBudget::default(),
    )
}

#[cfg(test)]
pub(super) fn validate(store: &dyn ObjectStore, root: &Tree) -> Result<(), CliError> {
    flatten_at(
        store,
        root,
        b"",
        None,
        None,
        EmptyDirs::Omit,
        &mut TreeBudget::default(),
    )
}

fn flatten_at(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &[u8],
    mut out: Option<&mut BTreeMap<Vec<u8>, Entry>>,
    mut opaque: Option<&mut Vec<Vec<u8>>>,
    empty_dirs: EmptyDirs,
    budget: &mut TreeBudget,
) -> Result<(), CliError> {
    budget.enter(tree, prefix)?;
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        if entry.kind == EntryKind::Directory {
            if let Ok(sub) = Tree::decode(&store.get(&entry.target)?) {
                if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                    flatten_at(
                        store,
                        &sub,
                        &path,
                        out.as_deref_mut(),
                        opaque.as_deref_mut(),
                        empty_dirs,
                        budget,
                    )?;
                    continue;
                }
            }
        }
        if matches!(entry.kind, EntryKind::Directory | EntryKind::Submodule) {
            if let Some(opaque) = opaque.as_deref_mut() {
                opaque.push(path.clone());
            }
        }
        if let Some(out) = out.as_deref_mut() {
            out.insert(
                path,
                Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                },
            );
        }
    }
    Ok(())
}

/// Stores the [`Tree`] objects for `entries` (sorted, `/`-separated paths,
/// with no path below another's entry) bottom-up in `store` and returns the
/// root tree's [`ObjectId`], enforcing [`TreeBudget`] inline.
pub fn build_tree(
    store: &dyn ObjectStore,
    entries: &BTreeMap<Vec<u8>, Entry>,
) -> Result<ObjectId, CliError> {
    let list: Vec<(&[u8], &Entry)> = entries.iter().map(|(p, e)| (p.as_slice(), e)).collect();
    let mut budget = TreeBudget::default();
    build_level(store, &list, 0, 0, &mut budget)
}

fn build_level(
    store: &dyn ObjectStore,
    entries: &[(&[u8], &Entry)],
    depth: usize,
    prefix_len: usize,
    budget: &mut TreeBudget,
) -> Result<ObjectId, CliError> {
    budget.check_depth(depth)?;
    let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
    let mut out = Vec::new();
    let mut rest = entries;
    while let Some((&(path, entry), tail)) = rest.split_first() {
        let Some(cut) = path.iter().position(|&b| b == b'/') else {
            budget.enter_raw(depth, prefix_len, [path.len()])?;
            out.push(TreeEntry {
                name: path.to_vec(),
                kind: entry.kind,
                target: entry.target.clone(),
            });
            rest = tail;
            continue;
        };
        let name = path.get(..cut).unwrap_or_default();
        budget.enter_raw(depth, prefix_len, [name.len()])?;
        // Paths below `name/` are contiguous in sorted order.
        let n = rest
            .iter()
            .take_while(|(p, _)| p.get(..cut) == Some(name) && p.get(cut) == Some(&b'/'))
            .count();
        let (group, tail) = rest.split_at_checked(n).unwrap_or((rest, &[]));
        let sub: Vec<(&[u8], &Entry)> = group
            .iter()
            .map(|&(p, e)| (p.get(cut.saturating_add(1)..).unwrap_or_default(), e))
            .collect();
        let child_prefix_len = sep_prefix_len.saturating_add(name.len());
        out.push(TreeEntry {
            name: name.to_vec(),
            kind: EntryKind::Directory,
            target: build_level(
                store,
                &sub,
                depth.saturating_add(1),
                child_prefix_len,
                budget,
            )?,
        });
        rest = tail;
    }
    let tree = Tree::new(out)?;
    Ok(store.put(&tree.encode()?)?)
}

/// The before/after flattened entries for one path whose state changed between
/// two trees under [`EmptyDirs::Keep`] semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeDiffEntry {
    /// Entry present in the before tree, if any.
    pub old: Option<Entry>,
    /// Entry present in the after tree, if any.
    pub new: Option<Entry>,
}

/// Classification of one [`TreeEntry`] during traversal.
#[derive(Debug)]
pub enum EntryClass {
    /// A directory entry whose target decoded as an expandable [`Tree`].
    ExpandedDir(Rc<Tree>),
    /// A non-directory leaf or opaque directory entry.
    Leaf,
}

fn tree_entry_to_entry(entry: &TreeEntry) -> Entry {
    Entry {
        kind: entry.kind,
        target: entry.target.clone(),
    }
}

fn has_path_under(paths: &BTreeSet<Vec<u8>>, prefix: &[u8]) -> bool {
    let mut dir_prefix = Vec::with_capacity(prefix.len().saturating_add(1));
    dir_prefix.extend_from_slice(prefix);
    dir_prefix.push(b'/');
    paths
        .range((
            std::ops::Bound::Included(dir_prefix.clone()),
            std::ops::Bound::Unbounded,
        ))
        .next()
        .is_some_and(|other| other.starts_with(&dir_prefix))
}

/// Result of inspecting a target object via [`TreeCache::inspect_object`].
#[derive(Debug, Clone)]
pub enum CachedObject {
    /// Target decoded as a [`Tree`].
    Tree(Rc<Tree>),
    /// Target was another object kind (or unknown).
    Other(Option<ObjectKind>),
}

/// One incremental mutation applied by [`TreeCache::splice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreePatch {
    /// Insert or replace the entry at this path (leaf or subtree `TreeEntry`).
    Set(Entry),
    /// Remove the entry (leaf or entire subtree) at this path.
    Remove,
}

enum BaseTree {
    Inherit,
    Empty,
    Override(ObjectId),
}

enum PatchNode {
    Replace(Option<Entry>),
    Dir {
        base: BaseTree,
        children: BTreeMap<Vec<u8>, PatchNode>,
    },
}

impl PatchNode {
    fn has_any_set(&self) -> bool {
        match self {
            Self::Replace(Some(_)) => true,
            Self::Replace(None) => false,
            Self::Dir { children, .. } => children.values().any(Self::has_any_set),
        }
    }
}

/// Pure-Rust, zero-panic amortized-O(1) entry-capped LRU map.
struct BoundedLruMap<V> {
    max_entries: usize,
    tick: u64,
    entries: HashMap<ObjectId, (V, u64)>,
    order: VecDeque<(ObjectId, u64)>,
}

impl<V> BoundedLruMap<V> {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            tick: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn get(&mut self, id: &ObjectId) -> Option<&V> {
        let tick = self.next_tick();
        if let Some((_, last_used)) = self.entries.get_mut(id) {
            *last_used = tick;
            self.order.push_back((id.clone(), tick));
            self.compact_order_if_needed();
        }
        self.entries.get(id).map(|(value, _)| value)
    }

    fn insert(&mut self, id: ObjectId, value: V) {
        if self.max_entries == 0 {
            return;
        }
        let tick = self.next_tick();
        if let Some((slot, last_used)) = self.entries.get_mut(&id) {
            *slot = value;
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

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Default total decoded-blob byte budget retained by [`TreeCache`] for
/// planning-to-staging handoff (32 MiB).
pub const DEFAULT_BLOB_CACHE_BUDGET: usize = 32 * 1024 * 1024;

/// Default maximum decoded size of a single [`Blob`] retained by [`TreeCache`]
/// (1 MiB, matching the small-file chunking threshold).
pub const DEFAULT_MAX_CACHED_BLOB_BYTES: usize = 1024 * 1024;

/// Cached conflict summary for a decoded directory subtree.
#[derive(Clone, Copy, Debug)]
pub(super) enum SubtreeConflictSummary {
    /// Subtree contains at least one [`EntryKind::Conflict`] entry.
    Conflicted,
    /// Full subtree is conflict-free with aggregated [`TreeStats`].
    Clean(TreeStats),
}

/// Caches decoded [`Tree`] objects across structural diffs and path lookups so
/// untouched subtrees are skipped in O(1) and shared ancestors are decoded once,
/// while bounding memory with least-recently-used eviction.
/// Also retains a byte-budgeted cache of verified decoded [`Blob`] payloads
/// inspected during checkout planning for Step 4 staging handoff.
pub struct TreeCache<'a> {
    store: &'a dyn ObjectStore,
    trees: BoundedLruMap<Option<Rc<Tree>>>,
    kinds: BoundedLruMap<Option<ObjectKind>>,
    conflict_summaries: BoundedLruMap<SubtreeConflictSummary>,
    blobs: HashMap<ObjectId, Rc<[u8]>>,
    blob_bytes: usize,
    blob_budget: usize,
    max_blob_bytes: usize,
    peak_blob_bytes: usize,
}

impl std::fmt::Debug for TreeCache<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeCache")
            .field("cached_trees", &self.trees.len())
            .field("cached_kinds", &self.kinds.len())
            .field("cached_conflict_summaries", &self.conflict_summaries.len())
            .field("cached_blobs", &self.blobs.len())
            .finish()
    }
}

impl<'a> TreeCache<'a> {
    /// Creates an empty [`TreeCache`] backed by `store`.
    pub fn new(store: &'a dyn ObjectStore) -> Self {
        Self::with_blob_budget(
            store,
            DEFAULT_BLOB_CACHE_BUDGET,
            DEFAULT_MAX_CACHED_BLOB_BYTES,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_max_entries(store: &'a dyn ObjectStore, max_entries: usize) -> Self {
        Self {
            store,
            trees: BoundedLruMap::new(max_entries),
            kinds: BoundedLruMap::new(max_entries),
            conflict_summaries: BoundedLruMap::new(max_entries),
            blobs: HashMap::new(),
            blob_bytes: 0,
            blob_budget: DEFAULT_BLOB_CACHE_BUDGET,
            max_blob_bytes: DEFAULT_MAX_CACHED_BLOB_BYTES,
            #[cfg(test)]
            peak_blob_bytes: 0,
        }
    }

    /// Creates an empty cache backed by `store` with explicit decoded-blob budgets.
    pub fn with_blob_budget(
        store: &'a dyn ObjectStore,
        blob_budget: usize,
        max_blob_bytes: usize,
    ) -> Self {
        Self {
            store,
            trees: BoundedLruMap::new(DEFAULT_TREE_CACHE_CAPACITY),
            kinds: BoundedLruMap::new(DEFAULT_TREE_CACHE_CAPACITY),
            conflict_summaries: BoundedLruMap::new(DEFAULT_CONFLICT_SUMMARY_CACHE_CAPACITY),
            blobs: HashMap::new(),
            blob_bytes: 0,
            blob_budget,
            max_blob_bytes,
            peak_blob_bytes: 0,
        }
    }

    pub(super) fn conflict_summary(&mut self, id: &ObjectId) -> Option<SubtreeConflictSummary> {
        self.conflict_summaries.get(id).copied()
    }

    pub(super) fn insert_conflict_summary(
        &mut self,
        id: ObjectId,
        summary: SubtreeConflictSummary,
    ) {
        self.conflict_summaries.insert(id, summary);
    }

    /// Returns a cloned handle to a cached decoded [`Blob`] payload, if present.
    pub fn get_blob(&self, id: &ObjectId) -> Option<Rc<[u8]>> {
        self.blobs.get(id).cloned()
    }

    /// Removes and returns a cached decoded [`Blob`] payload, freeing its
    /// accounted bytes from the handoff budget.
    pub fn take_blob(&mut self, id: &ObjectId) -> Option<Rc<[u8]>> {
        let bytes = self.blobs.remove(id)?;
        self.blob_bytes = self.blob_bytes.saturating_sub(bytes.len());
        Some(bytes)
    }

    /// Drops any cached [`Blob`] entries for which `keep` returns `false`,
    /// releasing their accounted bytes immediately.
    pub fn retain_blobs(&mut self, mut keep: impl FnMut(&ObjectId) -> bool) {
        let mut kept_bytes = 0usize;
        self.blobs.retain(|id, bytes| {
            if keep(id) {
                kept_bytes = kept_bytes.saturating_add(bytes.len());
                true
            } else {
                false
            }
        });
        self.blob_bytes = kept_bytes;
    }

    /// Current total decoded [`Blob`] bytes retained in the handoff cache.
    pub fn blob_bytes(&self) -> usize {
        self.blob_bytes
    }

    /// Peak total decoded [`Blob`] bytes observed in the handoff cache.
    pub fn peak_blob_bytes(&self) -> usize {
        self.peak_blob_bytes
    }

    /// Returns the underlying object store backing this cache.
    pub fn store(&self) -> &'a dyn ObjectStore {
        self.store
    }

    /// Caches a newly constructed [`Tree`] object under its [`ObjectId`].
    pub fn insert(&mut self, id: ObjectId, tree: Rc<Tree>) {
        self.trees.insert(id, Some(tree));
    }

    /// Loads and caches a required [`Tree`] object, returning a decode error if
    /// the object is not a valid canonical tree.
    pub fn load(&mut self, id: &ObjectId) -> Result<Rc<Tree>, CliError> {
        if let Some(Some(tree)) = self.trees.get(id) {
            return Ok(Rc::clone(tree));
        }
        let tree = Rc::new(Tree::decode(&self.store.get(id)?).map_err(KernelError::from)?);
        self.trees.insert(id.clone(), Some(Rc::clone(&tree)));
        Ok(tree)
    }

    /// Attempts to load and cache a [`Tree`] object. Store read errors are
    /// propagated; non-tree payloads are cached as `None` to match [`flatten`].
    pub fn try_load(&mut self, id: &ObjectId) -> Result<Option<Rc<Tree>>, CliError> {
        if let Some(cached) = self.trees.get(id) {
            return Ok(cached.clone());
        }
        let bytes = self.store.get(id)?;
        match Tree::decode(&bytes) {
            Ok(tree) => {
                let tree = Rc::new(tree);
                self.trees.insert(id.clone(), Some(Rc::clone(&tree)));
                Ok(Some(tree))
            }
            Err(_) => {
                self.trees.insert(id.clone(), None);
                Ok(None)
            }
        }
    }

    /// Loads and caches a [`Tree`] object when `id` carries the [`Tree`] domain
    /// tag, returning `Ok(None)` for non-tree objects and propagating decode
    /// errors for damaged tree-tagged objects.
    pub fn load_if_tree(&mut self, id: &ObjectId) -> Result<Option<Rc<Tree>>, CliError> {
        if let Some(cached) = self.trees.get(id) {
            return Ok(cached.clone());
        }
        let bytes = self.store.get(id)?;
        match Tree::decode(&bytes) {
            Ok(tree) => {
                let tree = Rc::new(tree);
                self.trees.insert(id.clone(), Some(Rc::clone(&tree)));
                Ok(Some(tree))
            }
            Err(_)
                if !bytes
                    .strip_prefix(Tree::TAG.name().as_bytes())
                    .is_some_and(|rest| rest.first() == Some(&0)) =>
            {
                self.trees.insert(id.clone(), None);
                Ok(None)
            }
            Err(e) => Err(KernelError::from(e).into()),
        }
    }

    /// Reads and validates an object once, returning either a cached [`Tree`]
    /// or its [`ObjectKind`] (`None` for an unknown record tag).
    pub fn inspect_object(&mut self, id: &ObjectId) -> Result<CachedObject, CliError> {
        if let Some(Some(tree)) = self.trees.get(id) {
            return Ok(CachedObject::Tree(Rc::clone(tree)));
        }
        if let Some(&kind) = self.kinds.get(id) {
            return Ok(CachedObject::Other(kind));
        }
        let bytes = self.store.get(id)?;
        let is_tree_tag = bytes
            .strip_prefix(Tree::TAG.name().as_bytes())
            .is_some_and(|rest| rest.first() == Some(&0));
        if is_tree_tag {
            let tree = Rc::new(Tree::decode(&bytes).map_err(KernelError::from)?);
            self.trees.insert(id.clone(), Some(Rc::clone(&tree)));
            return Ok(CachedObject::Tree(tree));
        }
        let kind = match check_object(&bytes) {
            Ok(k) => Some(k),
            Err(DecodeError::UnknownRecord { .. }) => None,
            Err(e) => return Err(KernelError::from(e).into()),
        };
        if kind == Some(ObjectKind::Blob) && !self.blobs.contains_key(id) {
            let header_len = Blob::TAG.name().len().saturating_add(5);
            let est_len = bytes.len().saturating_sub(header_len);
            if est_len <= self.max_blob_bytes
                && self.blob_bytes.saturating_add(est_len) <= self.blob_budget
            {
                if let Ok(blob) = Blob::decode(&bytes) {
                    let len = blob.content.len();
                    if len <= self.max_blob_bytes
                        && self.blob_bytes.saturating_add(len) <= self.blob_budget
                    {
                        self.blob_bytes = self.blob_bytes.saturating_add(len);
                        self.peak_blob_bytes = self.peak_blob_bytes.max(self.blob_bytes);
                        self.blobs.insert(id.clone(), Rc::from(blob.content));
                    }
                }
            }
        }
        self.trees.insert(id.clone(), None);
        self.kinds.insert(id.clone(), kind);
        Ok(CachedObject::Other(kind))
    }

    /// Classifies `entry` under [`EmptyDirs::Keep`] semantics.
    pub fn classify_entry(&mut self, entry: &TreeEntry) -> Result<EntryClass, CliError> {
        self.classify_entry_with(entry, EmptyDirs::Keep)
    }

    fn classify_entry_with(
        &mut self,
        entry: &TreeEntry,
        empty_dirs: EmptyDirs,
    ) -> Result<EntryClass, CliError> {
        if entry.kind != EntryKind::Directory {
            return Ok(EntryClass::Leaf);
        }
        if let Some(sub) = self.try_load(&entry.target)? {
            if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                return Ok(EntryClass::ExpandedDir(sub));
            }
        }
        Ok(EntryClass::Leaf)
    }

    /// Structurally diffs two root trees under [`EmptyDirs::Keep`] semantics,
    /// skipping subtrees whose `kind` and `target` match in O(1).
    pub fn diff_trees(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        self.diff_trees_with(old_root, new_root, EmptyDirs::Keep)
    }

    /// Structurally diffs two root trees under the requested [`EmptyDirs`]
    /// semantics, skipping subtrees whose `kind` and `target` match in O(1).
    pub fn diff_trees_with(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        empty_dirs: EmptyDirs,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        let mut out = BTreeMap::new();
        if old_root == new_root {
            return Ok(out);
        }
        let old = self.load(old_root)?;
        let new = self.load(new_root)?;
        let budget = TreeBudget::default();
        self.diff_trees_at(
            &old,
            &new,
            b"",
            0,
            empty_dirs,
            &budget,
            &mut |path, diff| {
                out.insert(path, diff);
            },
        )?;
        Ok(out)
    }

    /// Collects every leaf entry in `root` as an added [`TreeDiffEntry`]
    /// (`old: None, new: Some(...)`) under the requested [`EmptyDirs`]
    /// semantics. Used for diffing parentless root revisions against an empty
    /// tree.
    pub fn diff_from_empty_with(
        &mut self,
        root: &ObjectId,
        empty_dirs: EmptyDirs,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        let mut out = BTreeMap::new();
        let tree = self.load(root)?;
        let budget = TreeBudget::default();
        self.collect_tree_leaves(
            &tree,
            b"",
            0,
            true,
            empty_dirs,
            &budget,
            &mut |path, diff| {
                out.insert(path, diff);
            },
        )?;
        Ok(out)
    }

    /// Structurally diffs two root trees under [`EmptyDirs::Keep`] semantics,
    /// inserting every changed path into `out`.
    pub fn diff_paths_into(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        out: &mut BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        self.diff_entries_into(old_root, new_root, &mut |path, _| {
            out.insert(path);
        })
    }

    /// Structurally diffs two root trees under [`EmptyDirs::Keep`] semantics,
    /// invoking `emit` for each changed path and its before/after leaf entry.
    pub fn diff_entries_into<F>(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        if old_root == new_root {
            return Ok(());
        }
        let old = self.load(old_root)?;
        let new = self.load(new_root)?;
        let budget = TreeBudget::default();
        self.diff_trees_at(&old, &new, b"", 0, EmptyDirs::Keep, &budget, emit)
    }

    /// Inserts every leaf path present in `root` into `out`.
    pub fn collect_paths_into(
        &mut self,
        root: &ObjectId,
        out: &mut BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        let tree = self.load(root)?;
        let budget = TreeBudget::default();
        self.collect_tree_leaves(
            &tree,
            b"",
            0,
            true,
            EmptyDirs::Keep,
            &budget,
            &mut |path, _| {
                out.insert(path);
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_tree_leaves<F>(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        budget.check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            match self.classify_entry_with(entry, empty_dirs)? {
                EntryClass::ExpandedDir(sub) => {
                    self.collect_tree_leaves(
                        &sub,
                        &path,
                        child_depth,
                        is_new,
                        empty_dirs,
                        budget,
                        emit,
                    )?;
                }
                EntryClass::Leaf => {
                    let leaf = tree_entry_to_entry(entry);
                    let diff = if is_new {
                        TreeDiffEntry {
                            old: None,
                            new: Some(leaf),
                        }
                    } else {
                        TreeDiffEntry {
                            old: Some(leaf),
                            new: None,
                        }
                    };
                    emit(path, diff);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_entry_leaves<F>(
        &mut self,
        entry: &TreeEntry,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        let path = join(prefix, &entry.name);
        match self.classify_entry_with(entry, empty_dirs)? {
            EntryClass::ExpandedDir(sub) => self.collect_tree_leaves(
                &sub,
                &path,
                depth.saturating_add(1),
                is_new,
                empty_dirs,
                budget,
                emit,
            ),
            EntryClass::Leaf => {
                let leaf = tree_entry_to_entry(entry);
                let diff = if is_new {
                    TreeDiffEntry {
                        old: None,
                        new: Some(leaf),
                    }
                } else {
                    TreeDiffEntry {
                        old: Some(leaf),
                        new: None,
                    }
                };
                emit(path, diff);
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn diff_trees_at<F>(
        &mut self,
        old: &Tree,
        new: &Tree,
        prefix: &[u8],
        depth: usize,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        budget.check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut old_entries = old.entries().iter().peekable();
        let mut new_entries = new.entries().iter().peekable();

        while let (Some(&old_entry), Some(&new_entry)) = (old_entries.peek(), new_entries.peek()) {
            match old_entry.name.cmp(&new_entry.name) {
                Ordering::Less => {
                    old_entries.next();
                    self.collect_entry_leaves(
                        old_entry, prefix, depth, false, empty_dirs, budget, emit,
                    )?;
                }
                Ordering::Greater => {
                    new_entries.next();
                    self.collect_entry_leaves(
                        new_entry, prefix, depth, true, empty_dirs, budget, emit,
                    )?;
                }
                Ordering::Equal => {
                    old_entries.next();
                    new_entries.next();
                    if old_entry.kind == new_entry.kind && old_entry.target == new_entry.target {
                        continue;
                    }
                    let path = join(prefix, &old_entry.name);
                    match (
                        self.classify_entry_with(old_entry, empty_dirs)?,
                        self.classify_entry_with(new_entry, empty_dirs)?,
                    ) {
                        (EntryClass::ExpandedDir(old_sub), EntryClass::ExpandedDir(new_sub)) => {
                            self.diff_trees_at(
                                &old_sub,
                                &new_sub,
                                &path,
                                child_depth,
                                empty_dirs,
                                budget,
                                emit,
                            )?;
                        }
                        (EntryClass::ExpandedDir(old_sub), EntryClass::Leaf) => {
                            emit(
                                path.clone(),
                                TreeDiffEntry {
                                    old: None,
                                    new: Some(tree_entry_to_entry(new_entry)),
                                },
                            );
                            self.collect_tree_leaves(
                                &old_sub,
                                &path,
                                child_depth,
                                false,
                                empty_dirs,
                                budget,
                                emit,
                            )?;
                        }
                        (EntryClass::Leaf, EntryClass::ExpandedDir(new_sub)) => {
                            emit(
                                path.clone(),
                                TreeDiffEntry {
                                    old: Some(tree_entry_to_entry(old_entry)),
                                    new: None,
                                },
                            );
                            self.collect_tree_leaves(
                                &new_sub,
                                &path,
                                child_depth,
                                true,
                                empty_dirs,
                                budget,
                                emit,
                            )?;
                        }
                        (EntryClass::Leaf, EntryClass::Leaf) => {
                            emit(
                                path,
                                TreeDiffEntry {
                                    old: Some(tree_entry_to_entry(old_entry)),
                                    new: Some(tree_entry_to_entry(new_entry)),
                                },
                            );
                        }
                    }
                }
            }
        }
        for old_entry in old_entries {
            self.collect_entry_leaves(old_entry, prefix, depth, false, empty_dirs, budget, emit)?;
        }
        for new_entry in new_entries {
            self.collect_entry_leaves(new_entry, prefix, depth, true, empty_dirs, budget, emit)?;
        }
        Ok(())
    }

    /// The exact entry at `path` in a hierarchical [`Tree`], including a
    /// non-empty `Directory` entry.
    pub fn entry_at(&mut self, root: &ObjectId, path: &[u8]) -> Result<Option<Entry>, CliError> {
        if path.is_empty() {
            return Ok(None);
        }
        let budget = TreeBudget::default();
        let mut depth = 0usize;
        let mut tree = self.load(root)?;
        let mut rest = path;
        loop {
            budget.check_depth(depth)?;
            let cut = rest.iter().position(|&b| b == b'/');
            let name = match cut {
                Some(cut) => rest.get(..cut).unwrap_or_default(),
                None => rest,
            };
            let Some(entry) = tree.get(name) else {
                return Ok(None);
            };
            let Some(cut) = cut else {
                return Ok(Some(tree_entry_to_entry(entry)));
            };
            if entry.kind != EntryKind::Directory {
                return Ok(None);
            }
            let Some(sub) = self.try_load(&entry.target)? else {
                return Ok(None);
            };
            tree = sub;
            depth = depth.saturating_add(1);
            rest = rest.get(cut.saturating_add(1)..).unwrap_or_default();
        }
    }

    /// The flattened entry at `path` under [`EmptyDirs::Keep`] semantics.
    /// Non-empty directories return `None` because [`flatten`] expands them.
    pub fn flat_entry_at(
        &mut self,
        root: &ObjectId,
        path: &[u8],
    ) -> Result<Option<Entry>, CliError> {
        self.flat_entry_at_with(root, path, EmptyDirs::Keep)
    }

    /// The flattened entry at `path` under the requested [`EmptyDirs`] semantics.
    pub fn flat_entry_at_with(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        empty_dirs: EmptyDirs,
    ) -> Result<Option<Entry>, CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(None);
        };
        if entry.kind == EntryKind::Directory {
            if let Some(sub) = self.try_load(&entry.target)? {
                if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                    return Ok(None);
                }
            }
        }
        Ok(Some(entry))
    }

    /// True when `entry` contributes at least one leaf to `flatten(..., empty_dirs)`.
    pub fn entry_has_content(
        &mut self,
        entry: &TreeEntry,
        depth: usize,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
    ) -> Result<bool, CliError> {
        match self.classify_entry_with(entry, empty_dirs)? {
            EntryClass::Leaf => Ok(true),
            EntryClass::ExpandedDir(sub) => {
                self.subtree_has_leaf(&sub, depth.saturating_add(1), empty_dirs, budget)
            }
        }
    }

    /// True when `tree` contributes at least one leaf to `flatten(..., empty_dirs)`.
    pub fn subtree_has_leaf(
        &mut self,
        tree: &Tree,
        depth: usize,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        if matches!(empty_dirs, EmptyDirs::Keep) {
            return Ok(!tree.entries().is_empty());
        }
        for entry in tree.entries() {
            if self.entry_has_content(entry, depth, empty_dirs, budget)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// True when `flatten(root, empty_dirs)` contains `path` or any path strictly below `path/`.
    pub fn has_exact_path(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        empty_dirs: EmptyDirs,
    ) -> Result<bool, CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::Directory {
            return Ok(true);
        }
        let Some(sub) = self.try_load(&entry.target)? else {
            return Ok(true);
        };
        if matches!(empty_dirs, EmptyDirs::Keep) {
            return Ok(true);
        }
        let depth = path.split(|&b| b == b'/').count();
        self.subtree_has_leaf(&sub, depth, empty_dirs, &TreeBudget::default())
    }

    /// True when `root` has an entry with `entry.kind == kind` at `path` or any
    /// ancestor of `path`.
    pub fn has_entry_kind_at_or_above(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        kind: EntryKind,
    ) -> Result<bool, CliError> {
        if path.is_empty() {
            return Ok(false);
        }
        let budget = TreeBudget::default();
        let mut depth = 0usize;
        let mut tree = self.load(root)?;
        let mut rest = path;
        loop {
            budget.check_depth(depth)?;
            let cut = rest.iter().position(|&b| b == b'/');
            let name = match cut {
                Some(cut) => rest.get(..cut).unwrap_or_default(),
                None => rest,
            };
            let Some(entry) = tree.get(name) else {
                return Ok(false);
            };
            if entry.kind == kind {
                return Ok(true);
            }
            let Some(cut) = cut else {
                return Ok(false);
            };
            if entry.kind != EntryKind::Directory {
                return Ok(false);
            }
            let Some(sub) = self.try_load(&entry.target)? else {
                return Ok(false);
            };
            tree = sub;
            depth = depth.saturating_add(1);
            rest = rest.get(cut.saturating_add(1)..).unwrap_or_default();
        }
    }

    /// True when `flatten(root, EmptyDirs::Keep)` contains at least one entry
    /// strictly below `path/`.
    pub fn has_descendant(&mut self, root: &ObjectId, path: &[u8]) -> Result<bool, CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::Directory {
            return Ok(false);
        }
        let Some(sub) = self.try_load(&entry.target)? else {
            return Ok(false);
        };
        Ok(!sub.entries().is_empty())
    }

    /// True when `flatten(root, EmptyDirs::Keep)` contains at least one entry
    /// strictly below `path/` that is not listed in `excluded`.
    pub fn has_descendant_not_in(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        excluded: &BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::Directory {
            return Ok(false);
        }
        let Some(sub) = self.try_load(&entry.target)? else {
            return Ok(false);
        };
        if sub.entries().is_empty() {
            return Ok(false);
        }
        let depth = path.split(|&b| b == b'/').count();
        let budget = TreeBudget::default();
        self.subtree_has_leaf_not_in(&sub, path, depth, &budget, excluded)
    }

    fn subtree_has_leaf_not_in(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        budget: &TreeBudget,
        excluded: &BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        if !has_path_under(excluded, prefix) {
            return Ok(!tree.entries().is_empty());
        }
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            match self.classify_entry_with(entry, EmptyDirs::Keep)? {
                EntryClass::ExpandedDir(sub) => {
                    if self.subtree_has_leaf_not_in(&sub, &path, child_depth, budget, excluded)? {
                        return Ok(true);
                    }
                }
                EntryClass::Leaf => {
                    if !excluded.contains(&path) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Flattens `root_id` into `out` while populating this [`TreeCache`] with
    /// every decoded [`Tree`] encountered.
    pub fn flatten(
        &mut self,
        root_id: &ObjectId,
        out: &mut BTreeMap<Vec<u8>, Entry>,
        opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
    ) -> Result<(), CliError> {
        let root = self.load(root_id)?;
        self.flatten_at(
            &root,
            b"",
            out,
            opaque,
            empty_dirs,
            &mut TreeBudget::default(),
        )
    }

    fn flatten_at(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        out: &mut BTreeMap<Vec<u8>, Entry>,
        mut opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
    ) -> Result<(), CliError> {
        budget.enter(tree, prefix)?;
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            if entry.kind == EntryKind::Directory {
                if let Some(sub) = self.try_load(&entry.target)? {
                    if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                        self.flatten_at(
                            &sub,
                            &path,
                            out,
                            opaque.as_deref_mut(),
                            empty_dirs,
                            budget,
                        )?;
                        continue;
                    }
                }
            }
            if matches!(entry.kind, EntryKind::Directory | EntryKind::Submodule) {
                if let Some(opaque) = opaque.as_deref_mut() {
                    opaque.push(path.clone());
                }
            }
            out.insert(path, tree_entry_to_entry(entry));
        }
        Ok(())
    }

    /// True when `entry` is a `Directory` targeting a valid empty [`Tree`].
    /// Used to filter [`TreeCache::diff_trees`] results under [`EmptyDirs::Omit`].
    pub fn is_empty_dir_entry(&mut self, entry: &Entry) -> Result<bool, CliError> {
        if entry.kind != EntryKind::Directory {
            return Ok(false);
        }
        Ok(self
            .try_load(&entry.target)?
            .is_some_and(|sub| sub.entries().is_empty()))
    }

    /// Incrementally patches `old_root` with a sorted map of inserted, updated
    /// (`Some(entry)`), and deleted (`None`) leaf paths, writing only affected
    /// ancestor [`Tree`] objects to `write_store` and enforcing [`TreeBudget`]
    /// inline via expanded DAG [`TreeStats`] aggregation.
    pub fn patch_tree(
        &mut self,
        write_store: &dyn ObjectStore,
        old_root: &ObjectId,
        changes: &BTreeMap<Vec<u8>, Option<Entry>>,
    ) -> Result<ObjectId, CliError> {
        if changes.is_empty() {
            return Ok(old_root.clone());
        }
        let mut root_patch = TreePatchNode::default();
        for (path, change) in changes {
            let mut node = &mut root_patch;
            for comp in path.split(|&b| b == b'/') {
                node = node.children.entry(comp).or_default();
            }
            node.leaf = Some(change.as_ref());
        }
        let old = self.load(old_root)?;
        let mut stats_memo = HashMap::new();
        let (entries, stats) =
            self.patch_level(write_store, Some(&old), &root_patch, 0, &mut stats_memo)?;
        stats.check_at(0, 0)?;
        let tree = Tree::new(entries)?;
        Ok(write_store.put(&tree.encode()?)?)
    }

    fn patch_level(
        &mut self,
        write_store: &dyn ObjectStore,
        old: Option<&Tree>,
        patch: &TreePatchNode<'_>,
        depth: usize,
        stats_memo: &mut HashMap<ObjectId, TreeStats>,
    ) -> Result<(Vec<TreeEntry>, TreeStats), CliError> {
        TreeBudget::default().check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut out = Vec::new();
        let mut stats = TreeStats::default();
        let mut old_entries = old.map_or(&[][..], Tree::entries).iter().peekable();
        let mut patch_entries = patch.children.iter().peekable();

        while let (Some(&old_entry), Some(&(&patch_name, child_patch))) =
            (old_entries.peek(), patch_entries.peek())
        {
            match old_entry.name.as_slice().cmp(patch_name) {
                Ordering::Less => {
                    old_entries.next();
                    self.keep_unchanged_entry(
                        old_entry,
                        child_depth,
                        stats_memo,
                        &mut stats,
                        &mut out,
                    )?;
                }
                Ordering::Greater => {
                    patch_entries.next();
                    self.apply_patched_entry(
                        write_store,
                        patch_name,
                        None,
                        child_patch,
                        child_depth,
                        stats_memo,
                        &mut stats,
                        &mut out,
                    )?;
                }
                Ordering::Equal => {
                    old_entries.next();
                    patch_entries.next();
                    self.apply_patched_entry(
                        write_store,
                        patch_name,
                        Some(old_entry),
                        child_patch,
                        child_depth,
                        stats_memo,
                        &mut stats,
                        &mut out,
                    )?;
                }
            }
        }
        for old_entry in old_entries {
            self.keep_unchanged_entry(old_entry, child_depth, stats_memo, &mut stats, &mut out)?;
        }
        for (&patch_name, child_patch) in patch_entries {
            self.apply_patched_entry(
                write_store,
                patch_name,
                None,
                child_patch,
                child_depth,
                stats_memo,
                &mut stats,
                &mut out,
            )?;
        }
        Ok((out, stats))
    }

    fn keep_unchanged_entry(
        &mut self,
        old_entry: &TreeEntry,
        child_depth: usize,
        stats_memo: &mut HashMap<ObjectId, TreeStats>,
        stats: &mut TreeStats,
        out: &mut Vec<TreeEntry>,
    ) -> Result<(), CliError> {
        let child_stats = if old_entry.kind == EntryKind::Directory {
            self.subtree_stats_lenient(&old_entry.target, child_depth, stats_memo)?
        } else {
            None
        };
        stats.add_entry(old_entry.name.len(), child_stats)?;
        out.push(old_entry.clone());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_patched_entry(
        &mut self,
        write_store: &dyn ObjectStore,
        name: &[u8],
        old_entry: Option<&TreeEntry>,
        child_patch: &TreePatchNode<'_>,
        child_depth: usize,
        stats_memo: &mut HashMap<ObjectId, TreeStats>,
        stats: &mut TreeStats,
        out: &mut Vec<TreeEntry>,
    ) -> Result<(), CliError> {
        if let Some(Some(entry)) = child_patch.leaf {
            let child_stats = if entry.kind == EntryKind::Directory {
                self.subtree_stats_lenient(&entry.target, child_depth, stats_memo)?
            } else {
                None
            };
            stats.add_entry(name.len(), child_stats)?;
            out.push(TreeEntry {
                name: name.to_vec(),
                kind: entry.kind,
                target: entry.target.clone(),
            });
            return Ok(());
        }
        if !child_patch.children.is_empty() {
            let old_sub = match old_entry {
                Some(oe) if oe.kind == EntryKind::Directory => self.try_load(&oe.target)?,
                _ => None,
            };
            let (sub_entries, sub_stats) = self.patch_level(
                write_store,
                old_sub.as_deref(),
                child_patch,
                child_depth,
                stats_memo,
            )?;
            if !sub_entries.is_empty() {
                stats.add_entry(name.len(), Some(sub_stats))?;
                let sub_tree = Tree::new(sub_entries)?;
                let target = write_store.put(&sub_tree.encode()?)?;
                out.push(TreeEntry {
                    name: name.to_vec(),
                    kind: EntryKind::Directory,
                    target,
                });
            }
        }
        Ok(())
    }

    /// Computes expanded DAG [`TreeStats`] for `root_id` under lenient
    /// [`flatten`] semantics (non-tree `Directory` targets return `None`).
    fn subtree_stats_lenient(
        &mut self,
        root_id: &ObjectId,
        initial_depth: usize,
        memo: &mut HashMap<ObjectId, TreeStats>,
    ) -> Result<Option<TreeStats>, CliError> {
        struct Frame {
            id: ObjectId,
            parent_name_len: Option<usize>,
            depth: usize,
            stats: TreeStats,
            pending_dirs: Vec<(usize, ObjectId)>,
        }

        let budget = TreeBudget::default();
        if let Some(&stats) = memo.get(root_id) {
            budget.check_depth(initial_depth)?;
            return Ok(Some(stats));
        }
        let Some(root_tree) = self.try_load(root_id)? else {
            return Ok(None);
        };
        budget.check_depth(initial_depth)?;

        let make_frame = |id: ObjectId,
                          tree: &Tree,
                          parent_name_len: Option<usize>,
                          depth: usize|
         -> Result<Frame, CliError> {
            let mut stats = TreeStats::default();
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                if entry.kind == EntryKind::Directory {
                    pending_dirs.push((entry.name.len(), entry.target.clone()));
                } else {
                    stats.add_entry(entry.name.len(), None)?;
                }
            }
            pending_dirs.reverse();
            Ok(Frame {
                id,
                parent_name_len,
                depth,
                stats,
                pending_dirs,
            })
        };

        let mut stack = vec![make_frame(
            root_id.clone(),
            &root_tree,
            None,
            initial_depth,
        )?];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Ok(None);
                };
                while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                    if let Some(&child_stats) = memo.get(&child_id) {
                        budget.check_depth(frame.depth.saturating_add(1))?;
                        frame.stats.add_entry(name_len, Some(child_stats))?;
                        continue;
                    }
                    let Some(sub_tree) = self.try_load(&child_id)? else {
                        frame.stats.add_entry(name_len, None)?;
                        continue;
                    };
                    let child_depth = frame.depth.saturating_add(1);
                    budget.check_depth(child_depth)?;
                    next_child = Some((name_len, child_id, sub_tree, child_depth));
                    break;
                }
            }
            if let Some((name_len, child_id, sub_tree, child_depth)) = next_child {
                stack.push(make_frame(
                    child_id,
                    &sub_tree,
                    Some(name_len),
                    child_depth,
                )?);
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Ok(None);
            };
            memo.insert(frame.id, frame.stats);
            if let Some(parent) = stack.last_mut() {
                if let Some(name_len) = frame.parent_name_len {
                    parent.stats.add_entry(name_len, Some(frame.stats))?;
                }
            } else {
                return Ok(Some(frame.stats));
            }
        }
    }

    /// True when `flatten(root, empty_dirs)` contains at least one entry
    /// strictly below `path/` that is neither in `excluded_prefixes` nor below
    /// any path in `excluded_prefixes`.
    pub fn has_descendant_not_under(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        if path.is_empty() || path_at_or_below(excluded_prefixes, path) {
            return Ok(false);
        }
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::Directory {
            return Ok(false);
        }
        let Some(sub) = self.try_load(&entry.target)? else {
            return Ok(false);
        };
        let depth = path.split(|&b| b == b'/').count();
        let budget = TreeBudget::default();
        self.subtree_has_leaf_not_under(&sub, path, depth, empty_dirs, &budget, excluded_prefixes)
    }

    /// True when `root` has any directory matching `parts` under `folding`
    /// that contains at least one flattened leaf not at or below any prefix in
    /// `excluded_prefixes`.
    pub fn has_folded_descendant_not_under(
        &mut self,
        root: &ObjectId,
        parts: &[&[u8]],
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
        folding: NameFolding,
    ) -> Result<bool, CliError> {
        if parts.is_empty() {
            return Ok(false);
        }
        let folded_parts: Vec<Vec<u8>> = parts.iter().map(|p| folding.key(p)).collect();
        let root_tree = self.load(root)?;
        let budget = TreeBudget::default();
        self.folded_descendant_at(
            &root_tree,
            b"",
            0,
            &folded_parts,
            empty_dirs,
            excluded_prefixes,
            folding,
            &budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn folded_descendant_at(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        folded_parts: &[Vec<u8>],
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
        folding: NameFolding,
        budget: &TreeBudget,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        let Some((want, rest)) = folded_parts.split_first() else {
            return self.subtree_has_leaf_not_under(
                tree,
                prefix,
                depth,
                empty_dirs,
                budget,
                excluded_prefixes,
            );
        };
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            if entry.kind != EntryKind::Directory {
                continue;
            }
            if folding.key(&entry.name) != *want {
                continue;
            }
            let path = join(prefix, &entry.name);
            if excluded_prefixes.contains(&path) {
                continue;
            }
            let Some(sub) = self.try_load(&entry.target)? else {
                continue;
            };
            if self.folded_descendant_at(
                &sub,
                &path,
                child_depth,
                rest,
                empty_dirs,
                excluded_prefixes,
                folding,
                budget,
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn subtree_has_leaf_not_under(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        if !has_path_under(excluded_prefixes, prefix) {
            return self.subtree_has_leaf(tree, depth, empty_dirs, budget);
        }
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            if excluded_prefixes.contains(&path) {
                continue;
            }
            match self.classify_entry_with(entry, empty_dirs)? {
                EntryClass::ExpandedDir(sub) => {
                    if self.subtree_has_leaf_not_under(
                        &sub,
                        &path,
                        child_depth,
                        empty_dirs,
                        budget,
                        excluded_prefixes,
                    )? {
                        return Ok(true);
                    }
                }
                EntryClass::Leaf => return Ok(true),
            }
        }
        Ok(false)
    }

    /// Collects all flattened leaves at or below `path` in `root` under
    /// `empty_dirs` semantics into `out`.
    pub fn collect_leaves_at_or_below(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        empty_dirs: EmptyDirs,
        out: &mut BTreeMap<Vec<u8>, Entry>,
    ) -> Result<(), CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(());
        };
        if entry.kind == EntryKind::Directory {
            if let Some(sub) = self.try_load(&entry.target)? {
                if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                    let depth = path.split(|&b| b == b'/').count();
                    let budget = TreeBudget::default();
                    return self.collect_tree_leaves(
                        &sub,
                        path,
                        depth,
                        true,
                        empty_dirs,
                        &budget,
                        &mut |p, diff| {
                            if let Some(e) = diff.new {
                                out.insert(p, e);
                            }
                        },
                    );
                }
            }
        }
        out.insert(path.to_vec(), entry);
        Ok(())
    }

    /// Collects all directories in `root` that contain at least one flattened
    /// leaf under `empty_dirs` not at or below `excluded_prefixes`.
    pub fn collect_dirs_not_under(
        &mut self,
        root: &ObjectId,
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
    ) -> Result<BTreeSet<Vec<u8>>, CliError> {
        let root_tree = self.load(root)?;
        let budget = TreeBudget::default();
        let mut out = BTreeSet::new();
        self.collect_dirs_at(
            &root_tree,
            b"",
            0,
            empty_dirs,
            excluded_prefixes,
            &budget,
            &mut out,
        )?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_dirs_at(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
        budget: &TreeBudget,
        out: &mut BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut has_leaf = false;
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            if excluded_prefixes.contains(&path) {
                continue;
            }
            match self.classify_entry_with(entry, empty_dirs)? {
                EntryClass::ExpandedDir(sub) => {
                    if self.collect_dirs_at(
                        &sub,
                        &path,
                        child_depth,
                        empty_dirs,
                        excluded_prefixes,
                        budget,
                        out,
                    )? {
                        out.insert(path);
                        has_leaf = true;
                    }
                }
                EntryClass::Leaf => {
                    has_leaf = true;
                }
            }
        }
        Ok(has_leaf)
    }

    /// Applies `patches` incrementally onto `base_root`, reading only ancestor
    /// trees of modified paths and writing only modified ancestor [`Tree`]
    /// objects. Empty subdirectories created by removals are pruned.
    pub fn splice(
        &mut self,
        base_root: &ObjectId,
        patches: &[(Vec<u8>, TreePatch)],
    ) -> Result<ObjectId, CliError> {
        self.splice_impl(None, base_root, patches)
    }

    /// Like [`Self::splice`], writing newly created [`Tree`] objects into
    /// `write_store` (for example an [`pqvcs_kernel::store::FsStoreBatch`])
    /// while continuing to read existing ancestor trees through the cache.
    pub fn splice_into(
        &mut self,
        write_store: &dyn ObjectStore,
        base_root: &ObjectId,
        patches: &[(Vec<u8>, TreePatch)],
    ) -> Result<ObjectId, CliError> {
        self.splice_impl(Some(write_store), base_root, patches)
    }

    fn splice_impl(
        &mut self,
        write_store: Option<&dyn ObjectStore>,
        base_root: &ObjectId,
        patches: &[(Vec<u8>, TreePatch)],
    ) -> Result<ObjectId, CliError> {
        if patches.is_empty() {
            return Ok(base_root.clone());
        }
        let mut root_patch = PatchNode::Dir {
            base: BaseTree::Inherit,
            children: BTreeMap::new(),
        };
        for (path, patch) in patches {
            if path.is_empty() {
                match patch {
                    TreePatch::Remove => {
                        root_patch = PatchNode::Dir {
                            base: BaseTree::Empty,
                            children: BTreeMap::new(),
                        };
                    }
                    TreePatch::Set(entry) => {
                        root_patch = PatchNode::Dir {
                            base: BaseTree::Override(entry.target.clone()),
                            children: BTreeMap::new(),
                        };
                    }
                }
                continue;
            }
            self.insert_patch(&mut root_patch, path, patch)?;
        }
        let mut budget = TreeBudget::default();
        let root_entry = TreeEntry {
            name: Vec::new(),
            kind: EntryKind::Directory,
            target: base_root.clone(),
        };
        match self.apply_patch(
            write_store,
            Some(&root_entry),
            &root_patch,
            b"",
            0,
            &mut budget,
        )? {
            Some(entry) => Ok(entry.target),
            None => {
                let empty = Tree::new(Vec::new())?;
                let id = write_store.unwrap_or(self.store).put(&empty.encode()?)?;
                self.trees.insert(id.clone(), Some(Rc::new(empty)));
                Ok(id)
            }
        }
    }

    fn insert_patch(
        &mut self,
        root: &mut PatchNode,
        path: &[u8],
        patch: &TreePatch,
    ) -> Result<(), CliError> {
        let mut cur = root;
        let mut parts = path.split(|&b| b == b'/').peekable();
        while let Some(comp) = parts.next() {
            let is_last = parts.peek().is_none();
            let PatchNode::Dir { children, .. } = cur else {
                return Ok(());
            };
            if is_last {
                let replacement = match patch {
                    TreePatch::Set(e) => PatchNode::Replace(Some(e.clone())),
                    TreePatch::Remove => PatchNode::Replace(None),
                };
                children.insert(comp.to_vec(), replacement);
                return Ok(());
            }
            let entry = children
                .entry(comp.to_vec())
                .or_insert_with(|| PatchNode::Dir {
                    base: BaseTree::Inherit,
                    children: BTreeMap::new(),
                });
            match entry {
                PatchNode::Dir { .. } => {
                    cur = entry;
                }
                PatchNode::Replace(None) => {
                    if matches!(patch, TreePatch::Remove) {
                        return Ok(());
                    }
                    *entry = PatchNode::Dir {
                        base: BaseTree::Empty,
                        children: BTreeMap::new(),
                    };
                    cur = entry;
                }
                PatchNode::Replace(Some(existing)) => {
                    let is_tree_dir = existing.kind == EntryKind::Directory
                        && self.try_load(&existing.target)?.is_some();
                    if is_tree_dir {
                        let target = existing.target.clone();
                        *entry = PatchNode::Dir {
                            base: BaseTree::Override(target),
                            children: BTreeMap::new(),
                        };
                        cur = entry;
                    } else if matches!(patch, TreePatch::Remove) {
                        return Ok(());
                    } else {
                        *entry = PatchNode::Dir {
                            base: BaseTree::Empty,
                            children: BTreeMap::new(),
                        };
                        cur = entry;
                    }
                }
            }
        }
        Ok(())
    }

    fn apply_patch(
        &mut self,
        write_store: Option<&dyn ObjectStore>,
        existing: Option<&TreeEntry>,
        node: &PatchNode,
        prefix: &[u8],
        depth: usize,
        budget: &mut TreeBudget,
    ) -> Result<Option<Entry>, CliError> {
        budget.check_depth(depth)?;
        match node {
            PatchNode::Replace(opt) => Ok(opt.clone()),
            PatchNode::Dir { base, children } => {
                let original_tree: Option<(ObjectId, Rc<Tree>)> = match base {
                    BaseTree::Empty => None,
                    BaseTree::Override(id) => Some((id.clone(), self.load(id)?)),
                    BaseTree::Inherit => match existing {
                        Some(e) if e.kind == EntryKind::Directory => {
                            if let Some(t) = self.try_load(&e.target)? {
                                Some((e.target.clone(), t))
                            } else if node.has_any_set() {
                                None
                            } else {
                                return Ok(Some(tree_entry_to_entry(e)));
                            }
                        }
                        Some(e) => {
                            if node.has_any_set() {
                                None
                            } else {
                                return Ok(Some(tree_entry_to_entry(e)));
                            }
                        }
                        None => {
                            if node.has_any_set() {
                                None
                            } else {
                                return Ok(None);
                            }
                        }
                    },
                };

                let orig_entries: &[TreeEntry] =
                    original_tree.as_ref().map_or(&[][..], |(_, t)| t.entries());
                let child_depth = depth.saturating_add(1);
                let mut updates: Vec<(&[u8], Option<Entry>)> = Vec::with_capacity(children.len());
                for (name, child_patch) in children {
                    let child_prefix = join(prefix, name);
                    let child_existing = original_tree
                        .as_ref()
                        .and_then(|(_, orig_tree)| orig_tree.get(name));
                    let updated = self.apply_patch(
                        write_store,
                        child_existing,
                        child_patch,
                        &child_prefix,
                        child_depth,
                        budget,
                    )?;
                    let changed = match (child_existing, &updated) {
                        (None, None) => false,
                        (Some(old), Some(new)) => old.kind != new.kind || old.target != new.target,
                        _ => true,
                    };
                    if changed {
                        updates.push((name.as_slice(), updated));
                    }
                }

                if updates.is_empty() {
                    if orig_entries.is_empty() && depth > 0 {
                        return Ok(None);
                    }
                    if let Some((orig_id, _)) = original_tree {
                        return Ok(Some(Entry {
                            kind: EntryKind::Directory,
                            target: orig_id,
                        }));
                    }
                    let tree = Tree::new(Vec::new())?;
                    budget.enter(&tree, prefix)?;
                    let new_id = write_store.unwrap_or(self.store).put(&tree.encode()?)?;
                    self.trees.insert(new_id.clone(), Some(Rc::new(tree)));
                    return Ok(Some(Entry {
                        kind: EntryKind::Directory,
                        target: new_id,
                    }));
                }

                let mut out = Vec::with_capacity(orig_entries.len().saturating_add(updates.len()));
                let mut old_iter = orig_entries.iter().peekable();
                let mut update_iter = updates.into_iter().peekable();
                while let (Some(&old_entry), Some(&(patch_name, _))) =
                    (old_iter.peek(), update_iter.peek())
                {
                    match old_entry.name.as_slice().cmp(patch_name) {
                        Ordering::Less => {
                            old_iter.next();
                            out.push(old_entry.clone());
                        }
                        Ordering::Greater => {
                            if let Some((name, Some(updated))) = update_iter.next() {
                                out.push(TreeEntry {
                                    name: name.to_vec(),
                                    kind: updated.kind,
                                    target: updated.target,
                                });
                            }
                        }
                        Ordering::Equal => {
                            old_iter.next();
                            if let Some((name, Some(updated))) = update_iter.next() {
                                out.push(TreeEntry {
                                    name: name.to_vec(),
                                    kind: updated.kind,
                                    target: updated.target,
                                });
                            }
                        }
                    }
                }
                out.extend(old_iter.cloned());
                for (name, updated) in update_iter {
                    if let Some(updated) = updated {
                        out.push(TreeEntry {
                            name: name.to_vec(),
                            kind: updated.kind,
                            target: updated.target,
                        });
                    }
                }

                if out.is_empty() && depth > 0 {
                    return Ok(None);
                }

                let tree = Tree::new(out)?;
                budget.enter(&tree, prefix)?;
                let new_id = write_store.unwrap_or(self.store).put(&tree.encode()?)?;
                self.trees.insert(new_id.clone(), Some(Rc::new(tree)));
                Ok(Some(Entry {
                    kind: EntryKind::Directory,
                    target: new_id,
                }))
            }
        }
    }
}

#[derive(Default)]
struct TreePatchNode<'a> {
    leaf: Option<Option<&'a Entry>>,
    children: BTreeMap<&'a [u8], TreePatchNode<'a>>,
}

fn path_at_or_below(prefixes: &BTreeSet<Vec<u8>>, path: &[u8]) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    if prefixes.contains(path) {
        return true;
    }
    for (i, &b) in path.iter().enumerate() {
        if b == b'/' {
            if let Some(anc) = path.get(..i) {
                if prefixes.contains(anc) {
                    return true;
                }
            }
        }
    }
    false
}

/// `prefix/name`, or `name` at the root.
pub fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(prefix.len().saturating_add(name.len()).saturating_add(1));
    if !prefix.is_empty() {
        p.extend_from_slice(prefix);
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

#[cfg(test)]
mod tests;
