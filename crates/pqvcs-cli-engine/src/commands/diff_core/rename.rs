//! Read-only rename detection shared by `ord diff -M`, `ord log --follow`,
//! and `ord blame`.
//!
//! Runs a fast exact [`ObjectId`] equality pass first (zero blob reads), then
//! falls back to bounded fuzzy [`compute_similarity`] scoring capped by
//! [`MAX_FUZZY_CANDIDATES`] and [`MAX_SIMILARITY_BLOB_BYTES`] with
//! deterministic tie-breaking (highest similarity, then lexicographic path
//! order).

use std::collections::{BTreeMap, HashMap, VecDeque};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::file_diff::compute_similarity;
use crate::error::CliError;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

use super::{
    is_regular_file, read_file_if_within_limit, MAX_FUZZY_CANDIDATES, MAX_SIMILARITY_BLOB_BYTES,
};

/// Default similarity threshold percentage (`50%`), matching `ord diff -M`.
pub const DEFAULT_RENAME_THRESHOLD: u8 = 50;

/// Result of resolving the predecessor path of a renamed file in a parent tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameMatch {
    /// Matched predecessor path bytes (`/`-separated) in the parent tree.
    pub old_path: Vec<u8>,
    /// Tree entry at `old_path` in the parent tree.
    pub old_entry: Entry,
    /// Similarity percentage (`0..=100`).
    pub similarity: u8,
}

/// One matched `(deleted_index, added_index, similarity)` rename pair produced
/// by [`match_rename_pairs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MatchedRenamePair {
    pub deleted_idx: usize,
    pub added_idx: usize,
    pub similarity: u8,
}

/// Pairs deleted and added regular-file entries by exact [`ObjectId`] equality
/// first, then bounded fuzzy similarity at or above `threshold`.
///
/// Assumes `deleted` and `added` are sorted in deterministic lexicographic path
/// order (as yielded by `BTreeSet`/`BTreeMap` traversal).
pub(crate) fn match_rename_pairs(
    store: &dyn ObjectStore,
    deleted: &[(Vec<u8>, Entry)],
    added: &[(Vec<u8>, Entry)],
    threshold: u8,
    matched_del: &mut [bool],
    matched_add: &mut [bool],
) -> Result<Vec<MatchedRenamePair>, CliError> {
    let mut pairs = Vec::new();

    // Pass 1: exact content hash match (`ObjectId` equality -> 100% similarity).
    let mut unmatched_del_by_target: HashMap<&ObjectId, VecDeque<usize>> = HashMap::new();
    for (di, (_, del_entry)) in deleted.iter().enumerate() {
        if matched_del.get(di).copied().unwrap_or(true) {
            continue;
        }
        unmatched_del_by_target
            .entry(&del_entry.target)
            .or_default()
            .push_back(di);
    }
    for (ai, (_, add_entry)) in added.iter().enumerate() {
        if matched_add.get(ai).copied().unwrap_or(true) {
            continue;
        }
        if let Some(queue) = unmatched_del_by_target.get_mut(&add_entry.target)
            && let Some(di) = queue.pop_front()
        {
            if let Some(slot) = matched_del.get_mut(di) {
                *slot = true;
            }
            if let Some(slot) = matched_add.get_mut(ai) {
                *slot = true;
            }
            pairs.push(MatchedRenamePair {
                deleted_idx: di,
                added_idx: ai,
                similarity: 100,
            });
        }
    }

    // Pass 2: fuzzy similarity matching for remaining deleted/added pairs.
    let rem_del: Vec<usize> = (0..deleted.len())
        .filter(|&i| !matched_del.get(i).copied().unwrap_or(true))
        .take(MAX_FUZZY_CANDIDATES)
        .collect();
    let rem_add: Vec<usize> = (0..added.len())
        .filter(|&i| !matched_add.get(i).copied().unwrap_or(true))
        .take(MAX_FUZZY_CANDIDATES)
        .collect();

    if !rem_del.is_empty() && !rem_add.is_empty() {
        let mut del_blobs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        for &di in &rem_del {
            if let Some((_, entry)) = deleted.get(di)
                && let Some(bytes) =
                    read_file_if_within_limit(store, &entry.target, MAX_SIMILARITY_BLOB_BYTES)?
            {
                del_blobs.insert(di, bytes);
            }
        }
        let mut add_blobs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        for &ai in &rem_add {
            if let Some((_, entry)) = added.get(ai)
                && let Some(bytes) =
                    read_file_if_within_limit(store, &entry.target, MAX_SIMILARITY_BLOB_BYTES)?
            {
                add_blobs.insert(ai, bytes);
            }
        }

        let mut candidates: Vec<(u8, usize, usize)> = Vec::new();
        for (&di, d_bytes) in &del_blobs {
            for (&ai, a_bytes) in &add_blobs {
                let sim = compute_similarity(d_bytes, a_bytes);
                if sim >= threshold {
                    candidates.push((sim, di, ai));
                }
            }
        }
        // Highest similarity first; deterministic tie-break by lexicographic index order.
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));

        for (sim, di, ai) in candidates {
            if matched_del.get(di).copied().unwrap_or(true)
                || matched_add.get(ai).copied().unwrap_or(true)
            {
                continue;
            }
            if let Some(slot) = matched_del.get_mut(di) {
                *slot = true;
            }
            if let Some(slot) = matched_add.get_mut(ai) {
                *slot = true;
            }
            pairs.push(MatchedRenamePair {
                deleted_idx: di,
                added_idx: ai,
                similarity: sim,
            });
        }
    }

    Ok(pairs)
}

/// Default maximum number of `(parent_tree, child_tree)` edges cached in
/// [`RenameDiffCache`].
const DEFAULT_RENAME_DIFF_CACHE_CAPACITY: usize = 256;

#[derive(Debug)]
struct CachedEdgeDeletions {
    /// Deleted regular files in deterministic lexicographic path order.
    deleted: Vec<(Vec<u8>, Entry)>,
    /// Maps each deleted blob [`ObjectId`] to its first (lexicographically
    /// smallest) index in `deleted`.
    exact_index: HashMap<ObjectId, usize>,
}

/// Bounded cache of per-edge deleted regular files and exact [`ObjectId`]
/// indexes for [`resolve_rename_source_cached`].
///
/// Keyed by `(parent_tree, child_tree)` and bounded with FIFO eviction so long
/// history walks do not grow memory without limit.
#[derive(Debug)]
pub struct RenameDiffCache {
    capacity: usize,
    entries: HashMap<(ObjectId, ObjectId), CachedEdgeDeletions>,
    order: VecDeque<(ObjectId, ObjectId)>,
}

impl Default for RenameDiffCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RenameDiffCache {
    /// Creates an empty cache with the default edge capacity.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_RENAME_DIFF_CACHE_CAPACITY)
    }

    /// Creates an empty cache retaining at most `capacity` tree-diff edges.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get_or_insert(
        &mut self,
        tree_cache: &mut TreeCache<'_>,
        parent_tree: &ObjectId,
        child_tree: &ObjectId,
    ) -> Result<Option<&CachedEdgeDeletions>, CliError> {
        let key = (parent_tree.clone(), child_tree.clone());
        if !self.entries.contains_key(&key) {
            let computed = compute_edge_deletions(tree_cache, parent_tree, child_tree)?;
            while self.entries.len() >= self.capacity {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                } else {
                    break;
                }
            }
            self.order.push_back(key.clone());
            self.entries.insert(key.clone(), computed);
        }
        Ok(self.entries.get(&key))
    }
}

fn compute_edge_deletions(
    tree_cache: &mut TreeCache<'_>,
    parent_tree: &ObjectId,
    child_tree: &ObjectId,
) -> Result<CachedEdgeDeletions, CliError> {
    let tree_diff = tree_cache.diff_trees_with(parent_tree, child_tree, EmptyDirs::Omit)?;
    let mut deleted: Vec<(Vec<u8>, Entry)> = Vec::new();
    let mut exact_index: HashMap<ObjectId, usize> = HashMap::new();
    for (path, diff_entry) in tree_diff {
        if let (Some(old), None) = (diff_entry.old, diff_entry.new)
            && is_regular_file(old.kind)
        {
            let idx = deleted.len();
            exact_index.entry(old.target.clone()).or_insert(idx);
            deleted.push((path, old));
        }
    }
    Ok(CachedEdgeDeletions {
        deleted,
        exact_index,
    })
}

fn resolve_from_edge_deletions(
    store: &dyn ObjectStore,
    edge: &CachedEdgeDeletions,
    new_entry: &Entry,
    threshold: u8,
) -> Result<Option<RenameMatch>, CliError> {
    if edge.deleted.is_empty() {
        return Ok(None);
    }

    // Pass 1: exact `ObjectId` match (`exact_index` maps each blob to its first
    // lexicographic path index in `deleted`).
    if let Some(&di) = edge.exact_index.get(&new_entry.target)
        && let Some((del_path, del_entry)) = edge.deleted.get(di)
    {
        return Ok(Some(RenameMatch {
            old_path: del_path.clone(),
            old_entry: del_entry.clone(),
            similarity: 100,
        }));
    }

    // Pass 2: bounded fuzzy similarity scoring.
    let Some(new_bytes) =
        read_file_if_within_limit(store, &new_entry.target, MAX_SIMILARITY_BLOB_BYTES)?
    else {
        return Ok(None);
    };

    let mut best: Option<(u8, usize)> = None;
    for (di, (_, del_entry)) in edge.deleted.iter().enumerate().take(MAX_FUZZY_CANDIDATES) {
        let Some(del_bytes) =
            read_file_if_within_limit(store, &del_entry.target, MAX_SIMILARITY_BLOB_BYTES)?
        else {
            continue;
        };
        let sim = compute_similarity(&del_bytes, &new_bytes);
        if sim >= threshold {
            // Strictly greater similarity wins; equal similarity keeps earlier
            // (lexicographically smaller) path index.
            if best.is_none_or(|(best_sim, _)| sim > best_sim) {
                best = Some((sim, di));
            }
        }
    }

    Ok(best.and_then(|(similarity, di)| {
        edge.deleted
            .get(di)
            .map(|(old_path, old_entry)| RenameMatch {
                old_path: old_path.clone(),
                old_entry: old_entry.clone(),
                similarity,
            })
    }))
}

/// Resolves the predecessor path of `new_entry` (present in `child_tree` and
/// absent from `parent_tree`) among regular files deleted between `parent_tree`
/// and `child_tree`.
///
/// Runs exact [`ObjectId`] matching first (requiring zero blob reads), then
/// bounded fuzzy [`compute_similarity`] scoring up to [`MAX_FUZZY_CANDIDATES`]
/// candidates and [`MAX_SIMILARITY_BLOB_BYTES`] per blob. Ties break by
/// descending similarity, then lexicographic path order.
pub fn resolve_rename_source(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    parent_tree: &ObjectId,
    child_tree: &ObjectId,
    new_entry: &Entry,
    threshold: u8,
) -> Result<Option<RenameMatch>, CliError> {
    if !is_regular_file(new_entry.kind) || parent_tree == child_tree {
        return Ok(None);
    }

    let edge = compute_edge_deletions(tree_cache, parent_tree, child_tree)?;
    resolve_from_edge_deletions(store, &edge, new_entry, threshold)
}

/// Like [`resolve_rename_source`], reusing cached per-edge deleted regular-file
/// indexes from `rename_cache` so each `(parent_tree, child_tree)` edge diffs
/// at most once while retained in the cache.
pub fn resolve_rename_source_cached(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    rename_cache: &mut RenameDiffCache,
    parent_tree: &ObjectId,
    child_tree: &ObjectId,
    new_entry: &Entry,
    threshold: u8,
) -> Result<Option<RenameMatch>, CliError> {
    if !is_regular_file(new_entry.kind) || parent_tree == child_tree {
        return Ok(None);
    }

    if rename_cache.capacity == 0 {
        let edge = compute_edge_deletions(tree_cache, parent_tree, child_tree)?;
        return resolve_from_edge_deletions(store, &edge, new_entry, threshold);
    }

    let Some(edge) = rename_cache.get_or_insert(tree_cache, parent_tree, child_tree)? else {
        return Ok(None);
    };
    resolve_from_edge_deletions(store, edge, new_entry, threshold)
}

#[cfg(test)]
mod tests;
