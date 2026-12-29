//! Read-only rename detection shared by `ord diff -M`, `ord log --follow`,
//! and `ord blame`.
//!
//! Runs a fast exact [`ObjectId`] equality pass first (zero blob reads), then
//! falls back to bounded fuzzy [`compute_similarity`] scoring capped by
//! [`MAX_FUZZY_CANDIDATES`] and [`MAX_SIMILARITY_BLOB_BYTES`] with
//! deterministic tie-breaking (highest similarity, then lexicographic path
//! order).

use std::collections::BTreeMap;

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
    for (ai, (_, add_entry)) in added.iter().enumerate() {
        if matched_add.get(ai).copied().unwrap_or(true) {
            continue;
        }
        for (di, (_, del_entry)) in deleted.iter().enumerate() {
            if matched_del.get(di).copied().unwrap_or(true) {
                continue;
            }
            if del_entry.target == add_entry.target {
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
                break;
            }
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

    let tree_diff = tree_cache.diff_trees_with(parent_tree, child_tree, EmptyDirs::Omit)?;
    let mut deleted: Vec<(Vec<u8>, Entry)> = Vec::new();
    for (path, diff_entry) in tree_diff {
        if let (Some(old), None) = (diff_entry.old, diff_entry.new)
            && is_regular_file(old.kind)
        {
            deleted.push((path, old));
        }
    }
    if deleted.is_empty() {
        return Ok(None);
    }

    // Pass 1: exact `ObjectId` match (deleted is already in lexicographic path order).
    for (del_path, del_entry) in &deleted {
        if del_entry.target == new_entry.target {
            return Ok(Some(RenameMatch {
                old_path: del_path.clone(),
                old_entry: del_entry.clone(),
                similarity: 100,
            }));
        }
    }

    // Pass 2: bounded fuzzy similarity scoring.
    let Some(new_bytes) =
        read_file_if_within_limit(store, &new_entry.target, MAX_SIMILARITY_BLOB_BYTES)?
    else {
        return Ok(None);
    };

    let mut best: Option<(u8, usize)> = None;
    for (di, (_, del_entry)) in deleted.iter().enumerate().take(MAX_FUZZY_CANDIDATES) {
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
        deleted.get(di).map(|(old_path, old_entry)| RenameMatch {
            old_path: old_path.clone(),
            old_entry: old_entry.clone(),
            similarity,
        })
    }))
}

#[cfg(test)]
mod tests;
