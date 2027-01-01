//! Conflict-path discovery helpers for [`crate::wc::tree_merge`].

use std::rc::Rc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::tree::{TreeBudget, TreeCache, TreeStats};
use pqvcs_cli_core::error::CliError;

#[derive(Clone, Copy, Debug)]
pub(super) enum MergeSubtreeSummary {
    Clean(TreeStats),
    Conflicted,
    Unknown,
}

impl MergeSubtreeSummary {
    pub(super) fn record_entry(&mut self, cache: &mut TreeCache<'_>, entry: &TreeEntry) {
        match entry.kind {
            EntryKind::Conflict => {
                *self = Self::Conflicted;
            }
            EntryKind::Directory => {
                if let Some(child_stats) = cache.cached_clean_subtree_stats(&entry.target) {
                    if let Self::Clean(stats) = self
                        && stats
                            .add_entry(entry.name.len(), Some(child_stats))
                            .is_err()
                    {
                        *self = Self::Unknown;
                    }
                } else if cache.is_conflicted_subtree(&entry.target) {
                    *self = Self::Conflicted;
                } else if matches!(self, Self::Clean(_)) {
                    *self = Self::Unknown;
                }
            }
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink | EntryKind::Submodule => {
                if let Self::Clean(stats) = self
                    && stats.add_entry(entry.name.len(), None).is_err()
                {
                    *self = Self::Unknown;
                }
            }
        }
    }

    pub(super) fn record_child_dir(&mut self, name_len: usize, child: Self) {
        match child {
            Self::Conflicted => {
                *self = Self::Conflicted;
            }
            Self::Clean(child_stats) => {
                if let Self::Clean(stats) = self
                    && stats.add_entry(name_len, Some(child_stats)).is_err()
                {
                    *self = Self::Unknown;
                }
            }
            Self::Unknown => {
                if matches!(self, Self::Clean(_)) {
                    *self = Self::Unknown;
                }
            }
        }
    }
}

pub(super) fn record_merge_summary(
    cache: &mut TreeCache<'_>,
    id: &ObjectId,
    summary: MergeSubtreeSummary,
) {
    match summary {
        MergeSubtreeSummary::Clean(stats) => cache.record_clean_subtree(id.clone(), stats),
        MergeSubtreeSummary::Conflicted => cache.record_conflicted_subtree(id.clone()),
        MergeSubtreeSummary::Unknown => {}
    }
}

pub(super) fn store_tree_cached(
    cache: &mut TreeCache<'_>,
    entries: Vec<TreeEntry>,
    summary: MergeSubtreeSummary,
) -> Result<ObjectId, CliError> {
    let tree = Tree::new(entries)?;
    let id = cache.store().put(&tree.encode()?)?;
    cache.insert(id.clone(), Rc::new(tree));
    record_merge_summary(cache, &id, summary);
    Ok(id)
}

#[inline(never)]
pub(super) fn finish_dir_entry(
    cache: &mut TreeCache<'_>,
    name: &[u8],
    merged: Vec<TreeEntry>,
    summary: MergeSubtreeSummary,
    b: Option<(&ObjectId, &Tree)>,
    o: Option<(&ObjectId, &Tree)>,
    t: Option<(&ObjectId, &Tree)>,
) -> Result<Option<TreeEntry>, CliError> {
    if merged.is_empty() {
        return Ok(None);
    }
    let target = if let Some((oid, _)) = o.filter(|(_, ot)| merged == ot.entries()) {
        record_merge_summary(cache, oid, summary);
        oid.clone()
    } else if let Some((tid, _)) = t.filter(|(_, tt)| merged == tt.entries()) {
        record_merge_summary(cache, tid, summary);
        tid.clone()
    } else if let Some((bid, _)) = b.filter(|(_, bt)| merged == bt.entries()) {
        record_merge_summary(cache, bid, summary);
        bid.clone()
    } else {
        store_tree_cached(cache, merged, summary)?
    };
    Ok(Some(TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Directory,
        target,
    }))
}

/// Returns the first conflicted path found in `tree_id` in byte-lexicographical
/// order, or `None` if clean.
pub fn first_conflict_path(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let mut cache = TreeCache::new(store);
    first_conflict_path_with_cache(&mut cache, tree_id)
}

/// Depth-first pre-order tree walk that stops at the first
/// [`pqvcs_kernel::history::EntryKind::Conflict`] in byte-lexicographical path
/// order, reusing [`TreeCache`]'s bounded conflict-summary cache and enforcing
/// [`TreeBudget`] limits.
pub fn first_conflict_path_with_cache(
    cache: &mut TreeCache<'_>,
    tree_id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    cache.first_conflict_path(tree_id)
}

/// Returns all conflicted paths found in `tree_id`, sorted.
pub fn conflict_paths(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut cache = TreeCache::new(store);
    conflict_paths_with_cache(&mut cache, tree_id)
}

/// Returns all conflicted paths found in `tree_id`, sorted, reusing
/// [`TreeCache`]'s bounded conflict-summary cache.
pub fn conflict_paths_with_cache(
    cache: &mut TreeCache<'_>,
    tree_id: &ObjectId,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut budget = TreeBudget::default();
    let mut out = Vec::new();
    cache.collect_conflict_paths(tree_id, b"", 0, &mut budget, &mut out)?;
    out.sort();
    out.dedup();
    Ok(out)
}
