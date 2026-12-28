//! Targeted single-path rename resolution shared by `ord log --follow` and `ord blame`.
//!
//! Unlike full-tree rename/copy planning in [`super::plan::plan_tree_diffs`],
//! [`find_rename_source`] resolves the parent path of a single file that is
//! present in `child_tree` and absent from `parent_tree` without scanning
//! unchanged files for copy sources.

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::file_diff::compute_similarity;
use crate::error::CliError;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

use super::{is_regular_file, read_file_compact, MAX_FUZZY_CANDIDATES, MAX_SIMILARITY_BLOB_BYTES};

/// Default similarity percentage threshold (`0..=100`) used when following renames.
pub const DEFAULT_RENAME_THRESHOLD: u8 = 50;

/// Resolved source file in a parent tree corresponding to a renamed destination file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameMatch {
    /// Repository-relative `/`-separated source path bytes in `parent_tree`.
    pub old_path: Vec<u8>,
    /// Repository-relative path segments corresponding to [`Self::old_path`].
    pub old_names: Vec<Vec<u8>>,
    /// Entry kind in `parent_tree`.
    pub old_kind: EntryKind,
    /// Content `ObjectId` in `parent_tree`.
    pub old_target: ObjectId,
    /// Similarity percentage (`0..=100`).
    pub similarity: u8,
}

/// Finds the most likely pre-rename source path in `parent_tree` for a regular
/// file with content `target_blob_id` that exists in `child_tree` and is absent
/// from `parent_tree`.
///
/// Pass 1 checks deleted regular files for an exact `ObjectId` match (100%
/// similarity). Pass 2 scores up to [`MAX_FUZZY_CANDIDATES`] deleted regular
/// files with [`compute_similarity`], skipping blobs larger than
/// [`MAX_SIMILARITY_BLOB_BYTES`].
pub fn find_rename_source(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    parent_tree: &ObjectId,
    child_tree: &ObjectId,
    target_blob_id: &ObjectId,
    threshold: u8,
) -> Result<Option<RenameMatch>, CliError> {
    find_rename_source_with_bytes(
        store,
        tree_cache,
        parent_tree,
        child_tree,
        target_blob_id,
        None,
        threshold,
    )
}

/// Like [`find_rename_source`], reusing already-loaded `target_bytes` when
/// available to avoid re-reading `target_blob_id` during fuzzy matching.
pub(crate) fn find_rename_source_with_bytes(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    parent_tree: &ObjectId,
    child_tree: &ObjectId,
    target_blob_id: &ObjectId,
    target_bytes: Option<&[u8]>,
    threshold: u8,
) -> Result<Option<RenameMatch>, CliError> {
    if parent_tree == child_tree {
        return Ok(None);
    }
    let tree_diff = tree_cache.diff_trees_with(parent_tree, child_tree, EmptyDirs::Omit)?;
    let mut deleted: Vec<(Vec<u8>, Entry)> = Vec::new();
    for (path, diff_entry) in tree_diff {
        if let (Some(old), None) = (diff_entry.old, diff_entry.new)
            && is_regular_file(old.kind)
        {
            // Pass 1: exact content hash match (`ObjectId` equality -> 100% similarity).
            // `tree_diff` is a `BTreeMap`, so the first match is deterministic by path.
            if &old.target == target_blob_id {
                let old_names = split_path_segments(&path);
                return Ok(Some(RenameMatch {
                    old_path: path,
                    old_names,
                    old_kind: old.kind,
                    old_target: old.target,
                    similarity: 100,
                }));
            }
            if deleted.len() < MAX_FUZZY_CANDIDATES {
                deleted.push((path, old));
            }
        }
    }

    if deleted.is_empty() {
        return Ok(None);
    }

    // Pass 2: bounded fuzzy similarity matching against deleted regular files.
    let owned_target: Vec<u8>;
    let target_slice = match target_bytes {
        Some(bytes) => bytes,
        None => {
            owned_target = read_file_compact(store, target_blob_id)?;
            &owned_target
        }
    };
    if target_slice.len() > MAX_SIMILARITY_BLOB_BYTES {
        return Ok(None);
    }

    let mut best: Option<(u8, usize)> = None;
    for (idx, (_, old_entry)) in deleted.iter().enumerate() {
        let old_bytes = read_file_compact(store, &old_entry.target)?;
        if old_bytes.len() > MAX_SIMILARITY_BLOB_BYTES {
            continue;
        }
        let sim = compute_similarity(&old_bytes, target_slice);
        if sim >= threshold && best.is_none_or(|(best_sim, _)| sim > best_sim) {
            best = Some((sim, idx));
        }
    }

    Ok(best.and_then(|(similarity, idx)| {
        deleted.get(idx).map(|(old_path, old_entry)| RenameMatch {
            old_names: split_path_segments(old_path),
            old_path: old_path.clone(),
            old_kind: old_entry.kind,
            old_target: old_entry.target.clone(),
            similarity,
        })
    }))
}

fn split_path_segments(path: &[u8]) -> Vec<Vec<u8>> {
    if path.is_empty() {
        return Vec::new();
    }
    path.split(|&b| b == b'/').map(<[u8]>::to_vec).collect()
}

#[cfg(test)]
mod tests;
