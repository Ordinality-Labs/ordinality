//! Conflict-path discovery helpers for [`crate::wc::tree_merge`].

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::wc::tree::{TreeBudget, TreeCache};
use pqvcs_cli_core::error::CliError;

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
    let mut budget = TreeBudget::default();
    let mut out = Vec::new();
    cache.collect_conflict_paths(tree_id, b"", 0, &mut budget, &mut out)?;
    out.sort();
    out.dedup();
    Ok(out)
}
