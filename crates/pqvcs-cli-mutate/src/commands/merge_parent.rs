//! Sequential multi-parent tree merging for `ord merge`.

use pqvcs_cli_wc::wc::resolution_cache::ResolutionCache;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ConflictOrigin;

use super::integrate::{load_change, merge_base_tree};
use crate::error::CliError;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

#[allow(clippy::type_complexity)]
pub(super) fn merge_parent_trees(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    parents: &[ObjectId],
    resolution_cache: Option<&ResolutionCache>,
) -> Result<(ObjectId, Vec<Vec<u8>>, Vec<Vec<u8>>), CliError> {
    let Some(first_parent) = parents.first() else {
        return Err(CliError::Integrate(
            "merge requires at least two distinct revisions".to_owned(),
        ));
    };
    let mut acc_tree = load_change(cache.store(), first_parent)?.tree;
    let mut prev_rev = first_parent.clone();
    let mut conflicted_paths: Vec<Vec<u8>> = Vec::new();
    let mut auto_resolved_paths: Vec<Vec<u8>> = Vec::new();
    for next_parent in parents.iter().skip(1) {
        let base_tree = merge_base_tree(cache, hash_alg, &prev_rev, next_parent)?;
        let next_tree = load_change(cache.store(), next_parent)?.tree;
        let merged = tree_merge::merge_trees_with_resolution_cache(
            cache,
            hash_alg,
            &base_tree,
            &acc_tree,
            &next_tree,
            ConflictOrigin::Merge,
            resolution_cache,
        )?;
        acc_tree = merged.tree;
        conflicted_paths.extend(merged.conflicts);
        auto_resolved_paths.extend(merged.auto_resolved);
        prev_rev = next_parent.clone();
    }
    conflicted_paths.sort();
    conflicted_paths.dedup();
    auto_resolved_paths.sort();
    auto_resolved_paths.dedup();
    Ok((acc_tree, conflicted_paths, auto_resolved_paths))
}
