//! Group replay helper for atomic interactive rebase (`ord rebase -i`).

use pqvcs_cli_wc::wc::resolution_cache::ResolutionCache;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ConflictOrigin};

use crate::commands::integrate::{load_change, parents_tree};
use crate::error::CliError;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn replay_group(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    head_id: &ObjectId,
    fold_ids: &[ObjectId],
    new_parents: Vec<ObjectId>,
    description: Vec<u8>,
    now: u64,
    resolution_cache: Option<&ResolutionCache>,
) -> Result<(ObjectId, Vec<Vec<u8>>, Vec<Vec<u8>>), CliError> {
    let head_change = load_change(cache.store(), head_id)?;
    let head_old_parent_tree = parents_tree(
        cache,
        hash_alg,
        &head_change.parents,
        ConflictOrigin::Rebase,
    )?
    .tree;
    let new_parent_res = parents_tree(cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;

    let (mut running_tree, mut conflicts, mut auto_resolved) =
        if head_old_parent_tree == new_parent_res.tree {
            (
                head_change.tree.clone(),
                new_parent_res.conflicts,
                Vec::new(),
            )
        } else {
            let merged = tree_merge::merge_trees_with_resolution_cache(
                cache,
                hash_alg,
                &head_old_parent_tree,
                &new_parent_res.tree,
                &head_change.tree,
                ConflictOrigin::Rebase,
                resolution_cache,
            )?;
            (merged.tree, merged.conflicts, merged.auto_resolved)
        };

    let mut predecessors = Vec::with_capacity(fold_ids.len().saturating_add(1));
    predecessors.push(head_id.clone());

    for fold_id in fold_ids {
        let fold_change = load_change(cache.store(), fold_id)?;
        let fold_old_parent_tree = parents_tree(
            cache,
            hash_alg,
            &fold_change.parents,
            ConflictOrigin::Rebase,
        )?
        .tree;
        let merged = tree_merge::merge_trees_with_resolution_cache(
            cache,
            hash_alg,
            &fold_old_parent_tree,
            &running_tree,
            &fold_change.tree,
            ConflictOrigin::Rebase,
            resolution_cache,
        )?;
        running_tree = merged.tree;
        conflicts.extend(merged.conflicts);
        auto_resolved.extend(merged.auto_resolved);
        predecessors.push(fold_id.clone());
    }

    conflicts.sort();
    conflicts.dedup();
    auto_resolved.sort();
    auto_resolved.dedup();

    let new_change = Change {
        id: head_change.id,
        parents: new_parents,
        predecessors,
        tree: running_tree,
        description,
        time: now,
    };
    let new_id = cache.store().put(&new_change.encode()?)?;
    Ok((new_id, conflicts, auto_resolved))
}

/// Formats a summary of paths automatically resolved from `.ord/resolution-cache/`.
pub(crate) fn format_auto_resolved_summary(
    auto_resolved_paths: &[Vec<u8>],
    dry_run: bool,
    style: crate::term::Style,
) -> String {
    let verb = if dry_run {
        "would auto-resolve"
    } else {
        "auto-resolved"
    };
    let mut out = String::new();
    for path in auto_resolved_paths {
        out.push_str(&format!(
            "{} {} {}\n",
            style.ok(verb),
            style.path(&crate::display::escape(path)),
            style.dim("from cache"),
        ));
    }
    out
}
