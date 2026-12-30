//! Descendant replay helper for `ord resolve`.

use std::collections::HashMap;

use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use super::RewritePlan;
use crate::commands::integrate::{
    dedup_preserving_order, descendants_of_target_in_repo_cached, load_change, load_change_cached,
    replay_revision_with_cache, topo_sort_cached,
};
use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

pub(super) fn rewrite_and_replay_in(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    target_rev: &ObjectId,
    target_change: &Change,
    target_tree: ObjectId,
) -> Result<RewritePlan, CliError> {
    let now = SystemClock.now();
    let mut changes = HashMap::from([(target_rev.clone(), target_change.clone())]);
    let old_wc = load_change_cached(store, repo.workspace_working_copy(view)?, &mut changes)?;
    let old_wc_tree = old_wc.tree.clone();
    let descendants =
        descendants_of_target_in_repo_cached(repo, store, view, target_rev, &mut changes)?;
    let desc_order = topo_sort_cached(store, &descendants, &mut changes)?;

    let hash_alg = repo.config().hash;
    let mut cache = TreeCache::new(store);
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), false);

    let resolved_change = Change {
        id: target_change.id,
        parents: target_change.parents.clone(),
        predecessors: vec![target_rev.clone()],
        tree: target_tree,
        description: target_change.description.clone(),
        time: now,
    };
    let resolved_id = store.put(&resolved_change.encode()?)?;

    let mut rewritten = HashMap::from([(target_rev.clone(), resolved_id.clone())]);
    let mut created: Vec<ObjectId> = vec![resolved_id.clone()];
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    let mut auto_resolved_paths: Vec<Vec<u8>> = Vec::new();

    for desc_id in desc_order {
        let desc_change = load_change_cached(store, &desc_id, &mut changes)?;
        let new_parents = dedup_preserving_order(
            desc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let (new_id, conflicts, auto_resolved) = replay_revision_with_cache(
            &mut cache,
            hash_alg,
            &desc_id,
            desc_change,
            new_parents,
            now,
            res_cache.as_ref(),
        )?;
        rewritten.insert(desc_id, new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
        auto_resolved_paths.extend(auto_resolved);
    }

    auto_resolved_paths.sort();
    auto_resolved_paths.dedup();
    let next_view =
        view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()));
    store.put(&next_view.encode()?)?;
    let new_wc_tree = load_change(store, repo.workspace_working_copy(&next_view)?)?.tree;

    Ok(RewritePlan {
        resolved_id,
        next_view,
        created,
        conflicted_revs,
        auto_resolved_paths,
        old_wc_tree,
        new_wc_tree,
    })
}
