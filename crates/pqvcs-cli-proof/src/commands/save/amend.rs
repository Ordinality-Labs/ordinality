//! Mid-stack descendant replay helpers for `ord save --amend`.

use std::collections::HashMap;

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_engine::commands::integrate::{
    dedup_preserving_order, descendants_of_target_in_repo_cached, load_change_cached,
    replay_revision_with_cache, topo_sort_cached,
};
use pqvcs_cli_engine::commands::save_helpers::{
    stage_saved_revision_with_next_tree, SyncPointBranch,
};
use pqvcs_cli_wc::wc::resolution_cache::ResolutionCache;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::wc::tree::TreeCache;

/// Result of staging an amended revision and optionally replaying its strict
/// descendants onto the amended revision.
pub(super) struct StagedAmend {
    pub(super) amended_rev: ObjectId,
    pub(super) next: ObjectId,
    pub(super) next_view: View,
    pub(super) replayed_revisions: Vec<ObjectId>,
    pub(super) conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    pub(super) moved_branches: Vec<Vec<u8>>,
}

/// Computes the sorted list of branch names whose tip changed between
/// `old_view` and `new_view` (including newly created branches).
pub(super) fn diff_moved_branches(old_view: &View, new_view: &View) -> Vec<Vec<u8>> {
    let mut moved = Vec::new();
    for (name, new_tip) in new_view.branches() {
        if old_view.branch(name) != Some(new_tip) {
            moved.push(name.clone());
        }
    }
    moved
}

/// Stages an amended revision (`prev_rev` -> `amended_rev`), optionally replays
/// all strict descendants of `prev_rev` (excluding `working_copy_rev`) in
/// topological order with conflict preservation, remaps all `View` references,
/// and places `workspace_name` on the new working copy `next`.
#[allow(clippy::too_many_arguments)]
pub(super) fn stage_amend_with_replay(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    working_copy_rev: &ObjectId,
    prev_rev: &ObjectId,
    prev_change: &Change,
    amended_tree: ObjectId,
    next_tree: &ObjectId,
    description: Vec<u8>,
    attached: &SyncPointBranch,
    no_rebase: bool,
    now: u64,
    resolution_cache: Option<&ResolutionCache>,
) -> Result<StagedAmend, CliError> {
    let hash_alg = repo.config().hash;
    let workspace_name = repo.workspace_name().as_bytes();
    let amended_change = Change {
        id: prev_change.id,
        parents: prev_change.parents.clone(),
        predecessors: vec![prev_rev.clone()],
        tree: amended_tree,
        description,
        time: now,
    };
    let amended_rev = store.put(&amended_change.encode()?)?;

    if no_rebase {
        let (next, next_view) = stage_saved_revision_with_next_tree(
            store,
            workspace_name,
            view,
            &amended_rev,
            Some(prev_rev),
            next_tree,
            attached,
            now,
        )?;
        let moved_branches = diff_moved_branches(view, &next_view);
        return Ok(StagedAmend {
            amended_rev,
            next,
            next_view,
            replayed_revisions: Vec::new(),
            conflicted_revs: Vec::new(),
            moved_branches,
        });
    }

    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let mut descendants =
        descendants_of_target_in_repo_cached(repo, store, view, prev_rev, &mut changes)?;
    descendants.remove(working_copy_rev);

    if descendants.is_empty() {
        let (next, next_view) = stage_saved_revision_with_next_tree(
            store,
            workspace_name,
            view,
            &amended_rev,
            Some(prev_rev),
            next_tree,
            attached,
            now,
        )?;
        let moved_branches = diff_moved_branches(view, &next_view);
        return Ok(StagedAmend {
            amended_rev,
            next,
            next_view,
            replayed_revisions: Vec::new(),
            conflicted_revs: Vec::new(),
            moved_branches,
        });
    }

    let desc_order = topo_sort_cached(store, &descendants, &mut changes)?;

    let mut rewritten: HashMap<ObjectId, ObjectId> =
        HashMap::with_capacity(desc_order.len().saturating_add(1));
    rewritten.insert(prev_rev.clone(), amended_rev.clone());
    let mut replayed_revisions = Vec::with_capacity(desc_order.len());
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    let mut cache = TreeCache::new(store);
    for desc_id in &desc_order {
        let desc_change = load_change_cached(store, desc_id, &mut changes)?;
        let new_parents = dedup_preserving_order(
            desc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let (new_id, conflicts, _) = replay_revision_with_cache(
            &mut cache,
            hash_alg,
            desc_id,
            desc_change,
            new_parents,
            now,
            resolution_cache,
        )?;
        rewritten.insert(desc_id.clone(), new_id.clone());
        replayed_revisions.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }

    let next_change = Change {
        id: ChangeId::random()?,
        parents: vec![amended_rev.clone()],
        predecessors: Vec::new(),
        tree: next_tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = store.put(&next_change.encode()?)?;

    let remapped_view =
        view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()));
    let next_view = remapped_view.with_workspace_revision(workspace_name, next.clone())?;
    store.put(&next_view.encode()?)?;

    let moved_branches = diff_moved_branches(view, &next_view);

    Ok(StagedAmend {
        amended_rev,
        next,
        next_view,
        replayed_revisions,
        conflicted_revs,
        moved_branches,
    })
}
