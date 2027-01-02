//! Commit-graph-backed strict-descendant, reverse-children, and reachability
//! helpers for engine integration commands.

use std::collections::{HashMap, HashSet};

use pqvcs_cli_core::commit_graph::{all_view_roots_equal, CommitGraphCache};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use crate::helpers::load_view;
use crate::revset::current_remote_branches;

/// Returns all strict descendants of a single `target` revision reachable from
/// `view`, populating `cache` with any decoded [`Change`] objects.
///
/// Uses an O(1) fast path without scanning history when every root in `view`
/// equals `target`, and otherwise routes through [`CommitGraphCache`].
pub fn descendants_of_target_cached(
    store: &dyn ObjectStore,
    view: &View,
    target: &ObjectId,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    if all_view_roots_equal(view, target) {
        return Ok(HashSet::new());
    }
    let mut graph = CommitGraphCache::new_ephemeral(target.alg());
    graph.strict_descendants(store, view, target, Some(cache))
}

/// Returns all strict descendants of a single `target` revision reachable from
/// `view` using `repo`'s derived `.ord/commit-graph.cache` (read-only in memory,
/// layering any unpersisted `store` revisions without writing to `.ord/`).
pub fn descendants_of_target_in_repo_cached(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    target: &ObjectId,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    if all_view_roots_equal(view, target) {
        return Ok(HashSet::new());
    }
    let mut graph = CommitGraphCache::load(repo);
    graph.strict_descendants(store, view, target, Some(cache))
}

/// Returns all strict descendants of any revision in `targets` reachable from
/// `view`, populating `cache` with any decoded [`Change`] objects.
pub(crate) fn descendants_of_any_cached<'a>(
    store: &dyn ObjectStore,
    view: &View,
    targets: impl IntoIterator<Item = &'a ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let target_list: Vec<&ObjectId> = targets.into_iter().collect();
    let Some(&first) = target_list.first() else {
        return Ok(HashSet::new());
    };
    if target_list.iter().all(|t| *t == first) && all_view_roots_equal(view, first) {
        return Ok(HashSet::new());
    }
    let mut graph = CommitGraphCache::new_ephemeral(first.alg());
    graph.strict_descendants_of_any(store, view, target_list, Some(cache))
}

/// Returns all strict descendants of any revision in `targets` reachable from
/// `view` using `repo`'s derived `.ord/commit-graph.cache` (read-only in memory,
/// layering any unpersisted `store` revisions without writing to `.ord/`).
pub fn descendants_of_any_in_repo_cached<'a>(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    targets: impl IntoIterator<Item = &'a ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let target_list: Vec<&ObjectId> = targets.into_iter().collect();
    let Some(&first) = target_list.first() else {
        return Ok(HashSet::new());
    };
    if target_list.iter().all(|t| *t == first) && all_view_roots_equal(view, first) {
        return Ok(HashSet::new());
    }
    let mut graph = CommitGraphCache::load(repo);
    graph.strict_descendants_of_any(store, view, target_list, Some(cache))
}

/// Builds a deterministic parent -> digest-sorted-children map for the
/// generation-pruned subgraph above the minimum generation of `targets` using
/// `repo`'s derived `.ord/commit-graph.cache` (read-only in memory, layering
/// any unpersisted `store` revisions without writing to `.ord/`).
pub fn children_above_min_generation_in_repo_cached<'a>(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    targets: impl IntoIterator<Item = &'a ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
    let target_list: Vec<&ObjectId> = targets.into_iter().collect();
    let Some(&first) = target_list.first() else {
        return Ok(HashMap::new());
    };
    if target_list.iter().all(|t| *t == first) && all_view_roots_equal(view, first) {
        return Ok(HashMap::new());
    }
    let mut graph = CommitGraphCache::load(repo);
    graph.children_above_min_generation(store, view, target_list, Some(cache))
}

/// Returns `true` if `target` is reachable from `repo`'s current view roots
/// (`working_copy`, `workspaces`, `branches`, `tags`) or `current_remote_branches`,
/// matching [`crate::revset::all_reachable_cached`] without scanning full history.
///
/// Loads `.ord/commit-graph.cache` read-only in memory and layers any unpersisted
/// revisions from `store` without writing to `.ord/`.
pub fn is_revision_reachable_in_repo(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    target: &ObjectId,
) -> Result<bool, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(false);
    };
    let view = load_view(store, view_id)?;
    let remotes = current_remote_branches(repo, store, idx)?;

    let mut roots: Vec<&ObjectId> = Vec::with_capacity(
        view.branches()
            .len()
            .saturating_add(view.tags().len())
            .saturating_add(view.workspaces().len())
            .saturating_add(remotes.len())
            .saturating_add(1),
    );
    for (_, rev) in view.all_working_copies() {
        roots.push(rev);
    }
    for (_, rev) in view.branches() {
        roots.push(rev);
    }
    for (_, rev) in view.tags() {
        roots.push(rev);
    }
    for rev in remotes.values() {
        roots.push(rev);
    }

    let mut graph = CommitGraphCache::load(repo);
    graph.is_ancestor_of_any(store, target, roots, None)
}

/// Returns `true` if `target` is equal to or an ancestor of any revision in
/// `heads`, using `repo`'s derived `.ord/commit-graph.cache` (read-only in
/// memory, layering any unpersisted `store` revisions without writing to
/// `.ord/`).
pub fn is_ancestor_in_repo<'a>(
    repo: &Repo,
    store: &dyn ObjectStore,
    target: &ObjectId,
    heads: impl IntoIterator<Item = &'a ObjectId>,
) -> Result<bool, CliError> {
    let head_list: Vec<&ObjectId> = heads.into_iter().collect();
    if head_list.is_empty() {
        return Ok(false);
    }
    if head_list.contains(&target) {
        return Ok(true);
    }
    let mut graph = CommitGraphCache::load(repo);
    graph.is_ancestor_of_any(store, target, head_list, None)
}

/// Returns all revisions in `ancestors(upper_roots) \ ancestors(excluded_roots)`
/// using `repo`'s derived `.ord/commit-graph.cache` (read-only in memory,
/// layering any unpersisted `store` revisions without writing to `.ord/`),
/// populating `cache` with any decoded [`Change`] objects.
pub fn ancestors_excluding_in_repo_cached<'a>(
    repo: &Repo,
    store: &dyn ObjectStore,
    upper_roots: impl IntoIterator<Item = &'a ObjectId>,
    excluded_roots: impl IntoIterator<Item = &'a ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let upper: Vec<&ObjectId> = upper_roots.into_iter().collect();
    if upper.is_empty() {
        return Ok(HashSet::new());
    }
    let mut graph = CommitGraphCache::load(repo);
    graph.ancestors_excluding(store, upper, excluded_roots, Some(cache))
}
