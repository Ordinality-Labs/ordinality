//! Commit-graph-backed strict-descendant helpers for engine integration commands.

use std::collections::{HashMap, HashSet};

use pqvcs_cli_core::commit_graph::{all_view_roots_equal, CommitGraphCache};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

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
