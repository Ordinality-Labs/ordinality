//! Ancestor traversal helpers for revset resolution and stack discovery.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use super::load_change_cached;
use crate::error::CliError;
use crate::repo::Repo;

/// All Revisions reachable from `roots` (inclusive), walking every parent in
/// `Change.parents`.
pub fn ancestors_of(
    repo: &Repo,
    roots: impl IntoIterator<Item = ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    ancestors_of_with(repo.store(), roots)
}

/// All Revisions reachable from `roots` (inclusive), reading `Change` objects
/// from `store`.
pub fn ancestors_of_with(
    store: &dyn ObjectStore,
    roots: impl IntoIterator<Item = ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut cache = HashMap::new();
    ancestors_of_cached(store, roots, &mut cache)
}

/// All Revisions reachable from `roots` (inclusive), populating `cache` so
/// each visited `Change` is decoded once and reused by callers.
pub fn ancestors_of_cached(
    store: &dyn ObjectStore,
    roots: impl IntoIterator<Item = ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    ancestors_of_bounded_cached(store, roots, &HashSet::new(), cache)
}

/// All Revisions reachable from `roots` (inclusive), stopping whenever a
/// Revision in `stop_at` is reached, and populating `cache` so each visited
/// `Change` is decoded once and reused by callers.
pub fn ancestors_of_bounded_cached(
    store: &dyn ObjectStore,
    roots: impl IntoIterator<Item = ObjectId>,
    stop_at: &HashSet<ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut seen = HashSet::new();
    let mut stack: Vec<ObjectId> = roots.into_iter().collect();
    while let Some(id) = stack.pop() {
        if stop_at.contains(&id) || !seen.insert(id.clone()) {
            continue;
        }
        let parents = load_change_cached(store, &id, cache)?.parents.clone();
        for parent in parents {
            if !stop_at.contains(&parent) && !seen.contains(&parent) {
                stack.push(parent);
            }
        }
    }
    Ok(seen)
}
