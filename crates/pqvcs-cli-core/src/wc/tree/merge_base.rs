//! Optional [`CommitGraphCache`], shared [`Change`] cache, and merge-base
//! memoization attached to [`TreeCache`].

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::TreeCache;
use crate::commit_graph::CommitGraphCache;
use crate::error::CliError;
use crate::repo::Repo;

/// In-memory commit-graph and merge-base memoization state owned by [`TreeCache`].
#[derive(Default)]
pub(super) struct MergeBaseCache {
    pub(super) commit_graph: Option<CommitGraphCache>,
    pub(super) trees: HashMap<(ObjectId, ObjectId), ObjectId>,
    pub(super) changes: HashMap<ObjectId, Change>,
}

fn canonical_pair(a: &ObjectId, b: &ObjectId) -> (ObjectId, ObjectId) {
    if (a.digest(), a.alg().name()) <= (b.digest(), b.alg().name()) {
        (a.clone(), b.clone())
    } else {
        (b.clone(), a.clone())
    }
}

impl<'a> TreeCache<'a> {
    /// Attaches `.ord/commit-graph.cache` for `repo` in read-only mode so
    /// merge-base resolution can use topological generation numbers without
    /// mutating `.ord/commit-graph.cache` on disk.
    pub fn load_commit_graph(&mut self, repo: &Repo) {
        self.merge_base.commit_graph = Some(CommitGraphCache::load(repo));
    }

    /// Attaches an in-memory [`CommitGraphCache`] directly to this cache.
    pub fn set_commit_graph(&mut self, graph: CommitGraphCache) {
        self.merge_base.commit_graph = Some(graph);
    }

    /// Returns a memoized merge-base tree ID for the unordered pair `(a, b)`,
    /// if already computed in this cache.
    pub fn merge_base_get(&self, a: &ObjectId, b: &ObjectId) -> Option<ObjectId> {
        let key = canonical_pair(a, b);
        self.merge_base.trees.get(&key).cloned()
    }

    /// Memoizes the computed merge-base tree ID for the unordered pair `(a, b)`.
    pub fn merge_base_insert(&mut self, a: &ObjectId, b: &ObjectId, tree: ObjectId) {
        let key = canonical_pair(a, b);
        self.merge_base.trees.insert(key, tree);
    }

    /// Loads one [`Change`] object from this cache's shared change map, falling
    /// back to the underlying [`ObjectStore`] on a miss.
    pub fn load_change_cached(&mut self, id: &ObjectId) -> Result<&Change, CliError> {
        if !self.merge_base.changes.contains_key(id) {
            let raw = self.store.get(id)?;
            let change = Change::decode(&raw).map_err(KernelError::from)?;
            self.merge_base.changes.insert(id.clone(), change);
        }
        self.merge_base
            .changes
            .get(id)
            .ok_or_else(|| KernelError::NotFound(id.clone()).into())
    }

    /// Returns disjoint borrows of the underlying store, optional
    /// [`CommitGraphCache`], and shared [`Change`] cache for LCA lookup.
    pub fn merge_base_parts_mut(
        &mut self,
    ) -> (
        &'a dyn ObjectStore,
        Option<&mut CommitGraphCache>,
        &mut HashMap<ObjectId, Change>,
    ) {
        (
            self.store,
            self.merge_base.commit_graph.as_mut(),
            &mut self.merge_base.changes,
        )
    }

    /// Returns `true` if `target` is equal to or an ancestor of any revision in
    /// `heads`, reusing the attached [`CommitGraphCache`] (or an ephemeral one
    /// when none is attached) and this cache's shared [`Change`] map.
    pub fn is_ancestor_of_any<'b>(
        &mut self,
        target: &ObjectId,
        heads: impl IntoIterator<Item = &'b ObjectId>,
    ) -> Result<bool, CliError> {
        let (store, commit_graph, changes) = self.merge_base_parts_mut();
        if let Some(graph) = commit_graph {
            graph.is_ancestor_of_any(store, target, heads, Some(changes))
        } else {
            let mut graph = CommitGraphCache::new_ephemeral(target.alg());
            graph.is_ancestor_of_any(store, target, heads, Some(changes))
        }
    }

    /// Returns all revisions in `ancestors(upper_roots) \ ancestors(excluded_roots)`,
    /// reusing the attached [`CommitGraphCache`] (or an ephemeral one when none
    /// is attached) and this cache's shared [`Change`] map.
    pub fn ancestors_excluding<'b>(
        &mut self,
        upper_roots: impl IntoIterator<Item = &'b ObjectId>,
        excluded_roots: impl IntoIterator<Item = &'b ObjectId>,
    ) -> Result<HashSet<ObjectId>, CliError> {
        let upper: Vec<&ObjectId> = upper_roots.into_iter().collect();
        let Some(&first) = upper.first() else {
            return Ok(HashSet::new());
        };
        let (store, commit_graph, changes) = self.merge_base_parts_mut();
        if let Some(graph) = commit_graph {
            graph.ancestors_excluding(store, upper, excluded_roots, Some(changes))
        } else {
            let mut graph = CommitGraphCache::new_ephemeral(first.alg());
            graph.ancestors_excluding(store, upper, excluded_roots, Some(changes))
        }
    }
}
