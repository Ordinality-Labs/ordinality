//! Derived local commit-graph cache with topological generation numbers at
//! `.ord/commit-graph.cache`.
//!
//! This file is strictly a non-authoritative derived cache: it may be deleted
//! or corrupted at any time without data loss, and any read, version,
//! repository, hash-algorithm, structural, or checksum failure degrades cleanly
//! to an empty in-memory cache that rebuilds lazily from [`ObjectStore`].
//!
//! Each indexed revision stores compact `u32` parent node indices (in
//! topological insertion order so `parent_idx < node_idx` always holds) and a
//! topological generation number (`1` for root commits, `1 + max(parent.gen)`
//! otherwise). Because every strict descendant of `target` has
//! `generation > target.generation`, descendant queries prune older branches,
//! tags, and workspaces in `O(1)` per reference without decoding historical
//! [`Change`] objects.

mod codec;
mod lca;
mod reachability;
#[cfg(test)]
mod reachability_tests;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::repo::Repo;

pub use self::codec::COMMIT_GRAPH_CACHE_FILE;
pub use self::reachability::AncestorFrontier;

/// Compact node entry in [`CommitGraphCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommitGraphNode {
    pub(crate) id: ObjectId,
    pub(crate) generation: u64,
    pub(crate) parents_start: u32,
    pub(crate) parents_len: u32,
}

/// Derived in-memory and disk-backed commit-graph cache mapping revision
/// [`ObjectId`]s to compact parent node indices and topological generation
/// numbers.
///
/// Querying against an ephemeral store (such as `ScanOverlayStore`) layers
/// unpersisted revisions in memory without mutating `.ord/commit-graph.cache`
/// on disk. Disk writes occur only when [`Self::save`] or [`Self::persist_view`]
/// is explicitly called during a mutating operation.
#[derive(Clone)]
pub struct CommitGraphCache {
    pub(crate) repository: [u8; 16],
    pub(crate) alg: HashAlgorithm,
    pub(crate) nodes: Vec<CommitGraphNode>,
    pub(crate) parent_edges: Vec<u32>,
    pub(crate) index: HashMap<ObjectId, u32>,
    pub(crate) dirty: bool,
    pub(crate) loaded_from_disk: bool,
}

impl std::fmt::Debug for CommitGraphCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitGraphCache")
            .field("alg", &self.alg)
            .field("nodes", &self.nodes.len())
            .field("edges", &self.parent_edges.len())
            .field("dirty", &self.dirty)
            .field("loaded_from_disk", &self.loaded_from_disk)
            .finish()
    }
}

/// Returns `true` when every reachability root in `view` (`working_copy`,
/// `workspaces`, `branches`, and `tags`) equals `target`.
///
/// In a content-addressed DAG, if every root equals `target`, `target` can have
/// no reachable strict descendants, allowing callers to skip cache loading and
/// graph traversal in `O(R)`.
pub fn all_view_roots_equal(view: &View, target: &ObjectId) -> bool {
    view.all_working_copies().all(|(_, rev)| rev == target)
        && view.branches().iter().all(|(_, rev)| rev == target)
        && view.tags().iter().all(|(_, rev)| rev == target)
}

impl CommitGraphCache {
    /// Creates an empty in-memory commit-graph cache for `repository` and `alg`.
    pub fn new(repository: [u8; 16], alg: HashAlgorithm) -> Self {
        Self {
            repository,
            alg,
            nodes: Vec::new(),
            parent_edges: Vec::new(),
            index: HashMap::new(),
            dirty: false,
            loaded_from_disk: false,
        }
    }

    /// Creates an empty ephemeral in-memory commit-graph cache for `alg`
    /// without a repository binding (used by non-`Repo` callers and tests).
    pub fn new_ephemeral(alg: HashAlgorithm) -> Self {
        Self::new([0u8; 16], alg)
    }

    /// Path to `.ord/commit-graph.cache` for `repo`.
    pub fn path(repo: &Repo) -> PathBuf {
        repo.dir().join(COMMIT_GRAPH_CACHE_FILE)
    }

    /// Loads `.ord/commit-graph.cache` for `repo`, degrading cleanly to an
    /// empty cache if missing, unreadable, truncated, or corrupt.
    pub fn load(repo: &Repo) -> Self {
        Self::load_from_dir(repo.dir(), repo.config().repository, repo.config().hash)
    }

    /// Loads `commit-graph.cache` from `dir` for `(repository, alg)`,
    /// degrading cleanly to an empty cache on any read or validation failure.
    pub fn load_from_dir(dir: &Path, repository: [u8; 16], alg: HashAlgorithm) -> Self {
        codec::read_cache(&dir.join(COMMIT_GRAPH_CACHE_FILE), repository, alg)
            .unwrap_or_else(|| Self::new(repository, alg))
    }

    /// Best-effort atomic write of `.ord/commit-graph.cache` for `repo`.
    pub fn save(&self, repo: &Repo) {
        self.save_to(repo.dir());
    }

    /// Best-effort atomic write of `commit-graph.cache` into `dir`.
    pub fn save_to(&self, dir: &Path) {
        codec::write_cache(dir, self);
    }

    /// Loads `.ord/commit-graph.cache`, ingests all reachability roots of
    /// `view` from `store`, and persists the updated cache atomically if any
    /// new revisions were indexed or if the cache file was missing/invalid.
    ///
    /// Best-effort: ingestion or I/O errors are ignored because the cache is
    /// strictly derived.
    pub fn persist_view(repo: &Repo, store: &dyn ObjectStore, view: &View) {
        let mut cache = Self::load(repo);
        if cache.ingest_view_roots(store, view, None).is_err() {
            return;
        }
        if !cache.is_empty() && (cache.dirty || !cache.loaded_from_disk) {
            cache.save(repo);
        }
    }

    /// Number of revisions currently indexed in this cache.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether this cache contains no indexed revisions.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns whether any revisions were ingested into memory since loading.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Returns the cached topological generation number for `id`, if indexed.
    pub fn generation(&self, id: &ObjectId) -> Option<u64> {
        let idx = *self.index.get(id)?;
        let node = self.nodes.get(usize::try_from(idx).ok()?)?;
        Some(node.generation)
    }

    /// Returns the cached parent [`ObjectId`]s for `id`, if indexed.
    pub fn parents(&self, id: &ObjectId) -> Option<Vec<ObjectId>> {
        let idx = *self.index.get(id)?;
        let parents = self.parent_indices(idx)?;
        let mut out = Vec::with_capacity(parents.len());
        for &p_idx in parents {
            let p_node = self.nodes.get(usize::try_from(p_idx).ok()?)?;
            out.push(p_node.id.clone());
        }
        Some(out)
    }

    fn node(&self, idx: u32) -> Option<&CommitGraphNode> {
        self.nodes.get(usize::try_from(idx).ok()?)
    }

    fn parent_indices(&self, idx: u32) -> Option<&[u32]> {
        let node = self.node(idx)?;
        let start = usize::try_from(node.parents_start).ok()?;
        let len = usize::try_from(node.parents_len).ok()?;
        let end = start.checked_add(len)?;
        self.parent_edges.get(start..end)
    }

    /// Incrementally ingests `roots` and any unindexed ancestors from `store`
    /// using iterative post-order DFS so deep histories cannot overflow the
    /// call stack.
    ///
    /// Already-indexed revisions are skipped with zero store reads. If
    /// `changes` is provided, already-decoded [`Change`] entries are reused
    /// without calling `store.get`, and newly decoded entries are inserted into
    /// `changes`.
    pub fn ingest_revisions<'a>(
        &mut self,
        store: &dyn ObjectStore,
        roots: impl IntoIterator<Item = &'a ObjectId>,
        mut changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<(), CliError> {
        enum Frame {
            Visit(ObjectId),
            Finish {
                id: ObjectId,
                parents: Vec<ObjectId>,
            },
        }

        let mut stack: Vec<Frame> = Vec::new();
        let mut visiting: HashSet<ObjectId> = HashSet::new();

        for root in roots {
            if !self.index.contains_key(root) {
                stack.push(Frame::Visit(root.clone()));
            }
        }

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Visit(id) => {
                    if self.index.contains_key(&id) {
                        continue;
                    }
                    if !visiting.insert(id.clone()) {
                        return Err(
                            KernelError::InvalidParams("cycle detected in commit graph").into()
                        );
                    }

                    let parents = load_change_parents(store, &id, changes.as_deref_mut())?;
                    let all_parents_indexed = parents.iter().all(|p| self.index.contains_key(p));

                    if all_parents_indexed {
                        visiting.remove(&id);
                        self.insert_indexed_node(id, &parents)?;
                    } else {
                        let missing: Vec<ObjectId> = parents
                            .iter()
                            .filter(|p| !self.index.contains_key(*p))
                            .cloned()
                            .collect();
                        stack.push(Frame::Finish { id, parents });
                        for parent in missing {
                            if visiting.contains(&parent) {
                                return Err(KernelError::InvalidParams(
                                    "cycle detected in commit graph",
                                )
                                .into());
                            }
                            stack.push(Frame::Visit(parent));
                        }
                    }
                }
                Frame::Finish { id, parents } => {
                    visiting.remove(&id);
                    if self.index.contains_key(&id) {
                        continue;
                    }
                    self.insert_indexed_node(id, &parents)?;
                }
            }
        }

        Ok(())
    }

    /// Incrementally ingests all reachability roots of `view` (`working_copy`,
    /// `workspaces`, `branches`, and `tags`).
    pub fn ingest_view_roots(
        &mut self,
        store: &dyn ObjectStore,
        view: &View,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<(), CliError> {
        let roots = collect_view_roots(view);
        self.ingest_revisions(store, roots, changes)
    }

    fn insert_indexed_node(&mut self, id: ObjectId, parents: &[ObjectId]) -> Result<(), CliError> {
        let node_idx = u32::try_from(self.nodes.len())
            .map_err(|_| KernelError::InvalidParams("commit graph node count exceeds u32"))?;
        let parents_start = u32::try_from(self.parent_edges.len())
            .map_err(|_| KernelError::InvalidParams("commit graph edge count exceeds u32"))?;
        let parents_len = u32::try_from(parents.len())
            .map_err(|_| KernelError::InvalidParams("commit graph parent count exceeds u32"))?;

        let mut max_parent_gen = 0u64;
        for parent in parents {
            let &p_idx = self.index.get(parent).ok_or(KernelError::InvalidParams(
                "commit graph parent missing during insertion",
            ))?;
            let p_gen = self
                .node(p_idx)
                .ok_or(KernelError::InvalidParams(
                    "commit graph parent index out of range",
                ))?
                .generation;
            if p_gen > max_parent_gen {
                max_parent_gen = p_gen;
            }
            self.parent_edges.push(p_idx);
        }

        let generation = max_parent_gen
            .checked_add(1)
            .ok_or(KernelError::InvalidParams(
                "commit graph generation overflow",
            ))?;

        self.nodes.push(CommitGraphNode {
            id: id.clone(),
            generation,
            parents_start,
            parents_len,
        });
        self.index.insert(id, node_idx);
        self.dirty = true;
        Ok(())
    }

    /// Returns all strict descendants of `target` reachable from `view`
    /// (`working_copy`, `workspaces`, `branches`, and `tags`).
    ///
    /// Ingests any unindexed view roots incrementally, discards roots with
    /// `generation <= target.generation` in `O(1)`, and walks only higher-
    /// generation paths in memory while pruning any node with
    /// `generation <= target.generation`.
    pub fn strict_descendants(
        &mut self,
        store: &dyn ObjectStore,
        view: &View,
        target: &ObjectId,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<HashSet<ObjectId>, CliError> {
        if all_view_roots_equal(view, target) {
            return Ok(HashSet::new());
        }

        let roots = collect_view_roots(view);
        self.ingest_revisions(
            store,
            std::iter::once(target).chain(roots.iter().copied()),
            changes,
        )?;

        let &target_idx = self
            .index
            .get(target)
            .ok_or_else(|| KernelError::NotFound(target.clone()))?;
        let target_gen = self
            .node(target_idx)
            .ok_or_else(|| KernelError::NotFound(target.clone()))?
            .generation;

        let mut queue: VecDeque<u32> = VecDeque::new();
        let mut visited: HashSet<u32> = HashSet::new();
        for root in roots {
            let Some(&root_idx) = self.index.get(root) else {
                continue;
            };
            if root_idx == target_idx {
                continue;
            }
            let Some(root_node) = self.node(root_idx) else {
                continue;
            };
            if root_node.generation <= target_gen {
                continue;
            }
            if visited.insert(root_idx) {
                queue.push_back(root_idx);
            }
        }

        if queue.is_empty() {
            return Ok(HashSet::new());
        }

        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut reached_target = false;

        while let Some(cur_idx) = queue.pop_front() {
            let Some(parents) = self.parent_indices(cur_idx) else {
                continue;
            };
            for &parent_idx in parents {
                if parent_idx == target_idx {
                    reached_target = true;
                    children.entry(parent_idx).or_default().push(cur_idx);
                    continue;
                }
                let Some(parent_node) = self.node(parent_idx) else {
                    continue;
                };
                if parent_node.generation <= target_gen {
                    continue;
                }
                children.entry(parent_idx).or_default().push(cur_idx);
                if visited.insert(parent_idx) {
                    queue.push_back(parent_idx);
                }
            }
        }

        if !reached_target {
            return Ok(HashSet::new());
        }

        let mut out_indices: HashSet<u32> = HashSet::new();
        let mut desc_queue: VecDeque<u32> = VecDeque::from([target_idx]);
        while let Some(cur_idx) = desc_queue.pop_front() {
            if let Some(kids) = children.get(&cur_idx) {
                for &kid_idx in kids {
                    if out_indices.insert(kid_idx) {
                        desc_queue.push_back(kid_idx);
                    }
                }
            }
        }

        let mut out = HashSet::with_capacity(out_indices.len());
        for idx in out_indices {
            if let Some(node) = self.node(idx) {
                out.insert(node.id.clone());
            }
        }
        Ok(out)
    }

    /// Returns `true` if `target` has at least one strict descendant reachable
    /// from `view`, exiting as soon as any higher-generation path reaches
    /// `target`.
    pub fn has_strict_descendants(
        &mut self,
        store: &dyn ObjectStore,
        view: &View,
        target: &ObjectId,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<bool, CliError> {
        if all_view_roots_equal(view, target) {
            return Ok(false);
        }

        let roots = collect_view_roots(view);
        self.ingest_revisions(
            store,
            std::iter::once(target).chain(roots.iter().copied()),
            changes,
        )?;

        let &target_idx = self
            .index
            .get(target)
            .ok_or_else(|| KernelError::NotFound(target.clone()))?;
        let target_gen = self
            .node(target_idx)
            .ok_or_else(|| KernelError::NotFound(target.clone()))?
            .generation;

        let mut queue: VecDeque<u32> = VecDeque::new();
        let mut visited: HashSet<u32> = HashSet::new();
        for root in roots {
            let Some(&root_idx) = self.index.get(root) else {
                continue;
            };
            if root_idx == target_idx {
                continue;
            }
            let Some(root_node) = self.node(root_idx) else {
                continue;
            };
            if root_node.generation <= target_gen {
                continue;
            }
            if visited.insert(root_idx) {
                queue.push_back(root_idx);
            }
        }

        while let Some(cur_idx) = queue.pop_front() {
            let Some(parents) = self.parent_indices(cur_idx) else {
                continue;
            };
            for &parent_idx in parents {
                if parent_idx == target_idx {
                    return Ok(true);
                }
                let Some(parent_node) = self.node(parent_idx) else {
                    continue;
                };
                if parent_node.generation > target_gen && visited.insert(parent_idx) {
                    queue.push_back(parent_idx);
                }
            }
        }

        Ok(false)
    }
}

fn collect_view_roots(view: &View) -> Vec<&ObjectId> {
    let mut roots = Vec::new();
    for (_, root) in view.all_working_copies() {
        roots.push(root);
    }
    for (_, root) in view.branches() {
        roots.push(root);
    }
    for (_, root) in view.tags() {
        roots.push(root);
    }
    roots
}

fn load_change_parents(
    store: &dyn ObjectStore,
    id: &ObjectId,
    changes: Option<&mut HashMap<ObjectId, Change>>,
) -> Result<Vec<ObjectId>, CliError> {
    if let Some(cache) = changes {
        if let Some(change) = cache.get(id) {
            return Ok(change.parents.clone());
        }
        let raw = store.get(id)?;
        let change = Change::decode(&raw).map_err(KernelError::from)?;
        let parents = change.parents.clone();
        cache.insert(id.clone(), change);
        return Ok(parents);
    }
    let raw = store.get(id)?;
    let change = Change::decode(&raw).map_err(KernelError::from)?;
    Ok(change.parents)
}
