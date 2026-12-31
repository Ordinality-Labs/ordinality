//! Generation-pruned ancestor exclusion and incremental reachability queries on
//! [`CommitGraphCache`].

use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::CommitGraphCache;
use crate::error::CliError;

impl CommitGraphCache {
    /// Returns all revisions in `ancestors(upper_roots) \ ancestors(excluded_roots)`
    /// using topological generation numbers to prune excluded subgraphs without
    /// walking historical commits below the query frontier.
    ///
    /// Ingests any unindexed `upper_roots` and `excluded_roots` incrementally
    /// (zero store reads for revisions already indexed in `self`). Uses a
    /// max-heap ordered by `(generation, is_excluded, node_idx)` so every
    /// excluded ancestor is marked before any lower-generation interesting node
    /// can be emitted, remaining exact even under commit timestamp skew.
    pub fn ancestors_excluding<'a>(
        &mut self,
        store: &dyn ObjectStore,
        upper_roots: impl IntoIterator<Item = &'a ObjectId>,
        excluded_roots: impl IntoIterator<Item = &'a ObjectId>,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<HashSet<ObjectId>, CliError> {
        let upper: Vec<&ObjectId> = upper_roots.into_iter().collect();
        if upper.is_empty() {
            return Ok(HashSet::new());
        }
        let excluded: Vec<&ObjectId> = excluded_roots.into_iter().collect();

        self.ingest_revisions(
            store,
            upper.iter().copied().chain(excluded.iter().copied()),
            changes,
        )?;

        let mut heap: BinaryHeap<(u64, bool, u32)> = BinaryHeap::new();
        let mut excluded_set: HashSet<u32> = HashSet::new();
        let mut interesting_seen: HashSet<u32> = HashSet::new();
        let mut in_heap_interesting: HashSet<u32> = HashSet::new();

        for id in excluded {
            let &idx = self
                .index
                .get(id)
                .ok_or_else(|| KernelError::NotFound(id.clone()))?;
            let generation = self
                .node(idx)
                .ok_or_else(|| KernelError::NotFound(id.clone()))?
                .generation;
            if excluded_set.insert(idx) {
                heap.push((generation, true, idx));
            }
        }

        for id in upper {
            let &idx = self
                .index
                .get(id)
                .ok_or_else(|| KernelError::NotFound(id.clone()))?;
            let generation = self
                .node(idx)
                .ok_or_else(|| KernelError::NotFound(id.clone()))?
                .generation;
            if !excluded_set.contains(&idx) && interesting_seen.insert(idx) {
                in_heap_interesting.insert(idx);
                heap.push((generation, false, idx));
            }
        }

        let mut out_indices: HashSet<u32> = HashSet::new();
        while !in_heap_interesting.is_empty() {
            let Some((_, is_excluded, cur_idx)) = heap.pop() else {
                break;
            };

            if is_excluded || excluded_set.contains(&cur_idx) {
                in_heap_interesting.remove(&cur_idx);
                if !in_heap_interesting.is_empty()
                    && let Some(parents) = self.parent_indices(cur_idx)
                {
                    let parent_list: Vec<u32> = parents.to_vec();
                    for p_idx in parent_list {
                        if excluded_set.insert(p_idx) {
                            in_heap_interesting.remove(&p_idx);
                            if let Some(p_node) = self.node(p_idx) {
                                heap.push((p_node.generation, true, p_idx));
                            }
                        }
                    }
                }
                continue;
            }

            if !in_heap_interesting.remove(&cur_idx) {
                continue;
            }

            out_indices.insert(cur_idx);
            if let Some(parents) = self.parent_indices(cur_idx) {
                let parent_list: Vec<u32> = parents.to_vec();
                for p_idx in parent_list {
                    if !excluded_set.contains(&p_idx) && interesting_seen.insert(p_idx) {
                        in_heap_interesting.insert(p_idx);
                        if let Some(p_node) = self.node(p_idx) {
                            heap.push((p_node.generation, false, p_idx));
                        }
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

    /// Returns `true` if `target` is equal to or an ancestor of any revision in
    /// `heads`, discarding heads and ancestors with `generation < target.generation`.
    pub fn is_ancestor_of_any<'a>(
        &mut self,
        store: &dyn ObjectStore,
        target: &ObjectId,
        heads: impl IntoIterator<Item = &'a ObjectId>,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<bool, CliError> {
        let head_list: Vec<&ObjectId> = heads.into_iter().collect();
        if head_list.is_empty() {
            return Ok(false);
        }

        self.ingest_revisions(
            store,
            std::iter::once(target).chain(head_list.iter().copied()),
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
        for head in head_list {
            let Some(&head_idx) = self.index.get(head) else {
                continue;
            };
            if head_idx == target_idx {
                return Ok(true);
            }
            let Some(head_node) = self.node(head_idx) else {
                continue;
            };
            if head_node.generation <= target_gen {
                continue;
            }
            if visited.insert(head_idx) {
                queue.push_back(head_idx);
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

/// Incremental, generation-pruned ancestor membership checker for a fixed set
/// of head revisions backed by [`CommitGraphCache`].
///
/// Advances its generation-descending max-heap only down to the generation of
/// queried targets and memoizes per-revision results across rows, leaving
/// lower-generation heads and ancestors untouched.
#[derive(Debug)]
pub struct AncestorFrontier {
    graph: CommitGraphCache,
    heap: BinaryHeap<(u64, u32)>,
    known_ancestors: HashSet<u32>,
    memo: HashMap<ObjectId, bool>,
    has_heads: bool,
}

impl AncestorFrontier {
    /// Creates an incremental ancestor checker for `heads` backed by `graph`.
    ///
    /// Ingests any unindexed `heads` into `graph` (zero store reads for
    /// revisions already indexed in `graph`).
    pub fn new(
        mut graph: CommitGraphCache,
        store: &dyn ObjectStore,
        heads: impl IntoIterator<Item = ObjectId>,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<Self, CliError> {
        let head_list: Vec<ObjectId> = heads.into_iter().collect();
        if head_list.is_empty() {
            return Ok(Self {
                graph,
                heap: BinaryHeap::new(),
                known_ancestors: HashSet::new(),
                memo: HashMap::new(),
                has_heads: false,
            });
        }

        graph.ingest_revisions(store, head_list.iter(), changes)?;

        let mut heap = BinaryHeap::with_capacity(head_list.len());
        let mut known_ancestors = HashSet::with_capacity(head_list.len());
        for head in &head_list {
            let &idx = graph
                .index
                .get(head)
                .ok_or_else(|| KernelError::NotFound(head.clone()))?;
            let generation = graph
                .node(idx)
                .ok_or_else(|| KernelError::NotFound(head.clone()))?
                .generation;
            if known_ancestors.insert(idx) {
                heap.push((generation, idx));
            }
        }

        Ok(Self {
            graph,
            heap,
            known_ancestors,
            memo: HashMap::new(),
            has_heads: true,
        })
    }

    /// Returns `true` if `target` is equal to or an ancestor of any head in
    /// this frontier, advancing the generation heap only while
    /// `top.generation > target.generation` and memoizing the result.
    ///
    /// Because `graph` is ancestor-closed after ingesting all heads, any
    /// revision absent from `graph` cannot be an ancestor of any head and
    /// returns `Ok(false)` with zero store reads.
    pub fn contains(&mut self, target: &ObjectId) -> bool {
        if !self.has_heads {
            return false;
        }
        if let Some(&cached) = self.memo.get(target) {
            return cached;
        }
        let Some(&target_idx) = self.graph.index.get(target) else {
            self.memo.insert(target.clone(), false);
            return false;
        };
        if self.known_ancestors.contains(&target_idx) {
            self.memo.insert(target.clone(), true);
            return true;
        }
        let Some(target_gen) = self.graph.node(target_idx).map(|n| n.generation) else {
            self.memo.insert(target.clone(), false);
            return false;
        };

        while let Some(&(top_gen, _)) = self.heap.peek() {
            if top_gen <= target_gen {
                break;
            }
            let Some((_, cur_idx)) = self.heap.pop() else {
                break;
            };
            if let Some(parents) = self.graph.parent_indices(cur_idx) {
                let parent_list: Vec<u32> = parents.to_vec();
                for p_idx in parent_list {
                    if self.known_ancestors.insert(p_idx)
                        && let Some(p_node) = self.graph.node(p_idx)
                    {
                        self.heap.push((p_node.generation, p_idx));
                    }
                }
            }
        }

        let reached = self.known_ancestors.contains(&target_idx);
        self.memo.insert(target.clone(), reached);
        reached
    }
}
