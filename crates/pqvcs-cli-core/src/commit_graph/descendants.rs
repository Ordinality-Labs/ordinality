//! Generation-pruned multi-target descendant and reverse-children queries on
//! [`CommitGraphCache`].

use std::collections::{HashMap, HashSet, VecDeque};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{all_view_roots_equal, collect_view_roots, CommitGraphCache};
use crate::error::CliError;

impl CommitGraphCache {
    /// Returns all strict descendants of any revision in `targets` reachable
    /// from `view` (`working_copy`, `workspaces`, `branches`, and `tags`).
    ///
    /// Ingests any unindexed targets and view roots incrementally, computes the
    /// minimum topological generation among `targets`, skips view roots and
    /// parent edges at or below that minimum generation, and returns every
    /// revision reachable downward from `targets`.
    pub fn strict_descendants_of_any<'a>(
        &mut self,
        store: &dyn ObjectStore,
        view: &View,
        targets: impl IntoIterator<Item = &'a ObjectId>,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<HashSet<ObjectId>, CliError> {
        let target_list: Vec<&ObjectId> = targets.into_iter().collect();
        let Some(&first_target) = target_list.first() else {
            return Ok(HashSet::new());
        };
        if target_list.iter().all(|t| *t == first_target)
            && all_view_roots_equal(view, first_target)
        {
            return Ok(HashSet::new());
        }

        let roots = collect_view_roots(view);
        self.ingest_revisions(
            store,
            target_list.iter().copied().chain(roots.iter().copied()),
            changes,
        )?;

        let (target_indices, min_target_gen) = self.resolve_target_frontier(&target_list)?;
        let (mut queue, mut visited) = self.seed_roots_above(&roots, min_target_gen);
        if queue.is_empty() {
            return Ok(HashSet::new());
        }

        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut reached_any_target = false;

        while let Some(cur_idx) = queue.pop_front() {
            let Some(parents) = self.parent_indices(cur_idx) else {
                continue;
            };
            for &parent_idx in parents {
                let is_target = target_indices.contains(&parent_idx);
                let Some(parent_node) = self.node(parent_idx) else {
                    continue;
                };
                if is_target {
                    reached_any_target = true;
                    children.entry(parent_idx).or_default().push(cur_idx);
                } else if parent_node.generation <= min_target_gen {
                    continue;
                } else {
                    children.entry(parent_idx).or_default().push(cur_idx);
                }
                if parent_node.generation > min_target_gen && visited.insert(parent_idx) {
                    queue.push_back(parent_idx);
                }
            }
        }

        if !reached_any_target {
            return Ok(HashSet::new());
        }

        let mut out_indices: HashSet<u32> = HashSet::new();
        let mut desc_queue: VecDeque<u32> = target_indices.into_iter().collect();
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

    /// Builds a deterministic parent -> digest-sorted-children map for the
    /// generation-pruned subgraph above the minimum generation of `targets`.
    ///
    /// Walks only nodes with `generation > min_target_gen`, skipping view roots
    /// and parent edges at or below `min_target_gen`. Every revision `p` with
    /// `generation(p) >= min_target_gen` receives its complete, deterministic
    /// digest-sorted list of reachable direct children.
    pub fn children_above_min_generation<'a>(
        &mut self,
        store: &dyn ObjectStore,
        view: &View,
        targets: impl IntoIterator<Item = &'a ObjectId>,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
        let target_list: Vec<&ObjectId> = targets.into_iter().collect();
        let Some(&first_target) = target_list.first() else {
            return Ok(HashMap::new());
        };
        if target_list.iter().all(|t| *t == first_target)
            && all_view_roots_equal(view, first_target)
        {
            return Ok(HashMap::new());
        }

        let roots = collect_view_roots(view);
        self.ingest_revisions(
            store,
            target_list.iter().copied().chain(roots.iter().copied()),
            changes,
        )?;

        let (_, min_target_gen) = self.resolve_target_frontier(&target_list)?;
        let (mut queue, mut visited) = self.seed_roots_above(&roots, min_target_gen);
        if queue.is_empty() {
            return Ok(HashMap::new());
        }

        let mut children_idx: HashMap<u32, Vec<u32>> = HashMap::new();
        while let Some(cur_idx) = queue.pop_front() {
            let Some(parents) = self.parent_indices(cur_idx) else {
                continue;
            };
            for &parent_idx in parents {
                let Some(parent_node) = self.node(parent_idx) else {
                    continue;
                };
                if parent_node.generation < min_target_gen {
                    continue;
                }
                children_idx.entry(parent_idx).or_default().push(cur_idx);
                if parent_node.generation > min_target_gen && visited.insert(parent_idx) {
                    queue.push_back(parent_idx);
                }
            }
        }

        let mut out: HashMap<ObjectId, Vec<ObjectId>> = HashMap::with_capacity(children_idx.len());
        for (parent_idx, kid_indices) in children_idx {
            let Some(parent_node) = self.node(parent_idx) else {
                continue;
            };
            let mut kids: Vec<ObjectId> = Vec::with_capacity(kid_indices.len());
            for kid_idx in kid_indices {
                if let Some(kid_node) = self.node(kid_idx) {
                    kids.push(kid_node.id.clone());
                }
            }
            kids.sort_by(|a, b| a.digest().cmp(b.digest()));
            kids.dedup();
            out.insert(parent_node.id.clone(), kids);
        }
        Ok(out)
    }

    /// Returns a deterministic parent -> digest-sorted-children map containing
    /// only the requested `targets` that have at least one direct child
    /// reachable from `view`.
    pub fn direct_children_of_any<'a>(
        &mut self,
        store: &dyn ObjectStore,
        view: &View,
        targets: impl IntoIterator<Item = &'a ObjectId>,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
        let target_list: Vec<&ObjectId> = targets.into_iter().collect();
        if target_list.is_empty() {
            return Ok(HashMap::new());
        }
        let target_set: HashSet<&ObjectId> = target_list.iter().copied().collect();
        let mut all_children =
            self.children_above_min_generation(store, view, target_list.iter().copied(), changes)?;
        all_children.retain(|parent, _| target_set.contains(parent));
        Ok(all_children)
    }

    fn resolve_target_frontier(
        &self,
        target_list: &[&ObjectId],
    ) -> Result<(HashSet<u32>, u64), CliError> {
        let mut target_indices: HashSet<u32> = HashSet::with_capacity(target_list.len());
        let mut min_target_gen = u64::MAX;
        for &target in target_list {
            let &target_idx = self
                .index
                .get(target)
                .ok_or_else(|| KernelError::NotFound(target.clone()))?;
            let target_gen = self
                .node(target_idx)
                .ok_or_else(|| KernelError::NotFound(target.clone()))?
                .generation;
            target_indices.insert(target_idx);
            if target_gen < min_target_gen {
                min_target_gen = target_gen;
            }
        }
        Ok((target_indices, min_target_gen))
    }

    fn seed_roots_above(
        &self,
        roots: &[&ObjectId],
        min_target_gen: u64,
    ) -> (VecDeque<u32>, HashSet<u32>) {
        let mut queue: VecDeque<u32> = VecDeque::new();
        let mut visited: HashSet<u32> = HashSet::new();
        for &root in roots {
            let Some(&root_idx) = self.index.get(root) else {
                continue;
            };
            let Some(root_node) = self.node(root_idx) else {
                continue;
            };
            if root_node.generation <= min_target_gen {
                continue;
            }
            if visited.insert(root_idx) {
                queue.push_back(root_idx);
            }
        }
        (queue, visited)
    }
}
