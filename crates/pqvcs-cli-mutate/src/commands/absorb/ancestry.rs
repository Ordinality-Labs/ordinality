//! Bounded, memoized revision-DAG ancestry and remote-immutability resolution
//! for `ord absorb`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use super::super::integrate::load_change;
use crate::error::CliError;

/// Mutable target scope for `ord absorb`.
pub(super) enum TargetScope {
    /// Explicit `--into REVSET` set. Every blamed revision from `blame_dag` is
    /// already an ancestor of `parent_id`, so membership in this set suffices.
    Explicit(HashSet<ObjectId>),
    /// Default scope when no remote-tracking branches exist: every blamed
    /// ancestor is mutable without walking commit history.
    AllAncestors,
    /// Default scope when remote-tracking branches exist: blamed ancestors not
    /// reachable from any remote tip are mutable.
    NonRemote,
}

/// Shared change-loading helper backed by one `change_cache` across candidate
/// checks, blame, and context ancestry queries.
pub(super) fn get_or_load_change(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    rev_id: &ObjectId,
) -> Result<Rc<Change>, CliError> {
    if let Some(cached) = change_cache.get(rev_id) {
        return Ok(Rc::clone(cached));
    }
    let loaded = Rc::new(load_change(store, rev_id)?);
    change_cache.insert(rev_id.clone(), Rc::clone(&loaded));
    Ok(loaded)
}

/// Memoized pairwise ancestry and lazy remote-immutability resolver.
///
/// Avoids materializing per-target `O(H)` ancestor sets by answering pairwise
/// `is_ancestor(candidate, target)` queries with lockstep DAG walks, memoized
/// pair results, and pruning against verified non-ancestors and shared
/// immutable ancestors below the local stack.
pub(super) struct AncestryResolver {
    remote_tips: Vec<ObjectId>,
    /// Revisions known to be reachable from at least one tip in `remote_tips`.
    known_immutable: HashSet<ObjectId>,
    /// Memoized results for `is_remote_immutable(rev)`.
    immutable_cache: HashMap<ObjectId, bool>,
    /// Memoized results for `is_ancestor(candidate, target)`.
    pair_cache: HashMap<(ObjectId, ObjectId), bool>,
}

impl AncestryResolver {
    /// Creates a resolver for the given `remote_tips` (empty when no remotes
    /// exist or when `--into` overrides target scoping).
    pub(super) fn new(remote_tips: Vec<ObjectId>) -> Self {
        let mut known_immutable = HashSet::with_capacity(remote_tips.len());
        let mut immutable_cache = HashMap::with_capacity(remote_tips.len());
        for tip in &remote_tips {
            known_immutable.insert(tip.clone());
            immutable_cache.insert(tip.clone(), true);
        }
        Self {
            remote_tips,
            known_immutable,
            immutable_cache,
            pair_cache: HashMap::new(),
        }
    }

    /// Lazily determines whether `rev` is reachable from any remote-tracking
    /// branch tip, memoizing the result per revision.
    pub(super) fn is_remote_immutable(
        &mut self,
        store: &dyn ObjectStore,
        change_cache: &mut HashMap<ObjectId, Rc<Change>>,
        rev: &ObjectId,
    ) -> Result<bool, CliError> {
        if self.remote_tips.is_empty() {
            return Ok(false);
        }
        if let Some(&cached) = self.immutable_cache.get(rev) {
            return Ok(cached);
        }
        if self.known_immutable.contains(rev) {
            self.immutable_cache.insert(rev.clone(), true);
            return Ok(true);
        }

        let tip_count = self.remote_tips.len();
        for idx in 0..tip_count {
            let Some(tip) = self.remote_tips.get(idx).cloned() else {
                continue;
            };
            if self.is_ancestor_inner(store, change_cache, rev, &tip, true)? {
                self.known_immutable.insert(rev.clone());
                self.immutable_cache.insert(rev.clone(), true);
                return Ok(true);
            }
        }

        self.immutable_cache.insert(rev.clone(), false);
        Ok(false)
    }

    /// Returns `true` iff `candidate` is `target` or an ancestor of `target`.
    pub(super) fn is_ancestor(
        &mut self,
        store: &dyn ObjectStore,
        change_cache: &mut HashMap<ObjectId, Rc<Change>>,
        candidate: &ObjectId,
        target: &ObjectId,
    ) -> Result<bool, CliError> {
        self.is_ancestor_inner(store, change_cache, candidate, target, false)
    }

    fn is_ancestor_inner(
        &mut self,
        store: &dyn ObjectStore,
        change_cache: &mut HashMap<ObjectId, Rc<Change>>,
        candidate: &ObjectId,
        target: &ObjectId,
        mark_target_walk_immutable: bool,
    ) -> Result<bool, CliError> {
        if candidate == target {
            return Ok(true);
        }
        let key = (candidate.clone(), target.clone());
        if let Some(&cached) = self.pair_cache.get(&key) {
            return Ok(cached);
        }
        let rev_key = (target.clone(), candidate.clone());
        if self.pair_cache.get(&rev_key) == Some(&true) {
            // In a DAG, if `target` is a strict ancestor of `candidate`,
            // `candidate` cannot be an ancestor of `target`.
            self.pair_cache.insert(key, false);
            return Ok(false);
        }

        let cand_known_mutable = self.immutable_cache.get(candidate) == Some(&false);
        if cand_known_mutable && self.known_immutable.contains(target) {
            self.pair_cache.insert(key, false);
            return Ok(false);
        }
        let target_known_mutable = self.immutable_cache.get(target) == Some(&false);

        let mut target_visited = HashSet::new();
        let mut target_queue = VecDeque::new();
        target_visited.insert(target.clone());
        target_queue.push_back(target.clone());

        let mut cand_visited = HashSet::new();
        let mut cand_queue = VecDeque::new();
        cand_visited.insert(candidate.clone());
        cand_queue.push_back(candidate.clone());

        while let Some(curr) = target_queue.pop_front() {
            if mark_target_walk_immutable {
                self.known_immutable.insert(curr.clone());
            }
            if &curr == candidate
                || self
                    .pair_cache
                    .get(&(candidate.clone(), curr.clone()))
                    .copied()
                    == Some(true)
            {
                self.pair_cache.insert(key, true);
                return Ok(true);
            }

            let prune_target = self
                .pair_cache
                .get(&(candidate.clone(), curr.clone()))
                .copied()
                == Some(false)
                || (cand_known_mutable && self.known_immutable.contains(&curr));

            if !prune_target {
                let change = get_or_load_change(store, change_cache, &curr)?;
                for parent in &change.parents {
                    if parent == candidate {
                        if mark_target_walk_immutable {
                            self.known_immutable.insert(parent.clone());
                        }
                        self.pair_cache.insert(key, true);
                        return Ok(true);
                    }
                    if target_visited.insert(parent.clone()) {
                        target_queue.push_back(parent.clone());
                    }
                }
            }

            // Lockstep reverse check: if `target` is reachable from `candidate`
            // (and `candidate != target`), `candidate` is a strict descendant
            // of `target` and therefore cannot be an ancestor of `target`.
            if let Some(c_curr) = cand_queue.pop_front() {
                if &c_curr == target
                    || self
                        .pair_cache
                        .get(&(target.clone(), c_curr.clone()))
                        .copied()
                        == Some(true)
                {
                    self.pair_cache.insert(rev_key, true);
                    self.pair_cache.insert(key, false);
                    return Ok(false);
                }
                let prune_cand = self
                    .pair_cache
                    .get(&(target.clone(), c_curr.clone()))
                    .copied()
                    == Some(false)
                    || (target_known_mutable && self.known_immutable.contains(&c_curr));
                if !prune_cand {
                    let change = get_or_load_change(store, change_cache, &c_curr)?;
                    for parent in &change.parents {
                        if parent == target {
                            self.pair_cache.insert(rev_key, true);
                            self.pair_cache.insert(key, false);
                            return Ok(false);
                        }
                        if cand_visited.insert(parent.clone()) {
                            cand_queue.push_back(parent.clone());
                        }
                    }
                }
            }
        }

        self.pair_cache.insert(key, false);
        Ok(false)
    }
}
