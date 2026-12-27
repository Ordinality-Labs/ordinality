//! Shared memoized effective-parent resolution and deterministic topological
//! ordering for `ord log` and `ord range-diff`.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::rc::Rc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::ops::OpIndex;

/// Ensures `id` is decoded and stored in `changes` using at most one store read.
#[doc(hidden)]
pub fn ensure_change_cached(
    store: &(impl ObjectStore + ?Sized),
    id: &ObjectId,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<(), CliError> {
    if !changes.contains_key(id) {
        let bytes = store.get(id)?;
        let change = Change::decode(&bytes).map_err(KernelError::from)?;
        changes.insert(id.clone(), change);
    }
    Ok(())
}

/// Deterministic tie-breaking key for topological ordering of revisions.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct TopoKey {
    pub(crate) time: u64,
    pub(crate) is_working_copy: bool,
    pub(crate) op_position: Option<usize>,
    pub(crate) id: ObjectId,
}

impl Ord for TopoKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.time
            .cmp(&other.time)
            .then_with(|| self.is_working_copy.cmp(&other.is_working_copy))
            .then_with(|| self.op_position.cmp(&other.op_position))
            .then_with(|| self.id.digest().cmp(other.id.digest()))
    }
}

impl PartialOrd for TopoKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Builds a [`TopoKey`] for `id` using cached metadata, operation-log position,
/// and working-copy status.
pub(crate) fn make_topo_key(
    id: &ObjectId,
    changes: &HashMap<ObjectId, Change>,
    idx: &OpIndex,
    working_copy: Option<&ObjectId>,
) -> TopoKey {
    TopoKey {
        time: changes.get(id).map_or(0, |c| c.time),
        is_working_copy: working_copy == Some(id),
        op_position: idx.creator(id).map(|op| op.position),
        id: id.clone(),
    }
}

/// Computes the nearest ancestors in `selected` for every commit in `selected`
/// using a shared iterative post-order memo table over non-selected ancestors.
///
/// - Each visited non-selected, non-excluded ancestor is decoded and traversed
///   at most once across all commits in `selected`, reducing ancestor walks
///   from `O(K * H)` to `O(V + E)`.
/// - When `excluded` is provided, walks terminate immediately upon reaching any
///   commit in `excluded` without decoding it or traversing its parents.
/// - Preserves exact `Change.parents` order and deduplication of effective
///   parent lists.
/// - Uses an explicit stack so arbitrarily deep linear histories (50,000+
///   commits) never overflow the call stack, and breaks cycles safely if a
///   damaged repository contains a parent cycle.
pub(crate) fn resolve_effective_parents(
    store: &(impl ObjectStore + ?Sized),
    selected: &HashSet<ObjectId>,
    excluded: Option<&HashSet<ObjectId>>,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
    let (effective_parents, _) =
        resolve_effective_parents_counted(store, selected, excluded, changes)?;
    Ok(effective_parents)
}

/// Internal implementation of [`resolve_effective_parents`] that also returns
/// the number of non-selected ancestor nodes expanded (for verification tests).
#[doc(hidden)]
pub fn resolve_effective_parents_counted(
    store: &(impl ObjectStore + ?Sized),
    selected: &HashSet<ObjectId>,
    excluded: Option<&HashSet<ObjectId>>,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<(HashMap<ObjectId, Vec<ObjectId>>, usize), CliError> {
    if selected.is_empty() {
        return Ok((HashMap::new(), 0));
    }

    let empty_ancestors: Rc<[ObjectId]> = Rc::from([]);
    let mut memo: HashMap<ObjectId, Rc<[ObjectId]>> = HashMap::new();
    let mut in_stack: HashSet<ObjectId> = HashSet::new();
    let mut stack: Vec<(ObjectId, bool)> = Vec::new();
    let mut non_selected_visits: usize = 0;

    let mut effective_parents: HashMap<ObjectId, Vec<ObjectId>> =
        HashMap::with_capacity(selected.len());

    for id in selected {
        ensure_change_cached(store, id, changes)?;
        let direct_parents = changes
            .get(id)
            .map_or_else(Vec::new, |change| change.parents.clone());

        for parent in &direct_parents {
            if selected.contains(parent)
                || excluded.is_some_and(|ex| ex.contains(parent))
                || memo.contains_key(parent)
            {
                continue;
            }
            stack.push((parent.clone(), false));
            while let Some((node, exiting)) = stack.pop() {
                if exiting {
                    in_stack.remove(&node);
                    let resolved = compute_memo_entry(
                        &node,
                        selected,
                        excluded,
                        changes,
                        &memo,
                        &empty_ancestors,
                    );
                    memo.insert(node, resolved);
                    continue;
                }

                if memo.contains_key(&node) || in_stack.contains(&node) {
                    continue;
                }

                in_stack.insert(node.clone());
                non_selected_visits = non_selected_visits.saturating_add(1);
                stack.push((node.clone(), true));

                ensure_change_cached(store, &node, changes)?;
                if let Some(parents) = changes.get(&node).map(|c| c.parents.clone()) {
                    for p in parents.into_iter().rev() {
                        if !selected.contains(&p)
                            && !excluded.is_some_and(|ex| ex.contains(&p))
                            && !memo.contains_key(&p)
                            && !in_stack.contains(&p)
                        {
                            stack.push((p, false));
                        }
                    }
                }
            }
        }

        let resolved = collect_parents_in_order(&direct_parents, selected, excluded, &memo);
        effective_parents.insert(id.clone(), resolved);
    }

    Ok((effective_parents, non_selected_visits))
}

/// Computes the deduplicated nearest selected ancestors for a non-selected
/// `node` in `Change.parents` order, reusing `Rc<[ObjectId]>` without extra
/// allocation on linear (single-parent) chains.
fn compute_memo_entry(
    node: &ObjectId,
    selected: &HashSet<ObjectId>,
    excluded: Option<&HashSet<ObjectId>>,
    changes: &HashMap<ObjectId, Change>,
    memo: &HashMap<ObjectId, Rc<[ObjectId]>>,
    empty_ancestors: &Rc<[ObjectId]>,
) -> Rc<[ObjectId]> {
    let Some(parents) = changes.get(node).map(|c| c.parents.as_slice()) else {
        return Rc::clone(empty_ancestors);
    };
    match parents {
        [] => Rc::clone(empty_ancestors),
        [only] => {
            if selected.contains(only) {
                Rc::from([only.clone()])
            } else if excluded.is_some_and(|ex| ex.contains(only)) {
                Rc::clone(empty_ancestors)
            } else if let Some(inherited) = memo.get(only) {
                Rc::clone(inherited)
            } else {
                Rc::clone(empty_ancestors)
            }
        }
        many => {
            let collected = collect_parents_in_order(many, selected, excluded, memo);
            if collected.is_empty() {
                Rc::clone(empty_ancestors)
            } else {
                Rc::from(collected)
            }
        }
    }
}

/// Collects deduplicated nearest selected ancestors from `direct_parents` in
/// `Change.parents` order.
fn collect_parents_in_order(
    direct_parents: &[ObjectId],
    selected: &HashSet<ObjectId>,
    excluded: Option<&HashSet<ObjectId>>,
    memo: &HashMap<ObjectId, Rc<[ObjectId]>>,
) -> Vec<ObjectId> {
    let mut seen: HashSet<ObjectId> = HashSet::new();
    let mut result: Vec<ObjectId> = Vec::new();
    for p in direct_parents {
        if selected.contains(p) {
            if seen.insert(p.clone()) {
                result.push(p.clone());
            }
        } else if excluded.is_some_and(|ex| ex.contains(p)) {
            continue;
        } else if let Some(ancestors) = memo.get(p) {
            for anc in ancestors.iter() {
                if seen.insert(anc.clone()) {
                    result.push(anc.clone());
                }
            }
        }
    }
    result
}

/// Deterministic topological sort (children before parents) using Kahn's
/// algorithm with a max-heap keyed by timestamp, working-copy status,
/// operation-log position, and `ObjectId` digest.
pub(crate) fn topo_sort_revisions(
    selected: &HashSet<ObjectId>,
    effective_parents: &HashMap<ObjectId, Vec<ObjectId>>,
    changes: &HashMap<ObjectId, Change>,
    idx: &OpIndex,
    working_copy: Option<&ObjectId>,
) -> Vec<ObjectId> {
    let mut in_degree: HashMap<ObjectId, usize> = HashMap::with_capacity(selected.len());
    for id in selected {
        in_degree.insert(id.clone(), 0);
    }
    for parents in effective_parents.values() {
        for parent in parents {
            if let Some(deg) = in_degree.get_mut(parent) {
                *deg = deg.saturating_add(1);
            }
        }
    }

    let make_key = |id: &ObjectId| make_topo_key(id, changes, idx, working_copy);

    let mut heap: BinaryHeap<TopoKey> = BinaryHeap::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            heap.push(make_key(id));
        }
    }

    let mut ordered = Vec::with_capacity(selected.len());
    while let Some(key) = heap.pop() {
        let id = key.id;
        ordered.push(id.clone());
        if let Some(parents) = effective_parents.get(&id) {
            for parent in parents {
                if let Some(deg) = in_degree.get_mut(parent) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        heap.push(make_key(parent));
                    }
                }
            }
        }
    }

    // Defensive fallback if a damaged repository contains a parent cycle:
    // emit remaining nodes deterministically without looping.
    if ordered.len() < selected.len() {
        let emitted: HashSet<&ObjectId> = ordered.iter().collect();
        let mut remaining: Vec<TopoKey> = selected
            .iter()
            .filter(|id| !emitted.contains(id))
            .map(make_key)
            .collect();
        remaining.sort_by(|a, b| b.cmp(a));
        ordered.extend(remaining.into_iter().map(|k| k.id));
    }

    ordered
}

/// Orders `selected` deterministically in oldest-first (parent-before-child)
/// topological order, reusing and populating `changes` and optionally pruning
/// ancestor walks at `excluded`.
pub(crate) fn order_oldest_first(
    store: &(impl ObjectStore + ?Sized),
    idx: &OpIndex,
    working_copy: Option<&ObjectId>,
    selected: &HashSet<ObjectId>,
    excluded: Option<&HashSet<ObjectId>>,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<Vec<ObjectId>, CliError> {
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let effective_parents = resolve_effective_parents(store, selected, excluded, changes)?;
    let mut ordered = topo_sort_revisions(selected, &effective_parents, changes, idx, working_copy);
    ordered.reverse();
    Ok(ordered)
}
