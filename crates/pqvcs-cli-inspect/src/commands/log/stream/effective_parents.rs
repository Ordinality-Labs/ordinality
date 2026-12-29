//! Bounded effective-parent reconstruction over an in-memory visited prefix.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;

/// Reconstructs `effective_parents` for `ordered` using memoized iterative
/// post-order traversal strictly over `skipped_parents` and `displayed_set`
/// in `Change.parents` order, without decoding unvisited commits from storage.
pub(super) fn resolve_bounded_effective_parents(
    ordered: &[ObjectId],
    changes: &HashMap<ObjectId, Change>,
    skipped_parents: &HashMap<ObjectId, Vec<ObjectId>>,
) -> HashMap<ObjectId, Vec<ObjectId>> {
    if ordered.is_empty() {
        return HashMap::new();
    }
    let displayed_set: HashSet<ObjectId> = ordered.iter().cloned().collect();
    let empty_ancestors: Rc<[ObjectId]> = Rc::from([]);
    let mut memo: HashMap<ObjectId, Rc<[ObjectId]>> = HashMap::new();
    let mut in_stack: HashSet<ObjectId> = HashSet::new();
    let mut stack: Vec<(ObjectId, bool)> = Vec::new();
    let mut effective_parents: HashMap<ObjectId, Vec<ObjectId>> =
        HashMap::with_capacity(ordered.len());

    for id in ordered {
        let direct_parents = changes
            .get(id)
            .map_or(&[][..], |change| change.parents.as_slice());

        for parent in direct_parents {
            if displayed_set.contains(parent)
                || memo.contains_key(parent)
                || !skipped_parents.contains_key(parent)
            {
                continue;
            }
            stack.push((parent.clone(), false));
            while let Some((node, exiting)) = stack.pop() {
                if exiting {
                    in_stack.remove(&node);
                    let resolved = compute_bounded_memo_entry(
                        &node,
                        &displayed_set,
                        skipped_parents,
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
                stack.push((node.clone(), true));
                if let Some(parents) = skipped_parents.get(&node) {
                    for p in parents.iter().rev() {
                        if !displayed_set.contains(p)
                            && !memo.contains_key(p)
                            && !in_stack.contains(p)
                            && skipped_parents.contains_key(p)
                        {
                            stack.push((p.clone(), false));
                        }
                    }
                }
            }
        }

        let resolved = collect_bounded_parents_in_order(direct_parents, &displayed_set, &memo);
        effective_parents.insert(id.clone(), resolved);
    }

    effective_parents
}

fn compute_bounded_memo_entry(
    node: &ObjectId,
    displayed_set: &HashSet<ObjectId>,
    skipped_parents: &HashMap<ObjectId, Vec<ObjectId>>,
    memo: &HashMap<ObjectId, Rc<[ObjectId]>>,
    empty_ancestors: &Rc<[ObjectId]>,
) -> Rc<[ObjectId]> {
    let Some(parents) = skipped_parents.get(node).map(Vec::as_slice) else {
        return Rc::clone(empty_ancestors);
    };
    match parents {
        [] => Rc::clone(empty_ancestors),
        [only] => {
            if displayed_set.contains(only) {
                Rc::from([only.clone()])
            } else if let Some(inherited) = memo.get(only) {
                Rc::clone(inherited)
            } else {
                Rc::clone(empty_ancestors)
            }
        }
        many => {
            let collected = collect_bounded_parents_in_order(many, displayed_set, memo);
            if collected.is_empty() {
                Rc::clone(empty_ancestors)
            } else {
                Rc::from(collected)
            }
        }
    }
}

fn collect_bounded_parents_in_order(
    direct_parents: &[ObjectId],
    displayed_set: &HashSet<ObjectId>,
    memo: &HashMap<ObjectId, Rc<[ObjectId]>>,
) -> Vec<ObjectId> {
    let mut seen: HashSet<ObjectId> = HashSet::new();
    let mut result: Vec<ObjectId> = Vec::new();
    for p in direct_parents {
        if displayed_set.contains(p) {
            if seen.insert(p.clone()) {
                result.push(p.clone());
            }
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
