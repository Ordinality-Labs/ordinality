use std::collections::{HashMap, HashSet, VecDeque};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;

/// Finds nearest ancestors of `id` that belong to `selected` strictly within
/// already-explored nodes (`expanded`), never reading additional `Change`
/// objects from disk.
pub(super) fn find_effective_parents_within_explored(
    id: &ObjectId,
    selected: &HashSet<ObjectId>,
    expanded: &HashSet<ObjectId>,
    changes: &HashMap<ObjectId, Change>,
) -> Vec<ObjectId> {
    let direct_parents = changes.get(id).map_or_else(Vec::new, |c| c.parents.clone());
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = direct_parents.into_iter().collect();
    let mut result: Vec<ObjectId> = Vec::new();
    while let Some(cand) = queue.pop_front() {
        if !visited.insert(cand.clone()) {
            continue;
        }
        if selected.contains(&cand) {
            result.push(cand);
            continue;
        }
        if !expanded.contains(&cand) {
            continue;
        }
        if let Some(change) = changes.get(&cand) {
            for p in &change.parents {
                if !visited.contains(p) {
                    queue.push_back(p.clone());
                }
            }
        }
    }
    result
}
