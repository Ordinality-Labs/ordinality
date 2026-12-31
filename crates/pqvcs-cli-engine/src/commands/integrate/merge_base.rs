//! Commit-graph-backed and cold-fallback merge-base LCA resolution.

use std::collections::{HashMap, HashSet, VecDeque};

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ConflictOrigin};
use pqvcs_kernel::store::ObjectStore;

use super::{empty_tree_id, load_change_cached};
use crate::error::CliError;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Maximum recursion depth for virtual merge-base construction during
/// criss-cross merges before falling back to deterministic LCA selection.
const MAX_VIRTUAL_BASE_DEPTH: usize = 8;

const FLAG_PARENT1: u8 = 0b00_0001;
const FLAG_PARENT2: u8 = 0b00_0010;
const FLAG_COMMON: u8 = FLAG_PARENT1 | FLAG_PARENT2;
const FLAG_STALE: u8 = 0b00_0100;
const FLAG_EXPANDED: u8 = 0b00_1000;
const FLAG_QUEUED_NORMAL: u8 = 0b01_0000;
const FLAG_QUEUED_STALE: u8 = 0b10_0000;

/// Marks `id` as stale in `flags`, decrementing `non_stale_in_queue` if it was
/// waiting in `normal_queue`, and enqueues it on `stale_queue` if it was
/// already expanded so downstream visited nodes are pruned immediately.
fn mark_stale(
    id: &ObjectId,
    flags: &mut HashMap<ObjectId, u8>,
    stale_queue: &mut VecDeque<ObjectId>,
    non_stale_in_queue: &mut usize,
) {
    if let Some(entry) = flags.get_mut(id) {
        if (*entry & FLAG_STALE) == 0 {
            *entry |= FLAG_STALE;
            if (*entry & FLAG_QUEUED_NORMAL) != 0 {
                *non_stale_in_queue = non_stale_in_queue.saturating_sub(1);
            }
            if (*entry & FLAG_EXPANDED) != 0 && (*entry & FLAG_QUEUED_STALE) == 0 {
                *entry |= FLAG_QUEUED_STALE;
                stale_queue.push_back(id.clone());
            }
        }
    } else {
        flags.insert(id.clone(), FLAG_STALE);
    }
}

/// Bounded bidirectional paint-and-prune BFS fallback for computing all lowest
/// common ancestors of `a` and `b` when no warm [`CommitGraphCache`] is
/// available.
///
/// Reuses `changes` across calls so shared commits near the divergence point
/// are decoded at most once. For the common single-LCA case, traversal stops
/// as soon as `non_stale_in_queue == 0` in `O(d)` store reads where `d` is the
/// divergence distance. When multiple candidate common ancestors remain (e.g.
/// criss-cross merges), a second pass removes any candidate that is a strict
/// ancestor of another candidate.
pub(super) fn find_lcas_cold_bfs(
    store: &dyn ObjectStore,
    a: &ObjectId,
    b: &ObjectId,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<Vec<ObjectId>, CliError> {
    if a == b {
        return Ok(vec![a.clone()]);
    }

    let mut flags: HashMap<ObjectId, u8> = HashMap::new();
    let mut normal_queue: VecDeque<ObjectId> = VecDeque::new();
    let mut stale_queue: VecDeque<ObjectId> = VecDeque::new();

    flags.insert(a.clone(), FLAG_PARENT1 | FLAG_QUEUED_NORMAL);
    flags.insert(b.clone(), FLAG_PARENT2 | FLAG_QUEUED_NORMAL);
    normal_queue.push_back(a.clone());
    normal_queue.push_back(b.clone());
    let mut non_stale_in_queue: usize = 2;

    while non_stale_in_queue > 0 {
        while non_stale_in_queue > 0
            && let Some(stale_id) = stale_queue.pop_front()
        {
            if let Some(entry) = flags.get_mut(&stale_id) {
                *entry &= !FLAG_QUEUED_STALE;
            }
            let parents = load_change_cached(store, &stale_id, changes)?
                .parents
                .clone();
            for parent in &parents {
                mark_stale(
                    parent,
                    &mut flags,
                    &mut stale_queue,
                    &mut non_stale_in_queue,
                );
            }
        }

        if non_stale_in_queue == 0 {
            break;
        }

        let Some(cur) = normal_queue.pop_front() else {
            break;
        };
        let cur_flags = match flags.get_mut(&cur) {
            Some(entry) => {
                *entry &= !FLAG_QUEUED_NORMAL;
                *entry
            }
            None => continue,
        };

        if (cur_flags & FLAG_STALE) != 0 {
            continue;
        }
        non_stale_in_queue = non_stale_in_queue.saturating_sub(1);
        if let Some(entry) = flags.get_mut(&cur) {
            *entry |= FLAG_EXPANDED;
        }

        let parents = load_change_cached(store, &cur, changes)?.parents.clone();
        if (cur_flags & FLAG_COMMON) == FLAG_COMMON {
            for parent in &parents {
                mark_stale(
                    parent,
                    &mut flags,
                    &mut stale_queue,
                    &mut non_stale_in_queue,
                );
            }
        } else {
            let color = cur_flags & FLAG_COMMON;
            for parent in parents {
                let old = flags.get(&parent).copied().unwrap_or(0);
                if (old & FLAG_STALE) != 0 {
                    continue;
                }
                let old_color = old & FLAG_COMMON;
                let new_color = old_color | color;
                if new_color != old_color {
                    let preserved = old & !FLAG_COMMON;
                    if (old & FLAG_QUEUED_NORMAL) != 0 {
                        flags.insert(parent, preserved | new_color);
                    } else {
                        flags.insert(parent.clone(), preserved | new_color | FLAG_QUEUED_NORMAL);
                        normal_queue.push_back(parent);
                        non_stale_in_queue = non_stale_in_queue.saturating_add(1);
                    }
                }
            }
        }
    }

    let mut candidates: Vec<ObjectId> = flags
        .into_iter()
        .filter_map(|(id, f)| ((f & (FLAG_COMMON | FLAG_STALE)) == FLAG_COMMON).then_some(id))
        .collect();

    if candidates.len() >= 2 {
        // Filter out any candidate that is a strict ancestor of another
        // candidate via an unvisited path.
        let candidate_set: HashSet<ObjectId> = candidates.iter().cloned().collect();
        let mut dominated: HashSet<ObjectId> = HashSet::new();
        let mut visited: HashSet<ObjectId> = HashSet::new();
        let mut queue: VecDeque<ObjectId> = VecDeque::new();

        for cand in &candidates {
            let parents = load_change_cached(store, cand, changes)?.parents.clone();
            for parent in parents {
                if visited.insert(parent.clone()) {
                    queue.push_back(parent);
                }
            }
        }

        while let Some(cur) = queue.pop_front() {
            if candidate_set.contains(&cur) {
                dominated.insert(cur.clone());
            }
            let parents = load_change_cached(store, &cur, changes)?.parents.clone();
            for parent in parents {
                if visited.insert(parent.clone()) {
                    queue.push_back(parent);
                }
            }
        }

        candidates.retain(|id| !dominated.contains(id));
    }

    candidates.sort_by(|x, y| x.digest().cmp(y.digest()));
    Ok(candidates)
}

/// Computes the lowest common ancestors (maximal common ancestors) of `a` and
/// `b`, sorted deterministically by digest bytes.
///
/// Uses the warm [`CommitGraphCache`] attached to `cache` when present and
/// non-empty, ingesting only unindexed revisions incrementally. Falls back to
/// bounded bidirectional paint-and-prune BFS with `cache`'s shared [`Change`]
/// map when the commit-graph cache is cold or unavailable.
pub(super) fn find_lcas_with_cache(
    cache: &mut TreeCache<'_>,
    a: &ObjectId,
    b: &ObjectId,
) -> Result<Vec<ObjectId>, CliError> {
    if a == b {
        return Ok(vec![a.clone()]);
    }
    let (store, commit_graph, changes) = cache.merge_base_parts_mut();
    if let Some(graph) = commit_graph
        && !graph.is_empty()
    {
        return graph.find_lcas(store, a, b, Some(changes));
    }
    find_lcas_cold_bfs(store, a, b, changes)
}

/// Computes the merge-base [`Tree`](pqvcs_kernel::history::Tree) for two
/// revisions `a` and `b`.
///
/// - 0 LCAs (disjoint histories): returns the empty tree.
/// - 1 LCA: returns that LCA's tree.
/// - Multiple LCAs (criss-cross merge): constructs a bounded recursive virtual
///   merge base across the LCAs so edits are never silently dropped; falls back
///   to deterministic selection if recursion exceeds `MAX_VIRTUAL_BASE_DEPTH`.
///
/// Memoizes results for unordered `(a, b)` pairs in `cache`.
pub fn merge_base_tree(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    a: &ObjectId,
    b: &ObjectId,
) -> Result<ObjectId, CliError> {
    if let Some(cached) = cache.merge_base_get(a, b) {
        return Ok(cached);
    }
    let tree = merge_base_tree_depth(cache, hash_alg, a, b, 0)?;
    cache.merge_base_insert(a, b, tree.clone());
    Ok(tree)
}

fn merge_base_tree_depth(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    a: &ObjectId,
    b: &ObjectId,
    depth: usize,
) -> Result<ObjectId, CliError> {
    if a == b {
        return Ok(cache.load_change_cached(a)?.tree.clone());
    }
    let lcas = find_lcas_with_cache(cache, a, b)?;
    let Some(first) = lcas.first() else {
        return empty_tree_id(cache.store());
    };
    if lcas.len() == 1 || depth >= MAX_VIRTUAL_BASE_DEPTH {
        return Ok(cache.load_change_cached(first)?.tree.clone());
    }

    let mut acc_tree = cache.load_change_cached(first)?.tree.clone();
    let mut acc_rev = first.clone();
    for next_lca in lcas.iter().skip(1) {
        let sub_base =
            merge_base_tree_depth(cache, hash_alg, &acc_rev, next_lca, depth.saturating_add(1))?;
        let next_tree = cache.load_change_cached(next_lca)?.tree.clone();
        let merged = tree_merge::merge_trees_deterministic(
            cache,
            hash_alg,
            &sub_base,
            &acc_tree,
            &next_tree,
            ConflictOrigin::Merge,
        )?;
        acc_tree = merged.tree;
        acc_rev = next_lca.clone();
    }
    Ok(acc_tree)
}
