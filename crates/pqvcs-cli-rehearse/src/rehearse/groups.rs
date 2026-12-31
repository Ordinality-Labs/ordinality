//! Bounded aggregate group simulation and order testing (`docs/m9/design.md` 2.3, R6).
//!
//! Selects connected sets of pairwise-clean candidates that share at least one
//! changed path, up to `--group-size` (default 3, maximum 8), and integrates
//! each group across deterministic orders in the shared `CappedStore`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ConflictOrigin;

use super::capped::CappedStore;
use super::inventory::render_id;
use super::pairs::{cap_message, infos, Rehearsed};
use super::pairs_types::{CandidateRow, ConflictInfo, PairClass, PairRow};
use super::plan_types::{GroupBudget, GroupClass, GroupReport, GroupRow, OrderOutcome};
use super::waves::candidate_label;
use crate::error::CliError;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge::merge_trees_deterministic;

/// Default maximum group size (`--group-size`).
pub(crate) const DEFAULT_GROUP_SIZE: usize = 3;
/// Minimum group size.
pub(crate) const MIN_GROUP_SIZE: usize = 3;
/// Maximum allowed group size.
pub(crate) const MAX_GROUP_SIZE: usize = 8;
/// Default maximum number of groups to simulate (`--max-groups`).
pub(crate) const DEFAULT_MAX_GROUPS: usize = 512;

/// Upper bound on enumerated skipped groups to avoid OOM on adversarial cliques.
const MAX_SKIPPED_ENUMERATION: usize = 4096;

/// Result of running R6 group simulation.
pub(super) struct GroupSimulationOutcome {
    pub report: GroupReport,
    /// Set when `--max-groups` or the overlay cap stopped simulation early.
    pub incomplete_reason: Option<String>,
}

/// Inputs to bounded R6 group simulation.
pub(super) struct GroupSimInput<'a> {
    pub store: &'a CappedStore<'a>,
    pub hash: HashAlgorithm,
    pub base_tree: &'a ObjectId,
    pub candidates: &'a [CandidateRow],
    pub ready: &'a [Rehearsed],
    pub pairs: &'a [PairRow],
    pub budget: &'a GroupBudget,
    pub cap_bytes: u64,
    pub already_stopped: bool,
}

/// Runs bounded aggregate group simulation directly on already-rehearsed trees
/// in the shared `CappedStore`.
pub(super) fn simulate(
    cache: &mut TreeCache<'_>,
    input: &GroupSimInput<'_>,
) -> Result<GroupSimulationOutcome, CliError> {
    let GroupSimInput {
        store,
        hash,
        base_tree,
        candidates,
        ready,
        pairs,
        budget,
        cap_bytes,
        already_stopped,
    } = *input;
    let group_size = budget.group_size.clamp(MIN_GROUP_SIZE, MAX_GROUP_SIZE);
    let enum_limit = budget.max_groups.saturating_add(MAX_SKIPPED_ENUMERATION);
    let all_groups = enumerate_groups(pairs, group_size, enum_limit);

    let key_of = |members: &[usize]| -> String {
        members
            .iter()
            .map(|&idx| {
                candidates
                    .get(idx)
                    .map_or_else(|| format!("#{idx}"), candidate_label)
            })
            .collect::<Vec<_>>()
            .join("+")
    };

    if already_stopped || store.cap_reached() {
        let skipped = all_groups.iter().map(|m| key_of(m)).collect();
        return Ok(GroupSimulationOutcome {
            report: GroupReport {
                budget: budget.clone(),
                simulated: Vec::new(),
                skipped_groups: skipped,
            },
            incomplete_reason: None,
        });
    }

    let tree_by_index: BTreeMap<usize, &ObjectId> =
        ready.iter().map(|item| (item.index, &item.tree)).collect();

    let mut simulated = Vec::new();
    let mut skipped_groups = Vec::new();
    let mut incomplete_reason: Option<String> = None;

    for (pos, members) in all_groups.iter().enumerate() {
        if simulated.len() >= budget.max_groups {
            incomplete_reason = Some(format!(
                "group simulation reached the budget of {} group(s)",
                budget.max_groups
            ));
            for rest in all_groups.iter().skip(pos) {
                skipped_groups.push(key_of(rest));
            }
            break;
        }
        if store.cap_reached() {
            incomplete_reason = Some(cap_message(cap_bytes));
            for rest in all_groups.iter().skip(pos) {
                skipped_groups.push(key_of(rest));
            }
            break;
        }

        let key = key_of(members);
        match simulate_one_group(
            store,
            cache,
            hash,
            base_tree,
            candidates,
            &tree_by_index,
            members,
            &key,
            budget.orders_limit,
        )? {
            SingleGroupOutcome::Done(row) => simulated.push(row),
            SingleGroupOutcome::CapReached => {
                incomplete_reason = Some(cap_message(cap_bytes));
                for rest in all_groups.iter().skip(pos) {
                    skipped_groups.push(key_of(rest));
                }
                break;
            }
        }
    }

    Ok(GroupSimulationOutcome {
        report: GroupReport {
            budget: budget.clone(),
            simulated,
            skipped_groups,
        },
        incomplete_reason,
    })
}

enum SingleGroupOutcome {
    Done(GroupRow),
    CapReached,
}

#[allow(clippy::too_many_arguments)]
fn simulate_one_group(
    store: &CappedStore<'_>,
    cache: &mut TreeCache<'_>,
    hash: HashAlgorithm,
    base_tree: &ObjectId,
    candidates: &[CandidateRow],
    tree_by_index: &BTreeMap<usize, &ObjectId>,
    members: &[usize],
    key: &str,
    orders_limit: Option<usize>,
) -> Result<SingleGroupOutcome, CliError> {
    let orders = deterministic_orders(members, orders_limit);
    let mut outcomes = Vec::with_capacity(orders.len());
    let mut distinct_trees: BTreeSet<String> = BTreeSet::new();
    let mut conflict_map: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut clean_count: usize = 0;
    let mut conflict_count: usize = 0;
    let mut error_count: usize = 0;

    for order in orders {
        let order_keys: Vec<String> = order
            .iter()
            .map(|&idx| {
                candidates
                    .get(idx)
                    .map_or_else(|| format!("#{idx}"), candidate_label)
            })
            .collect();

        let Some(&first_idx) = order.first() else {
            continue;
        };
        let Some(&first_tree) = tree_by_index.get(&first_idx) else {
            error_count = error_count.saturating_add(1);
            outcomes.push(OrderOutcome {
                order,
                order_keys,
                outcome: "error",
                tree: None,
                conflicts: Vec::new(),
                error: Some(format!("candidate index {first_idx} has no rehearsed tree")),
            });
            continue;
        };

        let mut acc = first_tree.clone();
        let mut step_conflicts: Option<Vec<ConflictInfo>> = None;
        let mut step_error: Option<String> = None;

        for &next_idx in order.iter().skip(1) {
            if store.cap_reached() {
                return Ok(SingleGroupOutcome::CapReached);
            }
            let Some(&next_tree) = tree_by_index.get(&next_idx) else {
                step_error = Some(format!("candidate index {next_idx} has no rehearsed tree"));
                break;
            };
            match merge_trees_deterministic(
                cache,
                hash,
                base_tree,
                &acc,
                next_tree,
                ConflictOrigin::Merge,
            ) {
                Ok(merged) if merged.conflicts.is_empty() => {
                    acc = merged.tree;
                }
                Ok(merged) => {
                    let c_infos = infos(store, &merged.tree, &merged.conflicts)?;
                    for info in &c_infos {
                        conflict_map.entry(info.path.clone()).or_insert(info.kind);
                    }
                    step_conflicts = Some(c_infos);
                    break;
                }
                Err(_) if store.cap_reached() => {
                    return Ok(SingleGroupOutcome::CapReached);
                }
                Err(err) => {
                    step_error = Some(err.to_string());
                    break;
                }
            }
        }

        if let Some(err) = step_error {
            error_count = error_count.saturating_add(1);
            outcomes.push(OrderOutcome {
                order,
                order_keys,
                outcome: "error",
                tree: None,
                conflicts: Vec::new(),
                error: Some(err),
            });
        } else if let Some(conflicts) = step_conflicts {
            conflict_count = conflict_count.saturating_add(1);
            outcomes.push(OrderOutcome {
                order,
                order_keys,
                outcome: "conflict",
                tree: None,
                conflicts,
                error: None,
            });
        } else {
            clean_count = clean_count.saturating_add(1);
            let tree_id = render_id(&acc);
            distinct_trees.insert(tree_id.clone());
            outcomes.push(OrderOutcome {
                order,
                order_keys,
                outcome: "clean",
                tree: Some(tree_id),
                conflicts: Vec::new(),
                error: None,
            });
        }
    }

    let class = if error_count > 0 {
        GroupClass::Error
    } else if conflict_count > 0 && clean_count > 0 {
        GroupClass::OrderDependentConflict
    } else if conflict_count > 0 {
        GroupClass::Conflict
    } else if distinct_trees.len() > 1 {
        GroupClass::DivergentTrees
    } else {
        GroupClass::Clean
    };

    let conflicts = conflict_map
        .into_iter()
        .map(|(path, kind)| ConflictInfo { path, kind })
        .collect();

    Ok(SingleGroupOutcome::Done(GroupRow {
        key: key.to_owned(),
        members: members.to_vec(),
        class,
        orders: outcomes,
        distinct_trees: distinct_trees.into_iter().collect(),
        conflicts,
    }))
}

/// Enumerates connected sets of pairwise-clean candidates that share at least
/// one changed path, for sizes `3..=max_size`, in deterministic `(len, members)` order.
pub(crate) fn enumerate_groups(
    pairs: &[PairRow],
    max_size: usize,
    limit: usize,
) -> Vec<Vec<usize>> {
    let mut clean_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut overlap_adj: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();

    for pair in pairs {
        let edge = (pair.a.min(pair.b), pair.a.max(pair.b));
        match pair.class {
            PairClass::CleanDisjoint => {
                clean_pairs.insert(edge);
            }
            PairClass::CleanOverlap => {
                clean_pairs.insert(edge);
                overlap_adj.entry(edge.0).or_default().insert(edge.1);
                overlap_adj.entry(edge.1).or_default().insert(edge.0);
            }
            PairClass::Conflict | PairClass::Error => {}
        }
    }

    let nodes: Vec<usize> = overlap_adj.keys().copied().collect();
    let mut out = Vec::new();
    let mut current = Vec::new();

    for target_size in MIN_GROUP_SIZE..=max_size {
        if nodes.len() < target_size || out.len() >= limit {
            break;
        }
        backtrack_groups(
            &nodes,
            0,
            target_size,
            &clean_pairs,
            &overlap_adj,
            &mut current,
            &mut out,
            limit,
        );
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn backtrack_groups(
    nodes: &[usize],
    start: usize,
    target_size: usize,
    clean_pairs: &BTreeSet<(usize, usize)>,
    overlap_adj: &BTreeMap<usize, BTreeSet<usize>>,
    current: &mut Vec<usize>,
    out: &mut Vec<Vec<usize>>,
    limit: usize,
) {
    if out.len() >= limit {
        return;
    }
    if current.len() == target_size {
        if is_connected(current, overlap_adj) {
            out.push(current.clone());
        }
        return;
    }
    let needed = target_size.saturating_sub(current.len());
    for pos in start..nodes.len() {
        if nodes.len().saturating_sub(pos) < needed {
            break;
        }
        let Some(&node) = nodes.get(pos) else {
            break;
        };
        let all_clean = current
            .iter()
            .all(|&u| clean_pairs.contains(&(u.min(node), u.max(node))));
        if !all_clean {
            continue;
        }
        current.push(node);
        backtrack_groups(
            nodes,
            pos.saturating_add(1),
            target_size,
            clean_pairs,
            overlap_adj,
            current,
            out,
            limit,
        );
        current.pop();
        if out.len() >= limit {
            return;
        }
    }
}

fn is_connected(members: &[usize], overlap_adj: &BTreeMap<usize, BTreeSet<usize>>) -> bool {
    let Some(&first) = members.first() else {
        return true;
    };
    let member_set: BTreeSet<usize> = members.iter().copied().collect();
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(first);
    queue.push_back(first);
    while let Some(u) = queue.pop_front() {
        if let Some(neighbors) = overlap_adj.get(&u) {
            for &v in neighbors {
                if member_set.contains(&v) && visited.insert(v) {
                    queue.push_back(v);
                }
            }
        }
    }
    visited.len() == member_set.len()
}

/// Generates deterministic merge orders for `members`.
///
/// Default (`limit == None`): each candidate appears last once (`k` orders).
/// When `limit == Some(n)`: takes the first `min(n, k)` last-once orders,
/// then appends additional distinct lexicographic permutations up to `n`.
pub(crate) fn deterministic_orders(members: &[usize], limit: Option<usize>) -> Vec<Vec<usize>> {
    let k = members.len();
    if k == 0 {
        return Vec::new();
    }
    let target = limit.unwrap_or(k);
    if target == 0 {
        return Vec::new();
    }

    let mut orders: Vec<Vec<usize>> = Vec::with_capacity(target.min(k));
    let mut seen: BTreeSet<Vec<usize>> = BTreeSet::new();

    // Primary deterministic set: each candidate last once.
    for last_pos in 0..k {
        let mut order = Vec::with_capacity(k);
        for (pos, &m) in members.iter().enumerate() {
            if pos != last_pos {
                order.push(m);
            }
        }
        if let Some(&last) = members.get(last_pos) {
            order.push(last);
        }
        if seen.insert(order.clone()) {
            orders.push(order);
            if orders.len() >= target {
                return orders;
            }
        }
    }

    // If caller requested more orders than `k`, append distinct lexicographic permutations.
    let mut perm = members.to_vec();
    perm.sort_unstable();
    loop {
        if seen.insert(perm.clone()) {
            orders.push(perm.clone());
            if orders.len() >= target {
                break;
            }
        }
        if !next_permutation(&mut perm) {
            break;
        }
    }
    orders
}

fn next_permutation(slice: &mut [usize]) -> bool {
    let len = slice.len();
    if len < 2 {
        return false;
    }
    let mut i = len.saturating_sub(2);
    loop {
        match (slice.get(i), slice.get(i.saturating_add(1))) {
            (Some(&a), Some(&b)) if a < b => break,
            _ => {
                if i == 0 {
                    return false;
                }
                i = i.saturating_sub(1);
            }
        }
    }
    let mut j = len.saturating_sub(1);
    while let (Some(&ai), Some(&aj)) = (slice.get(i), slice.get(j)) {
        if aj > ai {
            break;
        }
        if j == 0 {
            return false;
        }
        j = j.saturating_sub(1);
    }
    slice.swap(i, j);
    if let Some(tail) = slice.get_mut(i.saturating_add(1)..) {
        tail.reverse();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{deterministic_orders, enumerate_groups, BTreeSet, PairClass, PairRow};

    #[test]
    fn default_orders_puts_each_candidate_last_once() {
        let orders = deterministic_orders(&[0, 1, 2], None);
        assert_eq!(orders, vec![vec![1, 2, 0], vec![0, 2, 1], vec![0, 1, 2]]);
    }

    #[test]
    fn explicit_orders_extends_with_distinct_permutations() {
        let orders = deterministic_orders(&[0, 1, 2], Some(6));
        assert_eq!(orders.len(), 6);
        let unique: BTreeSet<_> = orders.iter().collect();
        assert_eq!(unique.len(), 6);
    }

    #[test]
    fn enumerate_groups_requires_clean_clique_and_overlap_connectivity() {
        let pairs = vec![
            PairRow {
                a: 0,
                b: 1,
                class: PairClass::CleanOverlap,
                shared_paths: vec!["a.txt".to_owned()],
                conflicts: Vec::new(),
                error: None,
            },
            PairRow {
                a: 1,
                b: 2,
                class: PairClass::CleanOverlap,
                shared_paths: vec!["b.txt".to_owned()],
                conflicts: Vec::new(),
                error: None,
            },
            PairRow {
                a: 0,
                b: 2,
                class: PairClass::CleanDisjoint,
                shared_paths: Vec::new(),
                conflicts: Vec::new(),
                error: None,
            },
            // Candidate 3 conflicts with 0 -> cannot join group with 0.
            PairRow {
                a: 0,
                b: 3,
                class: PairClass::Conflict,
                shared_paths: vec!["a.txt".to_owned()],
                conflicts: Vec::new(),
                error: None,
            },
        ];
        let groups = enumerate_groups(&pairs, 3, 100);
        assert_eq!(groups, vec![vec![0, 1, 2]]);
    }
}
