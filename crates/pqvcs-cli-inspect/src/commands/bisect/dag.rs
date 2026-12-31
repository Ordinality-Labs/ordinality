//! DAG candidate subgraph extraction and balanced-ancestor midpoint selection
//! for `ord bisect`.
//!
//! Works over both linear histories and arbitrary merge DAGs:
//! 1. Runs a bounded two-color (`BAD` / `GOOD`) timestamp-ordered wavefront
//!    from `bad` and `good` that stops exploring `GOOD` ancestors once no
//!    `BAD`-only frontier remains and timestamps stay strictly monotonic
//!    (falling back cleanly to exact draining when equal or skewed timestamps
//!    appear).
//! 2. Rejects `bad` if it is equal to or an ancestor of any `good` bound.
//! 3. Extracts the candidate subgraph (`ancestors(bad) \ ancestors(good)`)
//!    over dense indices `0..N`.
//! 4. Computes `anc_count(v)` for every candidate in a single topological
//!    bitset DP pass using `Vec<u64>` words and `u64::count_ones`.
//! 5. Chooses the next testable candidate (`v != bad` and `v` not in `skipped`)
//!    maximizing `min(anc_count(v), N - anc_count(v))`, breaking ties by
//!    `ObjectId` digest bytes ascending for full determinism.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::integrate::load_change;
use crate::error::CliError;
use crate::tree_path::{self, TreeEntry};
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeCache;

const COLOR_BAD: u8 = 0b01;
const COLOR_GOOD: u8 = 0b10;
const COLOR_BOTH: u8 = COLOR_BAD | COLOR_GOOD;

const BAD_ANCESTOR_OF_GOOD_ERR: &str = "bad revision is equal to or an ancestor of a good revision; no bad revisions exist in this range; choose a newer --bad revision or an older --good revision";
const NO_MATCHING_PATH_REVISIONS_ERR: &str = "no revisions in this range modify the specified path(s); choose different bounds or path filters";

/// Computed bisection state over the revision DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BisectPlan {
    /// Total number of revisions in the candidate subgraph (including `bad`).
    pub(crate) total_candidates: usize,
    /// Number of testable revisions (`subgraph \ ({bad} U skipped)`).
    pub(crate) testable_candidates: usize,
    /// Estimated remaining steps (`ceil(log2(testable + 1))` when testable > 0).
    pub(crate) estimated_steps: u64,
    /// Resulting decision for the current bisection bounds.
    pub(crate) outcome: PlanOutcome,
}

/// Next action derived from the candidate DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlanOutcome {
    /// Test this midpoint candidate next.
    NextCandidate(ObjectId),
    /// Only `bad` remains in the candidate subgraph: it is the first bad revision.
    Culprit(ObjectId),
    /// Multiple candidates remain, but all non-`bad` candidates are skipped.
    Ambiguous(Vec<ObjectId>),
}

/// Deterministic max-heap entry ordered by timestamp descending, then digest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FrontierEntry {
    time: u64,
    id: ObjectId,
}

impl Ord for FrontierEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.time
            .cmp(&other.time)
            .then_with(|| self.id.digest().cmp(other.id.digest()))
    }
}

impl PartialOrd for FrontierEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Computes the candidate DAG and selects the next deterministic midpoint.
///
/// When `paths` is non-empty, only revisions in `ancestors(bad) \ ancestors(good)`
/// that modify at least one target path relative to all parents remain relevant
/// candidates; all `COLOR_BAD` edges are preserved for ancestor reachability so
/// midpoint weights balance relevant revisions accurately.
pub(crate) fn compute_plan(
    store: &dyn ObjectStore,
    bad: &ObjectId,
    good: &HashSet<ObjectId>,
    skipped: &HashSet<ObjectId>,
    paths: &[Vec<Vec<u8>>],
    folding: NameFolding,
) -> Result<BisectPlan, CliError> {
    if good.contains(bad) {
        return Err(CliError::Bisect(BAD_ANCESTOR_OF_GOOD_ERR.to_owned()));
    }

    let mut change_cache: HashMap<ObjectId, Change> = HashMap::new();
    let colors = paint_bounded_wavefront(store, bad, good, &mut change_cache)?;

    // Build dense candidate subgraph from all `COLOR_BAD`-only nodes.
    let mut nodes: Vec<ObjectId> = colors
        .iter()
        .filter(|&(_, &color)| color == COLOR_BAD)
        .map(|(id, _)| id.clone())
        .collect();
    nodes.sort_by(|a, b| a.digest().cmp(b.digest()));

    let total = nodes.len();
    let is_relevant = if paths.is_empty() {
        vec![true; total]
    } else {
        let mut tree_cache = TreeCache::new(store);
        let mut path_cache: HashMap<ObjectId, Vec<TreeEntry>> = HashMap::new();
        let mut relevant = Vec::with_capacity(total);
        for id in &nodes {
            relevant.push(node_matches_paths(
                store,
                id,
                paths,
                folding,
                &mut change_cache,
                &mut tree_cache,
                &mut path_cache,
            )?);
        }
        relevant
    };

    let mut relevant_nodes: Vec<ObjectId> = Vec::new();
    let mut id_to_idx: HashMap<&ObjectId, usize> = HashMap::with_capacity(total);
    let mut bad_idx = None;
    let mut testable_count = 0usize;
    let mut is_testable = vec![false; total];
    for (idx, id) in nodes.iter().enumerate() {
        id_to_idx.insert(id, idx);
        let relevant = is_relevant.get(idx).copied().unwrap_or(false);
        if relevant {
            relevant_nodes.push(id.clone());
        }
        if id == bad {
            bad_idx = Some(idx);
        } else if relevant && !skipped.contains(id) {
            if let Some(slot) = is_testable.get_mut(idx) {
                *slot = true;
            }
            testable_count = testable_count.saturating_add(1);
        }
    }

    let relevant_count = relevant_nodes.len();
    if relevant_count == 0 {
        return Err(CliError::Bisect(NO_MATCHING_PATH_REVISIONS_ERR.to_owned()));
    }
    if relevant_count == 1 && relevant_nodes.first() == Some(bad) {
        return Ok(BisectPlan {
            total_candidates: 1,
            testable_candidates: 0,
            estimated_steps: 0,
            outcome: PlanOutcome::Culprit(bad.clone()),
        });
    }

    if testable_count == 0 {
        return Ok(BisectPlan {
            total_candidates: relevant_count,
            testable_candidates: 0,
            estimated_steps: 0,
            outcome: PlanOutcome::Ambiguous(relevant_nodes),
        });
    }

    // Build parent/child adjacency lists over dense indices `0..total`.
    let mut parents: Vec<Vec<usize>> = vec![Vec::new(); total];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); total];
    let mut in_degree: Vec<usize> = vec![0; total];

    for (idx, id) in nodes.iter().enumerate() {
        if let Some(change) = change_cache.get(id) {
            let mut node_parents = Vec::new();
            for parent_id in &change.parents {
                if let Some(&p_idx) = id_to_idx.get(parent_id)
                    && p_idx != idx
                    && !node_parents.contains(&p_idx)
                {
                    node_parents.push(p_idx);
                    if let Some(child_list) = children.get_mut(p_idx) {
                        child_list.push(idx);
                    }
                }
            }
            if let Some(deg) = in_degree.get_mut(idx) {
                *deg = node_parents.len();
            }
            if let Some(slot) = parents.get_mut(idx) {
                *slot = node_parents;
            }
        }
    }

    // Topological order (parents before children) via Kahn's algorithm.
    let mut topo_queue = VecDeque::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            topo_queue.push_back(idx);
        }
    }
    let mut topo_order = Vec::with_capacity(total);
    while let Some(u) = topo_queue.pop_front() {
        topo_order.push(u);
        if let Some(child_list) = children.get(u) {
            for &c in child_list {
                if let Some(deg) = in_degree.get_mut(c) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        topo_queue.push_back(c);
                    }
                }
            }
        }
    }

    // Single topological bitset DP pass: each node owns `words_per_node` u64 words.
    let words_per_node = total.div_ceil(64);
    let bitset_len = total.saturating_mul(words_per_node);
    let mut bitsets: Vec<u64> = vec![0; bitset_len];

    let mut best: Option<(usize, usize)> = None;
    for &u in &topo_order {
        let u_start = u.saturating_mul(words_per_node);
        let u_end = u_start.saturating_add(words_per_node);

        // Mark self bit `u` in `bitsets[u]` only for relevant candidates so
        // ancestor counts and midpoint weights balance relevant revisions.
        if is_relevant.get(u).copied().unwrap_or(false) {
            let self_word = u >> 6;
            let self_bit = u32::try_from(u & 63).unwrap_or(0);
            if let Some(word) = bitsets.get_mut(u_start.saturating_add(self_word)) {
                *word |= 1u64.wrapping_shl(self_bit);
            }
        }

        // Propagate parent bitsets into `u`.
        if let Some(node_parents) = parents.get(u) {
            for &p in node_parents {
                let p_start = p.saturating_mul(words_per_node);
                or_bitset_rows(&mut bitsets, u_start, p_start, words_per_node);
            }
        }

        // Evaluate candidate weight if testable.
        if bad_idx != Some(u)
            && is_testable.get(u).copied().unwrap_or(false)
            && let Some(row) = bitsets.get(u_start..u_end)
        {
            let anc: usize = row
                .iter()
                .map(|w| usize::try_from(w.count_ones()).unwrap_or(0))
                .sum();
            let complement = relevant_count.saturating_sub(anc);
            let weight = anc.min(complement);
            let replace = match best {
                None => true,
                Some((best_weight, best_u)) => {
                    weight > best_weight || (weight == best_weight && u < best_u)
                }
            };
            if replace {
                best = Some((weight, u));
            }
        }
    }

    let chosen = best
        .and_then(|(_, idx)| nodes.get(idx).cloned())
        .ok_or_else(|| CliError::Bisect("failed to select a bisect candidate".to_owned()))?;
    let estimated_steps = estimate_steps(testable_count);

    Ok(BisectPlan {
        total_candidates: relevant_count,
        testable_candidates: testable_count,
        estimated_steps,
        outcome: PlanOutcome::NextCandidate(chosen),
    })
}

/// Checks whether `ancestor` is reachable from `descendant` (inclusive),
/// exiting immediately once `ancestor` is encountered.
pub(crate) fn is_ancestor(
    store: &dyn ObjectStore,
    ancestor: &ObjectId,
    descendant: &ObjectId,
) -> Result<bool, CliError> {
    Ok(find_descendant_of(store, ancestor, std::slice::from_ref(descendant))?.is_some())
}

/// Checks whether `ancestor` is reachable from any revision in `descendants`
/// (inclusive) using a single shared-visited traversal with immediate early
/// exit, returning the first matching descendant in input order.
pub(crate) fn find_descendant_of<'a>(
    store: &dyn ObjectStore,
    ancestor: &ObjectId,
    descendants: &'a [ObjectId],
) -> Result<Option<&'a ObjectId>, CliError> {
    for desc in descendants {
        if desc == ancestor {
            return Ok(Some(desc));
        }
    }

    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    for desc in descendants {
        if !visited.insert(desc.clone()) {
            continue;
        }
        queue.push_back(desc.clone());
        while let Some(rev) = queue.pop_front() {
            let change = load_change(store, &rev)?;
            for parent in change.parents {
                if &parent == ancestor {
                    return Ok(Some(desc));
                }
                if visited.insert(parent.clone()) {
                    queue.push_back(parent);
                }
            }
        }
    }
    Ok(None)
}

/// Bounded two-color (`BAD` / `GOOD`) timestamp-ordered wavefront traversal.
///
/// Stops early once no `BAD`-only frontier remains and timestamps stay strictly
/// monotonic (`parent.time < child.time`), avoiding reads older than the
/// suspect range. Falls back to full `GOOD` draining whenever equal or skewed
/// timestamps are observed or `bad` never reaches any `GOOD` revision.
fn paint_bounded_wavefront(
    store: &dyn ObjectStore,
    bad: &ObjectId,
    good: &HashSet<ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashMap<ObjectId, u8>, CliError> {
    let mut color: HashMap<ObjectId, u8> = HashMap::new();
    let mut propagated: HashMap<ObjectId, u8> = HashMap::new();
    let mut queued: HashSet<ObjectId> = HashSet::new();
    let mut heap: BinaryHeap<FrontierEntry> = BinaryHeap::new();

    let bad_change = load_change_cached(store, bad, cache)?;
    let mut min_bad_only_time = bad_change.time;
    color.insert(bad.clone(), COLOR_BAD);
    queued.insert(bad.clone());
    heap.push(FrontierEntry {
        time: bad_change.time,
        id: bad.clone(),
    });
    let mut bad_only_in_heap = 1usize;

    let mut good_seeds: Vec<&ObjectId> = good.iter().collect();
    good_seeds.sort_by(|a, b| a.digest().cmp(b.digest()));
    for g in good_seeds {
        let g_change = load_change_cached(store, g, cache)?;
        color.insert(g.clone(), COLOR_GOOD);
        if queued.insert(g.clone()) {
            heap.push(FrontierEntry {
                time: g_change.time,
                id: g.clone(),
            });
        }
    }

    let mut monotonic = true;
    let mut reached_any_good = false;
    let mut min_both_time = u64::MAX;

    while let Some(top) = heap.peek() {
        if monotonic && bad_only_in_heap == 0 && reached_any_good && top.time < min_bad_only_time {
            let top_color = color.get(&top.id).copied().unwrap_or(0);
            if top_color == COLOR_BOTH || top.time <= min_both_time {
                break;
            }
        }

        let Some(entry) = heap.pop() else {
            break;
        };
        queued.remove(&entry.id);

        let cur_color = color.get(&entry.id).copied().unwrap_or(0);
        if cur_color == COLOR_BAD {
            bad_only_in_heap = bad_only_in_heap.saturating_sub(1);
            min_bad_only_time = min_bad_only_time.min(entry.time);
        }
        if (cur_color & COLOR_GOOD) != 0 && &entry.id == bad {
            return Err(CliError::Bisect(BAD_ANCESTOR_OF_GOOD_ERR.to_owned()));
        }

        let desired_prop = if (cur_color & COLOR_GOOD) != 0 {
            COLOR_GOOD
        } else {
            COLOR_BAD
        };
        let already_prop = propagated.get(&entry.id).copied().unwrap_or(0);
        let to_propagate = desired_prop & !already_prop;
        if to_propagate == 0 {
            continue;
        }
        propagated.insert(entry.id.clone(), already_prop | to_propagate);

        let change = load_change_cached(store, &entry.id, cache)?;
        for parent_id in &change.parents {
            let parent_change = load_change_cached(store, parent_id, cache)?;
            if parent_change.time >= change.time {
                monotonic = false;
            }

            let old_color = color.get(parent_id).copied().unwrap_or(0);
            let new_color = old_color | to_propagate;
            if new_color == COLOR_BOTH {
                reached_any_good = true;
                min_both_time = min_both_time.min(parent_change.time);
            }
            if (new_color & COLOR_GOOD) != 0 && parent_id == bad {
                return Err(CliError::Bisect(BAD_ANCESTOR_OF_GOOD_ERR.to_owned()));
            }

            let was_queued = queued.contains(parent_id);
            if old_color == COLOR_BAD && new_color == COLOR_BOTH {
                if was_queued {
                    bad_only_in_heap = bad_only_in_heap.saturating_sub(1);
                } else {
                    // An already-expanded BAD node just became GOOD: timestamps
                    // were not strictly ordered, so drain GOOD completely.
                    monotonic = false;
                }
            }

            if new_color != old_color {
                color.insert(parent_id.clone(), new_color);
            }

            let parent_prop = propagated.get(parent_id).copied().unwrap_or(0);
            let needs_prop = if (new_color & COLOR_GOOD) != 0 {
                (parent_prop & COLOR_GOOD) == 0
            } else {
                (parent_prop & COLOR_BAD) == 0
            };

            if needs_prop && !was_queued {
                queued.insert(parent_id.clone());
                if new_color == COLOR_BAD {
                    bad_only_in_heap = bad_only_in_heap.saturating_add(1);
                }
                heap.push(FrontierEntry {
                    time: parent_change.time,
                    id: parent_id.clone(),
                });
            }
        }
    }

    if (color.get(bad).copied().unwrap_or(0) & COLOR_GOOD) != 0 {
        return Err(CliError::Bisect(BAD_ANCESTOR_OF_GOOD_ERR.to_owned()));
    }

    Ok(color)
}

/// Computes `bitsets[dst_start..dst_start+words] |= bitsets[src_start..src_start+words]`
/// without panicking or indexing.
fn or_bitset_rows(bitsets: &mut [u64], dst_start: usize, src_start: usize, words: usize) {
    if dst_start == src_start || words == 0 {
        return;
    }
    if src_start < dst_start {
        if let Some((left, right)) = bitsets.split_at_mut_checked(dst_start)
            && let (Some(src), Some(dst)) = (
                left.get(src_start..src_start.saturating_add(words)),
                right.get_mut(..words),
            )
        {
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d |= s;
            }
        }
    } else if let Some((left, right)) = bitsets.split_at_mut_checked(src_start)
        && let (Some(dst), Some(src)) = (
            left.get_mut(dst_start..dst_start.saturating_add(words)),
            right.get(..words),
        )
    {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d |= s;
        }
    }
}

/// Estimated remaining binary-search steps for `testable` candidates.
fn estimate_steps(testable: usize) -> u64 {
    if testable == 0 {
        return 0;
    }
    let n = u64::try_from(testable).unwrap_or(u64::MAX);
    // For testable = 1 -> 1 step, 2..=3 -> 2 steps, 4..=7 -> 3 steps, etc.
    u64::from(n.ilog2()).saturating_add(1)
}

fn load_change_cached(
    store: &dyn ObjectStore,
    id: &ObjectId,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<Change, CliError> {
    if let Some(existing) = cache.get(id) {
        return Ok(existing.clone());
    }
    let change = load_change(store, id)?;
    cache.insert(id.clone(), change.clone());
    Ok(change)
}

/// Returns whether `id` modified at least one path in `paths` relative to every
/// parent, mirroring `log::follow::matches_paths` with `TreeCache` + per-tree-ID
/// entry caching.
fn node_matches_paths(
    store: &dyn ObjectStore,
    id: &ObjectId,
    paths: &[Vec<Vec<u8>>],
    folding: NameFolding,
    change_cache: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    path_cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
) -> Result<bool, CliError> {
    let change = load_change_cached(store, id, change_cache)?;
    let here = cached_lookup_paths(tree_cache, &change.tree, paths, folding, path_cache)?;
    if change.parents.is_empty() {
        return Ok(here.iter().any(Option::is_some));
    }
    for parent_id in &change.parents {
        let parent_change = load_change_cached(store, parent_id, change_cache)?;
        let before =
            cached_lookup_paths(tree_cache, &parent_change.tree, paths, folding, path_cache)?;
        if !here.iter().zip(&before).any(|(h, b)| h != b) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn cached_lookup_paths(
    tree_cache: &mut TreeCache<'_>,
    root: &ObjectId,
    paths: &[Vec<Vec<u8>>],
    folding: NameFolding,
    path_cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
) -> Result<Vec<TreeEntry>, CliError> {
    if let Some(entries) = path_cache.get(root) {
        return Ok(entries.clone());
    }
    let mut entries = Vec::with_capacity(paths.len());
    for names in paths {
        entries.push(tree_path::lookup_cached(tree_cache, root, names, folding)?);
    }
    path_cache.insert(root.clone(), entries.clone());
    Ok(entries)
}

#[cfg(test)]
mod path_tests;
#[cfg(test)]
mod tests;
