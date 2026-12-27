//! Pure, I/O-free deterministic greedy repair-wave assignment
//! (`docs/m9/design.md` section 2.4).
//!
//! Candidates are processed in sort-key order (ascending candidate index).
//! Each `rehearsed` candidate is placed into the first wave holding no
//! conflict-graph neighbor. `unavailable` and `conflicts-with-base`
//! candidates are listed separately outside all waves.

use std::collections::{BTreeMap, BTreeSet};

use super::pairs_types::{CandidateRow, CandidateState, PairRow};
use super::plan_types::{
    ConflictGraph, EdgeEvidence, ExcludedCandidate, GraphEdgeKind, WavePlacement, WavePlan, WaveRow,
};

/// Declared deterministic greedy wave rule identifier.
#[doc(hidden)]
pub const GREEDY_RULE: &str = "deterministic-greedy";

/// Explicit non-optimality statement required by `docs/m9/design.md` 2.4.
pub(crate) const GREEDY_NOTE: &str = "The greedy wave rule is deterministic, not globally optimal.";

pub(crate) fn candidate_label(row: &CandidateRow) -> String {
    format!("{}:{}", row.source.label(), row.name)
}

/// Assigns repair waves using the deterministic greedy rule over `graph`,
/// and computes the file-overlap wave count over `pairs` for comparison.
#[doc(hidden)]
pub fn assign(candidates: &[CandidateRow], pairs: &[PairRow], graph: &ConflictGraph) -> WavePlan {
    let mut adj: BTreeMap<usize, BTreeMap<usize, &Vec<EdgeEvidence>>> = BTreeMap::new();
    for edge in &graph.edges {
        adj.entry(edge.a)
            .or_default()
            .insert(edge.b, &edge.evidence);
        adj.entry(edge.b)
            .or_default()
            .insert(edge.a, &edge.evidence);
    }

    let mut excluded = Vec::new();
    let mut rehearsed_indices = Vec::new();
    for (index, row) in candidates.iter().enumerate() {
        if row.state == CandidateState::Rehearsed {
            rehearsed_indices.push(index);
        } else {
            excluded.push(ExcludedCandidate {
                index,
                state: row.state,
                reason: row.reason.clone(),
            });
        }
    }

    let mut raw_waves: Vec<Vec<usize>> = Vec::new();
    let mut placements: Vec<Vec<WavePlacement>> = Vec::new();

    for &cand_idx in &rehearsed_indices {
        let neighbors = adj.get(&cand_idx);
        let mut chosen_wave: Option<usize> = None;
        let mut blockers: Vec<(usize, usize, &Vec<EdgeEvidence>)> = Vec::new();

        for (wave_pos, members) in raw_waves.iter().enumerate() {
            let blocker = neighbors.and_then(|map| {
                members
                    .iter()
                    .find_map(|member| map.get(member).map(|ev| (*member, *ev)))
            });
            if let Some((neighbor, ev)) = blocker {
                blockers.push((wave_pos.saturating_add(1), neighbor, ev));
            } else {
                chosen_wave = Some(wave_pos);
                break;
            }
        }

        let wave_pos = match chosen_wave {
            Some(pos) => pos,
            None => {
                raw_waves.push(Vec::new());
                placements.push(Vec::new());
                raw_waves.len().saturating_sub(1)
            }
        };
        let wave_num = wave_pos.saturating_add(1);
        let explanation = format_explanation(wave_num, &blockers, neighbors.is_some(), candidates);

        if let Some(members) = raw_waves.get_mut(wave_pos) {
            members.push(cand_idx);
        }
        if let Some(placed) = placements.get_mut(wave_pos) {
            placed.push(WavePlacement {
                index: cand_idx,
                explanation,
            });
        }
    }

    let waves: Vec<WaveRow> = placements
        .into_iter()
        .enumerate()
        .map(|(pos, members)| WaveRow {
            wave: pos.saturating_add(1),
            members,
            verified: false,
            tree: None,
        })
        .collect();

    let file_overlap_waves = greedy_wave_count(&rehearsed_indices, &overlap_edges(pairs));

    WavePlan {
        rule: GREEDY_RULE,
        note: GREEDY_NOTE,
        real_conflict_waves: waves.len(),
        file_overlap_waves,
        waves,
        splits: Vec::new(),
        excluded,
    }
}

fn overlap_edges(pairs: &[PairRow]) -> BTreeSet<(usize, usize)> {
    pairs
        .iter()
        .filter(|pair| !pair.shared_paths.is_empty())
        .map(|pair| (pair.a.min(pair.b), pair.a.max(pair.b)))
        .collect()
}

/// Pure greedy coloring count in the given candidate order.
pub(crate) fn greedy_wave_count(order: &[usize], incompatible: &BTreeSet<(usize, usize)>) -> usize {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for &node in order {
        let mut placed = false;
        for group in &mut groups {
            let blocked = group
                .iter()
                .any(|&m| incompatible.contains(&(node.min(m), node.max(m))));
            if !blocked {
                group.push(node);
                placed = true;
                break;
            }
        }
        if !placed {
            groups.push(vec![node]);
        }
    }
    groups.len()
}

fn format_explanation(
    wave_num: usize,
    blockers: &[(usize, usize, &Vec<EdgeEvidence>)],
    has_any_edge: bool,
    candidates: &[CandidateRow],
) -> String {
    if wave_num == 1 {
        if has_any_edge {
            return "wave 1: no conflicts with earlier candidates in wave 1".to_owned();
        }
        return "wave 1: no real conflicts".to_owned();
    }
    let Some((blocked_wave, neighbor_idx, evidence_list)) = blockers.last() else {
        return format!("wave {wave_num}: placed by greedy rule");
    };
    let neighbor_name = candidates
        .get(*neighbor_idx)
        .map_or_else(|| format!("#{neighbor_idx}"), candidate_label);
    let detail = match evidence_list.first() {
        Some(ev) => match ev.kind {
            GraphEdgeKind::PairConflict => {
                if ev.paths.is_empty() {
                    format!("conflicts with {neighbor_name} (wave {blocked_wave})")
                } else {
                    format!(
                        "conflicts with {neighbor_name} (wave {blocked_wave}) in {}",
                        ev.paths.join(", ")
                    )
                }
            }
            GraphEdgeKind::GroupConflict => {
                let grp = ev.group.as_deref().unwrap_or("group");
                format!("group conflict with {neighbor_name} (wave {blocked_wave}) in {grp}")
            }
            GraphEdgeKind::OrderDependentConflict => {
                let grp = ev.group.as_deref().unwrap_or("group");
                format!(
                    "order-dependent conflict with {neighbor_name} (wave {blocked_wave}) in {grp}"
                )
            }
            GraphEdgeKind::OrderEffect => {
                let grp = ev.group.as_deref().unwrap_or("group");
                format!("order effect with {neighbor_name} (wave {blocked_wave}) in {grp}")
            }
        },
        None => format!("conflicts with {neighbor_name} (wave {blocked_wave})"),
    };
    format!("wave {wave_num}: {detail}")
}
