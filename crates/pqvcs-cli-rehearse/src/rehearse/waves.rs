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
pub(crate) const GREEDY_RULE: &str = "deterministic-greedy";

/// Explicit non-optimality statement required by `docs/m9/design.md` 2.4.
pub(crate) const GREEDY_NOTE: &str = "The greedy wave rule is deterministic, not globally optimal.";

pub(crate) fn candidate_label(row: &CandidateRow) -> String {
    format!("{}:{}", row.source.label(), row.name)
}

/// Assigns repair waves using the deterministic greedy rule over `graph`,
/// and computes the file-overlap wave count over `pairs` for comparison.
pub(crate) fn assign(
    candidates: &[CandidateRow],
    pairs: &[PairRow],
    graph: &ConflictGraph,
) -> WavePlan {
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

#[cfg(test)]
mod tests {
    use super::{assign, CandidateRow, CandidateState, PairRow, GREEDY_RULE};
    use crate::rehearse::graph;
    use crate::rehearse::pairs_types::{ConflictInfo, PairClass};
    use crate::rehearse::plan_types::{GroupBudget, GroupReport};
    use crate::rehearse::types::{Source, State};

    fn cand(name: &str, availability: State, state: CandidateState) -> CandidateRow {
        CandidateRow {
            source: Source::GitRef,
            name: name.to_owned(),
            head: Some("a".repeat(40)),
            availability,
            state,
            reason: (state != CandidateState::Rehearsed).then(|| "excluded".to_owned()),
            conflicts: Vec::new(),
        }
    }

    fn empty_groups() -> GroupReport {
        GroupReport {
            budget: GroupBudget {
                group_size: 3,
                orders_limit: None,
                max_groups: 512,
            },
            simulated: Vec::new(),
            skipped_groups: Vec::new(),
        }
    }

    #[test]
    fn reproduces_real_conflict_vs_file_overlap_wave_split() {
        // 8 candidates all touching the same file:
        // - Under file-overlap alone: clique of 8 -> 8 waves.
        // - Under real conflicts: only a 4-clique (0,1,2,3) conflicts -> 4 waves.
        let candidates: Vec<CandidateRow> = (0..8)
            .map(|i| {
                cand(
                    &format!("refs/heads/pr-{i}"),
                    State::Available,
                    CandidateState::Rehearsed,
                )
            })
            .collect();
        let mut pairs = Vec::new();
        for a in 0..8usize {
            for b in (a + 1)..8usize {
                let is_conflict = a < 4 && b < 4;
                pairs.push(PairRow {
                    a,
                    b,
                    class: if is_conflict {
                        PairClass::Conflict
                    } else {
                        PairClass::CleanOverlap
                    },
                    shared_paths: vec!["crates/pqvcs-cli/src/commands/agent.rs".to_owned()],
                    conflicts: if is_conflict {
                        vec![ConflictInfo {
                            path: "crates/pqvcs-cli/src/commands/agent.rs".to_owned(),
                            kind: "content",
                        }]
                    } else {
                        Vec::new()
                    },
                    error: None,
                });
            }
        }
        let g = graph::build(&candidates, &pairs, &empty_groups());
        let plan = assign(&candidates, &pairs, &g);
        assert_eq!(plan.real_conflict_waves, 4);
        assert_eq!(plan.file_overlap_waves, 8);
        assert_eq!(plan.rule, GREEDY_RULE);
        assert!(plan.note.contains("deterministic"));
        assert!(plan.note.contains("not globally optimal"));
        // Every placement has a one-line explanation.
        for wave in &plan.waves {
            for member in &wave.members {
                assert!(!member.explanation.is_empty());
                assert!(!member.explanation.contains('\n'));
            }
        }
        assert!(plan.waves[1].members[0]
            .explanation
            .contains("crates/pqvcs-cli/src/commands/agent.rs"));
    }

    #[test]
    fn excludes_unavailable_and_base_conflicting_candidates_from_all_waves() {
        let candidates = vec![
            cand("refs/heads/ok", State::Available, CandidateState::Rehearsed),
            cand(
                "refs/heads/stale",
                State::Available,
                CandidateState::ConflictsWithBase,
            ),
            cand(
                "refs/heads/missing",
                State::MissingObjects,
                CandidateState::Unavailable,
            ),
        ];
        let g = graph::build(&candidates, &[], &empty_groups());
        let plan = assign(&candidates, &[], &g);
        assert_eq!(plan.real_conflict_waves, 1);
        assert_eq!(plan.waves[0].members.len(), 1);
        assert_eq!(plan.waves[0].members[0].index, 0);
        assert_eq!(plan.excluded.len(), 2);
        assert_eq!(plan.excluded[0].index, 1);
        assert_eq!(plan.excluded[0].state, CandidateState::ConflictsWithBase);
        assert_eq!(plan.excluded[1].index, 2);
        assert_eq!(plan.excluded[1].state, CandidateState::Unavailable);
    }
}
