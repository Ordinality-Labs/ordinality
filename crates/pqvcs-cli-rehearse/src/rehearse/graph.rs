//! Pure, I/O-free conflict graph construction (`docs/m9/design.md` section 2.4).
//!
//! Nodes are every `available` candidate. Edges join two candidates ONLY for
//! real pair conflicts, group conflicts, order-dependent conflicts, or order
//! effects (divergent clean trees) — never for clean file overlaps.

use std::collections::{BTreeMap, BTreeSet};

use super::pairs_types::{CandidateRow, PairClass, PairRow};
use super::plan_types::{
    ConflictGraph, EdgeEvidence, GraphEdge, GraphEdgeKind, GraphNode, GroupClass, GroupReport,
};
use super::types::State;

/// Builds the conflict graph purely from rehearsed candidates, pairs, and groups.
pub(crate) fn build(
    candidates: &[CandidateRow],
    pairs: &[PairRow],
    groups: &GroupReport,
) -> ConflictGraph {
    let nodes: Vec<GraphNode> = candidates
        .iter()
        .enumerate()
        .filter(|(_, row)| row.availability == State::Available)
        .map(|(index, row)| GraphNode {
            index,
            state: row.state,
        })
        .collect();

    let mut edge_map: BTreeMap<(usize, usize), Vec<EdgeEvidence>> = BTreeMap::new();

    for pair in pairs {
        if pair.class != PairClass::Conflict {
            continue;
        }
        let key = (pair.a.min(pair.b), pair.a.max(pair.b));
        let paths: Vec<String> = pair
            .conflicts
            .iter()
            .map(|c| c.path.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        edge_map.entry(key).or_default().push(EdgeEvidence {
            kind: GraphEdgeKind::PairConflict,
            paths,
            group: None,
            orders: Vec::new(),
        });
    }

    for group in &groups.simulated {
        let (kind, orders) = match group.class {
            GroupClass::Conflict => (
                GraphEdgeKind::GroupConflict,
                group
                    .orders
                    .iter()
                    .filter(|o| o.outcome == "conflict")
                    .map(|o| o.order_keys.join(" -> "))
                    .collect::<Vec<_>>(),
            ),
            GroupClass::OrderDependentConflict => (
                GraphEdgeKind::OrderDependentConflict,
                group
                    .orders
                    .iter()
                    .filter(|o| o.outcome == "conflict")
                    .map(|o| o.order_keys.join(" -> "))
                    .collect::<Vec<_>>(),
            ),
            GroupClass::DivergentTrees => (
                GraphEdgeKind::OrderEffect,
                group
                    .orders
                    .iter()
                    .filter(|o| o.outcome == "clean")
                    .map(|o| o.order_keys.join(" -> "))
                    .collect::<Vec<_>>(),
            ),
            GroupClass::Clean | GroupClass::Error => continue,
        };

        let paths: Vec<String> = group
            .conflicts
            .iter()
            .map(|c| c.path.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        for (pos, &u) in group.members.iter().enumerate() {
            for &v in group.members.iter().skip(pos.saturating_add(1)) {
                let key = (u.min(v), u.max(v));
                edge_map.entry(key).or_default().push(EdgeEvidence {
                    kind,
                    paths: paths.clone(),
                    group: Some(group.key.clone()),
                    orders: orders.clone(),
                });
            }
        }
    }

    let edges = edge_map
        .into_iter()
        .map(|((a, b), evidence)| GraphEdge { a, b, evidence })
        .collect();

    ConflictGraph { nodes, edges }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rehearse::pairs_types::{CandidateState, ConflictInfo};
    use crate::rehearse::plan_types::{GroupBudget, GroupRow, OrderOutcome};
    use crate::rehearse::types::Source;

    fn cand(name: &str, availability: State, state: CandidateState) -> CandidateRow {
        CandidateRow {
            source: Source::GitRef,
            name: name.to_owned(),
            head: Some("a".repeat(40)),
            availability,
            state,
            reason: None,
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
    fn edges_include_only_real_conflicts_and_never_clean_overlaps() {
        let candidates = vec![
            cand("refs/heads/a", State::Available, CandidateState::Rehearsed),
            cand("refs/heads/b", State::Available, CandidateState::Rehearsed),
            cand("refs/heads/c", State::Available, CandidateState::Rehearsed),
            cand(
                "refs/heads/missing",
                State::MissingObjects,
                CandidateState::Unavailable,
            ),
        ];
        let pairs = vec![
            PairRow {
                a: 0,
                b: 1,
                class: PairClass::CleanOverlap,
                shared_paths: vec!["shared.rs".to_owned()],
                conflicts: Vec::new(),
                error: None,
            },
            PairRow {
                a: 0,
                b: 2,
                class: PairClass::Conflict,
                shared_paths: vec!["real.rs".to_owned()],
                conflicts: vec![ConflictInfo {
                    path: "real.rs".to_owned(),
                    kind: "content",
                }],
                error: None,
            },
            PairRow {
                a: 1,
                b: 2,
                class: PairClass::CleanDisjoint,
                shared_paths: Vec::new(),
                conflicts: Vec::new(),
                error: None,
            },
        ];

        let graph = build(&candidates, &pairs, &empty_groups());
        // Only the 3 available candidates are nodes.
        assert_eq!(graph.nodes.len(), 3);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].a, 0);
        assert_eq!(graph.edges[0].b, 2);
        assert_eq!(graph.edges[0].evidence[0].kind, GraphEdgeKind::PairConflict);
        assert_eq!(graph.edges[0].evidence[0].paths, vec!["real.rs"]);
    }

    #[test]
    fn group_conflicts_and_order_effects_add_edges_with_evidence() {
        let candidates = vec![
            cand("refs/heads/a", State::Available, CandidateState::Rehearsed),
            cand("refs/heads/b", State::Available, CandidateState::Rehearsed),
            cand("refs/heads/c", State::Available, CandidateState::Rehearsed),
        ];
        let groups = GroupReport {
            budget: GroupBudget {
                group_size: 3,
                orders_limit: None,
                max_groups: 512,
            },
            simulated: vec![GroupRow {
                key: "a+b+c".to_owned(),
                members: vec![0, 1, 2],
                class: GroupClass::DivergentTrees,
                orders: vec![
                    OrderOutcome {
                        order: vec![1, 2, 0],
                        order_keys: vec!["b".to_owned(), "c".to_owned(), "a".to_owned()],
                        outcome: "clean",
                        tree: Some("sha384:1111".to_owned()),
                        conflicts: Vec::new(),
                        error: None,
                    },
                    OrderOutcome {
                        order: vec![0, 1, 2],
                        order_keys: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
                        outcome: "clean",
                        tree: Some("sha384:2222".to_owned()),
                        conflicts: Vec::new(),
                        error: None,
                    },
                ],
                distinct_trees: vec!["sha384:1111".to_owned(), "sha384:2222".to_owned()],
                conflicts: Vec::new(),
            }],
            skipped_groups: Vec::new(),
        };

        let graph = build(&candidates, &[], &groups);
        assert_eq!(graph.edges.len(), 3);
        for edge in &graph.edges {
            assert_eq!(edge.evidence[0].kind, GraphEdgeKind::OrderEffect);
            assert_eq!(edge.evidence[0].group.as_deref(), Some("a+b+c"));
            assert_eq!(edge.evidence[0].orders.len(), 2);
        }
    }
}
