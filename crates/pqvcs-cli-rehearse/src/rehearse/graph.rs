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
mod tests;
