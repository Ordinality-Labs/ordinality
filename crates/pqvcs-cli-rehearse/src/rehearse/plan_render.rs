//! Pure text and JSON output for full-stage `ord rehearse plan`
//! (`pqvcs/rehearsal/v1`, `stage: "plan"`).
//!
//! Pure functions of `Rehearsal`, so equal input gives byte-identical output.

use std::fmt::Write as _;

use super::pairs_render::{self, SCHEMA};
use super::pairs_types::{CandidateRow, Completion, ConflictInfo, PairClass, Rehearsal};
use super::plan_types::{
    ConflictGraph, EdgeEvidence, ExcludedCandidate, GraphEdge, GraphNode, GroupClass, GroupReport,
    GroupRow, OrderOutcome, WavePlacement, WavePlan, WaveRow, WaveSplit,
};
use super::waves::candidate_label;
use crate::json::Json;

/// The stage field emitted by `ord rehearse plan --json`.
pub(crate) const STAGE_PLAN: &str = "plan";

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn short(id: &str) -> &str {
    let start = id.find(':').map_or(0, |colon| colon.saturating_add(1));
    id.get(..start.saturating_add(12)).unwrap_or(id)
}

/// Human-readable full-stage rehearsal report.
pub(crate) fn text(result: &Rehearsal) -> String {
    let mut out = pairs_render::text(result, crate::term::Style::plain());

    if let Some(groups) = &result.groups {
        let _ = writeln!(
            out,
            "{} group(s) simulated (size <= {}, max {}): {} clean, {} conflict, {} order-dependent, {} divergent trees, {} error, {} skipped",
            groups.simulated.len(),
            groups.budget.group_size,
            groups.budget.max_groups,
            groups.count(GroupClass::Clean),
            groups.count(GroupClass::Conflict),
            groups.count(GroupClass::OrderDependentConflict),
            groups.count(GroupClass::DivergentTrees),
            groups.count(GroupClass::Error),
            groups.skipped_groups.len(),
        );
        for row in &groups.simulated {
            if row.class == GroupClass::Clean {
                continue;
            }
            let _ = writeln!(out, "group {} {}", row.class.label(), row.key);
            for order in &row.orders {
                let seq = order.order_keys.join(" -> ");
                match order.outcome {
                    "clean" => {
                        let tree = order.tree.as_deref().map_or("-", short);
                        let _ = writeln!(out, "    order [{seq}]: clean (tree {tree})");
                    }
                    "conflict" => {
                        let paths = order
                            .conflicts
                            .iter()
                            .map(|c| format!("{} ({})", c.path, c.kind))
                            .collect::<Vec<_>>()
                            .join(", ");
                        let _ = writeln!(out, "    order [{seq}]: conflict ({paths})");
                    }
                    _ => {
                        let err = order.error.as_deref().unwrap_or("unknown error");
                        let _ = writeln!(out, "    order [{seq}]: error ({err})");
                    }
                }
            }
        }
        for skipped in &groups.skipped_groups {
            let _ = writeln!(out, "skipped group {skipped}");
        }
    }

    if let Some(waves) = &result.waves {
        let _ = writeln!(
            out,
            "waves: {} real-conflict wave(s) vs {} file-overlap wave(s) ({}; {})",
            waves.real_conflict_waves, waves.file_overlap_waves, waves.rule, waves.note
        );
        for wave in &waves.waves {
            let verified = if wave.verified {
                "verified"
            } else {
                "unverified"
            };
            let _ = writeln!(
                out,
                "wave {} ({} candidate(s), {verified}):",
                wave.wave,
                wave.members.len()
            );
            for placement in &wave.members {
                let name = result
                    .candidates
                    .get(placement.index)
                    .map_or_else(|| format!("#{}", placement.index), candidate_label);
                let _ = writeln!(out, "    {name} — {}", placement.explanation);
            }
        }
        for split in &waves.splits {
            let name = result
                .candidates
                .get(split.moved_candidate)
                .map_or_else(|| format!("#{}", split.moved_candidate), candidate_label);
            let _ = writeln!(
                out,
                "wave split: {name} moved from wave {} to wave {} ({})",
                split.original_wave, split.into_wave, split.reason
            );
        }
        if !waves.excluded.is_empty() {
            let _ = writeln!(out, "excluded from waves ({}):", waves.excluded.len());
            for ex in &waves.excluded {
                let name = result
                    .candidates
                    .get(ex.index)
                    .map_or_else(|| format!("#{}", ex.index), candidate_label);
                let why = ex.reason.as_deref().unwrap_or("no reason recorded");
                let _ = writeln!(out, "    {} {name}: {why}", ex.state.label());
            }
        }
    }

    out
}

fn conflict_json(conflict: &ConflictInfo) -> Json {
    Json::Object(vec![
        ("path", Json::text(conflict.path.clone())),
        ("kind", Json::text(conflict.kind)),
    ])
}

fn candidate_json(index: usize, row: &CandidateRow) -> Json {
    Json::Object(vec![
        ("index", Json::Number(to_u64(index))),
        ("source", Json::text(row.source.label())),
        ("name", Json::text(row.name.clone())),
        ("head", Json::opt_text(row.head.clone())),
        ("availability", Json::text(row.availability.label())),
        ("state", Json::text(row.state.label())),
        ("reason", Json::opt_text(row.reason.clone())),
        (
            "conflicts",
            Json::Array(row.conflicts.iter().map(conflict_json).collect()),
        ),
    ])
}

fn pair_json(pair: &super::pairs_types::PairRow) -> Json {
    Json::Object(vec![
        ("a", Json::Number(to_u64(pair.a))),
        ("b", Json::Number(to_u64(pair.b))),
        ("class", Json::text(pair.class.label())),
        (
            "shared_paths",
            Json::Array(pair.shared_paths.iter().cloned().map(Json::text).collect()),
        ),
        (
            "conflicts",
            Json::Array(pair.conflicts.iter().map(conflict_json).collect()),
        ),
        ("error", Json::opt_text(pair.error.clone())),
    ])
}

fn order_json(order: &OrderOutcome) -> Json {
    Json::Object(vec![
        (
            "order",
            Json::Array(
                order
                    .order
                    .iter()
                    .map(|&n| Json::Number(to_u64(n)))
                    .collect(),
            ),
        ),
        (
            "order_keys",
            Json::Array(order.order_keys.iter().cloned().map(Json::text).collect()),
        ),
        ("outcome", Json::text(order.outcome)),
        ("tree", Json::opt_text(order.tree.clone())),
        (
            "conflicts",
            Json::Array(order.conflicts.iter().map(conflict_json).collect()),
        ),
        ("error", Json::opt_text(order.error.clone())),
    ])
}

fn group_row_json(row: &GroupRow) -> Json {
    Json::Object(vec![
        ("key", Json::text(row.key.clone())),
        (
            "members",
            Json::Array(
                row.members
                    .iter()
                    .map(|&n| Json::Number(to_u64(n)))
                    .collect(),
            ),
        ),
        ("class", Json::text(row.class.label())),
        (
            "orders",
            Json::Array(row.orders.iter().map(order_json).collect()),
        ),
        (
            "distinct_trees",
            Json::Array(row.distinct_trees.iter().cloned().map(Json::text).collect()),
        ),
        (
            "conflicts",
            Json::Array(row.conflicts.iter().map(conflict_json).collect()),
        ),
    ])
}

fn groups_json(report: &GroupReport) -> Json {
    Json::Object(vec![
        (
            "budget",
            Json::Object(vec![
                ("group_size", Json::Number(to_u64(report.budget.group_size))),
                (
                    "orders",
                    report
                        .budget
                        .orders_limit
                        .map_or(Json::Null, |n| Json::Number(to_u64(n))),
                ),
                ("max_groups", Json::Number(to_u64(report.budget.max_groups))),
            ]),
        ),
        (
            "simulated",
            Json::Array(report.simulated.iter().map(group_row_json).collect()),
        ),
        (
            "skipped_groups",
            Json::Array(
                report
                    .skipped_groups
                    .iter()
                    .cloned()
                    .map(Json::text)
                    .collect(),
            ),
        ),
        (
            "totals",
            Json::Object(vec![
                ("simulated", Json::Number(to_u64(report.simulated.len()))),
                (
                    "clean",
                    Json::Number(to_u64(report.count(GroupClass::Clean))),
                ),
                (
                    "conflict",
                    Json::Number(to_u64(report.count(GroupClass::Conflict))),
                ),
                (
                    "order_dependent_conflict",
                    Json::Number(to_u64(report.count(GroupClass::OrderDependentConflict))),
                ),
                (
                    "divergent_trees",
                    Json::Number(to_u64(report.count(GroupClass::DivergentTrees))),
                ),
                (
                    "error",
                    Json::Number(to_u64(report.count(GroupClass::Error))),
                ),
                ("skipped", Json::Number(to_u64(report.skipped_groups.len()))),
            ]),
        ),
    ])
}

fn node_json(node: &GraphNode) -> Json {
    Json::Object(vec![
        ("index", Json::Number(to_u64(node.index))),
        ("state", Json::text(node.state.label())),
    ])
}

fn evidence_json(ev: &EdgeEvidence) -> Json {
    Json::Object(vec![
        ("kind", Json::text(ev.kind.label())),
        (
            "paths",
            Json::Array(ev.paths.iter().cloned().map(Json::text).collect()),
        ),
        ("group", Json::opt_text(ev.group.clone())),
        (
            "orders",
            Json::Array(ev.orders.iter().cloned().map(Json::text).collect()),
        ),
    ])
}

fn edge_json(edge: &GraphEdge) -> Json {
    Json::Object(vec![
        ("a", Json::Number(to_u64(edge.a))),
        ("b", Json::Number(to_u64(edge.b))),
        (
            "evidence",
            Json::Array(edge.evidence.iter().map(evidence_json).collect()),
        ),
    ])
}

fn graph_json(graph: &ConflictGraph) -> Json {
    Json::Object(vec![
        (
            "nodes",
            Json::Array(graph.nodes.iter().map(node_json).collect()),
        ),
        (
            "edges",
            Json::Array(graph.edges.iter().map(edge_json).collect()),
        ),
    ])
}

fn placement_json(placement: &WavePlacement) -> Json {
    Json::Object(vec![
        ("index", Json::Number(to_u64(placement.index))),
        ("explanation", Json::text(placement.explanation.clone())),
    ])
}

fn wave_row_json(row: &WaveRow) -> Json {
    Json::Object(vec![
        ("wave", Json::Number(to_u64(row.wave))),
        (
            "members",
            Json::Array(row.members.iter().map(placement_json).collect()),
        ),
        ("verified", Json::Bool(row.verified)),
        ("tree", Json::opt_text(row.tree.clone())),
    ])
}

fn split_json(split: &WaveSplit) -> Json {
    Json::Object(vec![
        ("original_wave", Json::Number(to_u64(split.original_wave))),
        (
            "moved_candidate",
            Json::Number(to_u64(split.moved_candidate)),
        ),
        ("into_wave", Json::Number(to_u64(split.into_wave))),
        ("reason", Json::text(split.reason.clone())),
        (
            "conflicts",
            Json::Array(split.conflicts.iter().map(conflict_json).collect()),
        ),
    ])
}

fn excluded_json(ex: &ExcludedCandidate) -> Json {
    Json::Object(vec![
        ("index", Json::Number(to_u64(ex.index))),
        ("state", Json::text(ex.state.label())),
        ("reason", Json::opt_text(ex.reason.clone())),
    ])
}

fn waves_json(plan: &WavePlan) -> Json {
    Json::Object(vec![
        ("rule", Json::text(plan.rule)),
        ("note", Json::text(plan.note)),
        (
            "real_conflict_waves",
            Json::Number(to_u64(plan.real_conflict_waves)),
        ),
        (
            "file_overlap_waves",
            Json::Number(to_u64(plan.file_overlap_waves)),
        ),
        (
            "waves",
            Json::Array(plan.waves.iter().map(wave_row_json).collect()),
        ),
        (
            "splits",
            Json::Array(plan.splits.iter().map(split_json).collect()),
        ),
        (
            "excluded",
            Json::Array(plan.excluded.iter().map(excluded_json).collect()),
        ),
    ])
}

/// The `ordinality.cli.v1` envelope around `pqvcs/rehearsal/v1` (`stage: "plan"`).
pub(crate) fn json(ctx: &crate::commands::RunContext, result: &Rehearsal) -> String {
    let (complete, reason) = match &result.completion {
        Completion::Complete => (true, None),
        Completion::Incomplete(reason) => (false, Some(reason.clone())),
    };
    let totals = Json::Object(vec![
        ("candidates", Json::Number(to_u64(result.candidates.len()))),
        ("pairs", Json::Number(to_u64(result.pairs.len()))),
        (
            "clean_disjoint",
            Json::Number(to_u64(result.count(PairClass::CleanDisjoint))),
        ),
        (
            "clean_overlap",
            Json::Number(to_u64(result.count(PairClass::CleanOverlap))),
        ),
        (
            "conflict",
            Json::Number(to_u64(result.count(PairClass::Conflict))),
        ),
        (
            "error",
            Json::Number(to_u64(result.count(PairClass::Error))),
        ),
    ]);

    let mut fields = vec![
        ("schema", Json::text(SCHEMA)),
        ("stage", Json::text(STAGE_PLAN)),
        (
            "base",
            Json::Object(vec![
                ("head", Json::text(result.base.head.clone())),
                ("tree", Json::text(result.base.tree.clone())),
            ]),
        ),
        ("complete", Json::Bool(complete)),
        ("incomplete_reason", Json::opt_text(reason)),
        ("overlay_cap_bytes", Json::Number(result.cap_bytes)),
        (
            "candidates",
            Json::Array(
                result
                    .candidates
                    .iter()
                    .enumerate()
                    .map(|(index, row)| candidate_json(index, row))
                    .collect(),
            ),
        ),
        (
            "pairs",
            Json::Array(result.pairs.iter().map(pair_json).collect()),
        ),
        ("totals", totals),
    ];

    if let Some(groups) = &result.groups {
        fields.push(("groups", groups_json(groups)));
    }
    if let Some(graph) = &result.graph {
        fields.push(("graph", graph_json(graph)));
    }
    if let Some(waves) = &result.waves {
        fields.push(("waves", waves_json(waves)));
    }

    ctx.json_success("rehearse plan", Json::Object(fields))
}
