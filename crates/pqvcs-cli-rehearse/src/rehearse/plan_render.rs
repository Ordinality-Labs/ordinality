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
use crate::json::{JsonObject, JsonSink, JsonWriter};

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

fn write_conflict<S: JsonSink>(obj: &mut JsonObject<'_, S>, conflict: &ConflictInfo) {
    obj.field_str("path", &conflict.path);
    obj.field_str("kind", conflict.kind);
}

fn write_candidate<S: JsonSink>(obj: &mut JsonObject<'_, S>, index: usize, row: &CandidateRow) {
    obj.field_u64("index", to_u64(index));
    obj.field_str("source", row.source.label());
    obj.field_str("name", &row.name);
    obj.field_opt_str("head", row.head.as_deref());
    obj.field_str("availability", row.availability.label());
    obj.field_str("state", row.state.label());
    obj.field_opt_str("reason", row.reason.as_deref());
    obj.field_array("conflicts", |arr| {
        for c in &row.conflicts {
            arr.object(|o| write_conflict(o, c));
        }
    });
}

fn write_pair<S: JsonSink>(obj: &mut JsonObject<'_, S>, pair: &super::pairs_types::PairRow) {
    obj.field_u64("a", to_u64(pair.a));
    obj.field_u64("b", to_u64(pair.b));
    obj.field_str("class", pair.class.label());
    obj.field_array("shared_paths", |arr| {
        for p in &pair.shared_paths {
            arr.str(p);
        }
    });
    obj.field_array("conflicts", |arr| {
        for c in &pair.conflicts {
            arr.object(|o| write_conflict(o, c));
        }
    });
    obj.field_opt_str("error", pair.error.as_deref());
}

fn write_order<S: JsonSink>(obj: &mut JsonObject<'_, S>, order: &OrderOutcome) {
    obj.field_array("order", |arr| {
        for &n in &order.order {
            arr.u64(to_u64(n));
        }
    });
    obj.field_array("order_keys", |arr| {
        for k in &order.order_keys {
            arr.str(k);
        }
    });
    obj.field_str("outcome", order.outcome);
    obj.field_opt_str("tree", order.tree.as_deref());
    obj.field_array("conflicts", |arr| {
        for c in &order.conflicts {
            arr.object(|o| write_conflict(o, c));
        }
    });
    obj.field_opt_str("error", order.error.as_deref());
}

fn write_group_row<S: JsonSink>(obj: &mut JsonObject<'_, S>, row: &GroupRow) {
    obj.field_str("key", &row.key);
    obj.field_array("members", |arr| {
        for &n in &row.members {
            arr.u64(to_u64(n));
        }
    });
    obj.field_str("class", row.class.label());
    obj.field_array("orders", |arr| {
        for o in &row.orders {
            arr.object(|inner| write_order(inner, o));
        }
    });
    obj.field_array("distinct_trees", |arr| {
        for t in &row.distinct_trees {
            arr.str(t);
        }
    });
    obj.field_array("conflicts", |arr| {
        for c in &row.conflicts {
            arr.object(|o| write_conflict(o, c));
        }
    });
}

fn write_groups<S: JsonSink>(obj: &mut JsonObject<'_, S>, report: &GroupReport) {
    obj.field_object("budget", |b| {
        b.field_u64("group_size", to_u64(report.budget.group_size));
        b.field_opt_u64("orders", report.budget.orders_limit.map(to_u64));
        b.field_u64("max_groups", to_u64(report.budget.max_groups));
    });
    obj.field_array("simulated", |arr| {
        for row in &report.simulated {
            arr.object(|o| write_group_row(o, row));
        }
    });
    obj.field_array("skipped_groups", |arr| {
        for g in &report.skipped_groups {
            arr.str(g);
        }
    });
    obj.field_object("totals", |t| {
        t.field_u64("simulated", to_u64(report.simulated.len()));
        t.field_u64("clean", to_u64(report.count(GroupClass::Clean)));
        t.field_u64("conflict", to_u64(report.count(GroupClass::Conflict)));
        t.field_u64(
            "order_dependent_conflict",
            to_u64(report.count(GroupClass::OrderDependentConflict)),
        );
        t.field_u64(
            "divergent_trees",
            to_u64(report.count(GroupClass::DivergentTrees)),
        );
        t.field_u64("error", to_u64(report.count(GroupClass::Error)));
        t.field_u64("skipped", to_u64(report.skipped_groups.len()));
    });
}

fn write_node<S: JsonSink>(obj: &mut JsonObject<'_, S>, node: &GraphNode) {
    obj.field_u64("index", to_u64(node.index));
    obj.field_str("state", node.state.label());
}

fn write_evidence<S: JsonSink>(obj: &mut JsonObject<'_, S>, ev: &EdgeEvidence) {
    obj.field_str("kind", ev.kind.label());
    obj.field_array("paths", |arr| {
        for p in &ev.paths {
            arr.str(p);
        }
    });
    obj.field_opt_str("group", ev.group.as_deref());
    obj.field_array("orders", |arr| {
        for o in &ev.orders {
            arr.str(o);
        }
    });
}

fn write_edge<S: JsonSink>(obj: &mut JsonObject<'_, S>, edge: &GraphEdge) {
    obj.field_u64("a", to_u64(edge.a));
    obj.field_u64("b", to_u64(edge.b));
    obj.field_array("evidence", |arr| {
        for ev in &edge.evidence {
            arr.object(|o| write_evidence(o, ev));
        }
    });
}

fn write_graph<S: JsonSink>(obj: &mut JsonObject<'_, S>, graph: &ConflictGraph) {
    obj.field_array("nodes", |arr| {
        for n in &graph.nodes {
            arr.object(|o| write_node(o, n));
        }
    });
    obj.field_array("edges", |arr| {
        for e in &graph.edges {
            arr.object(|o| write_edge(o, e));
        }
    });
}

fn write_placement<S: JsonSink>(obj: &mut JsonObject<'_, S>, placement: &WavePlacement) {
    obj.field_u64("index", to_u64(placement.index));
    obj.field_str("explanation", &placement.explanation);
}

fn write_wave_row<S: JsonSink>(obj: &mut JsonObject<'_, S>, row: &WaveRow) {
    obj.field_u64("wave", to_u64(row.wave));
    obj.field_array("members", |arr| {
        for m in &row.members {
            arr.object(|o| write_placement(o, m));
        }
    });
    obj.field_bool("verified", row.verified);
    obj.field_opt_str("tree", row.tree.as_deref());
}

fn write_split<S: JsonSink>(obj: &mut JsonObject<'_, S>, split: &WaveSplit) {
    obj.field_u64("original_wave", to_u64(split.original_wave));
    obj.field_u64("moved_candidate", to_u64(split.moved_candidate));
    obj.field_u64("into_wave", to_u64(split.into_wave));
    obj.field_str("reason", &split.reason);
    obj.field_array("conflicts", |arr| {
        for c in &split.conflicts {
            arr.object(|o| write_conflict(o, c));
        }
    });
}

fn write_excluded<S: JsonSink>(obj: &mut JsonObject<'_, S>, ex: &ExcludedCandidate) {
    obj.field_u64("index", to_u64(ex.index));
    obj.field_str("state", ex.state.label());
    obj.field_opt_str("reason", ex.reason.as_deref());
}

fn write_waves<S: JsonSink>(obj: &mut JsonObject<'_, S>, plan: &WavePlan) {
    obj.field_str("rule", plan.rule);
    obj.field_str("note", plan.note);
    obj.field_u64("real_conflict_waves", to_u64(plan.real_conflict_waves));
    obj.field_u64("file_overlap_waves", to_u64(plan.file_overlap_waves));
    obj.field_array("waves", |arr| {
        for w in &plan.waves {
            arr.object(|o| write_wave_row(o, w));
        }
    });
    obj.field_array("splits", |arr| {
        for s in &plan.splits {
            arr.object(|o| write_split(o, s));
        }
    });
    obj.field_array("excluded", |arr| {
        for ex in &plan.excluded {
            arr.object(|o| write_excluded(o, ex));
        }
    });
}

/// Streams the `pqvcs/rehearsal/v1` (`stage: "plan"`) payload into a [`JsonWriter`].
pub(crate) fn write_json<S: JsonSink>(w: &mut JsonWriter<S>, result: &Rehearsal) {
    let (complete, reason) = match &result.completion {
        Completion::Complete => (true, None),
        Completion::Incomplete(reason) => (false, Some(reason.as_str())),
    };
    w.object(|obj| {
        obj.field_str("schema", SCHEMA);
        obj.field_str("stage", STAGE_PLAN);
        obj.field_object("base", |b| {
            b.field_str("head", &result.base.head);
            b.field_str("tree", &result.base.tree);
        });
        obj.field_bool("complete", complete);
        obj.field_opt_str("incomplete_reason", reason);
        obj.field_u64("overlay_cap_bytes", result.cap_bytes);
        obj.field_array("candidates", |arr| {
            for (index, row) in result.candidates.iter().enumerate() {
                arr.object(|o| write_candidate(o, index, row));
            }
        });
        obj.field_array("pairs", |arr| {
            for pair in &result.pairs {
                arr.object(|o| write_pair(o, pair));
            }
        });
        obj.field_object("totals", |t| {
            t.field_u64("candidates", to_u64(result.candidates.len()));
            t.field_u64("pairs", to_u64(result.pairs.len()));
            t.field_u64(
                "clean_disjoint",
                to_u64(result.count(PairClass::CleanDisjoint)),
            );
            t.field_u64(
                "clean_overlap",
                to_u64(result.count(PairClass::CleanOverlap)),
            );
            t.field_u64("conflict", to_u64(result.count(PairClass::Conflict)));
            t.field_u64("error", to_u64(result.count(PairClass::Error)));
        });
        if let Some(groups) = &result.groups {
            obj.field_object("groups", |g| write_groups(g, groups));
        }
        if let Some(graph) = &result.graph {
            obj.field_object("graph", |g| write_graph(g, graph));
        }
        if let Some(waves) = &result.waves {
            obj.field_object("waves", |wv| write_waves(wv, waves));
        }
    });
}
