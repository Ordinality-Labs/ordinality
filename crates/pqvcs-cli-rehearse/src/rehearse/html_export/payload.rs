//! Deterministic, script-safe `pqvcs/rehearsal/v1` JSON payload serialization
//! for the unified offline HTML rehearsal viewer.

use std::fmt::Write as _;

use super::super::pairs_render::{label, SCHEMA};
use super::super::pairs_types::{
    CandidateRow, Completion, ConflictInfo, PairClass, PairRow, Rehearsal,
};
use super::super::plan_types::{
    ConflictGraph, EdgeEvidence, ExcludedCandidate, GraphEdge, GraphNode, GroupClass, GroupReport,
    GroupRow, OrderOutcome, WavePlacement, WavePlan, WaveRow, WaveSplit,
};
use super::escape_json_string;

pub(super) fn is_plan_stage(result: &Rehearsal) -> bool {
    result.groups.is_some() || result.graph.is_some() || result.waves.is_some()
}

fn write_str(out: &mut String, value: &str) {
    out.push('"');
    out.push_str(&escape_json_string(value));
    out.push('"');
}

fn write_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => write_str(out, text),
        None => out.push_str("null"),
    }
}

fn write_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_str(out, item);
    }
    out.push(']');
}

fn write_usize_array(out: &mut String, items: &[usize]) {
    out.push('[');
    for (idx, &item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{item}");
    }
    out.push(']');
}

fn write_conflict(out: &mut String, conflict: &ConflictInfo) {
    out.push_str("{\"path\":");
    write_str(out, &conflict.path);
    out.push_str(",\"kind\":");
    write_str(out, conflict.kind);
    out.push('}');
}

fn write_conflicts(out: &mut String, conflicts: &[ConflictInfo]) {
    out.push('[');
    for (idx, conflict) in conflicts.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_conflict(out, conflict);
    }
    out.push(']');
}

fn write_candidate(out: &mut String, index: usize, row: &CandidateRow) {
    let full_label = label(row);
    let _ = write!(out, "{{\"index\":{index},\"source\":");
    write_str(out, row.source.label());
    out.push_str(",\"name\":");
    write_str(out, &row.name);
    out.push_str(",\"label\":");
    write_str(out, &full_label);
    out.push_str(",\"head\":");
    write_opt_str(out, row.head.as_deref());
    out.push_str(",\"availability\":");
    write_str(out, row.availability.label());
    out.push_str(",\"state\":");
    write_str(out, row.state.label());
    out.push_str(",\"reason\":");
    write_opt_str(out, row.reason.as_deref());
    out.push_str(",\"conflicts\":");
    write_conflicts(out, &row.conflicts);
    out.push('}');
}

fn write_pair(out: &mut String, pair: &PairRow) {
    let _ = write!(out, "{{\"a\":{},\"b\":{},\"class\":", pair.a, pair.b);
    write_str(out, pair.class.label());
    out.push_str(",\"shared_paths\":");
    write_str_array(out, &pair.shared_paths);
    out.push_str(",\"conflicts\":");
    write_conflicts(out, &pair.conflicts);
    out.push_str(",\"error\":");
    write_opt_str(out, pair.error.as_deref());
    out.push('}');
}

fn write_order_outcome(out: &mut String, outcome: &OrderOutcome) {
    out.push_str("{\"order\":");
    write_usize_array(out, &outcome.order);
    out.push_str(",\"order_keys\":");
    write_str_array(out, &outcome.order_keys);
    out.push_str(",\"outcome\":");
    write_str(out, outcome.outcome);
    out.push_str(",\"tree\":");
    write_opt_str(out, outcome.tree.as_deref());
    out.push_str(",\"conflicts\":");
    write_conflicts(out, &outcome.conflicts);
    out.push_str(",\"error\":");
    write_opt_str(out, outcome.error.as_deref());
    out.push('}');
}

fn write_group_row(out: &mut String, row: &GroupRow) {
    out.push_str("{\"key\":");
    write_str(out, &row.key);
    out.push_str(",\"members\":");
    write_usize_array(out, &row.members);
    out.push_str(",\"class\":");
    write_str(out, row.class.label());
    out.push_str(",\"orders\":[");
    for (idx, order) in row.orders.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_order_outcome(out, order);
    }
    out.push_str("],\"distinct_trees\":");
    write_str_array(out, &row.distinct_trees);
    out.push_str(",\"conflicts\":");
    write_conflicts(out, &row.conflicts);
    out.push('}');
}

fn write_groups(out: &mut String, report: &GroupReport) {
    let _ = write!(
        out,
        "{{\"budget\":{{\"group_size\":{},\"orders_limit\":",
        report.budget.group_size
    );
    match report.budget.orders_limit {
        Some(limit) => {
            let _ = write!(out, "{limit}");
        }
        None => out.push_str("null"),
    }
    let _ = write!(
        out,
        ",\"max_groups\":{}}},\"simulated\":[",
        report.budget.max_groups
    );
    for (idx, row) in report.simulated.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_group_row(out, row);
    }
    out.push_str("],\"skipped_groups\":");
    write_str_array(out, &report.skipped_groups);
    let _ = write!(
        out,
        ",\"totals\":{{\"simulated\":{},\"clean\":{},\"conflict\":{},\"order_dependent_conflict\":{},\"divergent_trees\":{},\"error\":{},\"skipped\":{}}}}}",
        report.simulated.len(),
        report.count(GroupClass::Clean),
        report.count(GroupClass::Conflict),
        report.count(GroupClass::OrderDependentConflict),
        report.count(GroupClass::DivergentTrees),
        report.count(GroupClass::Error),
        report.skipped_groups.len(),
    );
}

fn write_graph_node(out: &mut String, node: &GraphNode) {
    let _ = write!(out, "{{\"index\":{},\"state\":", node.index);
    write_str(out, node.state.label());
    out.push('}');
}

fn write_edge_evidence(out: &mut String, ev: &EdgeEvidence) {
    out.push_str("{\"kind\":");
    write_str(out, ev.kind.label());
    out.push_str(",\"paths\":");
    write_str_array(out, &ev.paths);
    out.push_str(",\"group\":");
    write_opt_str(out, ev.group.as_deref());
    out.push_str(",\"orders\":");
    write_str_array(out, &ev.orders);
    out.push('}');
}

fn write_graph_edge(out: &mut String, edge: &GraphEdge) {
    let _ = write!(out, "{{\"a\":{},\"b\":{},\"evidence\":[", edge.a, edge.b);
    for (idx, ev) in edge.evidence.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_edge_evidence(out, ev);
    }
    out.push_str("]}");
}

fn write_graph(out: &mut String, graph: &ConflictGraph) {
    out.push_str("{\"nodes\":[");
    for (idx, node) in graph.nodes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_graph_node(out, node);
    }
    out.push_str("],\"edges\":[");
    for (idx, edge) in graph.edges.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_graph_edge(out, edge);
    }
    out.push_str("]}");
}

fn write_wave_placement(out: &mut String, placement: &WavePlacement) {
    let _ = write!(out, "{{\"index\":{},\"explanation\":", placement.index);
    write_str(out, &placement.explanation);
    out.push('}');
}

fn write_wave_row(out: &mut String, row: &WaveRow) {
    let _ = write!(out, "{{\"wave\":{},\"members\":[", row.wave);
    for (idx, member) in row.members.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_wave_placement(out, member);
    }
    let _ = write!(out, "],\"verified\":{},\"tree\":", row.verified);
    write_opt_str(out, row.tree.as_deref());
    out.push('}');
}

fn write_wave_split(out: &mut String, split: &WaveSplit) {
    let _ = write!(
        out,
        "{{\"original_wave\":{},\"moved_candidate\":{},\"into_wave\":{},\"reason\":",
        split.original_wave, split.moved_candidate, split.into_wave
    );
    write_str(out, &split.reason);
    out.push_str(",\"conflicts\":");
    write_conflicts(out, &split.conflicts);
    out.push('}');
}

fn write_excluded(out: &mut String, ex: &ExcludedCandidate) {
    let _ = write!(out, "{{\"index\":{},\"state\":", ex.index);
    write_str(out, ex.state.label());
    out.push_str(",\"reason\":");
    write_opt_str(out, ex.reason.as_deref());
    out.push('}');
}

fn write_waves(out: &mut String, plan: &WavePlan) {
    out.push_str("{\"rule\":");
    write_str(out, plan.rule);
    out.push_str(",\"note\":");
    write_str(out, plan.note);
    let _ = write!(
        out,
        ",\"real_conflict_waves\":{},\"file_overlap_waves\":{},\"waves\":[",
        plan.real_conflict_waves, plan.file_overlap_waves
    );
    for (idx, row) in plan.waves.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_wave_row(out, row);
    }
    out.push_str("],\"splits\":[");
    for (idx, split) in plan.splits.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_wave_split(out, split);
    }
    out.push_str("],\"excluded\":[");
    for (idx, ex) in plan.excluded.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_excluded(out, ex);
    }
    out.push_str("]}");
}

/// Builds a deterministic, script-safe JSON string for the `pqvcs/rehearsal/v1` payload.
pub(super) fn build_json_payload(result: &Rehearsal) -> String {
    let stage = if is_plan_stage(result) {
        "plan"
    } else {
        "pairs"
    };
    let (complete, incomplete_reason) = match &result.completion {
        Completion::Complete => (true, None),
        Completion::Incomplete(reason) => (false, Some(reason.as_str())),
    };

    let mut out = String::with_capacity(4096);
    out.push_str("{\"schema\":");
    write_str(&mut out, SCHEMA);
    out.push_str(",\"stage\":");
    write_str(&mut out, stage);
    out.push_str(",\"base\":{\"head\":");
    write_str(&mut out, &result.base.head);
    out.push_str(",\"tree\":");
    write_str(&mut out, &result.base.tree);
    let _ = write!(out, "}},\"complete\":{complete},\"incomplete_reason\":");
    write_opt_str(&mut out, incomplete_reason);
    let _ = write!(
        out,
        ",\"overlay_cap_bytes\":{},\"candidates\":[",
        result.cap_bytes
    );
    for (idx, row) in result.candidates.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_candidate(&mut out, idx, row);
    }
    out.push_str("],\"pairs\":[");
    for (idx, pair) in result.pairs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_pair(&mut out, pair);
    }
    let _ = write!(
        out,
        "],\"totals\":{{\"candidates\":{},\"pairs\":{},\"clean_disjoint\":{},\"clean_overlap\":{},\"conflict\":{},\"error\":{}}}",
        result.candidates.len(),
        result.pairs.len(),
        result.count(PairClass::CleanDisjoint),
        result.count(PairClass::CleanOverlap),
        result.count(PairClass::Conflict),
        result.count(PairClass::Error),
    );
    out.push_str(",\"groups\":");
    match &result.groups {
        Some(groups) => write_groups(&mut out, groups),
        None => out.push_str("null"),
    }
    out.push_str(",\"graph\":");
    match &result.graph {
        Some(graph) => write_graph(&mut out, graph),
        None => out.push_str("null"),
    }
    out.push_str(",\"waves\":");
    match &result.waves {
        Some(waves) => write_waves(&mut out, waves),
        None => out.push_str("null"),
    }
    out.push('}');
    out
}
