//! Pure-Rust Graphviz DOT and Mermaid graph exporters for `ord rehearse pairs`.
//!
//! Emits candidate nodes styled by [`CandidateState`] and undirected edges for
//! `conflict`, `clean-overlap`, and `error` pairs (`clean-disjoint` edges are
//! omitted by default). All untrusted candidate names, conflict paths, and
//! error strings are escaped using [`escape_dot_label`] and
//! [`escape_mermaid_label`].

use std::fmt::Write as _;

use super::pairs_render::label;
use super::pairs_types::{CandidateRow, CandidateState, PairClass, PairRow, Rehearsal};
use pqvcs_cli_engine::commands::log_helpers::{escape_dot_label, escape_mermaid_label};

fn candidate_node_lines(row: &CandidateRow) -> Vec<String> {
    let mut lines = vec![label(row), format!("[{}]", row.state.label())];
    for conflict in &row.conflicts {
        lines.push(format!("{} ({})", conflict.path, conflict.kind));
    }
    if let Some(reason) = &row.reason {
        lines.push(reason.clone());
    }
    lines
}

fn pair_edge_lines(pair: &PairRow) -> Vec<String> {
    let mut lines = vec![pair.class.label().to_owned()];
    for conflict in &pair.conflicts {
        lines.push(format!("{} ({})", conflict.path, conflict.kind));
    }
    if pair.class == PairClass::CleanOverlap {
        for path in &pair.shared_paths {
            lines.push(path.clone());
        }
    }
    if let Some(error) = &pair.error {
        lines.push(error.clone());
    }
    lines
}

fn join_escaped(lines: &[String], escape: fn(&str) -> String, sep: &str) -> String {
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push_str(sep);
        }
        out.push_str(&escape(line));
    }
    out
}

/// Renders pairwise rehearsal candidates and non-disjoint relationships as a
/// Graphviz DOT undirected graph.
pub(crate) fn render_dot(result: &Rehearsal) -> String {
    let mut out = String::from("graph ord_rehearse_pairs {\n  rankdir=LR;\n");

    for (idx, row) in result.candidates.iter().enumerate() {
        let node_label = join_escaped(&candidate_node_lines(row), escape_dot_label, "\\n");
        let attrs = match row.state {
            CandidateState::Rehearsed => {
                "shape=box, style=\"rounded,filled\", fillcolor=\"#d4edda\", color=\"#198754\""
            }
            CandidateState::ConflictsWithBase => {
                "shape=octagon, style=\"filled,bold\", fillcolor=\"#f8d7da\", color=\"#dc3545\""
            }
            CandidateState::Unavailable => {
                "shape=box, style=\"dashed,filled\", fillcolor=\"#f8f9fa\", color=\"#6c757d\""
            }
        };
        let _ = writeln!(out, "  c{idx} [label=\"{node_label}\", {attrs}];");
    }

    for pair in &result.pairs {
        if pair.class == PairClass::CleanDisjoint {
            continue;
        }
        if pair.a >= result.candidates.len() || pair.b >= result.candidates.len() {
            continue;
        }
        let edge_label = join_escaped(&pair_edge_lines(pair), escape_dot_label, "\\n");
        let attrs = match pair.class {
            PairClass::Conflict => "color=\"#dc3545\", style=\"bold\"",
            PairClass::CleanOverlap => "color=\"#d97706\", style=\"dashed\"",
            PairClass::Error => "color=\"#6f42c1\", style=\"dotted\"",
            PairClass::CleanDisjoint => continue,
        };
        let _ = writeln!(
            out,
            "  c{} -- c{} [label=\"{edge_label}\", {attrs}];",
            pair.a, pair.b
        );
    }

    out.push_str("}\n");
    out
}

/// Renders pairwise rehearsal candidates and non-disjoint relationships as a
/// Mermaid left-to-right flowchart.
pub(crate) fn render_mermaid(result: &Rehearsal) -> String {
    let mut out = String::from("flowchart LR\n");
    if result.candidates.is_empty() {
        return out;
    }

    out.push_str("  classDef rehearsed fill:#d4edda,stroke:#198754,stroke-width:2px\n");
    out.push_str("  classDef conflictsWithBase fill:#f8d7da,stroke:#dc3545,stroke-width:2px\n");
    out.push_str(
        "  classDef unavailable fill:#f8f9fa,stroke:#6c757d,stroke-width:1px,stroke-dasharray: 5 5\n",
    );

    for (idx, row) in result.candidates.iter().enumerate() {
        let node_label = join_escaped(&candidate_node_lines(row), escape_mermaid_label, "<br/>");
        let (open, close, class_name) = match row.state {
            CandidateState::Rehearsed => ("[\"", "\"]", "rehearsed"),
            CandidateState::ConflictsWithBase => ("{{\"", "\"}}", "conflictsWithBase"),
            CandidateState::Unavailable => ("([\"", "\"])", "unavailable"),
        };
        let _ = writeln!(out, "  c{idx}{open}{node_label}{close}");
        let _ = writeln!(out, "  class c{idx} {class_name}");
    }

    for pair in &result.pairs {
        if pair.class == PairClass::CleanDisjoint {
            continue;
        }
        if pair.a >= result.candidates.len() || pair.b >= result.candidates.len() {
            continue;
        }
        let edge_label = join_escaped(&pair_edge_lines(pair), escape_mermaid_label, "<br/>");
        let connector = match pair.class {
            PairClass::Conflict => "===",
            PairClass::CleanOverlap => "-.-",
            PairClass::Error => "---",
            PairClass::CleanDisjoint => continue,
        };
        let _ = writeln!(
            out,
            "  c{} {connector}|\"{edge_label}\"| c{}",
            pair.a, pair.b
        );
    }

    out
}

#[cfg(test)]
mod tests;
