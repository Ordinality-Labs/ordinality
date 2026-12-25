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
mod tests {
    use super::*;
    use crate::rehearse::pairs_types::{BasePin, Completion, ConflictInfo};
    use crate::rehearse::types::{Source, State};

    fn sample_rehearsal() -> Rehearsal {
        Rehearsal {
            base: BasePin {
                head: "sha384:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                tree: "sha384:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            },
            completion: Completion::Complete,
            cap_bytes: 64 << 20,
            candidates: vec![
                CandidateRow {
                    source: Source::GitRef,
                    name: "refs/heads/feat\"1".to_owned(),
                    head: Some("1111111111111111111111111111111111111111".to_owned()),
                    availability: State::Available,
                    state: CandidateState::Rehearsed,
                    reason: None,
                    conflicts: vec![],
                },
                CandidateRow {
                    source: Source::GitRef,
                    name: "refs/heads/feat<2>&".to_owned(),
                    head: Some("2222222222222222222222222222222222222222".to_owned()),
                    availability: State::Available,
                    state: CandidateState::Rehearsed,
                    reason: None,
                    conflicts: vec![],
                },
                CandidateRow {
                    source: Source::GitRef,
                    name: "refs/heads/clean".to_owned(),
                    head: Some("3333333333333333333333333333333333333333".to_owned()),
                    availability: State::Available,
                    state: CandidateState::Rehearsed,
                    reason: None,
                    conflicts: vec![],
                },
                CandidateRow {
                    source: Source::GitRef,
                    name: "refs/heads/stale".to_owned(),
                    head: Some("4444444444444444444444444444444444444444".to_owned()),
                    availability: State::Available,
                    state: CandidateState::ConflictsWithBase,
                    reason: None,
                    conflicts: vec![ConflictInfo {
                        path: "dir\\a\"b.txt".to_owned(),
                        kind: "content",
                    }],
                },
                CandidateRow {
                    source: Source::Explicit,
                    name: "ghost#1`x`".to_owned(),
                    head: None,
                    availability: State::MissingObjects,
                    state: CandidateState::Unavailable,
                    reason: Some("missing \"obj\"\nline2".to_owned()),
                    conflicts: vec![],
                },
            ],
            pairs: vec![
                PairRow {
                    a: 0,
                    b: 1,
                    class: PairClass::Conflict,
                    shared_paths: vec!["src/a\"b.rs".to_owned()],
                    conflicts: vec![ConflictInfo {
                        path: "src/a\"b.rs".to_owned(),
                        kind: "content",
                    }],
                    error: None,
                },
                PairRow {
                    a: 0,
                    b: 2,
                    class: PairClass::CleanDisjoint,
                    shared_paths: vec![],
                    conflicts: vec![],
                    error: None,
                },
                PairRow {
                    a: 1,
                    b: 2,
                    class: PairClass::CleanOverlap,
                    shared_paths: vec!["shared<file>.txt".to_owned()],
                    conflicts: vec![],
                    error: None,
                },
                PairRow {
                    a: 0,
                    b: 2,
                    class: PairClass::Error,
                    shared_paths: vec![],
                    conflicts: vec![],
                    error: Some("err \"boom\" & <fail>\nnext".to_owned()),
                },
            ],
            groups: None,
            graph: None,
            waves: None,
        }
    }

    #[test]
    fn dot_renders_styled_nodes_non_disjoint_edges_and_escapes_labels() {
        let out = render_dot(&sample_rehearsal());
        assert!(!out.as_bytes().contains(&0x1b));
        assert!(out.starts_with("graph ord_rehearse_pairs {\n  rankdir=LR;\n"));
        assert!(out.ends_with("}\n"));
        assert!(
            out.contains(
                "c0 [label=\"git-ref:refs/heads/feat\\\"1\\n[rehearsed]\", shape=box, style=\"rounded,filled\""
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "c3 [label=\"git-ref:refs/heads/stale\\n[conflicts-with-base]\\ndir\\\\a\\\"b.txt (content)\", shape=octagon"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "c4 [label=\"explicit:ghost#1`x`\\n[unavailable]\\nmissing \\\"obj\\\"\\nline2\", shape=box, style=\"dashed,filled\""
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "c0 -- c1 [label=\"conflict\\nsrc/a\\\"b.rs (content)\", color=\"#dc3545\", style=\"bold\"];"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "c1 -- c2 [label=\"clean-overlap\\nshared<file>.txt\", color=\"#d97706\", style=\"dashed\"];"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "c0 -- c2 [label=\"error\\nerr \\\"boom\\\" & <fail>\\nnext\", color=\"#6f42c1\", style=\"dotted\"];"
            ),
            "{out}"
        );
        assert!(!out.contains("clean-disjoint"), "{out}");
    }

    #[test]
    fn mermaid_renders_styled_nodes_non_disjoint_edges_and_escapes_labels() {
        let out = render_mermaid(&sample_rehearsal());
        assert!(!out.as_bytes().contains(&0x1b));
        assert!(out.starts_with("flowchart LR\n"));
        assert!(out.contains("classDef rehearsed"));
        assert!(out.contains("classDef conflictsWithBase"));
        assert!(out.contains("classDef unavailable"));
        assert!(
            out.contains("c0[\"git-ref:refs/heads/feat&quot;1<br/>[rehearsed]\"]"),
            "{out}"
        );
        assert!(
            out.contains("c1[\"git-ref:refs/heads/feat&lt;2&gt;&amp;<br/>[rehearsed]\"]"),
            "{out}"
        );
        assert!(
            out.contains("c3{{\"git-ref:refs/heads/stale<br/>[conflicts-with-base]<br/>dir\\a&quot;b.txt (content)\"}}"),
            "{out}"
        );
        assert!(
            out.contains("c4([\"explicit:ghost&#35;1&#96;x&#96;<br/>[unavailable]<br/>missing &quot;obj&quot;<br/>line2\"])"),
            "{out}"
        );
        assert!(out.contains("class c0 rehearsed"));
        assert!(out.contains("class c3 conflictsWithBase"));
        assert!(out.contains("class c4 unavailable"));
        assert!(
            out.contains("c0 ===|\"conflict<br/>src/a&quot;b.rs (content)\"| c1"),
            "{out}"
        );
        assert!(
            out.contains("c1 -.-|\"clean-overlap<br/>shared&lt;file&gt;.txt\"| c2"),
            "{out}"
        );
        assert!(
            out.contains(
                "c0 ---|\"error<br/>err &quot;boom&quot; &amp; &lt;fail&gt;<br/>next\"| c2"
            ),
            "{out}"
        );
        assert!(!out.contains("clean-disjoint"), "{out}");
    }

    #[test]
    fn empty_rehearsal_produces_valid_empty_graphs() {
        let empty = Rehearsal {
            base: BasePin {
                head: "sha384:aa".to_owned(),
                tree: "sha384:bb".to_owned(),
            },
            completion: Completion::Complete,
            cap_bytes: 0,
            candidates: vec![],
            pairs: vec![],
            groups: None,
            graph: None,
            waves: None,
        };
        assert_eq!(
            render_dot(&empty),
            "graph ord_rehearse_pairs {\n  rankdir=LR;\n}\n"
        );
        assert_eq!(render_mermaid(&empty), "flowchart LR\n");
    }
}
