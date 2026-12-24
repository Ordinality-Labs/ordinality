//! Pure-Rust Graphviz DOT and Mermaid DAG serializers for `ord log`.
//!
//! All untrusted text fields (`description`, `branches`) must already be passed
//! through [`crate::display::escape`] before reaching this module; this module
//! applies format-specific quoting to prevent DOT or Mermaid label injection.

use std::collections::HashMap;
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::log_graph::NodeKind;

/// One revision node to serialize into Graphviz DOT or Mermaid flowchart output.
#[derive(Debug, Clone)]
pub(crate) struct ExportNode {
    /// Full Object_ID of this revision.
    pub id: ObjectId,
    /// Effective parent revisions present in the displayed DAG (in parent order).
    pub parents: Vec<ObjectId>,
    /// Short Change_ID prefix.
    pub change_prefix: String,
    /// Short Revision hex prefix.
    pub rev_prefix: String,
    /// Already-escaped description (empty if none).
    pub description: String,
    /// Already-escaped branch names attached to this revision.
    pub branches: Vec<String>,
    /// Semantic kind of this revision.
    pub kind: NodeKind,
    /// Whether this revision's tree contains unresolved conflicts.
    pub has_conflict: bool,
}

/// Assigns deterministic, valid DOT/Mermaid node identifiers (`r_<rev_prefix>`,
/// disambiguated with `_<idx>` only if a prefix collision occurs).
fn build_node_ids(nodes: &[ExportNode]) -> HashMap<ObjectId, String> {
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(nodes.len());
    for node in nodes {
        let entry = counts.entry(node.rev_prefix.as_str()).or_insert(0);
        *entry = entry.saturating_add(1);
    }
    let mut ids = HashMap::with_capacity(nodes.len());
    for (idx, node) in nodes.iter().enumerate() {
        let key = if counts.get(node.rev_prefix.as_str()).copied().unwrap_or(0) > 1 {
            format!("r_{}_{idx}", node.rev_prefix)
        } else {
            format!("r_{}", node.rev_prefix)
        };
        ids.insert(node.id.clone(), key);
    }
    ids
}

/// Builds the plain-text header line for a node label:
/// `<change_prefix> <rev_prefix>[ [conflict]][ [branch1, branch2]]`.
fn header_line(node: &ExportNode) -> String {
    let mut line = format!("{} {}", node.change_prefix, node.rev_prefix);
    if node.has_conflict {
        line.push_str(" [conflict]");
    }
    if !node.branches.is_empty() {
        line.push_str(" [");
        line.push_str(&node.branches.join(", "));
        line.push(']');
    }
    line
}

/// Escapes a string for inclusion inside a Graphviz DOT double-quoted label.
pub(crate) fn escape_dot_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes a string for inclusion inside a Mermaid double-quoted node label.
pub(crate) fn escape_mermaid_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '#' => out.push_str("&#35;"),
            '`' => out.push_str("&#96;"),
            '\n' => out.push_str("<br/>"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// Renders `nodes` (in topological order, children before parents) as a Graphviz
/// DOT digraph with edges pointing from child to parent.
pub(crate) fn render_dot(nodes: &[ExportNode]) -> String {
    let mut out = String::from("digraph ord_log {\n  rankdir=TB;\n");
    let node_ids = build_node_ids(nodes);

    for node in nodes {
        let Some(node_id) = node_ids.get(&node.id) else {
            continue;
        };
        let header = escape_dot_label(&header_line(node));
        let label = if node.description.is_empty() {
            header
        } else {
            format!("{header}\\n{}", escape_dot_label(&node.description))
        };
        let attrs = match node.kind {
            NodeKind::WorkingCopy if node.has_conflict => {
                "shape=box, style=\"filled,bold\", fillcolor=\"#f8d7da\", color=\"#dc3545\""
            }
            NodeKind::WorkingCopy => {
                "shape=box, style=\"filled,bold\", fillcolor=\"#d4edda\", color=\"#198754\""
            }
            NodeKind::Conflicted => {
                "shape=octagon, style=\"filled,bold\", fillcolor=\"#f8d7da\", color=\"#dc3545\""
            }
            NodeKind::Agent => {
                "shape=diamond, style=\"filled\", fillcolor=\"#e8daef\", color=\"#6f42c1\""
            }
            NodeKind::Regular => {
                "shape=box, style=\"rounded,filled\", fillcolor=\"#f8f9fa\", color=\"#495057\""
            }
        };
        let _ = writeln!(out, "  {node_id} [label=\"{label}\", {attrs}];");
    }

    for node in nodes {
        let Some(from_id) = node_ids.get(&node.id) else {
            continue;
        };
        for parent in &node.parents {
            if let Some(to_id) = node_ids.get(parent) {
                let _ = writeln!(out, "  {from_id} -> {to_id};");
            }
        }
    }

    out.push_str("}\n");
    out
}

/// Renders `nodes` (in topological order, children before parents) as a Mermaid
/// top-down flowchart with edges pointing from child to parent.
pub(crate) fn render_mermaid(nodes: &[ExportNode]) -> String {
    let mut out = String::from("flowchart TD\n");
    if nodes.is_empty() {
        return out;
    }

    out.push_str("  classDef workingCopy fill:#d4edda,stroke:#198754,stroke-width:2px\n");
    out.push_str("  classDef conflicted fill:#f8d7da,stroke:#dc3545,stroke-width:2px\n");
    out.push_str("  classDef agent fill:#e8daef,stroke:#6f42c1,stroke-width:2px\n");
    out.push_str("  classDef regular fill:#f8f9fa,stroke:#495057,stroke-width:1px\n");

    let node_ids = build_node_ids(nodes);

    for node in nodes {
        let Some(node_id) = node_ids.get(&node.id) else {
            continue;
        };
        let header = escape_mermaid_label(&header_line(node));
        let label = if node.description.is_empty() {
            header
        } else {
            format!("{header}<br/>{}", escape_mermaid_label(&node.description))
        };
        let (open, close, class_name) = match node.kind {
            NodeKind::WorkingCopy if node.has_conflict => ("([\"", "\"])", "conflicted"),
            NodeKind::WorkingCopy => ("([\"", "\"])", "workingCopy"),
            NodeKind::Conflicted => ("{{\"", "\"}}", "conflicted"),
            NodeKind::Agent => ("{\"", "\"}", "agent"),
            NodeKind::Regular => ("[\"", "\"]", "regular"),
        };
        let _ = writeln!(out, "  {node_id}{open}{label}{close}");
        let _ = writeln!(out, "  class {node_id} {class_name}");
    }

    for node in nodes {
        let Some(from_id) = node_ids.get(&node.id) else {
            continue;
        };
        for parent in &node.parents {
            if let Some(to_id) = node_ids.get(parent) {
                let _ = writeln!(out, "  {from_id} --> {to_id}");
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;
    use crate::display::escape;

    fn id(name: &[u8]) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, name)
    }

    fn sample_nodes() -> Vec<ExportNode> {
        let r0 = id(b"r0");
        let a1 = id(b"a1");
        let c1 = id(b"c1");
        let wc = id(b"wc");
        vec![
            ExportNode {
                id: wc,
                parents: vec![a1.clone(), c1.clone()],
                change_prefix: "kkkkkkkk".to_owned(),
                rev_prefix: "aaaaaaaaaaaa".to_owned(),
                description: escape(b"merge \"quoted\" & <script>\\n"),
                branches: vec![escape(b"main")],
                kind: NodeKind::WorkingCopy,
                has_conflict: false,
            },
            ExportNode {
                id: a1,
                parents: vec![r0.clone()],
                change_prefix: "llllllll".to_owned(),
                rev_prefix: "bbbbbbbbbbbb".to_owned(),
                description: escape(b"agent fix"),
                branches: vec![],
                kind: NodeKind::Agent,
                has_conflict: false,
            },
            ExportNode {
                id: c1,
                parents: vec![r0.clone()],
                change_prefix: "mmmmmmmm".to_owned(),
                rev_prefix: "cccccccccccc".to_owned(),
                description: escape(b"conflicted edit"),
                branches: vec![escape(b"side\"branch")],
                kind: NodeKind::Conflicted,
                has_conflict: true,
            },
            ExportNode {
                id: r0,
                parents: vec![],
                change_prefix: "nnnnnnnn".to_owned(),
                rev_prefix: "dddddddddddd".to_owned(),
                description: String::new(),
                branches: vec![],
                kind: NodeKind::Regular,
                has_conflict: false,
            },
        ]
    }

    #[test]
    fn dot_renders_nodes_edges_styles_and_escapes_labels() {
        let out = render_dot(&sample_nodes());
        assert!(out.starts_with("digraph ord_log {\n  rankdir=TB;\n"));
        assert!(out.ends_with("}\n"));
        assert!(
            out.contains(
                "r_aaaaaaaaaaaa [label=\"kkkkkkkk aaaaaaaaaaaa [main]\\nmerge \\\"quoted\\\" & <script>\\\\\\\\n\""
            ),
            "{out}"
        );
        assert!(out.contains(
            "r_bbbbbbbbbbbb [label=\"llllllll bbbbbbbbbbbb\\nagent fix\", shape=diamond"
        ));
        assert!(out.contains("r_cccccccccccc [label=\"mmmmmmmm cccccccccccc [conflict] [side\\\"branch]\\nconflicted edit\", shape=octagon"));
        assert!(out.contains(
            "r_dddddddddddd [label=\"nnnnnnnn dddddddddddd\", shape=box, style=\"rounded,filled\""
        ));
        assert!(out.contains("  r_aaaaaaaaaaaa -> r_bbbbbbbbbbbb;\n"));
        assert!(out.contains("  r_aaaaaaaaaaaa -> r_cccccccccccc;\n"));
        assert!(out.contains("  r_bbbbbbbbbbbb -> r_dddddddddddd;\n"));
        assert!(out.contains("  r_cccccccccccc -> r_dddddddddddd;\n"));
    }

    #[test]
    fn mermaid_renders_nodes_edges_classes_and_escapes_labels() {
        let out = render_mermaid(&sample_nodes());
        assert!(out.starts_with("flowchart TD\n"));
        assert!(out.contains("r_aaaaaaaaaaaa([\"kkkkkkkk aaaaaaaaaaaa [main]<br/>merge &quot;quoted&quot; &amp; &lt;script&gt;\\\\n\"])"));
        assert!(out.contains("class r_aaaaaaaaaaaa workingCopy"));
        assert!(out.contains("r_bbbbbbbbbbbb{\"llllllll bbbbbbbbbbbb<br/>agent fix\"}"));
        assert!(out.contains("class r_bbbbbbbbbbbb agent"));
        assert!(out.contains("r_cccccccccccc{{\"mmmmmmmm cccccccccccc [conflict] [side&quot;branch]<br/>conflicted edit\"}}"));
        assert!(out.contains("class r_cccccccccccc conflicted"));
        assert!(out.contains("r_dddddddddddd[\"nnnnnnnn dddddddddddd\"]"));
        assert!(out.contains("class r_dddddddddddd regular"));
        assert!(out.contains("  r_aaaaaaaaaaaa --> r_bbbbbbbbbbbb\n"));
        assert!(out.contains("  r_aaaaaaaaaaaa --> r_cccccccccccc\n"));
        assert!(out.contains("  r_bbbbbbbbbbbb --> r_dddddddddddd\n"));
        assert!(out.contains("  r_cccccccccccc --> r_dddddddddddd\n"));
    }

    #[test]
    fn empty_exports_produce_valid_empty_graphs() {
        assert_eq!(render_dot(&[]), "digraph ord_log {\n  rankdir=TB;\n}\n");
        assert_eq!(render_mermaid(&[]), "flowchart TD\n");
    }
}
