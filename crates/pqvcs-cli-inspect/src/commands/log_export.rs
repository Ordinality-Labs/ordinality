//! Pure-Rust Graphviz DOT, Mermaid, and self-contained HTML DAG serializers for `ord log`.
//!
//! All untrusted text fields (`description`, `signer`, `branches`, `tags`,
//! `remotes`) must already be passed through [`crate::display::escape`] before
//! reaching this module; this module applies format-specific quoting to prevent
//! DOT, Mermaid, HTML, SVG, or inline-JSON injection.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::log_export_html;
use super::log_graph::NodeKind;

/// Maximum number of changed files embedded per revision in HTML DAG export.
pub(crate) const MAX_EXPORT_FILES_PER_REV: usize = 50;

/// Maximum UTF-8 byte length of an embedded unified diff patch per file in HTML export.
pub(crate) const MAX_EXPORT_PATCH_BYTES_PER_FILE: usize = 16 * 1024;

/// Truncates `patch` to [`MAX_EXPORT_PATCH_BYTES_PER_FILE`] on a UTF-8 boundary,
/// appending a truncation notice when bounded.
pub(crate) fn bound_export_patch(patch: &str) -> String {
    if patch.len() <= MAX_EXPORT_PATCH_BYTES_PER_FILE {
        return patch.to_owned();
    }
    let mut end = MAX_EXPORT_PATCH_BYTES_PER_FILE;
    while end > 0 && !patch.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let prefix = patch.get(..end).unwrap_or("");
    let trimmed = prefix.trim_end_matches('\n');
    format!("{trimmed}\n... (patch truncated)")
}

/// One changed file entry serialized into the HTML DAG viewer payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportFile {
    /// Already-escaped relative file path.
    pub path: String,
    /// Single-letter status code (`A`, `M`, `D`, `C`).
    pub status: String,
    /// Optional diffstat summary (e.g. `+4 -1` or `Bin`) when `--stat` is set.
    pub stat: Option<String>,
    /// Optional bounded unified diff patch when `--patch` is set.
    pub patch: Option<String>,
}

/// Rendering mode for DAG exports (`ord log` vs `ord evolog`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ExportMode {
    /// Standard revision DAG (`ord log`).
    #[default]
    Log,
    /// Predecessor evolution DAG (`ord evolog`).
    Evolog,
}

/// One revision node to serialize into DOT, Mermaid, or HTML DAG output.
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
    /// Already-escaped signer label (e.g. `you <key>` or `agent <run> <workload>`).
    pub signer: String,
    /// Formatted UTC timestamp string (e.g. `YYYY-MM-DDTHH:MM:SSZ`).
    pub timestamp: String,
    /// Already-escaped branch names attached to this revision.
    pub branches: Vec<String>,
    /// Already-escaped tag names attached to this revision.
    pub tags: Vec<String>,
    /// Already-escaped remote-tracking branch names attached to this revision.
    pub remotes: Vec<String>,
    /// Short hex prefix of the agent run ID if created by an agent run.
    pub run_id: Option<String>,
    /// Semantic kind of this revision.
    pub kind: NodeKind,
    /// Whether this revision's tree contains unresolved conflicts.
    pub has_conflict: bool,
    /// Bounded changed files list for HTML DAG export.
    pub files: Vec<ExportFile>,
    /// Number of additional changed files omitted by [`MAX_EXPORT_FILES_PER_REV`].
    pub files_overflow: usize,
    /// Operation type name that created this revision (populated in `Evolog` mode).
    pub op_type: Option<String>,
    /// Operation tag label such as `"rescue"` or `"run closed"` (populated in `Evolog` mode).
    pub op_tag: Option<String>,
}

/// Deterministic grouping of revisions sharing an agent `run_id`.
#[derive(Debug, Clone)]
pub(crate) struct RunCluster {
    /// Display run ID prefix (as stored in [`ExportNode::run_id`]).
    pub run_id: String,
    /// Sanitized, collision-free identifier suffix safe for DOT/Mermaid subgraphs.
    pub safe_id: String,
    /// Indices into the `nodes` slice belonging to this run, in input order.
    pub node_indices: Vec<usize>,
}

/// Assigns deterministic, valid DOT/Mermaid/HTML node identifiers (`r_<rev_prefix>`,
/// disambiguated with `_<idx>` only if a prefix collision occurs).
pub(crate) fn build_node_ids(nodes: &[ExportNode]) -> HashMap<ObjectId, String> {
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

/// Sanitizes an arbitrary run identifier into an ASCII identifier fragment
/// containing only `[A-Za-z0-9_]`.
fn sanitize_run_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("unknown");
    }
    out
}

/// Groups revisions that share an agent `run_id` in deterministic
/// first-appearance order.
pub(crate) fn build_run_clusters(nodes: &[ExportNode]) -> Vec<RunCluster> {
    let mut index_by_run: HashMap<&str, usize> = HashMap::new();
    let mut used_safe_ids: HashSet<String> = HashSet::new();
    let mut clusters: Vec<RunCluster> = Vec::new();

    for (idx, node) in nodes.iter().enumerate() {
        let Some(run_id) = node.run_id.as_deref() else {
            continue;
        };
        if let Some(&cluster_idx) = index_by_run.get(run_id) {
            if let Some(cluster) = clusters.get_mut(cluster_idx) {
                cluster.node_indices.push(idx);
            }
            continue;
        }
        let base = sanitize_run_id(run_id);
        let mut safe_id = base.clone();
        let mut suffix: usize = 1;
        while !used_safe_ids.insert(safe_id.clone()) {
            safe_id = format!("{base}_{suffix}");
            suffix = suffix.saturating_add(1);
        }
        let cluster_idx = clusters.len();
        index_by_run.insert(run_id, cluster_idx);
        clusters.push(RunCluster {
            run_id: run_id.to_owned(),
            safe_id,
            node_indices: vec![idx],
        });
    }

    clusters
}

/// Builds the plain-text header line for a node label:
/// `<change_prefix> <rev_prefix>[ [conflict]][ [branch1, branch2]][ [tag: t1, t2]][ [remote1, remote2]]`.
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
    if !node.tags.is_empty() {
        line.push_str(" [tag: ");
        line.push_str(&node.tags.join(", "));
        line.push(']');
    }
    if !node.remotes.is_empty() {
        line.push_str(" [");
        line.push_str(&node.remotes.join(", "));
        line.push(']');
    }
    line
}

pub(crate) use pqvcs_cli_engine::commands::log_helpers::{escape_dot_label, escape_mermaid_label};

fn write_dot_node(out: &mut String, indent: &str, node_id: &str, node: &ExportNode) {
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
    let _ = writeln!(out, "{indent}{node_id} [label=\"{label}\", {attrs}];");
}

fn write_mermaid_node(out: &mut String, indent: &str, node_id: &str, node: &ExportNode) {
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
    let _ = writeln!(out, "{indent}{node_id}{open}{label}{close}");
    let _ = writeln!(out, "{indent}class {node_id} {class_name}");
}

/// Renders `nodes` (in topological order, children before parents) as a Graphviz
/// DOT digraph with edges pointing from child to parent and deterministic
/// `subgraph cluster_run_<prefix>` blocks for agent runs.
pub(crate) fn render_dot(nodes: &[ExportNode]) -> String {
    let mut out = String::from("digraph ord_log {\n  rankdir=TB;\n");
    let node_ids = build_node_ids(nodes);

    for node in nodes {
        if node.run_id.is_some() {
            continue;
        }
        if let Some(node_id) = node_ids.get(&node.id) {
            write_dot_node(&mut out, "  ", node_id, node);
        }
    }

    for cluster in build_run_clusters(nodes) {
        let cluster_label = escape_dot_label(&format!("Agent run {}", cluster.run_id));
        let _ = writeln!(out, "  subgraph cluster_run_{} {{", cluster.safe_id);
        let _ = writeln!(out, "    label=\"{cluster_label}\";");
        out.push_str("    style=\"rounded,dashed\";\n");
        out.push_str("    color=\"#6f42c1\";\n");
        out.push_str("    bgcolor=\"#f5f0fa\";\n");
        for idx in cluster.node_indices {
            if let Some(node) = nodes.get(idx)
                && let Some(node_id) = node_ids.get(&node.id)
            {
                write_dot_node(&mut out, "    ", node_id, node);
            }
        }
        out.push_str("  }\n");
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
/// top-down flowchart with edges pointing from child to parent and deterministic
/// `subgraph run_<prefix>` blocks for agent runs.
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
        if node.run_id.is_some() {
            continue;
        }
        if let Some(node_id) = node_ids.get(&node.id) {
            write_mermaid_node(&mut out, "  ", node_id, node);
        }
    }

    for cluster in build_run_clusters(nodes) {
        let cluster_label = escape_mermaid_label(&format!("Agent run {}", cluster.run_id));
        let _ = writeln!(
            out,
            "  subgraph run_{} [\"{cluster_label}\"]",
            cluster.safe_id
        );
        for idx in cluster.node_indices {
            if let Some(node) = nodes.get(idx)
                && let Some(node_id) = node_ids.get(&node.id)
            {
                write_mermaid_node(&mut out, "    ", node_id, node);
            }
        }
        out.push_str("  end\n");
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

/// Renders `nodes` (in topological order, children before parents) as a
/// self-contained offline HTML + inline SVG DAG viewer.
#[cfg(test)]
pub(crate) fn render_html(nodes: &[ExportNode]) -> String {
    log_export_html::render_html_with_mode(nodes, ExportMode::Log)
}

/// Renders `nodes` as an offline HTML + inline SVG DAG viewer using the given [`ExportMode`].
pub(crate) fn render_html_with_mode(nodes: &[ExportNode], mode: ExportMode) -> String {
    log_export_html::render_html_with_mode(nodes, mode)
}

#[cfg(test)]
mod tests {
    use super::{render_dot, render_html, render_mermaid, ExportNode, NodeKind, ObjectId};
    use crate::display::escape;
    use pqvcs_kernel::hash::HashAlgorithm;

    fn id(name: &[u8]) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, name)
    }

    fn mk_node(
        id: ObjectId,
        parents: Vec<ObjectId>,
        ids: (&str, &str),
        description: String,
        signer: &str,
        kind: NodeKind,
    ) -> ExportNode {
        ExportNode {
            id,
            parents,
            change_prefix: ids.0.to_owned(),
            rev_prefix: ids.1.to_owned(),
            description,
            signer: signer.to_owned(),
            timestamp: "2025-06-15T12:00:00Z".to_owned(),
            branches: Vec::new(),
            tags: Vec::new(),
            remotes: Vec::new(),
            run_id: None,
            kind,
            has_conflict: kind == NodeKind::Conflicted,
            files: Vec::new(),
            files_overflow: 0,
            op_type: None,
            op_tag: None,
        }
    }

    fn sample_nodes() -> Vec<ExportNode> {
        let (r0, a1, a2, c1, wc) = (id(b"r0"), id(b"a1"), id(b"a2"), id(b"c1"), id(b"wc"));
        let mut n_wc = mk_node(
            wc,
            vec![a2.clone(), c1.clone()],
            ("kkkkkkkk", "aaaaaaaaaaaa"),
            escape(b"merge \"quoted\" & <script>\\n"),
            "you 1234567890ab",
            NodeKind::WorkingCopy,
        );
        (n_wc.branches, n_wc.tags, n_wc.remotes) = (
            vec![escape(b"main")],
            vec![escape(b"v1.0")],
            vec![escape(b"origin/main")],
        );
        let mut n_a2 = mk_node(
            a2,
            vec![a1.clone()],
            ("jjjjjjjj", "eeeeeeeeeeee"),
            escape(b"agent followup"),
            "agent deadbeef local:agent",
            NodeKind::Agent,
        );
        n_a2.run_id = Some("deadbeef".to_owned());
        let mut n_a1 = mk_node(
            a1,
            vec![r0.clone()],
            ("llllllll", "bbbbbbbbbbbb"),
            escape(b"agent fix"),
            "agent deadbeef local:agent",
            NodeKind::Agent,
        );
        n_a1.run_id = Some("deadbeef".to_owned());
        let mut n_c1 = mk_node(
            c1,
            vec![r0.clone()],
            ("mmmmmmmm", "cccccccccccc"),
            escape(b"conflicted edit"),
            "other device fedcba987654",
            NodeKind::Conflicted,
        );
        (n_c1.branches, n_c1.tags, n_c1.remotes) = (
            vec![escape(b"side\"branch")],
            vec![escape(b"tag<1>&")],
            vec![escape(b"origin/side\"1")],
        );
        let n_r0 = mk_node(
            r0,
            vec![],
            ("nnnnnnnn", "dddddddddddd"),
            String::new(),
            "you 1234567890ab",
            NodeKind::Regular,
        );
        vec![n_wc, n_a2, n_a1, n_c1, n_r0]
    }

    #[test]
    fn dot_renders_nodes_edges_clusters_refs_and_escapes_labels() {
        let out = render_dot(&sample_nodes());
        assert!(out.starts_with("digraph ord_log {\n  rankdir=TB;\n"));
        assert!(out.ends_with("}\n"));
        assert!(
            out.contains(
                "r_aaaaaaaaaaaa [label=\"kkkkkkkk aaaaaaaaaaaa [main] [tag: v1.0] [origin/main]\\nmerge \\\"quoted\\\" & <script>\\\\\\\\n\""
            ),
            "{out}"
        );
        assert!(out.contains("  subgraph cluster_run_deadbeef {\n"), "{out}");
        assert!(out.contains("    label=\"Agent run deadbeef\";\n"), "{out}");
        assert!(
            out.contains(
                "    r_eeeeeeeeeeee [label=\"jjjjjjjj eeeeeeeeeeee\\nagent followup\", shape=diamond"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "    r_bbbbbbbbbbbb [label=\"llllllll bbbbbbbbbbbb\\nagent fix\", shape=diamond"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "r_cccccccccccc [label=\"mmmmmmmm cccccccccccc [conflict] [side\\\"branch] [tag: tag<1>&] [origin/side\\\"1]\\nconflicted edit\", shape=octagon"
            ),
            "{out}"
        );
        assert!(out.contains(
            "r_dddddddddddd [label=\"nnnnnnnn dddddddddddd\", shape=box, style=\"rounded,filled\""
        ));
        assert!(out.contains("  r_aaaaaaaaaaaa -> r_eeeeeeeeeeee;\n"));
        assert!(out.contains("  r_eeeeeeeeeeee -> r_bbbbbbbbbbbb;\n"));
        assert!(out.contains("  r_aaaaaaaaaaaa -> r_cccccccccccc;\n"));
        assert!(out.contains("  r_bbbbbbbbbbbb -> r_dddddddddddd;\n"));
        assert!(out.contains("  r_cccccccccccc -> r_dddddddddddd;\n"));
    }

    #[test]
    fn mermaid_renders_nodes_edges_clusters_refs_and_escapes_labels() {
        let out = render_mermaid(&sample_nodes());
        assert!(out.starts_with("flowchart TD\n"));
        assert!(
            out.contains(
                "r_aaaaaaaaaaaa([\"kkkkkkkk aaaaaaaaaaaa [main] [tag: v1.0] [origin/main]<br/>merge &quot;quoted&quot; &amp; &lt;script&gt;\\\\n\"])"
            ),
            "{out}"
        );
        assert!(out.contains("class r_aaaaaaaaaaaa workingCopy"));
        assert!(
            out.contains("  subgraph run_deadbeef [\"Agent run deadbeef\"]\n"),
            "{out}"
        );
        assert!(
            out.contains("    r_eeeeeeeeeeee{\"jjjjjjjj eeeeeeeeeeee<br/>agent followup\"}"),
            "{out}"
        );
        assert!(
            out.contains("    r_bbbbbbbbbbbb{\"llllllll bbbbbbbbbbbb<br/>agent fix\"}"),
            "{out}"
        );
        assert!(out.contains("    class r_bbbbbbbbbbbb agent"), "{out}");
        assert!(
            out.contains(
                "r_cccccccccccc{{\"mmmmmmmm cccccccccccc [conflict] [side&quot;branch] [tag: tag&lt;1&gt;&amp;] [origin/side&quot;1]<br/>conflicted edit\"}}"
            ),
            "{out}"
        );
        assert!(out.contains("class r_cccccccccccc conflicted"));
        assert!(out.contains("r_dddddddddddd[\"nnnnnnnn dddddddddddd\"]"));
        assert!(out.contains("class r_dddddddddddd regular"));
        assert!(out.contains("  r_aaaaaaaaaaaa --> r_eeeeeeeeeeee\n"));
        assert!(out.contains("  r_eeeeeeeeeeee --> r_bbbbbbbbbbbb\n"));
        assert!(out.contains("  r_aaaaaaaaaaaa --> r_cccccccccccc\n"));
        assert!(out.contains("  r_bbbbbbbbbbbb --> r_dddddddddddd\n"));
        assert!(out.contains("  r_cccccccccccc --> r_dddddddddddd\n"));
    }

    #[test]
    fn single_revision_agent_run_emits_cluster_in_dot_and_mermaid() {
        let mut solo = mk_node(
            id(b"solo"),
            vec![],
            ("aaaaaaaa", "111111111111"),
            escape(b"solo agent change"),
            "agent cafe1234 local:agent",
            NodeKind::Agent,
        );
        solo.run_id = Some("cafe1234".to_owned());
        let nodes = vec![solo];
        let dot = render_dot(&nodes);
        assert!(dot.contains("  subgraph cluster_run_cafe1234 {\n"), "{dot}");
        assert!(dot.contains("    label=\"Agent run cafe1234\";\n"), "{dot}");
        assert!(dot.contains("    r_111111111111 ["), "{dot}");
        let mermaid = render_mermaid(&nodes);
        assert!(
            mermaid.contains("  subgraph run_cafe1234 [\"Agent run cafe1234\"]\n"),
            "{mermaid}"
        );
        assert!(mermaid.contains("    r_111111111111{"), "{mermaid}");
    }

    #[test]
    fn empty_exports_produce_valid_empty_graphs() {
        assert_eq!(render_dot(&[]), "digraph ord_log {\n  rankdir=TB;\n}\n");
        assert_eq!(render_mermaid(&[]), "flowchart TD\n");
        let html = render_html(&[]);
        assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
        assert!(html.contains("No revisions to display"), "{html}");
    }
}
