//! Pure-Rust Graphviz DOT, Mermaid, and self-contained HTML operation timeline
//! serializers for `ord op log --format` and `ord log --ops --format`.
//!
//! All untrusted text fields (`signer`, `workload`, branch names, revision
//! descriptions) are passed through [`crate::display::escape`] before reaching
//! format-specific quoting so DOT, Mermaid, HTML, SVG, and inline JSON outputs
//! remain safe against injection.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use pqvcs_cli_engine::commands::log_helpers::{escape_dot_label, escape_mermaid_label};
use pqvcs_cli_engine::commands::undo_helpers::{diff_branches, BranchDeltaKind};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;

use super::log::{
    format_time, hex_prefix, prefix, render_git_operation, type_name, Listing, LogFormat, OpsQuery,
    CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX,
};
use super::op::load_view;
use super::op_export_html;
use crate::display::escape;
use crate::error::CliError;
use crate::repo::Repo;

/// Maximum number of created revision summaries embedded per operation.
pub(crate) const MAX_EXPORT_CREATED_REVS_PER_OP: usize = 20;

/// Maximum number of branch deltas embedded per operation.
pub(crate) const MAX_EXPORT_BRANCH_DELTAS_PER_OP: usize = 30;

/// Semantic actor category for an exported operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpActorKind {
    /// Interactive human operation.
    Human,
    /// Delegated agent-run operation.
    Agent,
    /// Git bridge import/export operation.
    Bridge,
}

impl OpActorKind {
    /// Lowercase machine-readable actor key.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Bridge => "bridge",
        }
    }

    /// Human-readable actor badge label.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Human => "Human",
            Self::Agent => "Agent",
            Self::Bridge => "Bridge",
        }
    }
}

/// Summary of one revision created by an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportOpRevision {
    /// Short Change_ID prefix.
    pub change_prefix: String,
    /// Short Revision hex prefix.
    pub rev_prefix: String,
    /// Already-escaped revision description (may be empty).
    pub description: String,
}

/// Bounded branch delta recorded by comparing `input_view` and `output_view`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportBranchDelta {
    /// Already-escaped branch name.
    pub name: String,
    /// Change kind (`"added"`, `"moved"`, or `"deleted"`).
    pub kind: &'static str,
    /// Optional short hex prefix of the revision before the operation.
    pub before: Option<String>,
    /// Optional short hex prefix of the revision after the operation.
    pub after: Option<String>,
}

/// One matched operation prepared for DOT, Mermaid, or HTML timeline export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportOp {
    /// Full Object_ID of this operation.
    pub op_id: ObjectId,
    /// Full rendered Op_ID string (e.g. `sha384:...`).
    pub op_id_full: String,
    /// Short hex prefix of the Op_ID digest.
    pub op_prefix: String,
    /// Zero-based position in `.ord/oplog`.
    pub position: usize,
    /// Operation timestamp in Unix milliseconds.
    pub time_ms: u64,
    /// Formatted UTC ISO-8601 timestamp string.
    pub timestamp: String,
    /// Human-readable operation type name (e.g. `save`, `undo`, `git import`).
    pub op_type: String,
    /// Classified actor kind (`human`, `agent`, or `bridge`).
    pub actor: OpActorKind,
    /// Already-escaped signer label.
    pub signer: String,
    /// Full hex agent run ID when associated with an agent run.
    pub agent_run: Option<String>,
    /// Short hex prefix of `agent_run`.
    pub agent_run_prefix: Option<String>,
    /// Already-escaped workload label when available for an agent run.
    pub workload: Option<String>,
    /// Whether this operation has already been undone.
    pub undone: bool,
    /// Optional `second_input` Object_ID (undo target, restored op, or run start).
    pub second_input_id: Option<ObjectId>,
    /// Full rendered `second_input` string.
    pub second_input_full: Option<String>,
    /// Short hex prefix of `second_input`.
    pub second_input_prefix: Option<String>,
    /// Semantic relationship label for `second_input`.
    pub second_input_label: Option<&'static str>,
    /// Bounded list of revisions created by this operation.
    pub created: Vec<ExportOpRevision>,
    /// Count of additional created revisions omitted by the cap.
    pub created_overflow: usize,
    /// Optional Git sync summary line for `git import` / `git export`.
    pub git_sync: Option<String>,
    /// Bounded branch deltas between `input_view` and `output_view`.
    pub branch_deltas: Vec<ExportBranchDelta>,
    /// Count of additional branch deltas omitted by the cap.
    pub branch_deltas_overflow: usize,
}

/// Deterministic grouping of operations sharing an `agent_run` prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpRunCluster {
    /// Short display run ID prefix.
    pub run_prefix: String,
    /// Full hex run ID.
    pub run_full: String,
    /// Sanitized identifier suffix safe for DOT/Mermaid subgraphs.
    pub safe_id: String,
    /// Indices into the `ops` slice belonging to this run, in input order.
    pub op_indices: Vec<usize>,
}

/// Classifies the relationship label for an operation's `second_input`.
pub(crate) const fn second_input_relationship(op_type_code: u64) -> &'static str {
    match op_type_code {
        op_type::UNDO | op_type::UNDO_SELECTIVE => "undo target",
        op_type::OP_RESTORE => "restored op",
        op_type::UNDO_RUN | op_type::RUN_CLOSED => "run start",
        _ => "target",
    }
}

/// Classifies an operation's actor kind (`agent`, `bridge`, or `human`).
const fn classify_actor(op_type_code: u64, has_run: bool) -> OpActorKind {
    if has_run {
        OpActorKind::Agent
    } else if matches!(op_type_code, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
        OpActorKind::Bridge
    } else {
        OpActorKind::Human
    }
}

/// Shared read-only output pipeline for `ord op log` and `ord log --ops`.
pub(super) fn render_ops_output(
    repo: &Repo,
    listing: &mut Listing<'_>,
    query: &OpsQuery<'_>,
    format: LogFormat,
) -> Result<String, CliError> {
    if format == LogFormat::Text {
        return listing.operations(query);
    }
    let ops = collect_export_ops(repo, listing, query)?;
    Ok(match format {
        LogFormat::Dot => render_dot(&ops),
        LogFormat::Mermaid => render_mermaid(&ops),
        LogFormat::Html => op_export_html::render_html(&ops),
        LogFormat::Text => String::new(),
    })
}

fn load_cached_view(
    repo: &Repo,
    cache: &mut HashMap<ObjectId, View>,
    id: &ObjectId,
) -> Result<View, CliError> {
    if let Some(view) = cache.get(id) {
        return Ok(view.clone());
    }
    let view = load_view(repo.store(), id)?;
    cache.insert(id.clone(), view.clone());
    Ok(view)
}

/// Collects and enriches matched operations for DOT, Mermaid, or HTML export.
pub(super) fn collect_export_ops(
    repo: &Repo,
    listing: &mut Listing<'_>,
    query: &OpsQuery<'_>,
) -> Result<Vec<ExportOp>, CliError> {
    let positions = listing.matching_op_positions(query);
    let mut view_cache: HashMap<ObjectId, View> = HashMap::new();
    let mut out = Vec::with_capacity(positions.len());

    for pos in positions {
        let Some(op) = listing.idx.ops().get(pos).cloned() else {
            continue;
        };
        let time_ms = listing.time(&op);
        let timestamp = format_time(time_ms);
        let signer = listing.signer(&op);
        let agent_run = op.run.as_deref().map(hex::encode);
        let agent_run_prefix = op.run.as_deref().map(|run| hex_prefix(run, RUN_PREFIX));
        let workload = op
            .run
            .as_deref()
            .and_then(|run| listing.workload(&op, run))
            .map(|w| escape(&w));
        let actor = classify_actor(op.op_type, op.run.is_some());

        let (second_input_full, second_input_prefix, second_input_label) = match &op.second_input {
            Some(target) => (
                Some(target.render()),
                Some(hex_prefix(target.digest(), HEX_PREFIX)),
                Some(second_input_relationship(op.op_type)),
            ),
            None => (None, None, None),
        };

        let git_sync = listing
            .git_operation_info(&op)?
            .map(|info| render_git_operation(op.op_type, info));

        let created_ids: Vec<ObjectId> =
            if matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
                listing.idx.created_revisions(op.position).to_vec()
            } else {
                op.created.clone()
            };
        let created_overflow = created_ids
            .len()
            .saturating_sub(MAX_EXPORT_CREATED_REVS_PER_OP);
        let mut created = Vec::with_capacity(created_ids.len().min(MAX_EXPORT_CREATED_REVS_PER_OP));
        for rev_id in created_ids.iter().take(MAX_EXPORT_CREATED_REVS_PER_OP) {
            let change = listing.change(rev_id)?;
            created.push(ExportOpRevision {
                change_prefix: prefix(&change.id.render(), CHANGE_PREFIX).to_owned(),
                rev_prefix: hex_prefix(rev_id.digest(), HEX_PREFIX),
                description: escape(&change.description),
            });
        }

        let before_view = match &op.input_view {
            Some(id) => Some(load_cached_view(repo, &mut view_cache, id)?),
            None => None,
        };
        let after_view = load_cached_view(repo, &mut view_cache, &op.output_view)?;
        let raw_deltas = diff_branches(before_view.as_ref(), &after_view);
        let branch_deltas_overflow = raw_deltas
            .len()
            .saturating_sub(MAX_EXPORT_BRANCH_DELTAS_PER_OP);
        let branch_deltas = raw_deltas
            .iter()
            .take(MAX_EXPORT_BRANCH_DELTAS_PER_OP)
            .map(|delta| ExportBranchDelta {
                name: escape(&delta.name),
                kind: match delta.kind {
                    BranchDeltaKind::Added => "added",
                    BranchDeltaKind::Moved => "moved",
                    BranchDeltaKind::Deleted => "deleted",
                },
                before: delta
                    .before
                    .as_ref()
                    .map(|id| hex_prefix(id.digest(), HEX_PREFIX)),
                after: delta
                    .after
                    .as_ref()
                    .map(|id| hex_prefix(id.digest(), HEX_PREFIX)),
            })
            .collect();

        out.push(ExportOp {
            op_id_full: op.op_id.render(),
            op_prefix: hex_prefix(op.op_id.digest(), HEX_PREFIX),
            op_id: op.op_id,
            position: op.position,
            time_ms,
            timestamp,
            op_type: type_name(op.op_type),
            actor,
            signer,
            agent_run,
            agent_run_prefix,
            workload,
            undone: op.undone,
            second_input_id: op.second_input,
            second_input_full,
            second_input_prefix,
            second_input_label,
            created,
            created_overflow,
            git_sync,
            branch_deltas,
            branch_deltas_overflow,
        });
    }

    Ok(out)
}

/// Assigns deterministic, valid DOT/Mermaid/HTML node identifiers (`op_<prefix>`,
/// disambiguated with `_<idx>` only if a prefix collision occurs).
pub(crate) fn build_op_node_ids(ops: &[ExportOp]) -> HashMap<ObjectId, String> {
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(ops.len());
    for op in ops {
        let entry = counts.entry(op.op_prefix.as_str()).or_insert(0);
        *entry = entry.saturating_add(1);
    }
    let mut ids = HashMap::with_capacity(ops.len());
    for (idx, op) in ops.iter().enumerate() {
        let key = if counts.get(op.op_prefix.as_str()).copied().unwrap_or(0) > 1 {
            format!("op_{}_{idx}", op.op_prefix)
        } else {
            format!("op_{}", op.op_prefix)
        };
        ids.insert(op.op_id.clone(), key);
    }
    ids
}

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

/// Groups operations that share an `agent_run` in deterministic first-appearance order.
pub(crate) fn build_op_run_clusters(ops: &[ExportOp]) -> Vec<OpRunCluster> {
    let mut index_by_run: HashMap<&str, usize> = HashMap::new();
    let mut used_safe_ids: HashSet<String> = HashSet::new();
    let mut clusters: Vec<OpRunCluster> = Vec::new();

    for (idx, op) in ops.iter().enumerate() {
        let Some(run_full) = op.agent_run.as_deref() else {
            continue;
        };
        let run_prefix = op.agent_run_prefix.as_deref().unwrap_or(run_full);
        if let Some(&cluster_idx) = index_by_run.get(run_full) {
            if let Some(cluster) = clusters.get_mut(cluster_idx) {
                cluster.op_indices.push(idx);
            }
            continue;
        }
        let base = sanitize_run_id(run_prefix);
        let mut safe_id = base.clone();
        let mut suffix: usize = 1;
        while !used_safe_ids.insert(safe_id.clone()) {
            safe_id = format!("{base}_{suffix}");
            suffix = suffix.saturating_add(1);
        }
        let cluster_idx = clusters.len();
        index_by_run.insert(run_full, cluster_idx);
        clusters.push(OpRunCluster {
            run_prefix: run_prefix.to_owned(),
            run_full: run_full.to_owned(),
            safe_id,
            op_indices: vec![idx],
        });
    }

    clusters
}

fn op_label_lines(op: &ExportOp) -> (String, String) {
    let mut line1 = format!("#{} {} {}", op.position, op.op_prefix, op.op_type);
    if op.undone {
        line1.push_str(" [undone]");
    }
    let mut line2 = op.signer.clone();
    if let Some(first_rev) = op.created.first() {
        let _ = write!(
            line2,
            " · {} {}",
            first_rev.change_prefix, first_rev.rev_prefix
        );
        if !first_rev.description.is_empty() {
            line2.push(' ');
            line2.push_str(&first_rev.description);
        }
    } else if let Some(git_sync) = &op.git_sync {
        line2.push_str(" · ");
        line2.push_str(git_sync);
    } else if let Some(first_branch) = op.branch_deltas.first() {
        let _ = write!(line2, " · {}: {}", first_branch.kind, first_branch.name);
    }
    (line1, line2)
}

fn write_dot_op_node(out: &mut String, indent: &str, node_id: &str, op: &ExportOp) {
    let (line1, line2) = op_label_lines(op);
    let label = format!(
        "{}\\n{}",
        escape_dot_label(&line1),
        escape_dot_label(&line2)
    );
    let style = if op.undone {
        "rounded,filled,dashed"
    } else {
        "rounded,filled"
    };
    let (shape, fill, color) = if op.undone {
        ("box", "#f1f5f9", "#64748b")
    } else {
        match op.actor {
            OpActorKind::Agent => ("diamond", "#eff6ff", "#2151da"),
            OpActorKind::Bridge => ("box", "#fff7ed", "#9a3412"),
            OpActorKind::Human => ("box", "#f8fafc", "#334155"),
        }
    };
    let _ = writeln!(
        out,
        "{indent}{node_id} [label=\"{label}\", shape={shape}, style=\"{style}\", fillcolor=\"{fill}\", color=\"{color}\"];"
    );
}

fn write_mermaid_op_node(out: &mut String, indent: &str, node_id: &str, op: &ExportOp) {
    let (line1, line2) = op_label_lines(op);
    let label = format!(
        "{}<br/>{}",
        escape_mermaid_label(&line1),
        escape_mermaid_label(&line2)
    );
    let (open, close, class_name) = if op.undone {
        ("[\"", "\"]", "opUndone")
    } else {
        match op.actor {
            OpActorKind::Agent => ("{\"", "\"}", "opAgent"),
            OpActorKind::Bridge => ("([\"", "\"])", "opBridge"),
            OpActorKind::Human => ("[\"", "\"]", "opHuman"),
        }
    };
    let _ = writeln!(out, "{indent}{node_id}{open}{label}{close}");
    let _ = writeln!(out, "{indent}class {node_id} {class_name}");
}

/// Renders `ops` as a deterministic Graphviz DOT digraph with a sequential main
/// spine, `subgraph cluster_run_<id>` blocks for agent runs, and labeled dashed
/// edges for `second_input` links.
pub(crate) fn render_dot(ops: &[ExportOp]) -> String {
    let mut out = String::from("digraph ord_op_log {\n  rankdir=TB;\n");
    if ops.is_empty() {
        out.push_str("}\n");
        return out;
    }

    let node_ids = build_op_node_ids(ops);
    for op in ops {
        if op.agent_run.is_some() {
            continue;
        }
        if let Some(node_id) = node_ids.get(&op.op_id) {
            write_dot_op_node(&mut out, "  ", node_id, op);
        }
    }

    for cluster in build_op_run_clusters(ops) {
        let cluster_label = escape_dot_label(&format!("Agent run {}", cluster.run_prefix));
        let _ = writeln!(out, "  subgraph cluster_run_{} {{", cluster.safe_id);
        let _ = writeln!(out, "    label=\"{cluster_label}\";");
        out.push_str("    style=\"rounded,dashed\";\n");
        out.push_str("    color=\"#2151da\";\n");
        out.push_str("    bgcolor=\"#eff6ff\";\n");
        for idx in cluster.op_indices {
            if let Some(op) = ops.get(idx)
                && let Some(node_id) = node_ids.get(&op.op_id)
            {
                write_dot_op_node(&mut out, "    ", node_id, op);
            }
        }
        out.push_str("  }\n");
    }

    // Sequential main spine edges.
    for pair in ops.windows(2) {
        if let (Some(curr), Some(next)) = (pair.first(), pair.get(1))
            && let (Some(from_id), Some(to_id)) =
                (node_ids.get(&curr.op_id), node_ids.get(&next.op_id))
        {
            let _ = writeln!(out, "  {from_id} -> {to_id};");
        }
    }

    // Labeled dashed second_input causal links.
    for op in ops {
        let Some(target) = &op.second_input_id else {
            continue;
        };
        if let (Some(from_id), Some(to_id)) = (node_ids.get(&op.op_id), node_ids.get(target)) {
            let label = escape_dot_label(op.second_input_label.unwrap_or("target"));
            let _ = writeln!(
                out,
                "  {from_id} -> {to_id} [style=dashed, label=\"{label}\", color=\"#9a3412\"];"
            );
        }
    }

    out.push_str("}\n");
    out
}

/// Renders `ops` as a deterministic Mermaid top-down flowchart with a sequential
/// main spine, `subgraph run_<id>` blocks for agent runs, and labeled dashed
/// edges for `second_input` links.
pub(crate) fn render_mermaid(ops: &[ExportOp]) -> String {
    let mut out = String::from("flowchart TD\n");
    if ops.is_empty() {
        return out;
    }

    out.push_str("  classDef opHuman fill:#f8fafc,stroke:#334155,stroke-width:1px\n");
    out.push_str("  classDef opAgent fill:#eff6ff,stroke:#2151da,stroke-width:2px\n");
    out.push_str("  classDef opBridge fill:#fff7ed,stroke:#9a3412,stroke-width:2px\n");
    out.push_str(
        "  classDef opUndone fill:#f1f5f9,stroke:#64748b,stroke-width:1px,stroke-dasharray: 5 3\n",
    );

    let node_ids = build_op_node_ids(ops);
    for op in ops {
        if op.agent_run.is_some() {
            continue;
        }
        if let Some(node_id) = node_ids.get(&op.op_id) {
            write_mermaid_op_node(&mut out, "  ", node_id, op);
        }
    }

    for cluster in build_op_run_clusters(ops) {
        let cluster_label = escape_mermaid_label(&format!("Agent run {}", cluster.run_prefix));
        let _ = writeln!(
            out,
            "  subgraph run_{} [\"{cluster_label}\"]",
            cluster.safe_id
        );
        for idx in cluster.op_indices {
            if let Some(op) = ops.get(idx)
                && let Some(node_id) = node_ids.get(&op.op_id)
            {
                write_mermaid_op_node(&mut out, "    ", node_id, op);
            }
        }
        out.push_str("  end\n");
    }

    // Sequential main spine edges.
    for pair in ops.windows(2) {
        if let (Some(curr), Some(next)) = (pair.first(), pair.get(1))
            && let (Some(from_id), Some(to_id)) =
                (node_ids.get(&curr.op_id), node_ids.get(&next.op_id))
        {
            let _ = writeln!(out, "  {from_id} --> {to_id}");
        }
    }

    // Labeled dashed second_input causal links.
    for op in ops {
        let Some(target) = &op.second_input_id else {
            continue;
        };
        if let (Some(from_id), Some(to_id)) = (node_ids.get(&op.op_id), node_ids.get(target)) {
            let label = escape_mermaid_label(op.second_input_label.unwrap_or("target"));
            let _ = writeln!(out, "  {from_id} -. \"{label}\" .-> {to_id}");
        }
    }

    out
}

#[cfg(test)]
mod tests;
