//! Display options, DAG export assembly, and local-operation summaries for `ord log`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use clap::ValueEnum;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::super::log_export::{self, ExportNode};
use super::super::log_graph::{GraphStyle, NodeKind, RenderOptions};
use super::{
    hex_prefix, prefix, read_workload, GitOperationInfo, CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX,
};
use crate::display::{escape, utf8_or_escape};
use crate::ops::{ImportedCreator, OpIndex};
use crate::repo::Repo;
use crate::trust::TrustStore;
use crate::wc::tree::TreeCache;

/// Graph connector and glyph style for `ord log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GraphStyleArg {
    /// Use Unicode box-drawing connectors on an interactive terminal when `NO_COLOR` is unset, otherwise ASCII.
    Auto,
    /// Always use Unicode box-drawing connectors and glyphs.
    Unicode,
    /// Always use plain ASCII connectors and glyphs.
    Ascii,
}

/// Output format for `ord log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    /// Human-readable terminal listing with optional DAG graph.
    Text,
    /// Graphviz DOT digraph export.
    Dot,
    /// Mermaid top-down flowchart export.
    Mermaid,
}

pub(super) fn resolve_render_options(
    graph_style: GraphStyleArg,
    use_color: bool,
    is_terminal: bool,
    no_color_unset: bool,
) -> RenderOptions {
    let auto_rich = is_terminal && no_color_unset;
    let style = match graph_style {
        GraphStyleArg::Auto => {
            if auto_rich {
                GraphStyle::Unicode
            } else {
                GraphStyle::Ascii
            }
        }
        GraphStyleArg::Unicode => GraphStyle::Unicode,
        GraphStyleArg::Ascii => GraphStyle::Ascii,
    };
    RenderOptions { style, use_color }
}

pub(super) fn empty_format_output(format: LogFormat) -> String {
    match format {
        LogFormat::Text => String::new(),
        LogFormat::Dot => log_export::render_dot(&[]),
        LogFormat::Mermaid => log_export::render_mermaid(&[]),
    }
}

pub(super) fn classify_node(is_working_copy: bool, has_conflict: bool, is_agent: bool) -> NodeKind {
    if is_working_copy {
        NodeKind::WorkingCopy
    } else if has_conflict {
        NodeKind::Conflicted
    } else if is_agent {
        NodeKind::Agent
    } else {
        NodeKind::Regular
    }
}

pub(super) fn collect_conflicts<S: ObjectStore>(
    store: &S,
    ordered: &[ObjectId],
    changes: &HashMap<ObjectId, Change>,
) -> HashMap<ObjectId, bool> {
    let mut tree_cache = TreeCache::new(store);
    let mut conflict_by_tree: HashMap<ObjectId, bool> = HashMap::with_capacity(ordered.len());
    let mut conflict_by_rev: HashMap<ObjectId, bool> = HashMap::with_capacity(ordered.len());
    for id in ordered {
        let Some(change) = changes.get(id) else {
            continue;
        };
        let has_conflict = if let Some(&cached) = conflict_by_tree.get(&change.tree) {
            cached
        } else {
            let found = tree_cache.has_conflict(&change.tree).unwrap_or(false);
            conflict_by_tree.insert(change.tree.clone(), found);
            found
        };
        conflict_by_rev.insert(id.clone(), has_conflict);
    }
    conflict_by_rev
}

pub(super) struct ExportInput<'a> {
    pub format: LogFormat,
    pub ordered: &'a [ObjectId],
    pub displayed_set: &'a HashSet<&'a ObjectId>,
    pub effective_parents: &'a HashMap<ObjectId, Vec<ObjectId>>,
    pub changes: &'a HashMap<ObjectId, Change>,
    pub conflict_by_rev: &'a HashMap<ObjectId, bool>,
    pub branch_map: &'a HashMap<ObjectId, Vec<String>>,
    pub working_copy: Option<&'a ObjectId>,
    pub idx: &'a OpIndex,
}

pub(super) fn render_export_format(input: &ExportInput<'_>) -> String {
    let mut export_nodes = Vec::with_capacity(input.ordered.len());
    for id in input.ordered {
        let Some(change) = input.changes.get(id) else {
            continue;
        };
        let has_conflict = input.conflict_by_rev.get(id).copied().unwrap_or(false);
        let is_wc = input.working_copy == Some(id);
        let is_agent = is_agent_revision(input.idx, id);
        let kind = classify_node(is_wc, has_conflict, is_agent);
        let branches = input.branch_map.get(id).cloned().unwrap_or_default();
        let parents = input.effective_parents.get(id).map_or_else(Vec::new, |ps| {
            ps.iter()
                .filter(|p| input.displayed_set.contains(*p))
                .cloned()
                .collect()
        });
        export_nodes.push(ExportNode {
            id: id.clone(),
            parents,
            change_prefix: prefix(&change.id.render(), CHANGE_PREFIX).to_owned(),
            rev_prefix: hex_prefix(id.digest(), HEX_PREFIX),
            description: escape(&change.description),
            branches,
            kind,
            has_conflict,
        });
    }
    match input.format {
        LogFormat::Dot => log_export::render_dot(&export_nodes),
        LogFormat::Mermaid => log_export::render_mermaid(&export_nodes),
        LogFormat::Text => String::new(),
    }
}

/// Formats affected revision details for a non-Git operation:
/// `<Change_ID prefix> <Revision prefix> (<N> file(s))[ <escaped description>]`.
pub(super) fn render_local_operation(
    repo: &Repo,
    tree_cache: &mut TreeCache<'_>,
    created: &[ObjectId],
) -> Option<String> {
    let primary_id = created.first()?;
    let bytes = repo.store().get(primary_id).ok()?;
    let change = Change::decode(&bytes).ok()?;
    let rendered_id = change.id.render();
    let change_prefix = prefix(&rendered_id, CHANGE_PREFIX);
    let rev_prefix = hex_prefix(primary_id.digest(), HEX_PREFIX);

    let file_count = if let Some(parent_id) = change.parents.first() {
        repo.store()
            .get(parent_id)
            .ok()
            .and_then(|parent_bytes| Change::decode(&parent_bytes).ok())
            .and_then(|parent| tree_cache.diff_trees(&parent.tree, &change.tree).ok())
            .map(|diff| diff.len())
    } else {
        tree_cache.leaf_count(&change.tree).ok()
    };

    let mut summary = format!("{change_prefix} {rev_prefix}");
    if let Some(count) = file_count {
        let word = if count == 1 { "file" } else { "files" };
        let _ = write!(summary, " ({count} {word})");
    }
    if !change.description.is_empty() {
        summary.push(' ');
        summary.push_str(&escape(&change.description));
    }
    Some(summary)
}

pub(super) fn normalize_op_type(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The refs whose state differs between the previous Git sync and `current`.
/// `HEAD` is included as a Managed_Ref. Without a previous sync, everything
/// the first record holds changed from nothing. Records hold every live ref,
/// so this is not limited to refs the Operation itself updated.
pub(super) fn changed_git_refs(
    previous: Option<&GitSyncRecord>,
    current: &GitSyncRecord,
) -> Vec<Vec<u8>> {
    let before: BTreeMap<&[u8], _> = previous.map_or_else(BTreeMap::new, |sync| {
        sync.refs()
            .iter()
            .map(|(name, id)| (name.as_slice(), id))
            .collect()
    });
    let after: BTreeMap<&[u8], _> = current
        .refs()
        .iter()
        .map(|(name, id)| (name.as_slice(), id))
        .collect();
    let mut refs: Vec<Vec<u8>> = after
        .iter()
        .filter(|(name, id)| before.get(*name) != Some(*id))
        .map(|(name, _)| (*name).to_vec())
        .chain(
            before
                .keys()
                .filter(|name| !after.contains_key(*name))
                .map(|name| (*name).to_vec()),
        )
        .collect();
    refs.sort();
    if previous.is_none_or(|sync| sync.head != current.head) {
        let mut out = vec![b"HEAD".to_vec()];
        out.extend(refs);
        out
    } else {
        refs
    }
}

pub(crate) fn render_git_operation(op_type_value: u64, info: &GitOperationInfo) -> String {
    let verb = if op_type_value == op_type::GIT_IMPORT {
        "imported"
    } else {
        "exported"
    };
    let commits = if info.commits == 1 {
        "commit"
    } else {
        "commits"
    };
    let refs = if info.refs_since_previous_sync.is_empty() {
        "none".to_owned()
    } else {
        info.refs_since_previous_sync
            .iter()
            .map(|name| escape(name))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "{} {} {}; ref changes since previous sync: {}",
        verb, info.commits, commits, refs
    )
}

pub(super) fn is_agent_revision(idx: &OpIndex, id: &ObjectId) -> bool {
    idx.creator(id).is_some_and(|op| op.run.is_some())
        || idx
            .imported_creator(id)
            .is_some_and(|imp| imp.run.is_some())
}

pub(super) fn format_device_signer(
    signer: &KeyId,
    you: Option<&KeyId>,
    trust: &TrustStore,
) -> String {
    let key = hex_prefix(signer.as_bytes(), HEX_PREFIX);
    let is_you = you == Some(signer);
    if let Some(label) = trust.label(signer) {
        let escaped = escape(label.as_bytes());
        if is_you {
            format!("you ({escaped}) {key}")
        } else {
            format!("{escaped} {key}")
        }
    } else if is_you {
        format!("you {key}")
    } else {
        format!("other device {key}")
    }
}

pub(super) fn format_imported_signer(
    repo: &Repo,
    imported: &ImportedCreator,
    you: Option<&KeyId>,
    trust: &TrustStore,
) -> String {
    if let Some(run) = &imported.run {
        let run_prefix = hex_prefix(run, RUN_PREFIX);
        let workload = imported
            .delegation
            .as_deref()
            .and_then(|named| read_workload(repo, run, named));
        return match workload {
            Some(w) => format!("agent {run_prefix} {}", escape(&w)),
            None => format!("agent {run_prefix} (workload unknown)"),
        };
    }
    format_device_signer(&imported.signer, you, trust)
}

pub(super) fn imported_agent_fields(
    repo: &Repo,
    imported: &ImportedCreator,
    you: Option<&KeyId>,
    trust: &TrustStore,
) -> Option<Vec<String>> {
    let run = imported.run.as_ref()?;
    let mut fields = vec![
        hex::encode(run),
        format_imported_signer(repo, imported, you, trust),
    ];
    if let Some(workload) = imported
        .delegation
        .as_deref()
        .and_then(|named| read_workload(repo, run, named))
    {
        fields.push(utf8_or_escape(&workload).into_owned());
    }
    Some(fields)
}

pub(super) fn is_mine_revision(idx: &OpIndex, id: &ObjectId, you: Option<&KeyId>) -> bool {
    if let Some(op) = idx.creator(id) {
        return op.run.is_none() && you == Some(&op.signer);
    }
    idx.imported_creator(id)
        .is_some_and(|imp| imp.run.is_none() && you == Some(&imp.signer))
}
