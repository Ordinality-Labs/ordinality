//! Display options, DAG export assembly, and local-operation summaries for `ord log`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use clap::ValueEnum;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use super::super::log_export::{self, ExportNode};
use super::super::log_graph::{GraphStyle, NodeKind, RenderOptions};
use super::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use crate::display::escape;
use crate::ops::OpIndex;
use crate::repo::Repo;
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

/// ANSI color mode for `ord log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorArg {
    /// Emit ANSI colors only on an interactive terminal when `NO_COLOR` is unset.
    Auto,
    /// Always emit ANSI colors for graph lanes and semantic glyphs.
    Always,
    /// Never emit ANSI escape sequences.
    Never,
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
    color: ColorArg,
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
    let use_color = match color {
        ColorArg::Auto => auto_rich,
        ColorArg::Always => true,
        ColorArg::Never => false,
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
        let is_agent = input.idx.creator(id).is_some_and(|op| op.run.is_some());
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
