//! Display options, DAG export assembly, and local-operation summaries for `ord log`.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use clap::ValueEnum;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::log_export::{self, ExportNode};
use super::super::log_graph::{GraphStyle, NodeKind, RenderOptions};
use super::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use crate::display::escape;
use crate::error::CliError;
use crate::git::mapping::{self, Mapping};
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

/// Replays recorded Git sync operations once to populate per-operation summaries
/// (and returns the reconstructed [`Mapping`]).
pub(super) fn load_git_operations(
    repo: &Repo,
    store: &impl ObjectStore,
    idx: &OpIndex,
) -> Result<(Mapping, HashMap<usize, GitOperationInfo>), CliError> {
    let git_op_positions: Vec<usize> = idx
        .ops()
        .iter()
        .filter(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(|op| op.position)
        .collect();
    if git_op_positions.len() != idx.git_syncs().len() {
        return Err(CliError::GitData(
            "git sync operation has no Git_Sync_Record output",
        ));
    }
    let mut git_operations = HashMap::new();
    let mapping = mapping::load_single_pass_with_store(
        repo,
        store,
        idx,
        |sync_index, previous, sync| {
            let position = *git_op_positions.get(sync_index).ok_or(CliError::GitData(
                "git sync operation has no Git_Sync_Record output",
            ))?;
            git_operations.insert(
                position,
                GitOperationInfo {
                    commits: sync.commits.len(),
                    refs_since_previous_sync: changed_git_refs(previous, sync),
                },
            );
            Ok(())
        },
        |_sync, _commit_id, _commit| Ok(()),
    )?;
    Ok((mapping, git_operations))
}

/// Maximum width of the `+/-` bar in `--stat` output.
const MAX_STAT_BAR_WIDTH: usize = 20;

pub(super) fn format_stat_bar(insertions: usize, deletions: usize) -> String {
    let total = insertions.saturating_add(deletions);
    if total == 0 {
        return String::new();
    }
    let (plus_count, minus_count) = if total <= MAX_STAT_BAR_WIDTH {
        (insertions, deletions)
    } else {
        let mut plus = insertions
            .saturating_mul(MAX_STAT_BAR_WIDTH)
            .checked_div(total)
            .unwrap_or(0);
        let mut minus = deletions
            .saturating_mul(MAX_STAT_BAR_WIDTH)
            .checked_div(total)
            .unwrap_or(0);
        if insertions > 0 && plus == 0 {
            plus = 1;
            minus = minus.saturating_sub(1);
        }
        if deletions > 0 && minus == 0 {
            minus = 1;
            plus = plus.saturating_sub(1);
        }
        (plus, minus)
    };
    let mut bar = String::with_capacity(plus_count.saturating_add(minus_count));
    for _ in 0..plus_count {
        bar.push('+');
    }
    for _ in 0..minus_count {
        bar.push('-');
    }
    bar
}

pub(super) struct ObservedIdentity {
    pub(super) author: Vec<u8>,
    pub(super) committer: Vec<u8>,
}

pub(in crate::commands) struct GitOperationInfo {
    pub(in crate::commands) commits: usize,
    /// Refs that differ from the previous Git_Sync_Record. A record holds
    /// every live ref, so this includes moves made in Git, not only the
    /// ref updates this Operation applied.
    pub(in crate::commands) refs_since_previous_sync: Vec<Vec<u8>>,
}

pub(super) struct CachedReadStore<'a, S> {
    inner: &'a S,
    cache: RefCell<&'a mut HashMap<ObjectId, Vec<u8>>>,
}

impl<'a, S> CachedReadStore<'a, S> {
    pub(super) fn new(inner: &'a S, cache: &'a mut HashMap<ObjectId, Vec<u8>>) -> Self {
        Self {
            inner,
            cache: RefCell::new(cache),
        }
    }
}

impl<S: ObjectStore> ObjectStore for CachedReadStore<'_, S> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        if let Some(bytes) = self.cache.borrow().get(id) {
            return Ok(bytes.clone());
        }
        let bytes = self.inner.get(id)?;
        self.cache.borrow_mut().insert(id.clone(), bytes.clone());
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.cache.borrow().contains_key(id) {
            return Ok(true);
        }
        self.inner.contains(id)
    }
}
