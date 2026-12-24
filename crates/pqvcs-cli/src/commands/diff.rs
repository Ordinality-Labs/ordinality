//! `ord diff`: read-only line-level diffs for the working copy or between
//! revisions.
//!
//! Opens the repository under [`LockMode::Read`], never takes a persisted
//! working-copy `Snapshot`, and never records an `Operation`. Whenever the
//! diff reads `@` or uses default arguments, unsaved working-copy edits are
//! scanned into an ephemeral [`ScanOverlayStore`] so pre-save review reflects
//! the live working tree without mutating `.ord/` or `.git/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::difftool;
use super::file_diff::{
    compute_similarity, diff_text_lines, diff_text_words, DEFAULT_CONTEXT_LINES,
};
use super::integrate::load_change;
use super::save::{paths_for_repo, print_snapshot_warnings};
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{print_direct, print_paged, Style};
use crate::wc::merge::is_utf8_text;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::portable::fold_key;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

/// Maximum blob size considered for fuzzy rename/copy similarity scoring.
const MAX_SIMILARITY_BLOB_BYTES: usize = 1024 * 1024;
/// Maximum number of candidate files scored pairwise for fuzzy rename/copy detection.
const MAX_FUZZY_CANDIDATES: usize = 256;

/// Arguments of `ord diff`.
#[derive(Debug, Default, Args)]
pub struct DiffArgs {
    /// Show changes introduced by a single revision (compared against its first parent).
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        conflicts_with_all = ["from", "to"]
    )]
    pub revision: Option<String>,
    /// Starting revision for a comparison (defaults to `@-`, or empty tree if `@` has no parent).
    #[arg(long = "from", value_name = "REV")]
    pub from: Option<String>,
    /// Ending revision for a comparison (defaults to `@`).
    #[arg(long = "to", value_name = "REV")]
    pub to: Option<String>,
    /// Number of unchanged context lines around each unified diff hunk.
    #[arg(
        short = 'U',
        long = "context",
        value_name = "N",
        default_value_t = DEFAULT_CONTEXT_LINES
    )]
    pub context: usize,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub stat: bool,
    /// Show inline word-level diffs (`[-removed-]{+added+}`) instead of whole-line hunks.
    #[arg(long = "word-diff", conflicts_with = "stat")]
    pub word_diff: bool,
    /// Detect renamed files (optional similarity percentage 0..=100, default 50).
    #[arg(
        short = 'M',
        long = "find-renames",
        value_name = "PERCENT",
        num_args = 0..=1,
        default_missing_value = "50",
        value_parser = clap::value_parser!(u8).range(0..=100)
    )]
    pub find_renames: Option<u8>,
    /// Detect copied files as well as renames (optional similarity percentage 0..=100, default 50).
    #[arg(
        short = 'c',
        long = "find-copies",
        value_name = "PERCENT",
        num_args = 0..=1,
        default_missing_value = "50",
        value_parser = clap::value_parser!(u8).range(0..=100)
    )]
    pub find_copies: Option<u8>,
    /// Launch an external 2-way diff tool (`vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, `opendiff`, `custom`, or `env`).
    #[arg(
        long = "tool",
        value_name = "TOOL",
        conflicts_with_all = ["stat", "json", "word_diff"]
    )]
    pub tool: Option<String>,
    /// Write the JSON envelope (`ordinality.cli.v1`) instead of human-readable text.
    #[arg(long)]
    pub json: bool,
    /// Limit diff output to these file or directory paths.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// High-level change classification for one path between two trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiffChangeKind {
    Added,
    Deleted,
    Modified,
    Renamed,
    Copied,
}

impl DiffChangeKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Deleted => "deleted",
            Self::Modified => "modified",
            Self::Renamed => "renamed",
            Self::Copied => "copied",
        }
    }

    pub(crate) fn code(self) -> char {
        match self {
            Self::Added => 'A',
            Self::Deleted => 'D',
            Self::Modified => 'M',
            Self::Renamed => 'R',
            Self::Copied => 'C',
        }
    }
}

/// Computed stat and optional unified patch for one changed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileDiff {
    pub(crate) path: Vec<u8>,
    pub(crate) old_path: Option<Vec<u8>>,
    pub(crate) similarity: Option<u8>,
    pub(crate) change: DiffChangeKind,
    pub(crate) before_kind: Option<EntryKind>,
    pub(crate) after_kind: Option<EntryKind>,
    pub(crate) binary: bool,
    pub(crate) insertions: Option<usize>,
    pub(crate) deletions: Option<usize>,
    pub(crate) patch: Option<String>,
}

/// Options controlling tree diff computation across `ord diff`, `ord show`, and
/// `ord log -p`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiffOptions {
    pub(crate) context: usize,
    pub(crate) include_patch: bool,
    pub(crate) word_diff: bool,
    pub(crate) find_renames: Option<u8>,
    pub(crate) find_copies: Option<u8>,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            context: DEFAULT_CONTEXT_LINES,
            include_patch: true,
            word_diff: false,
            find_renames: None,
            find_copies: None,
        }
    }
}

/// Shows unified diffs or file stats for the working copy or between revisions
/// under a shared read lock.
pub fn diff(args: &DiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let effective_tool = if args.json || args.stat || args.word_diff {
        None
    } else {
        difftool::resolve_effective_tool(args.tool.as_deref())
    };
    if let Some((ref tool, ref env_tmpl)) = effective_tool {
        difftool::validate_tool(tool, env_tmpl.as_deref())?;
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let simulated_view = if should_scan_wc(args) && idx.current_view().is_some() {
        let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
        if !args.json {
            print_snapshot_warnings(&scan.report);
        }
        scan.changed.map(|(view, _)| view)
    } else {
        None
    };

    let effective_view = match simulated_view {
        Some(view) => view,
        None => {
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "diff needs the init operation first",
            ))?;
            let bytes = overlay.get(view_id)?;
            View::decode(&bytes).map_err(KernelError::from)?
        }
    };

    let (from_id, to_id) = resolve_endpoints(&repo, &overlay, &idx, &effective_view, args)?;
    let to_change = load_change(&overlay, &to_id)?;
    let from_tree = match &from_id {
        Some(id) => Some(load_change(&overlay, id)?.tree),
        None => None,
    };

    if let Some((ref tool, ref env_tmpl)) = effective_tool {
        return launch_external_difftool(
            &overlay,
            from_tree.as_ref(),
            &to_change.tree,
            &include,
            repo.config().case_insensitive,
            args.find_renames,
            args.find_copies,
            tool,
            env_tmpl.as_deref(),
        );
    }

    let include_patch = !args.stat;
    let options = DiffOptions {
        context: args.context,
        include_patch,
        word_diff: args.word_diff,
        find_renames: args.find_renames,
        find_copies: args.find_copies,
    };
    let diffs = compute_tree_diffs(
        &overlay,
        from_tree.as_ref(),
        &to_change.tree,
        &include,
        repo.config().case_insensitive,
        options,
    )?;

    if args.json {
        return print_direct(&json::success(
            "diff",
            Json::Object(vec![
                (
                    "from",
                    from_id
                        .as_ref()
                        .map_or(Json::Null, |id| Json::text(id.render())),
                ),
                ("to", Json::text(to_id.render())),
                ("files", diff_files_json(&diffs, include_patch)),
                ("summary", diff_summary_json(&diffs)),
            ]),
        ));
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    if args.stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "no changes");
        } else {
            render_stat_entries_styled(&mut out, &diffs, "", style);
            render_stat_summary_styled(&mut out, &diffs, style);
        }
    } else {
        render_patches_styled_with_options(&mut out, &diffs, style, args.word_diff);
    }
    print_paged(&out, ctx.presentation())
}

#[derive(Debug, Clone)]
struct PlannedDiffEntry {
    path: Vec<u8>,
    old_path: Option<Vec<u8>>,
    similarity: Option<u8>,
    change: DiffChangeKind,
    before: Option<Entry>,
    after: Option<Entry>,
}

/// Computes changed file diffs between `from_tree` (or empty tree when `None`)
/// and `to_tree`, optionally applying path filters and rename/copy detection.
pub(crate) fn compute_tree_diffs(
    store: &dyn ObjectStore,
    from_tree: Option<&ObjectId>,
    to_tree: &ObjectId,
    include: &[Vec<u8>],
    case_insensitive: bool,
    options: DiffOptions,
) -> Result<Vec<FileDiff>, CliError> {
    let planned = plan_tree_diffs(
        store,
        from_tree,
        to_tree,
        include,
        case_insensitive,
        options.find_renames,
        options.find_copies,
    )?;

    let mut diffs = Vec::with_capacity(planned.len());
    for item in &planned {
        diffs.push(diff_planned_entry(store, item, options)?);
    }
    Ok(diffs)
}

#[allow(clippy::too_many_arguments)]
fn launch_external_difftool(
    store: &dyn ObjectStore,
    from_tree: Option<&ObjectId>,
    to_tree: &ObjectId,
    include: &[Vec<u8>],
    case_insensitive: bool,
    find_renames: Option<u8>,
    find_copies: Option<u8>,
    tool: &str,
    env_template: Option<&str>,
) -> Result<(), CliError> {
    let planned = plan_tree_diffs(
        store,
        from_tree,
        to_tree,
        include,
        case_insensitive,
        find_renames,
        find_copies,
    )?;
    for item in &planned {
        let left_bytes = match &item.before {
            Some(entry) if is_regular_file(entry.kind) => read_file(store, &entry.target)?,
            _ => Vec::new(),
        };
        let right_bytes = match &item.after {
            Some(entry) if is_regular_file(entry.kind) => read_file(store, &entry.target)?,
            _ => Vec::new(),
        };
        difftool::run_diff_tool(tool, env_template, &item.path, &left_bytes, &right_bytes)?;
    }
    Ok(())
}

fn plan_tree_diffs(
    store: &dyn ObjectStore,
    from_tree: Option<&ObjectId>,
    to_tree: &ObjectId,
    include: &[Vec<u8>],
    case_insensitive: bool,
    find_renames: Option<u8>,
    find_copies: Option<u8>,
) -> Result<Vec<PlannedDiffEntry>, CliError> {
    let mut tree_cache = TreeCache::new(store);
    let tree_diff = match from_tree {
        Some(old_tree) => tree_cache.diff_trees(old_tree, to_tree)?,
        None => tree_cache.diff_from_empty_with(to_tree, EmptyDirs::Keep)?,
    };

    let changed_paths: BTreeSet<Vec<u8>> = tree_diff.keys().cloned().collect();
    let selected = select_changed_paths(&changed_paths, include, case_insensitive)?;

    let rename_threshold = find_renames.or(find_copies);
    if rename_threshold.is_none() && find_copies.is_none() {
        let mut planned = Vec::with_capacity(selected.len());
        for path in selected {
            let Some(entry) = tree_diff.get(&path) else {
                continue;
            };
            if entry.old == entry.new {
                continue;
            }
            let change = match (&entry.old, &entry.new) {
                (None, Some(_)) => DiffChangeKind::Added,
                (Some(_), None) => DiffChangeKind::Deleted,
                _ => DiffChangeKind::Modified,
            };
            planned.push(PlannedDiffEntry {
                path,
                old_path: None,
                similarity: None,
                change,
                before: entry.old.clone(),
                after: entry.new.clone(),
            });
        }
        return Ok(planned);
    }

    // Collect deleted, added, and modified entries across selected paths.
    let mut deleted: Vec<(Vec<u8>, Entry)> = Vec::new();
    let mut added: Vec<(Vec<u8>, Entry)> = Vec::new();
    let mut planned: Vec<PlannedDiffEntry> = Vec::new();

    for path in &selected {
        let Some(entry) = tree_diff.get(path) else {
            continue;
        };
        if entry.old == entry.new {
            continue;
        }
        match (&entry.old, &entry.new) {
            (Some(old), None) if is_regular_file(old.kind) => {
                deleted.push((path.clone(), old.clone()));
            }
            (None, Some(new)) if is_regular_file(new.kind) => {
                added.push((path.clone(), new.clone()));
            }
            (old, new) => {
                let change = match (old, new) {
                    (None, Some(_)) => DiffChangeKind::Added,
                    (Some(_), None) => DiffChangeKind::Deleted,
                    _ => DiffChangeKind::Modified,
                };
                planned.push(PlannedDiffEntry {
                    path: path.clone(),
                    old_path: None,
                    similarity: None,
                    change,
                    before: old.clone(),
                    after: new.clone(),
                });
            }
        }
    }

    let mut matched_del = vec![false; deleted.len()];
    let mut matched_add = vec![false; added.len()];

    if let Some(threshold) = rename_threshold {
        // Pass 1: exact content hash match (`ObjectId` equality -> 100% similarity).
        for (ai, (add_path, add_entry)) in added.iter().enumerate() {
            if matched_add.get(ai).copied().unwrap_or(true) {
                continue;
            }
            for (di, (del_path, del_entry)) in deleted.iter().enumerate() {
                if matched_del.get(di).copied().unwrap_or(true) {
                    continue;
                }
                if del_entry.target == add_entry.target {
                    if let Some(slot) = matched_del.get_mut(di) {
                        *slot = true;
                    }
                    if let Some(slot) = matched_add.get_mut(ai) {
                        *slot = true;
                    }
                    planned.push(PlannedDiffEntry {
                        path: add_path.clone(),
                        old_path: Some(del_path.clone()),
                        similarity: Some(100),
                        change: DiffChangeKind::Renamed,
                        before: Some(del_entry.clone()),
                        after: Some(add_entry.clone()),
                    });
                    break;
                }
            }
        }

        // Pass 2: fuzzy similarity matching for remaining deleted/added pairs.
        let rem_del: Vec<usize> = (0..deleted.len())
            .filter(|&i| !matched_del.get(i).copied().unwrap_or(true))
            .take(MAX_FUZZY_CANDIDATES)
            .collect();
        let rem_add: Vec<usize> = (0..added.len())
            .filter(|&i| !matched_add.get(i).copied().unwrap_or(true))
            .take(MAX_FUZZY_CANDIDATES)
            .collect();

        if !rem_del.is_empty() && !rem_add.is_empty() {
            let mut del_blobs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            for &di in &rem_del {
                if let Some((_, entry)) = deleted.get(di) {
                    let bytes = read_file(store, &entry.target)?;
                    if bytes.len() <= MAX_SIMILARITY_BLOB_BYTES {
                        del_blobs.insert(di, bytes);
                    }
                }
            }
            let mut add_blobs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            for &ai in &rem_add {
                if let Some((_, entry)) = added.get(ai) {
                    let bytes = read_file(store, &entry.target)?;
                    if bytes.len() <= MAX_SIMILARITY_BLOB_BYTES {
                        add_blobs.insert(ai, bytes);
                    }
                }
            }

            let mut candidates: Vec<(u8, usize, usize)> = Vec::new();
            for (&di, d_bytes) in &del_blobs {
                for (&ai, a_bytes) in &add_blobs {
                    let sim = compute_similarity(d_bytes, a_bytes);
                    if sim >= threshold {
                        candidates.push((sim, di, ai));
                    }
                }
            }
            // Highest similarity first; deterministic tie-break by indices.
            candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));

            for (sim, di, ai) in candidates {
                if matched_del.get(di).copied().unwrap_or(true)
                    || matched_add.get(ai).copied().unwrap_or(true)
                {
                    continue;
                }
                if let (Some((del_path, del_entry)), Some((add_path, add_entry))) =
                    (deleted.get(di), added.get(ai))
                {
                    if let Some(slot) = matched_del.get_mut(di) {
                        *slot = true;
                    }
                    if let Some(slot) = matched_add.get_mut(ai) {
                        *slot = true;
                    }
                    planned.push(PlannedDiffEntry {
                        path: add_path.clone(),
                        old_path: Some(del_path.clone()),
                        similarity: Some(sim),
                        change: DiffChangeKind::Renamed,
                        before: Some(del_entry.clone()),
                        after: Some(add_entry.clone()),
                    });
                }
            }
        }
    }

    // Step 2: copy detection for remaining unmatched added files against `from_tree`.
    if let Some(copy_threshold) = find_copies {
        if let Some(old_tree_id) = from_tree {
            let has_unmatched_add = matched_add.iter().any(|&m| !m);
            if has_unmatched_add {
                let mut old_files = BTreeMap::new();
                tree_cache.flatten(
                    old_tree_id,
                    &mut old_files,
                    None,
                    crate::wc::tree::EmptyDirs::Omit,
                )?;
                let mut by_target: std::collections::HashMap<ObjectId, Vec<(Vec<u8>, Entry)>> =
                    std::collections::HashMap::new();
                let mut regular_old: Vec<(Vec<u8>, Entry)> = Vec::new();
                for (path, entry) in old_files {
                    if is_regular_file(entry.kind) {
                        by_target
                            .entry(entry.target.clone())
                            .or_default()
                            .push((path.clone(), entry.clone()));
                        if regular_old.len() < MAX_FUZZY_CANDIDATES {
                            regular_old.push((path, entry));
                        }
                    }
                }

                // Exact copy pass.
                for (ai, (add_path, add_entry)) in added.iter().enumerate() {
                    if matched_add.get(ai).copied().unwrap_or(true) {
                        continue;
                    }
                    if let Some(sources) = by_target.get(&add_entry.target) {
                        if let Some((src_path, src_entry)) = sources.first() {
                            if let Some(slot) = matched_add.get_mut(ai) {
                                *slot = true;
                            }
                            planned.push(PlannedDiffEntry {
                                path: add_path.clone(),
                                old_path: Some(src_path.clone()),
                                similarity: Some(100),
                                change: DiffChangeKind::Copied,
                                before: Some(src_entry.clone()),
                                after: Some(add_entry.clone()),
                            });
                        }
                    }
                }

                // Fuzzy copy pass for remaining unmatched added files.
                let mut old_blobs: Vec<Option<Vec<u8>>> = Vec::new();
                for (ai, (add_path, add_entry)) in added.iter().enumerate() {
                    if matched_add.get(ai).copied().unwrap_or(true) {
                        continue;
                    }
                    let add_bytes = read_file(store, &add_entry.target)?;
                    if add_bytes.len() > MAX_SIMILARITY_BLOB_BYTES {
                        continue;
                    }
                    if old_blobs.is_empty() {
                        old_blobs.reserve(regular_old.len());
                        for (_, src_entry) in &regular_old {
                            let bytes = read_file(store, &src_entry.target)?;
                            if bytes.len() <= MAX_SIMILARITY_BLOB_BYTES {
                                old_blobs.push(Some(bytes));
                            } else {
                                old_blobs.push(None);
                            }
                        }
                    }
                    let mut best: Option<(u8, usize)> = None;
                    for (si, maybe_bytes) in old_blobs.iter().enumerate() {
                        let Some(src_bytes) = maybe_bytes.as_deref() else {
                            continue;
                        };
                        let sim = compute_similarity(src_bytes, &add_bytes);
                        if sim >= copy_threshold && best.is_none_or(|(best_sim, _)| sim > best_sim)
                        {
                            best = Some((sim, si));
                        }
                    }
                    if let Some((sim, si)) = best {
                        if let Some((src_path, src_entry)) = regular_old.get(si) {
                            if let Some(slot) = matched_add.get_mut(ai) {
                                *slot = true;
                            }
                            planned.push(PlannedDiffEntry {
                                path: add_path.clone(),
                                old_path: Some(src_path.clone()),
                                similarity: Some(sim),
                                change: DiffChangeKind::Copied,
                                before: Some(src_entry.clone()),
                                after: Some(add_entry.clone()),
                            });
                        }
                    }
                }
            }
        }
    }

    // Emit remaining unmatched deletes and adds.
    for (di, (del_path, del_entry)) in deleted.into_iter().enumerate() {
        if !matched_del.get(di).copied().unwrap_or(true) {
            planned.push(PlannedDiffEntry {
                path: del_path,
                old_path: None,
                similarity: None,
                change: DiffChangeKind::Deleted,
                before: Some(del_entry),
                after: None,
            });
        }
    }
    for (ai, (add_path, add_entry)) in added.into_iter().enumerate() {
        if !matched_add.get(ai).copied().unwrap_or(true) {
            planned.push(PlannedDiffEntry {
                path: add_path,
                old_path: None,
                similarity: None,
                change: DiffChangeKind::Added,
                before: None,
                after: Some(add_entry),
            });
        }
    }

    planned.sort_by(|a, b| a.path.cmp(&b.path).then(a.old_path.cmp(&b.old_path)));
    Ok(planned)
}

/// Returns `true` when the requested diff may read `@` (default arguments, an
/// omitted endpoint that defaults to `@`, or an explicit revset referencing
/// `@`) and therefore needs an ephemeral working-copy scan.
fn should_scan_wc(args: &DiffArgs) -> bool {
    if args.revision.is_none() && args.from.is_none() && args.to.is_none() {
        return true;
    }
    if let Some(rev) = &args.revision {
        return rev.contains('@');
    }
    if args.from.is_none() || args.to.is_none() {
        return true;
    }
    args.from.as_deref().is_some_and(|expr| expr.contains('@'))
        || args.to.as_deref().is_some_and(|expr| expr.contains('@'))
}

fn resolve_endpoints(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &crate::ops::OpIndex,
    view: &View,
    args: &DiffArgs,
) -> Result<(Option<ObjectId>, ObjectId), CliError> {
    if let Some(rev_expr) = &args.revision {
        let to_id = revset::resolve_with(repo, store, idx, Some(view), rev_expr)?;
        let to_change = load_change(store, &to_id)?;
        let from_id = to_change.parents.first().cloned();
        return Ok((from_id, to_id));
    }

    if args.from.is_none() && args.to.is_none() {
        let to_id = view.working_copy.clone();
        let to_change = load_change(store, &to_id)?;
        let from_id = to_change.parents.first().cloned();
        return Ok((from_id, to_id));
    }

    let from_id = match &args.from {
        Some(expr) => revset::resolve_with(repo, store, idx, Some(view), expr)?,
        None => view.working_copy.clone(),
    };
    let to_id = match &args.to {
        Some(expr) => revset::resolve_with(repo, store, idx, Some(view), expr)?,
        None => view.working_copy.clone(),
    };
    Ok((Some(from_id), to_id))
}

/// Filters `changed` by optional `include` path prefixes, matching both files
/// and directories and respecting `case_insensitive` repositories. Unmatched
/// filters simply select no paths without returning an error.
fn select_changed_paths(
    changed: &BTreeSet<Vec<u8>>,
    include: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    if include.is_empty() {
        return Ok(changed.clone());
    }
    let mut matched = BTreeSet::new();
    for filter in include {
        if let Some(prefix) = resolve_changed_filter(changed, filter, case_insensitive)? {
            collect_matching_paths(changed, &prefix, &mut matched);
        }
    }
    Ok(matched)
}

pub(crate) fn entry_kind_str(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}

fn entry_mode_str(kind: EntryKind) -> Option<&'static str> {
    match kind {
        EntryKind::File => Some("100644"),
        EntryKind::Executable => Some("100755"),
        EntryKind::Symlink => Some("120000"),
        EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => None,
    }
}

fn is_regular_file(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

/// Computes diff metadata and an optional unified patch for one changed path.
pub(crate) fn diff_path_entries(
    store: &dyn ObjectStore,
    path: &[u8],
    before: Option<&Entry>,
    after: Option<&Entry>,
    context: usize,
    include_patch: bool,
) -> Result<FileDiff, CliError> {
    let change = match (before, after) {
        (None, Some(_)) => DiffChangeKind::Added,
        (Some(_), None) => DiffChangeKind::Deleted,
        _ => DiffChangeKind::Modified,
    };
    let item = PlannedDiffEntry {
        path: path.to_vec(),
        old_path: None,
        similarity: None,
        change,
        before: before.cloned(),
        after: after.cloned(),
    };
    diff_planned_entry(
        store,
        &item,
        DiffOptions {
            context,
            include_patch,
            word_diff: false,
            find_renames: None,
            find_copies: None,
        },
    )
}

fn diff_planned_entry(
    store: &dyn ObjectStore,
    item: &PlannedDiffEntry,
    options: DiffOptions,
) -> Result<FileDiff, CliError> {
    let path = item.path.as_slice();
    let old_path = item.old_path.as_deref();
    let before = item.before.as_ref();
    let after = item.after.as_ref();
    let change = item.change;
    let before_kind = before.map(|entry| entry.kind);
    let after_kind = after.map(|entry| entry.kind);
    let escaped_new = escape(path);
    let escaped_old = old_path.map_or_else(|| escaped_new.clone(), escape);

    let both_regular = before.is_none_or(|entry| is_regular_file(entry.kind))
        && after.is_none_or(|entry| is_regular_file(entry.kind));

    if both_regular {
        let before_bytes = match before {
            Some(entry) => Some(read_file(store, &entry.target)?),
            None => None,
        };
        let after_bytes = match after {
            Some(entry) => Some(read_file(store, &entry.target)?),
            None => None,
        };
        let is_text = before_bytes.as_deref().is_none_or(is_utf8_text)
            && after_bytes.as_deref().is_none_or(is_utf8_text);

        if is_text {
            let old_slice = before_bytes.as_deref().unwrap_or(&[]);
            let new_slice = after_bytes.as_deref().unwrap_or(&[]);
            let text_diff = if options.word_diff {
                diff_text_words(old_slice, new_slice, options.context)
            } else {
                diff_text_lines(old_slice, new_slice, options.context)
            };
            let patch = if options.include_patch {
                let mut text = String::new();
                let _ = writeln!(text, "diff --ord a/{escaped_old} b/{escaped_new}");
                write_rename_copy_headers(
                    &mut text,
                    change,
                    item.similarity,
                    &escaped_old,
                    &escaped_new,
                );
                write_mode_headers(&mut text, before_kind, after_kind);
                if old_slice != new_slice
                    || (before.is_none() || after.is_none())
                        && !matches!(change, DiffChangeKind::Renamed | DiffChangeKind::Copied)
                {
                    if before.is_none() {
                        let _ = writeln!(text, "--- /dev/null");
                    } else {
                        let _ = writeln!(text, "--- a/{escaped_old}");
                    }
                    if after.is_none() {
                        let _ = writeln!(text, "+++ /dev/null");
                    } else {
                        let _ = writeln!(text, "+++ b/{escaped_new}");
                    }
                    text.push_str(&text_diff.hunks);
                }
                Some(text)
            } else {
                None
            };
            return Ok(FileDiff {
                path: path.to_vec(),
                old_path: item.old_path.clone(),
                similarity: item.similarity,
                change,
                before_kind,
                after_kind,
                binary: false,
                insertions: Some(text_diff.insertions),
                deletions: Some(text_diff.deletions),
                patch,
            });
        }

        let patch = if options.include_patch {
            let mut text = String::new();
            let _ = writeln!(text, "diff --ord a/{escaped_old} b/{escaped_new}");
            write_rename_copy_headers(
                &mut text,
                change,
                item.similarity,
                &escaped_old,
                &escaped_new,
            );
            write_mode_headers(&mut text, before_kind, after_kind);
            if before_bytes != after_bytes
                || !matches!(change, DiffChangeKind::Renamed | DiffChangeKind::Copied)
            {
                let old_label = if before.is_none() {
                    "/dev/null".to_owned()
                } else {
                    format!("a/{escaped_old}")
                };
                let new_label = if after.is_none() {
                    "/dev/null".to_owned()
                } else {
                    format!("b/{escaped_new}")
                };
                let _ = writeln!(text, "Binary files {old_label} and {new_label} differ");
            }
            Some(text)
        } else {
            None
        };
        return Ok(FileDiff {
            path: path.to_vec(),
            old_path: item.old_path.clone(),
            similarity: item.similarity,
            change,
            before_kind,
            after_kind,
            binary: true,
            insertions: None,
            deletions: None,
            patch,
        });
    }

    let patch = if options.include_patch {
        let mut text = String::new();
        let _ = writeln!(text, "diff --ord a/{escaped_old} b/{escaped_new}");
        match (before, after) {
            (None, Some(entry)) if entry.kind == EntryKind::Symlink => {
                let target = read_file(store, &entry.target)?;
                let _ = writeln!(text, "new file mode 120000");
                let _ = writeln!(text, "symlink added: -> {}", escape(&target));
            }
            (Some(entry), None) if entry.kind == EntryKind::Symlink => {
                let target = read_file(store, &entry.target)?;
                let _ = writeln!(text, "deleted file mode 120000");
                let _ = writeln!(text, "symlink deleted: -> {}", escape(&target));
            }
            (Some(old_entry), Some(new_entry))
                if old_entry.kind == EntryKind::Symlink && new_entry.kind == EntryKind::Symlink =>
            {
                let old_target = read_file(store, &old_entry.target)?;
                let new_target = read_file(store, &new_entry.target)?;
                let _ = writeln!(
                    text,
                    "symlink changed: {} -> {}",
                    escape(&old_target),
                    escape(&new_target),
                );
            }
            (old_opt, new_opt)
                if old_opt.is_some_and(|e| e.kind == EntryKind::Conflict)
                    || new_opt.is_some_and(|e| e.kind == EntryKind::Conflict) =>
            {
                let before_label = before_kind.map_or("absent", entry_kind_str);
                let after_label = after_kind.map_or("absent", entry_kind_str);
                let _ = writeln!(text, "conflict entry: {before_label} -> {after_label}");
            }
            _ => {
                let before_label = before_kind.map_or("absent", entry_kind_str);
                let after_label = after_kind.map_or("absent", entry_kind_str);
                let _ = writeln!(text, "type changed: {before_label} -> {after_label}");
                if let Some(entry) = before.filter(|e| e.kind == EntryKind::Symlink) {
                    let target = read_file(store, &entry.target)?;
                    let _ = writeln!(text, "old symlink target: {}", escape(&target));
                }
                if let Some(entry) = after.filter(|e| e.kind == EntryKind::Symlink) {
                    let target = read_file(store, &entry.target)?;
                    let _ = writeln!(text, "new symlink target: {}", escape(&target));
                }
            }
        }
        Some(text)
    } else {
        None
    };

    Ok(FileDiff {
        path: path.to_vec(),
        old_path: item.old_path.clone(),
        similarity: item.similarity,
        change,
        before_kind,
        after_kind,
        binary: false,
        insertions: None,
        deletions: None,
        patch,
    })
}

fn write_rename_copy_headers(
    out: &mut String,
    change: DiffChangeKind,
    similarity: Option<u8>,
    escaped_old: &str,
    escaped_new: &str,
) {
    match change {
        DiffChangeKind::Renamed => {
            if let Some(sim) = similarity {
                let _ = writeln!(out, "similarity index {sim}%");
            }
            let _ = writeln!(out, "rename from {escaped_old}");
            let _ = writeln!(out, "rename to {escaped_new}");
        }
        DiffChangeKind::Copied => {
            if let Some(sim) = similarity {
                let _ = writeln!(out, "similarity index {sim}%");
            }
            let _ = writeln!(out, "copy from {escaped_old}");
            let _ = writeln!(out, "copy to {escaped_new}");
        }
        _ => {}
    }
}

fn write_mode_headers(
    out: &mut String,
    before_kind: Option<EntryKind>,
    after_kind: Option<EntryKind>,
) {
    match (before_kind, after_kind) {
        (None, Some(after)) => {
            if let Some(mode) = entry_mode_str(after) {
                let _ = writeln!(out, "new file mode {mode}");
            }
        }
        (Some(before), None) => {
            if let Some(mode) = entry_mode_str(before) {
                let _ = writeln!(out, "deleted file mode {mode}");
            }
        }
        (Some(before), Some(after)) if before != after => {
            if let (Some(old_mode), Some(new_mode)) =
                (entry_mode_str(before), entry_mode_str(after))
            {
                let _ = writeln!(out, "old mode {old_mode}");
                let _ = writeln!(out, "new mode {new_mode}");
            }
        }
        _ => {}
    }
}

fn stat_markers(entry: &FileDiff) -> Vec<String> {
    let mut markers = Vec::new();
    if entry.binary {
        markers.push("binary".to_owned());
    }
    match (entry.before_kind, entry.after_kind) {
        (Some(EntryKind::File), Some(EntryKind::Executable)) => {
            markers.push("mode 100644 -> 100755".to_owned());
        }
        (Some(EntryKind::Executable), Some(EntryKind::File)) => {
            markers.push("mode 100755 -> 100644".to_owned());
        }
        (None, Some(EntryKind::Executable)) | (Some(EntryKind::Executable), None) => {
            markers.push("executable".to_owned());
        }
        _ => {}
    }
    if entry.before_kind == Some(EntryKind::Symlink) || entry.after_kind == Some(EntryKind::Symlink)
    {
        markers.push("symlink".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Conflict)
        || entry.after_kind == Some(EntryKind::Conflict)
    {
        markers.push("conflict".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Directory)
        || entry.after_kind == Some(EntryKind::Directory)
    {
        markers.push("directory".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Submodule)
        || entry.after_kind == Some(EntryKind::Submodule)
    {
        markers.push("submodule".to_owned());
    }
    markers
}

/// Renders plain `--stat` lines (used by `ord agent diff` and `ord agent show`).
pub(crate) fn render_stat_entries(out: &mut String, diffs: &[FileDiff], indent: &str) {
    render_stat_entries_styled(out, diffs, indent, Style::plain());
}

/// Renders `--stat` lines styled with [`Style`] after escaping repository paths.
pub(crate) fn render_stat_entries_styled(
    out: &mut String,
    diffs: &[FileDiff],
    indent: &str,
    style: Style,
) {
    for entry in diffs {
        let code = entry.change.code().to_string();
        let styled_code = match entry.change {
            DiffChangeKind::Added => style.added(&code),
            DiffChangeKind::Deleted => style.deleted(&code),
            DiffChangeKind::Modified => style.modified(&code),
            DiffChangeKind::Renamed | DiffChangeKind::Copied => style.kind_changed(&code),
        };
        let mut details = Vec::new();
        if let (Some(ins), Some(del)) = (entry.insertions, entry.deletions) {
            let ins_str = style.added(&format!("+{ins}"));
            let del_str = style.deleted(&format!("-{del}"));
            details.push(format!("{ins_str} {del_str}"));
        }
        if let Some(sim) = entry.similarity {
            details.push(style.dim(&format!("[{sim}%]")));
        }
        for marker in stat_markers(entry) {
            let bracketed = format!("[{marker}]");
            if marker == "conflict" {
                details.push(style.conflict(&bracketed));
            } else {
                details.push(style.dim(&bracketed));
            }
        }
        let display_path = match &entry.old_path {
            Some(old) => format!("{} -> {}", escape(old), escape(&entry.path)),
            None => escape(&entry.path),
        };
        if details.is_empty() {
            let _ = writeln!(out, "{indent}{styled_code} {display_path}");
        } else {
            let _ = writeln!(
                out,
                "{indent}{styled_code} {display_path}  {}",
                details.join(" "),
            );
        }
    }
}

/// Renders a plain `--stat` summary line (used by `ord agent diff` and `ord agent show`).
pub(crate) fn render_stat_summary(out: &mut String, diffs: &[FileDiff]) {
    render_stat_summary_styled(out, diffs, Style::plain());
}

/// Renders a `--stat` summary line styled with [`Style`].
pub(crate) fn render_stat_summary_styled(out: &mut String, diffs: &[FileDiff], style: Style) {
    let files = diffs.len();
    let total_ins: usize = diffs
        .iter()
        .filter_map(|d| d.insertions)
        .fold(0usize, usize::saturating_add);
    let total_del: usize = diffs
        .iter()
        .filter_map(|d| d.deletions)
        .fold(0usize, usize::saturating_add);
    let file_word = if files == 1 { "file" } else { "files" };
    let ins_word = if total_ins == 1 {
        "insertion"
    } else {
        "insertions"
    };
    let del_word = if total_del == 1 {
        "deletion"
    } else {
        "deletions"
    };
    let ins_part = style.added(&format!("{total_ins} {ins_word}(+)"));
    let del_part = style.deleted(&format!("{total_del} {del_word}(-)"));
    let _ = writeln!(out, "{files} {file_word} changed, {ins_part}, {del_part}");
}

/// Renders raw unified patches (used by `ord agent diff` and `ord agent show`).
pub(crate) fn render_patches(out: &mut String, diffs: &[FileDiff]) {
    for entry in diffs {
        if let Some(patch) = &entry.patch {
            out.push_str(patch);
        }
    }
}

/// Renders unified patches for human-readable terminal output, escaping all
/// untrusted content bytes via [`escape`] before applying semantic [`Style`].
pub(crate) fn render_patches_styled(out: &mut String, diffs: &[FileDiff], style: Style) {
    render_patches_styled_with_options(out, diffs, style, false);
}

/// Renders unified or word-level patches for human-readable terminal output.
pub(crate) fn render_patches_styled_with_options(
    out: &mut String,
    diffs: &[FileDiff],
    style: Style,
    word_diff: bool,
) {
    for entry in diffs {
        let Some(patch) = &entry.patch else {
            continue;
        };
        let mut in_hunk = false;
        for line in patch.lines() {
            if !in_hunk {
                if line.starts_with("@@ ") {
                    in_hunk = true;
                    let _ = writeln!(out, "{}", style.branch_badge(line));
                } else if line.starts_with("diff --ord ")
                    || line.starts_with("--- ")
                    || line.starts_with("+++ ")
                {
                    let _ = writeln!(out, "{}", style.header(line));
                } else if line.starts_with("new file mode ")
                    || line.starts_with("deleted file mode ")
                    || line.starts_with("old mode ")
                    || line.starts_with("new mode ")
                    || line.starts_with("Binary files ")
                    || line.starts_with("similarity index ")
                {
                    let _ = writeln!(out, "{}", style.dim(line));
                } else if line.starts_with("rename from ")
                    || line.starts_with("rename to ")
                    || line.starts_with("copy from ")
                    || line.starts_with("copy to ")
                {
                    let _ = writeln!(out, "{}", style.kind_changed(line));
                } else if line.starts_with("conflict entry: ") {
                    let _ = writeln!(out, "{}", style.conflict(line));
                } else if line.starts_with("symlink ")
                    || line.starts_with("type changed: ")
                    || line.starts_with("old symlink target: ")
                    || line.starts_with("new symlink target: ")
                {
                    let _ = writeln!(out, "{}", style.kind_changed(line));
                } else {
                    let _ = writeln!(out, "{}", escape(line.as_bytes()));
                }
            } else if line.starts_with("@@ ") {
                let _ = writeln!(out, "{}", style.branch_badge(line));
            } else if line.starts_with("\\ ") {
                let _ = writeln!(out, "{}", style.dim(line));
            } else if word_diff {
                render_word_diff_line_styled(out, line, style);
            } else if let Some(rest) = line.strip_prefix('+') {
                let escaped = escape(rest.as_bytes());
                let _ = writeln!(out, "{}", style.added(&format!("+{escaped}")));
            } else if let Some(rest) = line.strip_prefix('-') {
                let escaped = escape(rest.as_bytes());
                let _ = writeln!(out, "{}", style.deleted(&format!("-{escaped}")));
            } else if let Some(rest) = line.strip_prefix(' ') {
                let escaped = escape(rest.as_bytes());
                let _ = writeln!(out, " {escaped}");
            } else {
                let _ = writeln!(out, "{}", escape(line.as_bytes()));
            }
        }
    }
}

fn render_word_diff_line_styled(out: &mut String, line: &str, style: Style) {
    let mut rest = line;
    while !rest.is_empty() {
        let next_del = rest.find("[-");
        let next_add = rest.find("{+");
        match (next_del, next_add) {
            (Some(d), Some(a)) if d <= a => {
                if let Some(prefix) = rest.get(..d) {
                    out.push_str(&escape(prefix.as_bytes()));
                }
                let after_open = rest.get(d.saturating_add(2)..).unwrap_or("");
                if let Some(close) = after_open.find("-]") {
                    let inner = after_open.get(..close).unwrap_or("");
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.deleted(&format!("[-{escaped}-]")));
                    rest = after_open.get(close.saturating_add(2)..).unwrap_or("");
                } else {
                    out.push_str(&escape(rest.get(d..).unwrap_or("").as_bytes()));
                    break;
                }
            }
            (Some(d), None) => {
                if let Some(prefix) = rest.get(..d) {
                    out.push_str(&escape(prefix.as_bytes()));
                }
                let after_open = rest.get(d.saturating_add(2)..).unwrap_or("");
                if let Some(close) = after_open.find("-]") {
                    let inner = after_open.get(..close).unwrap_or("");
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.deleted(&format!("[-{escaped}-]")));
                    rest = after_open.get(close.saturating_add(2)..).unwrap_or("");
                } else {
                    out.push_str(&escape(rest.get(d..).unwrap_or("").as_bytes()));
                    break;
                }
            }
            (_, Some(a)) => {
                if let Some(prefix) = rest.get(..a) {
                    out.push_str(&escape(prefix.as_bytes()));
                }
                let after_open = rest.get(a.saturating_add(2)..).unwrap_or("");
                if let Some(close) = after_open.find("+}") {
                    let inner = after_open.get(..close).unwrap_or("");
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.added(&format!("{{+{escaped}+}}")));
                    rest = after_open.get(close.saturating_add(2)..).unwrap_or("");
                } else {
                    out.push_str(&escape(rest.get(a..).unwrap_or("").as_bytes()));
                    break;
                }
            }
            (None, None) => {
                out.push_str(&escape(rest.as_bytes()));
                break;
            }
        }
    }
    out.push('\n');
}

/// Serializes changed file diffs into the `files` JSON array.
pub(crate) fn diff_files_json(diffs: &[FileDiff], include_patch: bool) -> Json {
    let items = diffs
        .iter()
        .map(|entry| {
            let mut fields = vec![
                ("path", Json::text(escape(&entry.path))),
                ("change", Json::text(entry.change.as_str())),
                (
                    "before_kind",
                    entry
                        .before_kind
                        .map_or(Json::Null, |kind| Json::text(entry_kind_str(kind))),
                ),
                (
                    "after_kind",
                    entry
                        .after_kind
                        .map_or(Json::Null, |kind| Json::text(entry_kind_str(kind))),
                ),
                ("binary", Json::Bool(entry.binary)),
                (
                    "insertions",
                    entry.insertions.map_or(Json::Null, |n| {
                        Json::Number(u64::try_from(n).unwrap_or(u64::MAX))
                    }),
                ),
                (
                    "deletions",
                    entry.deletions.map_or(Json::Null, |n| {
                        Json::Number(u64::try_from(n).unwrap_or(u64::MAX))
                    }),
                ),
            ];
            if let Some(old_path) = &entry.old_path {
                fields.push(("old_path", Json::text(escape(old_path))));
            }
            if let Some(similarity) = entry.similarity {
                fields.push(("similarity", Json::Number(u64::from(similarity))));
            }
            if include_patch {
                fields.push((
                    "patch",
                    entry
                        .patch
                        .as_ref()
                        .map_or(Json::Null, |patch| Json::text(patch.clone())),
                ));
            }
            Json::Object(fields)
        })
        .collect();
    Json::Array(items)
}

/// Serializes aggregate file/insertion/deletion counts into the `summary` JSON object.
pub(crate) fn diff_summary_json(diffs: &[FileDiff]) -> Json {
    let total_ins: usize = diffs
        .iter()
        .filter_map(|d| d.insertions)
        .fold(0usize, usize::saturating_add);
    let total_del: usize = diffs
        .iter()
        .filter_map(|d| d.deletions)
        .fold(0usize, usize::saturating_add);
    Json::Object(vec![
        (
            "files",
            Json::Number(u64::try_from(diffs.len()).unwrap_or(u64::MAX)),
        ),
        (
            "insertions",
            Json::Number(u64::try_from(total_ins).unwrap_or(u64::MAX)),
        ),
        (
            "deletions",
            Json::Number(u64::try_from(total_del).unwrap_or(u64::MAX)),
        ),
    ])
}

pub(crate) fn collect_matching_paths(
    changed: &BTreeSet<Vec<u8>>,
    prefix: &[u8],
    out: &mut BTreeSet<Vec<u8>>,
) {
    if prefix.is_empty() {
        out.extend(changed.iter().cloned());
        return;
    }
    for path in changed {
        if path_matches_prefix(path, prefix) {
            out.insert(path.clone());
        }
    }
}

fn path_matches_prefix(path: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return true;
    }
    path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.get(prefix.len()) == Some(&b'/'))
}

enum PathComponentMatcher {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

impl PathComponentMatcher {
    fn matches(&self, comp: &[u8]) -> bool {
        match self {
            Self::Exact(exact) => comp == exact.as_slice(),
            Self::Folded(key) => fold_key(comp) == *key,
        }
    }
}

/// Resolves a user-supplied filter path against `changed`, preferring exact
/// matches and falling back to unambiguous case-folded matches when
/// `case_insensitive` is enabled.
pub(crate) fn resolve_changed_filter(
    changed: &BTreeSet<Vec<u8>>,
    filter: &[u8],
    case_insensitive: bool,
) -> Result<Option<Vec<u8>>, CliError> {
    if filter.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if changed.iter().any(|path| path_matches_prefix(path, filter)) {
        return Ok(Some(filter.to_vec()));
    }
    if !case_insensitive {
        return Ok(None);
    }

    let wanted = build_changed_matchers(changed, filter);
    let mut spellings = BTreeSet::new();
    for path in changed {
        if let Some(spelling) = folded_changed_prefix(path, &wanted) {
            spellings.insert(spelling.to_vec());
        }
    }
    match spellings.len() {
        0 => Ok(None),
        1 => Ok(spellings.into_iter().next()),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous path differing only in case; pass the exact spelling",
        ))),
    }
}

fn build_changed_matchers(changed: &BTreeSet<Vec<u8>>, filter: &[u8]) -> Vec<PathComponentMatcher> {
    let mut out = Vec::new();
    for comp in filter.split(|&b| b == b'/') {
        let key = fold_key(comp);
        let pinned = has_changed_sibling_case_variant(changed, &out, comp, &key);
        out.push(if pinned {
            PathComponentMatcher::Exact(comp.to_vec())
        } else {
            PathComponentMatcher::Folded(key)
        });
    }
    out
}

fn has_changed_sibling_case_variant(
    changed: &BTreeSet<Vec<u8>>,
    parents: &[PathComponentMatcher],
    comp: &[u8],
    key: &[u8],
) -> bool {
    let mut seen: BTreeMap<&[u8], (bool, bool)> = BTreeMap::new();
    for path in changed {
        let Some((prefix, found)) = changed_component_after(path, parents) else {
            continue;
        };
        let is_exact = found == comp;
        if !is_exact && fold_key(found).as_slice() != key {
            continue;
        }
        let flags = seen.entry(prefix).or_insert((false, false));
        if is_exact {
            flags.0 = true;
        } else {
            flags.1 = true;
        }
        if flags.0 && flags.1 {
            return true;
        }
    }
    false
}

fn changed_component_after<'a>(
    path: &'a [u8],
    parents: &[PathComponentMatcher],
) -> Option<(&'a [u8], &'a [u8])> {
    let mut start = 0usize;
    for parent in parents {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/')?;
        let end = start.saturating_add(sep);
        if !parent.matches(path.get(start..end)?) {
            return None;
        }
        start = end.saturating_add(1);
    }
    let rest = path.get(start..)?;
    let len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let prefix = path.get(..start.saturating_sub(1))?;
    Some((prefix, rest.get(..len)?))
}

fn folded_changed_prefix<'a>(path: &'a [u8], wanted: &[PathComponentMatcher]) -> Option<&'a [u8]> {
    let mut start = 0usize;
    for (i, want) in wanted.iter().enumerate() {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/');
        let end = start.saturating_add(sep.unwrap_or(rest.len()));
        let comp = path.get(start..end)?;
        if !want.matches(comp) {
            return None;
        }
        if i.saturating_add(1) == wanted.len() {
            return path.get(..end);
        }
        sep?;
        start = end.saturating_add(1);
    }
    None
}
