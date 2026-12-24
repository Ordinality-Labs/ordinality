//! `ord diff`: read-only line-level diffs for the working copy or between
//! revisions.
//!
//! Opens the repository under [`LockMode::Read`], never takes a persisted
//! working-copy `Snapshot`, and never records an `Operation`. Whenever the
//! diff reads `@` or uses default arguments, unsaved working-copy edits are
//! scanned into an ephemeral [`ScanOverlayStore`] so pre-save review reflects
//! the live working tree without mutating `.ord/` or `.git/`.

mod plan;
mod render;

use std::collections::BTreeSet;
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
use super::file_diff::{diff_text_lines, diff_text_words, DEFAULT_CONTEXT_LINES};
use super::integrate::load_change;
use super::save::{paths_for_repo, print_snapshot_warnings};
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{print_direct, print_paged};
use crate::wc::merge::is_utf8_text;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::state::Entry;

/// Maximum blob size considered for fuzzy rename/copy similarity scoring.
use self::plan::{plan_tree_diffs, PlannedDiffEntry};
pub(crate) use self::render::{
    collect_matching_paths, diff_files_json, diff_summary_json, render_patches,
    render_patches_styled, render_patches_styled_with_options, render_stat_entries,
    render_stat_entries_styled, render_stat_summary, render_stat_summary_styled,
    resolve_changed_filter,
};
use self::render::{render_name_only, render_name_status_styled};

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
    #[arg(long, conflicts_with_all = ["name_only", "name_status"])]
    pub stat: bool,
    /// Show only the paths of changed files instead of unified hunks.
    #[arg(long = "name-only", conflicts_with_all = ["stat", "name_status", "word_diff", "tool"])]
    pub name_only: bool,
    /// Show changed file paths with their status codes (A/M/D/R/C) instead of unified hunks.
    #[arg(long = "name-status", conflicts_with_all = ["stat", "name_only", "word_diff", "tool"])]
    pub name_status: bool,
    /// Show inline word-level diffs (`[-removed-]{+added+}`) instead of whole-line hunks.
    #[arg(long = "word-diff", conflicts_with_all = ["stat", "name_only", "name_status"])]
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
        conflicts_with_all = ["stat", "name_only", "name_status", "json", "word_diff"]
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
    let effective_tool =
        if args.json || args.stat || args.name_only || args.name_status || args.word_diff {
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

    let include_patch = !(args.stat || args.name_only || args.name_status);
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
    } else if args.name_only {
        render_name_only(&mut out, &diffs);
    } else if args.name_status {
        render_name_status_styled(&mut out, &diffs, style);
    } else {
        render_patches_styled_with_options(&mut out, &diffs, style, args.word_diff);
    }
    print_paged(&out, ctx.presentation())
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
        let to_id = repo.workspace_working_copy(view)?.clone();
        let to_change = load_change(store, &to_id)?;
        let from_id = to_change.parents.first().cloned();
        return Ok((from_id, to_id));
    }

    let from_id = match &args.from {
        Some(expr) => revset::resolve_with(repo, store, idx, Some(view), expr)?,
        None => repo.workspace_working_copy(view)?.clone(),
    };
    let to_id = match &args.to {
        Some(expr) => revset::resolve_with(repo, store, idx, Some(view), expr)?,
        None => repo.workspace_working_copy(view)?.clone(),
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
