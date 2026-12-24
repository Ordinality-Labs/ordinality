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

use super::file_diff::{diff_text_lines, DEFAULT_CONTEXT_LINES};
use super::integrate::load_change;
use super::log::format_stat_bar;
use super::save::{paths_for_repo, print_snapshot_warnings};
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{print_direct, print_paged, Style};
use crate::wc::merge::is_utf8_text;
use crate::wc::myers::collect_matches;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::portable::fold_key;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

/// Maximum column width used to align paths in `--stat` output.
const MAX_STAT_PATH_WIDTH: usize = 60;
/// Maximum number of lines in either side of a paired `-`/`+` run for intraline diffing.
const MAX_INTRALINE_RUN_LINES: usize = 64;
/// Maximum escaped byte length of a line eligible for intraline token diffing.
const MAX_INTRALINE_LINE_BYTES: usize = 1024;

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
    #[arg(long = "name-only", conflicts_with_all = ["stat", "name_status"])]
    pub name_only: bool,
    /// Show changed file paths with their status codes (A/M/D) instead of unified hunks.
    #[arg(long = "name-status", conflicts_with_all = ["stat", "name_only"])]
    pub name_status: bool,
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
}

impl DiffChangeKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Deleted => "deleted",
            Self::Modified => "modified",
        }
    }

    pub(crate) fn code(self) -> char {
        match self {
            Self::Added => 'A',
            Self::Deleted => 'D',
            Self::Modified => 'M',
        }
    }
}

/// Computed stat and optional unified patch for one changed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileDiff {
    pub(crate) path: Vec<u8>,
    pub(crate) change: DiffChangeKind,
    pub(crate) before_kind: Option<EntryKind>,
    pub(crate) after_kind: Option<EntryKind>,
    pub(crate) binary: bool,
    pub(crate) insertions: Option<usize>,
    pub(crate) deletions: Option<usize>,
    pub(crate) patch: Option<String>,
}

/// Shows unified diffs or file stats for the working copy or between revisions
/// under a shared read lock.
pub fn diff(args: &DiffArgs, ctx: &RunContext) -> Result<(), CliError> {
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

    let mut tree_cache = TreeCache::new(&overlay);
    let tree_diff = match &from_tree {
        Some(old_tree) => tree_cache.diff_trees(old_tree, &to_change.tree)?,
        None => tree_cache.diff_from_empty_with(&to_change.tree, EmptyDirs::Keep)?,
    };

    let changed_paths: BTreeSet<Vec<u8>> = tree_diff.keys().cloned().collect();
    let selected = select_changed_paths(&changed_paths, &include, repo.config().case_insensitive)?;

    let include_patch = !(args.stat || args.name_only || args.name_status);
    let mut diffs = Vec::with_capacity(selected.len());
    for path in &selected {
        let Some(entry) = tree_diff.get(path) else {
            continue;
        };
        if entry.old == entry.new {
            continue;
        }
        diffs.push(diff_path_entries(
            &overlay,
            path,
            entry.old.as_ref(),
            entry.new.as_ref(),
            args.context,
            include_patch,
        )?);
    }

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
        render_patches_styled(&mut out, &diffs, style);
    }
    print_paged(&out, ctx.presentation())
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
    let before_kind = before.map(|entry| entry.kind);
    let after_kind = after.map(|entry| entry.kind);
    let escaped = escape(path);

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
            let text_diff = diff_text_lines(old_slice, new_slice, context);
            let patch = if include_patch {
                let mut text = String::new();
                let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
                write_mode_headers(&mut text, before_kind, after_kind);
                if old_slice != new_slice || before.is_none() || after.is_none() {
                    if before.is_none() {
                        let _ = writeln!(text, "--- /dev/null");
                    } else {
                        let _ = writeln!(text, "--- a/{escaped}");
                    }
                    if after.is_none() {
                        let _ = writeln!(text, "+++ /dev/null");
                    } else {
                        let _ = writeln!(text, "+++ b/{escaped}");
                    }
                    text.push_str(&text_diff.hunks);
                }
                Some(text)
            } else {
                None
            };
            return Ok(FileDiff {
                path: path.to_vec(),
                change,
                before_kind,
                after_kind,
                binary: false,
                insertions: Some(text_diff.insertions),
                deletions: Some(text_diff.deletions),
                patch,
            });
        }

        let patch = if include_patch {
            let mut text = String::new();
            let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
            write_mode_headers(&mut text, before_kind, after_kind);
            let old_label = if before.is_none() {
                "/dev/null".to_owned()
            } else {
                format!("a/{escaped}")
            };
            let new_label = if after.is_none() {
                "/dev/null".to_owned()
            } else {
                format!("b/{escaped}")
            };
            let _ = writeln!(text, "Binary files {old_label} and {new_label} differ");
            Some(text)
        } else {
            None
        };
        return Ok(FileDiff {
            path: path.to_vec(),
            change,
            before_kind,
            after_kind,
            binary: true,
            insertions: None,
            deletions: None,
            patch,
        });
    }

    let patch = if include_patch {
        let mut text = String::new();
        let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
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
        change,
        before_kind,
        after_kind,
        binary: false,
        insertions: None,
        deletions: None,
        patch,
    })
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

/// Renders `--name-only` lines after escaping repository paths.
fn render_name_only(out: &mut String, diffs: &[FileDiff]) {
    for entry in diffs {
        let _ = writeln!(out, "{}", escape(&entry.path));
    }
}

/// Renders `--name-status` lines styled with [`Style`] after escaping repository paths.
fn render_name_status_styled(out: &mut String, diffs: &[FileDiff], style: Style) {
    for entry in diffs {
        let code = entry.change.code().to_string();
        let styled_code = match entry.change {
            DiffChangeKind::Added => style.added(&code),
            DiffChangeKind::Deleted => style.deleted(&code),
            DiffChangeKind::Modified => style.modified(&code),
        };
        let _ = writeln!(out, "{styled_code} {}", escape(&entry.path));
    }
}

fn style_stat_bar(bar: &str, style: Style) -> String {
    let split = bar.find('-').unwrap_or(bar.len());
    let plus = bar.get(..split).unwrap_or_default();
    let minus = bar.get(split..).unwrap_or_default();
    format!("{}{}", style.added(plus), style.deleted(minus))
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
    let escaped_paths: Vec<String> = diffs.iter().map(|entry| escape(&entry.path)).collect();
    let max_name_len = escaped_paths
        .iter()
        .map(|p| p.chars().count())
        .max()
        .unwrap_or(0)
        .min(MAX_STAT_PATH_WIDTH);

    for (entry, escaped_path) in diffs.iter().zip(escaped_paths.iter()) {
        let code = entry.change.code().to_string();
        let styled_code = match entry.change {
            DiffChangeKind::Added => style.added(&code),
            DiffChangeKind::Deleted => style.deleted(&code),
            DiffChangeKind::Modified => style.modified(&code),
        };
        let mut details = Vec::new();
        if let (Some(ins), Some(del)) = (entry.insertions, entry.deletions) {
            let ins_str = style.added(&format!("+{ins}"));
            let del_str = style.deleted(&format!("-{del}"));
            let bar = format_stat_bar(ins, del);
            if bar.is_empty() {
                details.push(format!("{ins_str} {del_str}"));
            } else {
                details.push(format!(
                    "{ins_str} {del_str} {}",
                    style_stat_bar(&bar, style)
                ));
            }
        }
        for marker in stat_markers(entry) {
            let bracketed = format!("[{marker}]");
            if marker == "conflict" {
                details.push(style.conflict(&bracketed));
            } else {
                details.push(style.dim(&bracketed));
            }
        }
        if details.is_empty() {
            let _ = writeln!(out, "{indent}{styled_code} {escaped_path}");
        } else {
            let _ = writeln!(
                out,
                "{indent}{styled_code} {escaped_path:<max_name_len$}  {}",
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

struct BufferedDiffLine<'a> {
    body: &'a str,
    trailing_markers: Vec<&'a str>,
}

/// Renders unified patches for human-readable terminal output, escaping all
/// untrusted content bytes via [`escape`] before applying semantic [`Style`].
pub(crate) fn render_patches_styled(out: &mut String, diffs: &[FileDiff], style: Style) {
    for entry in diffs {
        let Some(patch) = &entry.patch else {
            continue;
        };
        let mut in_hunk = false;
        let mut deleted: Vec<BufferedDiffLine<'_>> = Vec::new();
        let mut added: Vec<BufferedDiffLine<'_>> = Vec::new();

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
                {
                    let _ = writeln!(out, "{}", style.dim(line));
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
                flush_diff_run(out, &mut deleted, &mut added, style);
                let _ = writeln!(out, "{}", style.branch_badge(line));
            } else if line.starts_with("\\ ") {
                if let Some(last) = added.last_mut() {
                    last.trailing_markers.push(line);
                } else if let Some(last) = deleted.last_mut() {
                    last.trailing_markers.push(line);
                } else {
                    let _ = writeln!(out, "{}", style.dim(line));
                }
            } else if let Some(rest) = line.strip_prefix('-') {
                if !added.is_empty() {
                    flush_diff_run(out, &mut deleted, &mut added, style);
                }
                deleted.push(BufferedDiffLine {
                    body: rest,
                    trailing_markers: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix('+') {
                added.push(BufferedDiffLine {
                    body: rest,
                    trailing_markers: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix(' ') {
                flush_diff_run(out, &mut deleted, &mut added, style);
                let escaped = escape(rest.as_bytes());
                let _ = writeln!(out, " {escaped}");
            } else {
                flush_diff_run(out, &mut deleted, &mut added, style);
                let _ = writeln!(out, "{}", escape(line.as_bytes()));
            }
        }
        flush_diff_run(out, &mut deleted, &mut added, style);
    }
}

fn flush_diff_run(
    out: &mut String,
    deleted: &mut Vec<BufferedDiffLine<'_>>,
    added: &mut Vec<BufferedDiffLine<'_>>,
    style: Style,
) {
    if deleted.is_empty() && added.is_empty() {
        return;
    }

    let can_pair = style.is_enabled()
        && !deleted.is_empty()
        && !added.is_empty()
        && deleted.len() <= MAX_INTRALINE_RUN_LINES
        && added.len() <= MAX_INTRALINE_RUN_LINES;

    if !can_pair {
        for item in deleted.drain(..) {
            let escaped = escape(item.body.as_bytes());
            let _ = writeln!(out, "{}", style.deleted(&format!("-{escaped}")));
            for marker in item.trailing_markers {
                let _ = writeln!(out, "{}", style.dim(marker));
            }
        }
        for item in added.drain(..) {
            let escaped = escape(item.body.as_bytes());
            let _ = writeln!(out, "{}", style.added(&format!("+{escaped}")));
            for marker in item.trailing_markers {
                let _ = writeln!(out, "{}", style.dim(marker));
            }
        }
        return;
    }

    let pair_count = deleted.len().min(added.len());
    let mut paired_del = Vec::with_capacity(pair_count);
    let mut paired_add = Vec::with_capacity(pair_count);

    for (old_item, new_item) in deleted.iter().zip(added.iter()) {
        let old_escaped = escape(old_item.body.as_bytes());
        let new_escaped = escape(new_item.body.as_bytes());
        if old_escaped.len() <= MAX_INTRALINE_LINE_BYTES
            && new_escaped.len() <= MAX_INTRALINE_LINE_BYTES
        {
            let (del_line, add_line) = render_intraline_pair(&old_escaped, &new_escaped, style);
            paired_del.push(del_line);
            paired_add.push(add_line);
        } else {
            paired_del.push(style.deleted(&format!("-{old_escaped}")));
            paired_add.push(style.added(&format!("+{new_escaped}")));
        }
    }

    for (idx, item) in deleted.drain(..).enumerate() {
        if let Some(rendered) = paired_del.get(idx) {
            let _ = writeln!(out, "{rendered}");
        } else {
            let escaped = escape(item.body.as_bytes());
            let _ = writeln!(out, "{}", style.deleted(&format!("-{escaped}")));
        }
        for marker in item.trailing_markers {
            let _ = writeln!(out, "{}", style.dim(marker));
        }
    }
    for (idx, item) in added.drain(..).enumerate() {
        if let Some(rendered) = paired_add.get(idx) {
            let _ = writeln!(out, "{rendered}");
        } else {
            let escaped = escape(item.body.as_bytes());
            let _ = writeln!(out, "{}", style.added(&format!("+{escaped}")));
        }
        for marker in item.trailing_markers {
            let _ = writeln!(out, "{}", style.dim(marker));
        }
    }
}

/// Splits an already-escaped line body into word, whitespace, and single-char
/// punctuation tokens whose concatenation equals `text`.
fn tokenize_intraline(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut iter = text.char_indices().peekable();
    while let Some((start, ch)) = iter.next() {
        if ch.is_alphanumeric() || ch == '_' {
            let mut end = start.saturating_add(ch.len_utf8());
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if next_ch.is_alphanumeric() || next_ch == '_' {
                    end = next_idx.saturating_add(next_ch.len_utf8());
                    iter.next();
                } else {
                    break;
                }
            }
            if let Some(tok) = text.get(start..end) {
                tokens.push(tok);
            }
        } else if ch.is_whitespace() {
            let mut end = start.saturating_add(ch.len_utf8());
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if next_ch.is_whitespace() {
                    end = next_idx.saturating_add(next_ch.len_utf8());
                    iter.next();
                } else {
                    break;
                }
            }
            if let Some(tok) = text.get(start..end) {
                tokens.push(tok);
            }
        } else {
            let end = start.saturating_add(ch.len_utf8());
            if let Some(tok) = text.get(start..end) {
                tokens.push(tok);
            }
        }
    }
    tokens
}

fn render_intraline_pair(old_escaped: &str, new_escaped: &str, style: Style) -> (String, String) {
    let old_tokens = tokenize_intraline(old_escaped);
    let new_tokens = tokenize_intraline(new_escaped);
    let old_bytes: Vec<&[u8]> = old_tokens.iter().map(|t| t.as_bytes()).collect();
    let new_bytes: Vec<&[u8]> = new_tokens.iter().map(|t| t.as_bytes()).collect();

    let mut runs = Vec::new();
    collect_matches(
        &old_bytes,
        0,
        old_bytes.len(),
        &new_bytes,
        0,
        new_bytes.len(),
        &mut runs,
    );

    let mut old_matched = vec![false; old_tokens.len()];
    let mut new_matched = vec![false; new_tokens.len()];
    for (a_start, b_start, len) in runs {
        for offset in 0..len {
            if let Some(slot) = old_matched.get_mut(a_start.saturating_add(offset)) {
                *slot = true;
            }
            if let Some(slot) = new_matched.get_mut(b_start.saturating_add(offset)) {
                *slot = true;
            }
        }
    }

    let del_line = render_intraline_spans(
        '-',
        &old_tokens,
        &old_matched,
        |s| style.deleted(s),
        |s| style.deleted_emphasis(s),
    );
    let add_line = render_intraline_spans(
        '+',
        &new_tokens,
        &new_matched,
        |s| style.added(s),
        |s| style.added_emphasis(s),
    );
    (del_line, add_line)
}

fn render_intraline_spans<FBase, FEmph>(
    prefix: char,
    tokens: &[&str],
    matched: &[bool],
    paint_base: FBase,
    paint_emph: FEmph,
) -> String
where
    FBase: Fn(&str) -> String,
    FEmph: Fn(&str) -> String,
{
    let mut out = String::new();
    let mut buf = String::new();
    buf.push(prefix);
    let mut in_emph = false;

    for (tok, &is_matched) in tokens.iter().zip(matched.iter()) {
        let tok_emph = !is_matched;
        if tok_emph != in_emph {
            if !buf.is_empty() {
                if in_emph {
                    out.push_str(&paint_emph(&buf));
                } else {
                    out.push_str(&paint_base(&buf));
                }
                buf.clear();
            }
            in_emph = tok_emph;
        }
        buf.push_str(tok);
    }

    if !buf.is_empty() {
        if in_emph {
            out.push_str(&paint_emph(&buf));
        } else {
            out.push_str(&paint_base(&buf));
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    fn text_file_diff(path: &[u8], patch: &str) -> FileDiff {
        FileDiff {
            path: path.to_vec(),
            change: DiffChangeKind::Modified,
            before_kind: Some(EntryKind::File),
            after_kind: Some(EntryKind::File),
            binary: false,
            insertions: Some(1),
            deletions: Some(1),
            patch: Some(patch.to_owned()),
        }
    }

    #[test]
    fn intraline_highlights_changed_tokens_and_strips_to_plain() {
        let patch = "\
diff --ord a/lib.rs b/lib.rs
--- a/lib.rs
+++ b/lib.rs
@@ -1,3 +1,3 @@
 fn demo() {
-    let count = 10;
+    let count = 42;
 }
";
        let diffs = [text_file_diff(b"lib.rs", patch)];
        let mut plain = String::new();
        let mut colored = String::new();
        render_patches_styled(&mut plain, &diffs, Style::plain());
        render_patches_styled(&mut colored, &diffs, Style::colored());

        assert!(!plain.as_bytes().contains(&0x1b));
        assert!(colored.contains("\x1b[1;7;31m10\x1b[0m"), "{colored}");
        assert!(colored.contains("\x1b[1;7;32m42\x1b[0m"), "{colored}");
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn intraline_preserves_no_newline_markers_and_escapes_ansi() {
        let patch = "\
diff --ord a/msg.txt b/msg.txt
--- a/msg.txt
+++ b/msg.txt
@@ -1,1 +1,1 @@
-hello \x1b[31mold\x1b[0m
\\ No newline at end of file
+hello \x1b[31mnew\x1b[0m
\\ No newline at end of file
";
        let diffs = [text_file_diff(b"msg.txt", patch)];
        let mut plain = String::new();
        let mut colored = String::new();
        render_patches_styled(&mut plain, &diffs, Style::plain());
        render_patches_styled(&mut colored, &diffs, Style::colored());

        assert!(!plain.as_bytes().contains(&0x1b));
        assert!(plain.contains("-hello \\x1b[31mold\\x1b[0m\n"), "{plain}");
        assert!(colored.contains("\x1b[1;7;31m31mold\x1b[0m"), "{colored}");
        assert!(colored.contains("\x1b[1;7;32m31mnew\x1b[0m"), "{colored}");
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn intraline_falls_back_on_long_lines_and_large_runs() {
        let long_a = format!("{}a", "x".repeat(MAX_INTRALINE_LINE_BYTES + 10));
        let long_b = format!("{}b", "x".repeat(MAX_INTRALINE_LINE_BYTES + 10));
        let long_patch = format!(
            "diff --ord a/long.txt b/long.txt\n--- a/long.txt\n+++ b/long.txt\n@@ -1,1 +1,1 @@\n-{long_a}\n+{long_b}\n"
        );
        let diffs = [text_file_diff(b"long.txt", &long_patch)];
        let mut plain = String::new();
        let mut colored = String::new();
        render_patches_styled(&mut plain, &diffs, Style::plain());
        render_patches_styled(&mut colored, &diffs, Style::colored());
        assert!(!colored.contains("\x1b[1;7;31m"));
        assert!(!colored.contains("\x1b[1;7;32m"));
        assert_eq!(strip_ansi(&colored), plain);

        // Large run (> 64 lines) also falls back cleanly.
        let mut big_patch = String::from(
            "diff --ord a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -1,65 +1,65 @@\n",
        );
        for i in 0..=MAX_INTRALINE_RUN_LINES {
            let _ = writeln!(big_patch, "-old line {i}");
        }
        for i in 0..=MAX_INTRALINE_RUN_LINES {
            let _ = writeln!(big_patch, "+new line {i}");
        }
        let big_diffs = [text_file_diff(b"big.txt", &big_patch)];
        let mut big_plain = String::new();
        let mut big_colored = String::new();
        render_patches_styled(&mut big_plain, &big_diffs, Style::plain());
        render_patches_styled(&mut big_colored, &big_diffs, Style::colored());
        assert!(!big_colored.contains("\x1b[1;7;31m"));
        assert!(!big_colored.contains("\x1b[1;7;32m"));
        assert_eq!(strip_ansi(&big_colored), big_plain);
    }

    #[test]
    fn stat_entries_align_paths_and_render_colored_bars() {
        let diffs = vec![
            FileDiff {
                path: b"a.rs".to_vec(),
                change: DiffChangeKind::Added,
                before_kind: None,
                after_kind: Some(EntryKind::File),
                binary: false,
                insertions: Some(2),
                deletions: Some(0),
                patch: None,
            },
            FileDiff {
                path: b"longer/path.rs".to_vec(),
                change: DiffChangeKind::Modified,
                before_kind: Some(EntryKind::File),
                after_kind: Some(EntryKind::File),
                binary: false,
                insertions: Some(30),
                deletions: Some(10),
                patch: None,
            },
        ];

        let mut plain = String::new();
        let mut colored = String::new();
        render_stat_entries_styled(&mut plain, &diffs, "", Style::plain());
        render_stat_entries_styled(&mut colored, &diffs, "", Style::colored());

        assert_eq!(
            plain,
            "A a.rs            +2 -0 ++\nM longer/path.rs  +30 -10 +++++++++++++++-----\n"
        );
        assert!(colored.contains("\x1b[32m+++++++++++++++\x1b[0m\x1b[31m-----\x1b[0m"));
        assert_eq!(strip_ansi(&colored), plain);
    }
}
