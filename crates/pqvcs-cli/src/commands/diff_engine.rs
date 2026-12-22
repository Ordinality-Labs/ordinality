//! Shared zero-panic unified-diff and diffstat engine for `ord diff`,
//! `ord show`, `ord log -p/--stat`, and `ord status`.
//!
//! Reuses [`super::file_diff::match_lines`], [`super::file_search::is_binary_content`],
//! and [`crate::wc::tree::TreeCache::diff_trees_optional_old`] with no external
//! diff dependencies.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Conflict, EntryKind};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::file_diff::match_lines;
use super::file_search::is_binary_content;
use super::log::{hex_prefix, HEX_PREFIX};
use super::tree_path;
use crate::display::escape;
use crate::error::CliError;
use crate::json::Json;
use crate::repo::Repo;
use crate::wc::conflict;
use crate::wc::state::Entry;
use crate::wc::tree::{TreeCache, TreeDiffEntry};

/// Default number of unchanged context lines around each unified diff hunk.
pub(crate) const DEFAULT_CONTEXT: usize = 3;

/// Maximum width of the `+/-` visual bar in diffstat output.
const MAX_STAT_BAR_WIDTH: usize = 40;

/// High-level change status for one path in a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileStatus {
    Added,
    Modified,
    Deleted,
    KindChanged { from: EntryKind, to: EntryKind },
}

impl FileStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::KindChanged { .. } => "kind_changed",
        }
    }
}

/// One line inside a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HunkLine {
    Context(Vec<u8>),
    Delete(Vec<u8>),
    Insert(Vec<u8>),
}

impl HunkLine {
    fn kind_str(&self) -> &'static str {
        match self {
            Self::Context(_) => "context",
            Self::Delete(_) => "delete",
            Self::Insert(_) => "insert",
        }
    }

    fn prefix_char(&self) -> char {
        match self {
            Self::Context(_) => ' ',
            Self::Delete(_) => '-',
            Self::Insert(_) => '+',
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Context(b) | Self::Delete(b) | Self::Insert(b) => b,
        }
    }
}

/// One contiguous unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnifiedHunk {
    pub(crate) old_start: usize,
    pub(crate) old_count: usize,
    pub(crate) new_start: usize,
    pub(crate) new_count: usize,
    pub(crate) lines: Vec<HunkLine>,
}

/// Payload representation for a single changed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileDiffBody {
    /// Text file diff with unified hunks.
    Text {
        hunks: Vec<UnifiedHunk>,
        line_endings_only: bool,
    },
    /// Binary file (NUL byte detected in leading 8,192 bytes of either side).
    Binary,
    /// Symlink addition, deletion, or target change.
    Symlink {
        old_target: Option<Vec<u8>>,
        new_target: Option<Vec<u8>>,
    },
    /// Conflict entry summary (never dumps raw binary bytes).
    Conflict { summary: String },
    /// Submodule or non-file kind change note.
    Note { message: String },
    /// Mode-only change between regular and executable file with identical bytes.
    ModeOnly,
}

/// Complete diff entry for one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileDiff {
    pub(crate) path: Vec<u8>,
    pub(crate) status: FileStatus,
    pub(crate) old_kind: Option<EntryKind>,
    pub(crate) new_kind: Option<EntryKind>,
    pub(crate) insertions: usize,
    pub(crate) deletions: usize,
    pub(crate) body: FileDiffBody,
}

impl FileDiff {
    pub(crate) fn is_binary(&self) -> bool {
        matches!(self.body, FileDiffBody::Binary)
    }
}

/// Complete diff report across all matching changed paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiffReport {
    pub(crate) files: Vec<FileDiff>,
    pub(crate) total_insertions: usize,
    pub(crate) total_deletions: usize,
}

/// Normalizes CLI path filters into `/`-joined repository-relative byte prefixes.
pub(crate) fn normalize_path_filters(
    root: &Path,
    cwd: &Path,
    paths: &[PathBuf],
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|p| Ok(join_names(&tree_path::repo_names(root, cwd, p)?)))
        .collect()
}

/// Joins tree path components with `/`.
pub(crate) fn join_names(names: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(name);
    }
    out
}

/// Returns `true` if `path` matches any normalized filter (or if `filters` is empty).
pub(crate) fn matches_any_filter(path: &[u8], filters: &[Vec<u8>]) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters.iter().any(|prefix| {
        prefix.is_empty()
            || path == prefix.as_slice()
            || (path.starts_with(prefix) && path.get(prefix.len()) == Some(&b'/'))
    })
}

/// Human-readable entry kind label.
pub(crate) fn entry_kind_name(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable file",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}

/// Computes a structural and line-level diff between `old_tree` (or empty tree
/// if `None`) and `new_tree`, filtered by `filters`.
pub(crate) fn diff_trees_for_paths(
    repo: &Repo,
    old_tree: Option<&ObjectId>,
    new_tree: &ObjectId,
    filters: &[Vec<u8>],
    context: usize,
) -> Result<DiffReport, CliError> {
    let mut cache = TreeCache::new(repo.store());
    diff_trees_with_cache(
        repo.store(),
        &mut cache,
        old_tree,
        new_tree,
        filters,
        context,
    )
}

/// Computes a diff using a caller-owned [`TreeCache`] so repeated diffs (such
/// as `ord log -p`) reuse decoded trees.
pub(crate) fn diff_trees_with_cache(
    store: &dyn ObjectStore,
    cache: &mut TreeCache<'_>,
    old_tree: Option<&ObjectId>,
    new_tree: &ObjectId,
    filters: &[Vec<u8>],
    context: usize,
) -> Result<DiffReport, CliError> {
    let raw = cache.diff_trees_optional_old(old_tree, new_tree)?;
    let mut files = Vec::new();
    let mut total_insertions = 0usize;
    let mut total_deletions = 0usize;

    for (path, diff) in raw {
        if !matches_any_filter(&path, filters) {
            continue;
        }
        // Omit pure empty-directory entries to match `status` and `file list`
        // (`EmptyDirs::Omit` semantics), while preserving file<->directory kind changes.
        if is_pure_directory_change(&diff) {
            continue;
        }
        let file_diff = build_file_diff(store, path, &diff, context)?;
        total_insertions = total_insertions.saturating_add(file_diff.insertions);
        total_deletions = total_deletions.saturating_add(file_diff.deletions);
        files.push(file_diff);
    }

    Ok(DiffReport {
        files,
        total_insertions,
        total_deletions,
    })
}

fn is_pure_directory_change(diff: &TreeDiffEntry) -> bool {
    let old_dir = diff
        .old
        .as_ref()
        .is_none_or(|e| e.kind == EntryKind::Directory);
    let new_dir = diff
        .new
        .as_ref()
        .is_none_or(|e| e.kind == EntryKind::Directory);
    old_dir && new_dir
}

fn is_regular_file(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

fn build_file_diff(
    store: &dyn ObjectStore,
    path: Vec<u8>,
    diff: &TreeDiffEntry,
    context: usize,
) -> Result<FileDiff, CliError> {
    let old_kind = diff.old.as_ref().map(|e| e.kind);
    let new_kind = diff.new.as_ref().map(|e| e.kind);
    let status = match (&diff.old, &diff.new) {
        (None, Some(_)) => FileStatus::Added,
        (Some(_), None) => FileStatus::Deleted,
        (Some(o), Some(n)) if o.kind != n.kind => FileStatus::KindChanged {
            from: o.kind,
            to: n.kind,
        },
        _ => FileStatus::Modified,
    };

    // Conflict on either side: summarize safely without emitting raw bytes.
    if let Some(entry) = diff
        .new
        .as_ref()
        .filter(|e| e.kind == EntryKind::Conflict)
        .or_else(|| diff.old.as_ref().filter(|e| e.kind == EntryKind::Conflict))
    {
        let summary = describe_conflict(store, &entry.target)?;
        return Ok(FileDiff {
            path,
            status,
            old_kind,
            new_kind,
            insertions: 0,
            deletions: 0,
            body: FileDiffBody::Conflict { summary },
        });
    }

    // Both present sides are regular/executable files: text or binary diff.
    let all_regular = old_kind.is_none_or(is_regular_file) && new_kind.is_none_or(is_regular_file);
    if all_regular {
        return build_regular_file_diff(store, path, status, &diff.old, &diff.new, context);
    }

    // Pure symlink addition, deletion, or modification.
    let all_symlink = old_kind.is_none_or(|k| k == EntryKind::Symlink)
        && new_kind.is_none_or(|k| k == EntryKind::Symlink);
    if all_symlink {
        let old_target = match &diff.old {
            Some(e) => Some(read_file(store, &e.target)?),
            None => None,
        };
        let new_target = match &diff.new {
            Some(e) => Some(read_file(store, &e.target)?),
            None => None,
        };
        return Ok(FileDiff {
            path,
            status,
            old_kind,
            new_kind,
            insertions: 0,
            deletions: 0,
            body: FileDiffBody::Symlink {
                old_target,
                new_target,
            },
        });
    }

    // Submodule or cross-kind changes (e.g., file -> symlink, symlink -> file).
    let message = describe_special_change(store, &diff.old, &diff.new)?;
    Ok(FileDiff {
        path,
        status,
        old_kind,
        new_kind,
        insertions: 0,
        deletions: 0,
        body: FileDiffBody::Note { message },
    })
}

fn build_regular_file_diff(
    store: &dyn ObjectStore,
    path: Vec<u8>,
    status: FileStatus,
    old: &Option<Entry>,
    new: &Option<Entry>,
    context: usize,
) -> Result<FileDiff, CliError> {
    let old_kind = old.as_ref().map(|e| e.kind);
    let new_kind = new.as_ref().map(|e| e.kind);

    if let (Some(o), Some(n)) = (old, new) {
        if o.target == n.target {
            return Ok(FileDiff {
                path,
                status,
                old_kind,
                new_kind,
                insertions: 0,
                deletions: 0,
                body: FileDiffBody::ModeOnly,
            });
        }
    }

    let old_bytes = match old {
        Some(e) => read_file(store, &e.target)?,
        None => Vec::new(),
    };
    let new_bytes = match new {
        Some(e) => read_file(store, &e.target)?,
        None => Vec::new(),
    };

    if is_binary_content(&old_bytes) || is_binary_content(&new_bytes) {
        return Ok(FileDiff {
            path,
            status,
            old_kind,
            new_kind,
            insertions: 0,
            deletions: 0,
            body: FileDiffBody::Binary,
        });
    }

    let (hunks, insertions, deletions, line_endings_only) =
        compute_text_diff(&old_bytes, &new_bytes, context);

    Ok(FileDiff {
        path,
        status,
        old_kind,
        new_kind,
        insertions,
        deletions,
        body: FileDiffBody::Text {
            hunks,
            line_endings_only,
        },
    })
}

fn describe_conflict(store: &dyn ObjectStore, target: &ObjectId) -> Result<String, CliError> {
    let conflict_obj = Conflict::decode(&store.get(target)?).map_err(KernelError::from)?;
    let summary = conflict::summarize(store, &conflict_obj)?;
    let (cur_label, base_label, oth_label) = conflict::side_labels(summary.origin);
    let kind_desc = match conflict::origin_label(summary.origin) {
        Some(origin) => format!("{}, {origin}", summary.kind.as_str()),
        None => summary.kind.as_str().to_owned(),
    };
    Ok(format!(
        "conflict ({kind_desc}; {cur_label}: {}, {base_label}: {}, {oth_label}: {})",
        summary.current.kind_name, summary.after.kind_name, summary.before.kind_name,
    ))
}

fn describe_special_change(
    store: &dyn ObjectStore,
    old: &Option<Entry>,
    new: &Option<Entry>,
) -> Result<String, CliError> {
    let format_side = |entry: &Entry| -> Result<String, CliError> {
        match entry.kind {
            EntryKind::Symlink => {
                let target = read_file(store, &entry.target)?;
                Ok(format!("symlink -> {}", escape(&target)))
            }
            EntryKind::Submodule => Ok(format!(
                "submodule {}",
                hex_prefix(entry.target.digest(), HEX_PREFIX)
            )),
            other => Ok(entry_kind_name(other).to_owned()),
        }
    };
    match (old, new) {
        (Some(o), Some(n)) => Ok(format!("{} -> {}", format_side(o)?, format_side(n)?)),
        (None, Some(n)) => Ok(format!("added {}", format_side(n)?)),
        (Some(o), None) => Ok(format!("deleted {}", format_side(o)?)),
        (None, None) => Ok(String::new()),
    }
}

/// Computes `(insertions, deletions)` for two byte slices if neither is binary.
/// Returns `None` if either side is binary.
pub(crate) fn text_line_stats(before: &[u8], after: &[u8]) -> Option<(usize, usize)> {
    if is_binary_content(before) || is_binary_content(after) {
        return None;
    }
    let old_lines = split_lines(before);
    let new_lines = split_lines(after);
    let matched = match_lines(&old_lines, &new_lines);
    let deletions = old_lines.len().saturating_sub(matched.len());
    let insertions = new_lines.len().saturating_sub(matched.len());
    Some((insertions, deletions))
}

/// Splits `bytes` into lines without trailing `\n` or `\r\n`, matching `ord file annotate`.
pub(crate) fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    trimmed
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect()
}

#[derive(Debug, Clone)]
enum EditOp<'a> {
    Equal {
        old_idx: usize,
        new_idx: usize,
        line: &'a [u8],
    },
    Delete {
        old_idx: usize,
        line: &'a [u8],
    },
    Insert {
        new_idx: usize,
        line: &'a [u8],
    },
}

/// Computes unified hunks and `(insertions, deletions, line_endings_only)` from
/// two non-binary byte slices using [`match_lines`].
pub(crate) fn compute_text_diff(
    old_bytes: &[u8],
    new_bytes: &[u8],
    context: usize,
) -> (Vec<UnifiedHunk>, usize, usize, bool) {
    let old_lines = split_lines(old_bytes);
    let new_lines = split_lines(new_bytes);
    let matched = match_lines(&old_lines, &new_lines);

    let mut ops: Vec<EditOp<'_>> = Vec::with_capacity(
        old_lines
            .len()
            .saturating_add(new_lines.len())
            .saturating_sub(matched.len()),
    );
    let mut old_cursor = 0usize;
    let mut new_cursor = 0usize;
    let mut insertions = 0usize;
    let mut deletions = 0usize;

    for (m_old, m_new) in matched {
        while old_cursor < m_old {
            if let Some(&line) = old_lines.get(old_cursor) {
                ops.push(EditOp::Delete {
                    old_idx: old_cursor,
                    line,
                });
                deletions = deletions.saturating_add(1);
            }
            old_cursor = old_cursor.saturating_add(1);
        }
        while new_cursor < m_new {
            if let Some(&line) = new_lines.get(new_cursor) {
                ops.push(EditOp::Insert {
                    new_idx: new_cursor,
                    line,
                });
                insertions = insertions.saturating_add(1);
            }
            new_cursor = new_cursor.saturating_add(1);
        }
        if let Some(&line) = new_lines.get(m_new) {
            ops.push(EditOp::Equal {
                old_idx: m_old,
                new_idx: m_new,
                line,
            });
        }
        old_cursor = m_old.saturating_add(1);
        new_cursor = m_new.saturating_add(1);
    }

    while old_cursor < old_lines.len() {
        if let Some(&line) = old_lines.get(old_cursor) {
            ops.push(EditOp::Delete {
                old_idx: old_cursor,
                line,
            });
            deletions = deletions.saturating_add(1);
        }
        old_cursor = old_cursor.saturating_add(1);
    }
    while new_cursor < new_lines.len() {
        if let Some(&line) = new_lines.get(new_cursor) {
            ops.push(EditOp::Insert {
                new_idx: new_cursor,
                line,
            });
            insertions = insertions.saturating_add(1);
        }
        new_cursor = new_cursor.saturating_add(1);
    }

    let hunks = build_hunks(&ops, context);
    let line_endings_only = hunks.is_empty() && old_bytes != new_bytes;
    (hunks, insertions, deletions, line_endings_only)
}

fn build_hunks(ops: &[EditOp<'_>], context: usize) -> Vec<UnifiedHunk> {
    // Collect inclusive index ranges [start, end] in `ops` around each change.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let total = ops.len();
    for (idx, op) in ops.iter().enumerate() {
        if matches!(op, EditOp::Equal { .. }) {
            continue;
        }
        let start = idx.saturating_sub(context);
        let end = idx.saturating_add(context).min(total.saturating_sub(1));
        if let Some(last) = ranges.last_mut() {
            if start <= last.1.saturating_add(1) {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        ranges.push((start, end));
    }

    let mut hunks = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        let Some(slice) = ops.get(start..=end) else {
            continue;
        };
        let mut old_first: Option<usize> = None;
        let mut new_first: Option<usize> = None;
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut lines = Vec::with_capacity(slice.len());

        for op in slice {
            match *op {
                EditOp::Equal {
                    old_idx,
                    new_idx,
                    line,
                } => {
                    if old_first.is_none() {
                        old_first = Some(old_idx);
                    }
                    if new_first.is_none() {
                        new_first = Some(new_idx);
                    }
                    old_count = old_count.saturating_add(1);
                    new_count = new_count.saturating_add(1);
                    lines.push(HunkLine::Context(line.to_vec()));
                }
                EditOp::Delete { old_idx, line } => {
                    if old_first.is_none() {
                        old_first = Some(old_idx);
                    }
                    old_count = old_count.saturating_add(1);
                    lines.push(HunkLine::Delete(line.to_vec()));
                }
                EditOp::Insert { new_idx, line } => {
                    if new_first.is_none() {
                        new_first = Some(new_idx);
                    }
                    new_count = new_count.saturating_add(1);
                    lines.push(HunkLine::Insert(line.to_vec()));
                }
            }
        }

        let old_start = match old_first {
            Some(idx) if old_count > 0 => idx.saturating_add(1),
            _ => 0,
        };
        let new_start = match new_first {
            Some(idx) if new_count > 0 => idx.saturating_add(1),
            _ => 0,
        };

        hunks.push(UnifiedHunk {
            old_start,
            old_count,
            new_start,
            new_count,
            lines,
        });
    }

    hunks
}

fn format_hunk_range(start: usize, count: usize) -> String {
    if count == 1 {
        start.to_string()
    } else {
        format!("{start},{count}")
    }
}

/// Renders the full unified patch for `report`.
pub(crate) fn render_patch(report: &DiffReport) -> String {
    let mut out = String::new();
    for file in &report.files {
        let escaped_path = escape(&file.path);
        let _ = writeln!(out, "diff --ord a/{escaped_path} b/{escaped_path}");
        if let FileStatus::KindChanged { from, to } = file.status {
            let _ = writeln!(
                out,
                "kind changed: {} -> {}",
                entry_kind_name(from),
                entry_kind_name(to)
            );
        }
        match &file.body {
            FileDiffBody::ModeOnly => {}
            FileDiffBody::Binary => {
                let old_label = if file.old_kind.is_some() {
                    format!("a/{escaped_path}")
                } else {
                    "/dev/null".to_owned()
                };
                let new_label = if file.new_kind.is_some() {
                    format!("b/{escaped_path}")
                } else {
                    "/dev/null".to_owned()
                };
                let _ = writeln!(out, "Binary files {old_label} and {new_label} differ");
            }
            FileDiffBody::Symlink {
                old_target,
                new_target,
            } => match (old_target, new_target) {
                (None, Some(new)) => {
                    let _ = writeln!(out, "symlink added: -> {}", escape(new));
                }
                (Some(old), None) => {
                    let _ = writeln!(out, "symlink deleted: -> {}", escape(old));
                }
                (Some(old), Some(new)) => {
                    let _ = writeln!(out, "symlink target: {} -> {}", escape(old), escape(new));
                }
                (None, None) => {}
            },
            FileDiffBody::Conflict { summary } => {
                let _ = writeln!(out, "{summary}");
            }
            FileDiffBody::Note { message } => {
                if !message.is_empty() {
                    let _ = writeln!(out, "{message}");
                }
            }
            FileDiffBody::Text {
                hunks,
                line_endings_only,
            } => {
                if *line_endings_only {
                    let _ = writeln!(out, "line endings changed only");
                    continue;
                }
                let old_header = if file.old_kind.is_some() {
                    format!("a/{escaped_path}")
                } else {
                    "/dev/null".to_owned()
                };
                let new_header = if file.new_kind.is_some() {
                    format!("b/{escaped_path}")
                } else {
                    "/dev/null".to_owned()
                };
                let _ = writeln!(out, "--- {old_header}");
                let _ = writeln!(out, "+++ {new_header}");
                for hunk in hunks {
                    let _ = writeln!(
                        out,
                        "@@ -{} +{} @@",
                        format_hunk_range(hunk.old_start, hunk.old_count),
                        format_hunk_range(hunk.new_start, hunk.new_count)
                    );
                    for hunk_line in &hunk.lines {
                        let _ = writeln!(
                            out,
                            "{}{}",
                            hunk_line.prefix_char(),
                            escape(hunk_line.bytes())
                        );
                    }
                }
            }
        }
    }
    out
}

/// Renders a Git-style aligned diffstat summary for `report`.
pub(crate) fn render_stat(report: &DiffReport) -> String {
    if report.files.is_empty() {
        return String::new();
    }
    let escaped_paths: Vec<String> = report.files.iter().map(|f| escape(&f.path)).collect();
    let max_path_width = escaped_paths.iter().map(String::len).max().unwrap_or(0);
    let max_changes = report
        .files
        .iter()
        .map(|f| f.insertions.saturating_add(f.deletions))
        .max()
        .unwrap_or(0);
    let count_width = max_changes.to_string().len();

    let mut out = String::new();
    for (file, escaped) in report.files.iter().zip(&escaped_paths) {
        let detail = match &file.body {
            FileDiffBody::Binary => "Bin".to_owned(),
            FileDiffBody::Symlink { .. } => "Symlink".to_owned(),
            FileDiffBody::Conflict { .. } => "Conflict".to_owned(),
            FileDiffBody::ModeOnly => match file.status {
                FileStatus::KindChanged { from, to } => {
                    format!(
                        "Kind ({} -> {})",
                        entry_kind_name(from),
                        entry_kind_name(to)
                    )
                }
                _ => "Mode".to_owned(),
            },
            FileDiffBody::Note { message } => message.clone(),
            FileDiffBody::Text {
                line_endings_only, ..
            } => {
                if *line_endings_only {
                    "0 (line endings only)".to_owned()
                } else {
                    let changes = file.insertions.saturating_add(file.deletions);
                    let (plus, minus) =
                        scale_stat_bar(file.insertions, file.deletions, max_changes);
                    let mut bar = String::with_capacity(plus.saturating_add(minus));
                    for _ in 0..plus {
                        bar.push('+');
                    }
                    for _ in 0..minus {
                        bar.push('-');
                    }
                    if bar.is_empty() {
                        format!("{changes:>count_width$}")
                    } else {
                        format!("{changes:>count_width$} {bar}")
                    }
                }
            }
        };
        let _ = writeln!(out, " {escaped:<max_path_width$} | {detail}");
    }

    let file_count = report.files.len();
    let file_word = if file_count == 1 { "file" } else { "files" };
    let ins_word = if report.total_insertions == 1 {
        "insertion(+)"
    } else {
        "insertions(+)"
    };
    let del_word = if report.total_deletions == 1 {
        "deletion(-)"
    } else {
        "deletions(-)"
    };
    let _ = writeln!(
        out,
        " {file_count} {file_word} changed, {} {ins_word}, {} {del_word}",
        report.total_insertions, report.total_deletions
    );
    out
}

fn scale_stat_bar(insertions: usize, deletions: usize, max_changes: usize) -> (usize, usize) {
    let total = insertions.saturating_add(deletions);
    if total == 0 {
        return (0, 0);
    }
    if max_changes <= MAX_STAT_BAR_WIDTH {
        return (insertions, deletions);
    }
    let scale = |count: usize| -> usize {
        if count == 0 {
            return 0;
        }
        let scaled = count
            .saturating_mul(MAX_STAT_BAR_WIDTH)
            .checked_div(max_changes)
            .unwrap_or(0);
        scaled.max(1)
    };
    (scale(insertions), scale(deletions))
}

/// Renders one escaped changed path per line (`--name-only`).
pub(crate) fn render_name_only(report: &DiffReport) -> String {
    let mut out = String::new();
    for file in &report.files {
        let _ = writeln!(out, "{}", escape(&file.path));
    }
    out
}

/// Renders one `<code: A/M/D/C> <escaped path>` line per changed path (`--name-status`).
pub(crate) fn render_name_status(report: &DiffReport) -> String {
    let mut out = String::new();
    for file in &report.files {
        let code = if file.new_kind == Some(EntryKind::Conflict) {
            'C'
        } else {
            match file.status {
                FileStatus::Added => 'A',
                FileStatus::Deleted => 'D',
                FileStatus::Modified | FileStatus::KindChanged { .. } => 'M',
            }
        };
        let _ = writeln!(out, "{code} {}", escape(&file.path));
    }
    out
}

/// Serializes `report` into `(files_json, summary_json)` for `ordinality.cli.v1`.
pub(crate) fn to_json(report: &DiffReport, include_hunks: bool) -> (Json, Json) {
    let files_json: Vec<Json> = report
        .files
        .iter()
        .map(|file| {
            let mut fields = vec![
                ("path", Json::text(bytes_to_json_string(&file.path))),
                ("status", Json::text(file.status.as_str())),
                (
                    "old_kind",
                    match file.old_kind {
                        Some(k) => Json::text(entry_kind_name(k)),
                        None => Json::Null,
                    },
                ),
                (
                    "new_kind",
                    match file.new_kind {
                        Some(k) => Json::text(entry_kind_name(k)),
                        None => Json::Null,
                    },
                ),
                ("binary", Json::Bool(file.is_binary())),
                (
                    "insertions",
                    Json::Number(u64::try_from(file.insertions).unwrap_or(u64::MAX)),
                ),
                (
                    "deletions",
                    Json::Number(u64::try_from(file.deletions).unwrap_or(u64::MAX)),
                ),
            ];
            if include_hunks {
                if let FileDiffBody::Text { hunks, .. } = &file.body {
                    let hunks_json: Vec<Json> = hunks
                        .iter()
                        .map(|h| {
                            let lines_json: Vec<Json> = h
                                .lines
                                .iter()
                                .map(|l| {
                                    Json::Object(vec![
                                        ("kind", Json::text(l.kind_str())),
                                        ("content", Json::text(bytes_to_json_string(l.bytes()))),
                                    ])
                                })
                                .collect();
                            Json::Object(vec![
                                (
                                    "old_start",
                                    Json::Number(u64::try_from(h.old_start).unwrap_or(u64::MAX)),
                                ),
                                (
                                    "old_count",
                                    Json::Number(u64::try_from(h.old_count).unwrap_or(u64::MAX)),
                                ),
                                (
                                    "new_start",
                                    Json::Number(u64::try_from(h.new_start).unwrap_or(u64::MAX)),
                                ),
                                (
                                    "new_count",
                                    Json::Number(u64::try_from(h.new_count).unwrap_or(u64::MAX)),
                                ),
                                ("lines", Json::Array(lines_json)),
                            ])
                        })
                        .collect();
                    fields.push(("hunks", Json::Array(hunks_json)));
                }
            }
            Json::Object(fields)
        })
        .collect();

    let summary_json = Json::Object(vec![
        (
            "files_changed",
            Json::Number(u64::try_from(report.files.len()).unwrap_or(u64::MAX)),
        ),
        (
            "insertions",
            Json::Number(u64::try_from(report.total_insertions).unwrap_or(u64::MAX)),
        ),
        (
            "deletions",
            Json::Number(u64::try_from(report.total_deletions).unwrap_or(u64::MAX)),
        ),
    ]);

    (Json::Array(files_json), summary_json)
}

pub(crate) fn bytes_to_json_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::file_diff::MAX_EDIT_DISTANCE;

    #[test]
    fn unified_hunk_splits_distant_edits_and_merges_close_edits() {
        let old = b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n";
        let new = b"l1\nL2\nl3\nl4\nl5\nl6\nl7\nl8\nL9\nl10\n";
        // With context=1, edits at line 2 and line 9 stay in two separate hunks.
        let (hunks, ins, del, eol) = compute_text_diff(old, new, 1);
        assert_eq!((ins, del, eol), (2, 2, false));
        assert_eq!(hunks.len(), 2);
        assert_eq!(
            (
                hunks[0].old_start,
                hunks[0].old_count,
                hunks[0].new_start,
                hunks[0].new_count
            ),
            (1, 3, 1, 3)
        );
        assert_eq!(
            (
                hunks[1].old_start,
                hunks[1].old_count,
                hunks[1].new_start,
                hunks[1].new_count
            ),
            (8, 3, 8, 3)
        );

        // With context=3, windows overlap and merge into one hunk.
        let (merged, _, _, _) = compute_text_diff(old, new, 3);
        assert_eq!(merged.len(), 1);
    }

    #[test]
    fn max_edit_distance_fallback_preserves_prefix_and_suffix_without_panicking() {
        let mut old = String::from("shared_head\n");
        let mut new = String::from("shared_head\n");
        let count = MAX_EDIT_DISTANCE / 2 + 100;
        for i in 0..count {
            let _ = writeln!(old, "old_line_{i}");
            let _ = writeln!(new, "new_line_{i}");
        }
        old.push_str("shared_tail\n");
        new.push_str("shared_tail\n");

        let (hunks, ins, del, eol) = compute_text_diff(old.as_bytes(), new.as_bytes(), 1);
        assert!(!eol);
        assert_eq!(ins, count);
        assert_eq!(del, count);
        assert_eq!(hunks.len(), 1);
        assert_eq!(
            hunks[0].lines.first(),
            Some(&HunkLine::Context(b"shared_head".to_vec()))
        );
        assert_eq!(
            hunks[0].lines.last(),
            Some(&HunkLine::Context(b"shared_tail".to_vec()))
        );
    }

    #[test]
    fn line_endings_only_diff_reports_flag_and_zero_counts() {
        let (hunks, ins, del, eol) = compute_text_diff(b"a\nb\n", b"a\r\nb\r\n", 3);
        assert!(hunks.is_empty());
        assert_eq!((ins, del), (0, 0));
        assert!(eol);
    }

    #[test]
    fn stat_bar_scales_large_changes_to_max_width() {
        let (plus, minus) = scale_stat_bar(800, 200, 1_000);
        assert!(plus + minus <= MAX_STAT_BAR_WIDTH);
        assert!(plus > minus);
        assert!(minus >= 1);
    }

    #[test]
    fn text_line_stats_returns_none_for_binary() {
        assert_eq!(text_line_stats(b"a\nb\n", b"a\nc\nd\n"), Some((2, 1)));
        assert_eq!(text_line_stats(b"a\x00b", b"a\nb"), None);
        assert_eq!(text_line_stats(b"a\nb", b"a\x00b"), None);
    }
}
