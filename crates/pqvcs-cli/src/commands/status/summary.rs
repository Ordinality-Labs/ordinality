//! Path-change rendering, line-stat computation, and summary formatting for `ord status`.

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::history::EntryKind;

use super::super::diff_engine::text_line_stats;
use crate::display::escape;
use crate::repo::Repo;
use crate::term::Style;
use crate::wc::state::Entry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LineEndings {
    No,
    Only,
    GitIgnoresOnly,
}

#[derive(Debug)]
pub(super) enum PathChangeKind {
    Added,
    Modified { line_endings: LineEndings },
    Deleted,
    KindChanged { from: EntryKind, to: EntryKind },
}

#[derive(Debug)]
pub(super) struct PathChange {
    pub(super) path: Vec<u8>,
    pub(super) kind: PathChangeKind,
    /// Line `(insertions, deletions)` for text file changes, or `None` for
    /// binary, non-file, or line-endings-only changes.
    pub(super) line_stats: Option<(usize, usize)>,
}

impl PathChange {
    pub(super) fn render(&self, style: Style) -> String {
        let path = escape(&self.path);
        match self.kind {
            PathChangeKind::Added => format!("  {} {path}", style.added("added")),
            PathChangeKind::Modified { line_endings } => {
                let marker = style.modified("modified");
                match line_endings {
                    LineEndings::No => match self.line_stats {
                        Some((ins, del)) => format!("  {marker} {path} (+{ins}/-{del})"),
                        None => format!("  {marker} {path}"),
                    },
                    LineEndings::Only => {
                        format!("  {marker} {path} {}", style.dim("(line endings only)"))
                    }
                    LineEndings::GitIgnoresOnly => format!(
                        "  {marker} {path} {}",
                        style.dim("(line endings only (Git sees no change))")
                    ),
                }
            }
            PathChangeKind::Deleted => format!("  {} {path}", style.deleted("deleted")),
            PathChangeKind::KindChanged { from, to } => format!(
                "  {} {path} ({} -> {})",
                style.kind_changed("kind changed"),
                kind_name(from),
                kind_name(to)
            ),
        }
    }
}

pub(super) fn render_change_summary(changes: &[PathChange]) -> String {
    let mut added = 0usize;
    let mut modified = 0usize;
    let mut deleted = 0usize;
    let mut kind_changed = 0usize;
    let mut total_ins = 0usize;
    let mut total_del = 0usize;
    let mut has_text_stats = false;

    for change in changes {
        match change.kind {
            PathChangeKind::Added => added = added.saturating_add(1),
            PathChangeKind::Modified { .. } => modified = modified.saturating_add(1),
            PathChangeKind::Deleted => deleted = deleted.saturating_add(1),
            PathChangeKind::KindChanged { .. } => kind_changed = kind_changed.saturating_add(1),
        }
        if let Some((ins, del)) = change.line_stats {
            has_text_stats = true;
            total_ins = total_ins.saturating_add(ins);
            total_del = total_del.saturating_add(del);
        }
    }

    let mut parts = Vec::new();
    if added > 0 {
        parts.push(format!("{added} added"));
    }
    if modified > 0 {
        parts.push(format!("{modified} modified"));
    }
    if deleted > 0 {
        parts.push(format!("{deleted} deleted"));
    }
    if kind_changed > 0 {
        parts.push(format!("{kind_changed} kind changed"));
    }

    if has_text_stats {
        format!("summary: {} (+{total_ins}/-{total_del})", parts.join(", "))
    } else {
        format!("summary: {}", parts.join(", "))
    }
}

pub(super) fn entry_line_stats(
    repo: &Repo,
    before: Option<&Entry>,
    after: Option<&Entry>,
) -> Option<(usize, usize)> {
    let file_kind = |kind| matches!(kind, EntryKind::File | EntryKind::Executable);
    if !before.is_none_or(|e| file_kind(e.kind)) || !after.is_none_or(|e| file_kind(e.kind)) {
        return None;
    }
    if let (Some(o), Some(n)) = (before, after) {
        if o.target == n.target {
            return None;
        }
    }
    let old_bytes = match before {
        Some(e) => read_file(repo.store(), &e.target).ok()?,
        None => Vec::new(),
    };
    let new_bytes = match after {
        Some(e) => read_file(repo.store(), &e.target).ok()?,
        None => Vec::new(),
    };
    text_line_stats(&old_bytes, &new_bytes)
}

pub(super) fn path_change_line_stats(
    repo: &Repo,
    kind: &PathChangeKind,
    before: Option<&Entry>,
    after: Option<&Entry>,
) -> Option<(usize, usize)> {
    match kind {
        PathChangeKind::Modified {
            line_endings: LineEndings::Only | LineEndings::GitIgnoresOnly,
        } => None,
        _ => entry_line_stats(repo, before, after),
    }
}

pub(super) fn kind_name(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable file",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}
