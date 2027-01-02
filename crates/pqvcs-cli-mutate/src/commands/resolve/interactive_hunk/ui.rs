//! Prompt formatting, diff rendering, and bounded undo history for the
//! interactive conflict hunk stepper.

use std::collections::VecDeque;
use std::fmt::Write as _;

use pqvcs_cli_core::wc::conflict::hunks as conflict_hunks;
use pqvcs_cli_engine::commands::apply_core::parser::HunkLineKind;
use pqvcs_cli_engine::commands::diff_core::{
    render_patches_styled, DiffChangeKind, FileDiff, PatchRenderMode,
};
use pqvcs_cli_engine::commands::file_diff::diff_text_hunks;
use pqvcs_kernel::history::EntryKind;

use crate::display::escape;
use crate::term::Style;

use super::super::{ConflictOrigin, PREVIEW_CONTEXT_LINES};

const MAX_UNDO_ENTRIES: usize = 64;
const MAX_UNDO_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct HunkUndoEntry {
    pub(in super::super) bytes: Vec<u8>,
    pub(super) hunk_index: usize,
}

#[derive(Debug, Clone)]
pub(in super::super) struct HunkUndoStack {
    entries: VecDeque<HunkUndoEntry>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl HunkUndoStack {
    pub(super) fn new() -> Self {
        Self::with_limits(MAX_UNDO_ENTRIES, MAX_UNDO_BYTES)
    }

    pub(in super::super) fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            total_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    pub(in super::super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub(in super::super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(in super::super) fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub(in super::super) fn push(&mut self, bytes: Vec<u8>, hunk_index: usize) {
        let entry_bytes = bytes.len();
        if self.max_entries == 0 || entry_bytes > self.max_bytes {
            self.entries.clear();
            self.total_bytes = 0;
            return;
        }
        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            let Some(oldest) = self.entries.pop_front() else {
                self.total_bytes = 0;
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(oldest.bytes.len());
        }
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.entries.push_back(HunkUndoEntry { bytes, hunk_index });
    }

    pub(in super::super) fn pop(&mut self) -> Option<HunkUndoEntry> {
        let entry = self.entries.pop_back()?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.bytes.len());
        Some(entry)
    }
}

fn style_prompt_option(opt: &str, style: Style) -> String {
    if let Some((key, label)) = opt.split_once('=') {
        format!("{}{}{}", style.hint(key), style.dim("="), label)
    } else {
        style.hint(opt)
    }
}

pub(in super::super) fn format_prompt(label: &str, options: &[String], style: Style) -> String {
    let styled_options: Vec<String> = options
        .iter()
        .map(|opt| style_prompt_option(opt, style))
        .collect();
    format!(
        "{} {}{}{}",
        style.header(label),
        style.dim("["),
        styled_options.join(", "),
        style.dim("]: "),
    )
}

#[cfg(test)]
pub(in super::super) fn hunk_prompt(
    hunk: &conflict_hunks::ParsedConflictHunk,
    total_hunks: usize,
    origin: ConflictOrigin,
    style: Style,
) -> String {
    hunk_prompt_with_state(hunk, total_hunks, origin, false, false, style)
}

pub(super) fn hunk_prompt_with_state(
    hunk: &conflict_hunks::ParsedConflictHunk,
    total_hunks: usize,
    origin: ConflictOrigin,
    show_diff: bool,
    can_undo: bool,
    style: Style,
) -> String {
    let label = format!("Hunk {}/{total_hunks}", hunk.index);
    let mut options: Vec<String> = match hunk.kind {
        conflict_hunks::ConflictBlockKind::StackedMulti => hunk.available_sides.clone(),
        conflict_hunks::ConflictBlockKind::UndoRun => {
            let mut opts = vec!["c=current".to_owned()];
            if hunk.available_sides.iter().any(|s| s == "after") {
                opts.push("a=after".to_owned());
            }
            opts.push("t=before".to_owned());
            opts.push("k=both".to_owned());
            opts
        }
        conflict_hunks::ConflictBlockKind::Merge | conflict_hunks::ConflictBlockKind::Rebase => {
            let _ = origin;
            let mut opts = vec!["o=ours".to_owned()];
            if hunk.available_sides.iter().any(|s| s == "base") {
                opts.push("b=base".to_owned());
            }
            opts.push("t=theirs".to_owned());
            opts.push("k=both".to_owned());
            opts
        }
    };
    options.push("all <side>".to_owned());
    options.push(if show_diff {
        "d=raw".to_owned()
    } else {
        "d=diff".to_owned()
    });
    if can_undo {
        options.push("u=undo".to_owned());
    }
    options.extend([
        "n=next".to_owned(),
        "p=prev".to_owned(),
        "e=edit".to_owned(),
        "f=file-menu".to_owned(),
        "q=quit".to_owned(),
    ]);
    format_prompt(&label, &options, style)
}

#[cfg(test)]
pub(in super::super) fn format_mark_resolved_prompt(path: &[u8], style: Style) -> String {
    format_mark_resolved_prompt_with_undo(path, false, style)
}

pub(in super::super) fn format_mark_resolved_prompt_with_undo(
    path: &[u8],
    can_undo: bool,
    style: Style,
) -> String {
    let suffix = if can_undo { "[y/n/u=undo]:" } else { "[y/n]:" };
    format!(
        "{} {}. {} {} ",
        style.ok("All conflict hunks cleared in"),
        style.path(&escape(path)),
        style.header("Mark file resolved?"),
        style.dim(suffix),
    )
}

pub(in super::super) fn format_hunk_diff_preview(
    path: &[u8],
    bytes: &[u8],
    hunk: &conflict_hunks::ParsedConflictHunk,
    total_hunks: usize,
    style: Style,
) -> String {
    let (left_sel, right_sel, left_label, right_label) = match hunk.kind {
        conflict_hunks::ConflictBlockKind::UndoRun => (
            conflict_hunks::HunkSideSelector::Current,
            conflict_hunks::HunkSideSelector::Other,
            "current",
            "before",
        ),
        conflict_hunks::ConflictBlockKind::Merge | conflict_hunks::ConflictBlockKind::Rebase => (
            conflict_hunks::HunkSideSelector::Current,
            conflict_hunks::HunkSideSelector::Other,
            "ours",
            "theirs",
        ),
        conflict_hunks::ConflictBlockKind::StackedMulti => (
            conflict_hunks::HunkSideSelector::AddIndex(0),
            conflict_hunks::HunkSideSelector::AddIndex(1),
            "side-1",
            "side-2",
        ),
    };

    let header = format!(
        "@@ hunk {}/{total_hunks} (lines {}-{}) [diff: {left_label} -> {right_label}] @@",
        hunk.index, hunk.start_line, hunk.end_line
    );
    let mut out = format!("{}\n", style.branch_badge(&header));

    let (Some(left_bytes), Some(right_bytes)) = (
        hunk.side_bytes(bytes, left_sel),
        hunk.side_bytes(bytes, right_sel),
    ) else {
        let note = "note: diff view requires at least two sides; press 'd' for raw view";
        let _ = writeln!(out, "{}", style.dim(note));
        return out;
    };

    let diff_hunks = diff_text_hunks(left_bytes, right_bytes, PREVIEW_CONTEXT_LINES);
    if diff_hunks.is_empty() {
        let note = format!("(no differences between {left_label} and {right_label})");
        let _ = writeln!(out, "{}", style.dim(&note));
    } else {
        let mut raw_patch = format!("--- {left_label}\n+++ {right_label}\n");
        for dh in &diff_hunks {
            let _ = writeln!(raw_patch, "{}", dh.header);
            for line in &dh.lines {
                let prefix = match line.kind {
                    HunkLineKind::Context => ' ',
                    HunkLineKind::Delete => '-',
                    HunkLineKind::Add => '+',
                };
                let text = String::from_utf8_lossy(&line.content);
                let _ = writeln!(raw_patch, "{prefix}{text}");
                if !line.has_newline {
                    raw_patch.push_str("\\ No newline at end of file\n");
                }
            }
        }
        let file_diff = FileDiff {
            path: path.to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Modified,
            before_kind: Some(EntryKind::File),
            after_kind: Some(EntryKind::File),
            binary: false,
            insertions: None,
            deletions: None,
            patch: Some(raw_patch),
        };
        render_patches_styled(
            &mut out,
            &[file_diff],
            style,
            PatchRenderMode::TerminalSanitized,
        );
    }

    if hunk.kind == conflict_hunks::ConflictBlockKind::StackedMulti {
        let add_sides = hunk
            .available_sides
            .iter()
            .filter(|s| s.starts_with("side-"))
            .count();
        if add_sides > 2 {
            let extra = add_sides.saturating_sub(2);
            let word = if extra == 1 { "side" } else { "sides" };
            let note = format!(
                "note: showing diff of side-1 vs side-2 ({extra} additional {word} not shown; press 'd' for raw view)"
            );
            let _ = writeln!(out, "{}", style.dim(&note));
        }
    }

    out
}
