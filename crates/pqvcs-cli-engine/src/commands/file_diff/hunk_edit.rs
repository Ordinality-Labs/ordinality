//! Manual hunk editing (`e`) in `$EDITOR` for interactive hunk selection.
//!
//! Renders a single [`Hunk`] with instructions, launches the user's configured
//! editor while holding NO repository write lock, parses and recounts the
//! edited hunk, and validates it against `base_bytes` via [`apply_hunks_exact`].

use std::fmt::Write as _;
use std::io::Write;

use super::hunk_select::SelectedFile;
use crate::commands::apply_core::hunk::apply_hunks_exact;
use crate::commands::apply_core::parser::{Hunk, HunkLine, HunkLineKind};
use crate::commands::editor::{prompt_raw_with, InteractiveEditor};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::prefs::{resolve_diff_syntax, DiffSyntaxMode};
use crate::repo::Repo;
use crate::term::Style;

const NO_NEWLINE_MARKER: &str = "\\ No newline at end of file";

/// Returns `true` when `hunk` contains at least one newline-terminated line
/// and every newline-terminated line ends with `\r` (CRLF).
fn is_uniform_crlf_hunk(hunk: &Hunk) -> bool {
    let mut saw_newline_line = false;
    for line in &hunk.lines {
        if line.has_newline {
            saw_newline_line = true;
            if !line.content.ends_with(b"\r") {
                return false;
            }
        }
    }
    saw_newline_line
}

/// Formats `hunk` for manual editing in `$EDITOR`.
pub(super) fn format_hunk_for_editor(path: &[u8], hunk: &Hunk) -> String {
    let uniform_crlf = is_uniform_crlf_hunk(hunk);
    let eol = if uniform_crlf { "\r\n" } else { "\n" };
    let mut out = String::new();
    let escaped_path = escape(path);
    let _ = write!(
        out,
        "# Manual hunk edit mode -- see bottom for a quick guide.{eol}"
    );
    let _ = write!(out, "# --- a/{escaped_path}{eol}");
    let _ = write!(out, "# +++ b/{escaped_path}{eol}");
    let _ = write!(out, "{}{eol}", hunk.header);
    for line in &hunk.lines {
        let prefix = match line.kind {
            HunkLineKind::Context => ' ',
            HunkLineKind::Delete => '-',
            HunkLineKind::Add => '+',
        };
        let content = String::from_utf8_lossy(&line.content);
        if line.has_newline {
            // CRLF lines already store trailing `\r` in `line.content`, so
            // appending `\n` produces `\r\n` for CRLF lines and `\n` for LF
            // lines without duplicating `\r` or altering mixed hunks.
            let _ = writeln!(out, "{prefix}{content}");
        } else {
            let _ = write!(out, "{prefix}{content}{eol}");
            let _ = write!(out, "{NO_NEWLINE_MARKER}{eol}");
        }
    }
    for guide_line in [
        "# ---",
        "# To remove '-' lines, make them ' ' lines (context).",
        "# To remove '+' lines, delete them.",
        "# Lines starting with '#' will be removed.",
        "# If the patch applies cleanly, the edited hunk will immediately be",
        "# marked for selection.",
    ] {
        let _ = write!(out, "{guide_line}{eol}");
    }
    out
}

/// Parses an edited hunk text back into a recounted [`Hunk`].
pub(super) fn parse_edited_hunk(raw: &str, original: &Hunk) -> Result<Hunk, CliError> {
    let uniform_crlf = is_uniform_crlf_hunk(original);
    let mut lines: Vec<HunkLine> = Vec::new();
    let mut old_start = original.old_start;
    let mut new_start = original.new_start;
    let mut saw_header = false;

    for raw_line in raw.split_terminator('\n') {
        let trimmed_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if trimmed_cr.starts_with('#') {
            continue;
        }
        if trimmed_cr.starts_with("@@ ") && !saw_header {
            saw_header = true;
            if let Some((parsed_old, parsed_new)) = parse_hunk_starts(trimmed_cr) {
                old_start = parsed_old;
                new_start = parsed_new;
            }
            continue;
        }
        if trimmed_cr == NO_NEWLINE_MARKER {
            let Some(prev) = lines.last_mut() else {
                return Err(CliError::Integrate(
                    "edited hunk has '\\ No newline at end of file' before any line".to_owned(),
                ));
            };
            if uniform_crlf && raw_line.ends_with('\r') && prev.content.ends_with(b"\r") {
                prev.content.pop();
            }
            prev.has_newline = false;
            continue;
        }
        if raw_line.is_empty() || raw_line == "\r" {
            // Treat an empty unprefixed line as a blank context line, matching git add -p.
            lines.push(HunkLine {
                kind: HunkLineKind::Context,
                content: raw_line.as_bytes().to_vec(),
                has_newline: true,
            });
            continue;
        }
        let mut chars = raw_line.chars();
        let Some(prefix) = chars.next() else {
            continue;
        };
        let rest = chars.as_str();
        let kind = match prefix {
            ' ' => HunkLineKind::Context,
            '-' => HunkLineKind::Delete,
            '+' => HunkLineKind::Add,
            other => {
                return Err(CliError::Integrate(format!(
                    "edited hunk contains unexpected line prefix '{other}'"
                )));
            }
        };
        lines.push(HunkLine {
            kind,
            content: rest.as_bytes().to_vec(),
            has_newline: true,
        });
    }

    if lines.is_empty() {
        return Err(CliError::Integrate(
            "edited hunk is empty; nothing to apply".to_owned(),
        ));
    }

    if uniform_crlf {
        for line in &mut lines {
            if line.has_newline && !line.content.ends_with(b"\r") {
                line.content.push(b'\r');
            }
        }
    }

    let mut old_count = 0usize;
    let mut new_count = 0usize;
    for line in &lines {
        match line.kind {
            HunkLineKind::Context => {
                old_count = old_count.saturating_add(1);
                new_count = new_count.saturating_add(1);
            }
            HunkLineKind::Delete => {
                old_count = old_count.saturating_add(1);
            }
            HunkLineKind::Add => {
                new_count = new_count.saturating_add(1);
            }
        }
    }

    let header = format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@");
    Ok(Hunk {
        header,
        old_start,
        old_count,
        new_start,
        new_count,
        lines,
    })
}

fn parse_hunk_starts(header: &str) -> Option<(usize, usize)> {
    let inner = header.strip_prefix("@@ ")?;
    let end = inner.find(" @@")?;
    let range_part = inner.get(..end)?;
    let mut parts = range_part.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let old_start = old_part.split(',').next()?.parse::<usize>().ok()?;
    let new_start = new_part.split(',').next()?.parse::<usize>().ok()?;
    Some((old_start, new_start))
}

/// Opens `$EDITOR` on `hunk`, parses and recounts the result, and validates
/// that it applies cleanly to `base_bytes`.
///
/// Must be called while holding NO repository write lock.
pub(super) fn edit_hunk_in_editor(
    path: &[u8],
    hunk: &Hunk,
    base_bytes: &[u8],
    editor: &Result<InteractiveEditor, CliError>,
) -> Result<Hunk, CliError> {
    let spec = match editor {
        Ok(spec) => spec,
        Err(err) => return Err(CliError::Editor(err.to_string())),
    };
    let template = format_hunk_for_editor(path, hunk);
    let raw = prompt_raw_with(spec, "ord-hunk-edit.diff", &template)?;
    let edited = parse_edited_hunk(&raw, hunk)?;
    apply_hunks_exact(base_bytes, std::slice::from_ref(&edited)).map_err(|err| {
        CliError::Integrate(format!(
            "edited hunk does not apply cleanly ({}): {}",
            err.header, err.reason
        ))
    })?;
    Ok(edited)
}

/// Formats the bracketed prompt key list for an interactive hunk prompt.
pub(super) fn format_hunk_options(
    can_split: bool,
    can_back: bool,
    can_undo: bool,
    can_goto: bool,
) -> String {
    let mut opts = String::from("y,n");
    if can_split {
        opts.push_str(",s");
    }
    opts.push_str(",e");
    if can_back {
        opts.push_str(",k");
    }
    if can_goto {
        opts.push_str(",g");
    }
    if can_undo {
        opts.push_str(",u");
    }
    opts.push_str(",a,d,q,?");
    opts
}

fn plural_word(count: usize, singular: &'static str, plural: &'static str) -> &'static str {
    if count == 1 {
        singular
    } else {
        plural
    }
}

/// Formats the final `done:` or `quit:` selection summary line.
pub(super) fn format_selection_summary(
    selected_files: &[SelectedFile],
    quit: bool,
    eof: bool,
    style: Style,
) -> String {
    let mut accepted_hunks = 0usize;
    let mut skipped_hunks = 0usize;
    let mut accepted_files = 0usize;
    let mut skipped_files = 0usize;

    for file in selected_files {
        match file {
            SelectedFile::TextHunks {
                accepted, rejected, ..
            } => {
                accepted_hunks = accepted_hunks.saturating_add(accepted.len());
                skipped_hunks = skipped_hunks.saturating_add(rejected.len());
            }
            SelectedFile::WholeFile { accepted, .. } => {
                if *accepted {
                    accepted_files = accepted_files.saturating_add(1);
                } else {
                    skipped_files = skipped_files.saturating_add(1);
                }
            }
        }
    }

    let has_hunks = accepted_hunks.saturating_add(skipped_hunks) > 0;
    let has_whole_files = accepted_files.saturating_add(skipped_files) > 0;
    let body = match (has_hunks, has_whole_files) {
        (true, true) => format!(
            "{accepted_hunks} {} selected, {skipped_hunks} skipped; {accepted_files} {} selected, {skipped_files} skipped",
            plural_word(accepted_hunks, "hunk", "hunks"),
            plural_word(accepted_files, "file", "files"),
        ),
        (true, false) => format!(
            "{accepted_hunks} {} selected, {skipped_hunks} skipped",
            plural_word(accepted_hunks, "hunk", "hunks"),
        ),
        (false, true) => format!(
            "{accepted_files} {} selected, {skipped_files} skipped",
            plural_word(accepted_files, "file", "files"),
        ),
        (false, false) => "0 hunks selected, 0 skipped".to_owned(),
    };

    if eof {
        format!("\n{} {body}\n", style.warning("quit:"))
    } else if quit {
        format!("{} {body}\n", style.warning("quit:"))
    } else {
        format!("{} {body}\n", style.ok("done:"))
    }
}

/// Resolves the effective `diff.syntax` preference for `repo` before dropping
/// the repository read lock ahead of interactive hunk prompting.
pub fn resolve_hunk_syntax_for_repo(
    repo: &Repo,
    ctx: &RunContext,
) -> Result<DiffSyntaxMode, CliError> {
    let prefs = ctx.layered_preferences(Some(repo.dir()))?;
    resolve_diff_syntax(None, &prefs)
}

pub(super) fn write_text<W: Write>(writer: &mut W, text: &str) -> Result<(), CliError> {
    writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|source| CliError::io(std::path::Path::new("<stdout>"), source))
}

pub(super) fn is_regular(kind: pqvcs_kernel::history::EntryKind) -> bool {
    matches!(
        kind,
        pqvcs_kernel::history::EntryKind::File | pqvcs_kernel::history::EntryKind::Executable
    )
}

pub(super) fn kind_label(kind: pqvcs_kernel::history::EntryKind) -> &'static str {
    use pqvcs_kernel::history::EntryKind;
    match kind {
        EntryKind::File => "file (100644)",
        EntryKind::Executable => "executable (100755)",
        EntryKind::Symlink => "symlink (120000)",
        EntryKind::Directory => "directory",
        EntryKind::Submodule => "submodule (160000)",
        EntryKind::Conflict => "conflict",
    }
}

#[cfg(test)]
mod tests;
