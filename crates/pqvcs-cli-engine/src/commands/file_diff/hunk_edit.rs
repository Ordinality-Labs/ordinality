//! Manual hunk editing (`e`) in `$EDITOR` for interactive hunk selection.
//!
//! Renders a single [`Hunk`] with instructions, launches the user's configured
//! editor while holding NO repository write lock, parses and recounts the
//! edited hunk, and validates it against `base_bytes` via [`apply_hunks_exact`].

use std::fmt::Write as _;

use super::hunk_select::SelectedFile;
use crate::commands::apply_core::hunk::apply_hunks_exact;
use crate::commands::apply_core::parser::{Hunk, HunkLine, HunkLineKind};
use crate::commands::editor::{prompt_raw_with, resolve_editor_command};
use crate::display::escape;
use crate::error::CliError;
use crate::term::Style;

const NO_NEWLINE_MARKER: &str = "\\ No newline at end of file";

/// Formats `hunk` for manual editing in `$EDITOR`.
pub(super) fn format_hunk_for_editor(path: &[u8], hunk: &Hunk) -> String {
    let mut out = String::new();
    let escaped_path = escape(path);
    let _ = writeln!(
        out,
        "# Manual hunk edit mode -- see bottom for a quick guide."
    );
    let _ = writeln!(out, "# --- a/{escaped_path}");
    let _ = writeln!(out, "# +++ b/{escaped_path}");
    let _ = writeln!(out, "{}", hunk.header);
    for line in &hunk.lines {
        let prefix = match line.kind {
            HunkLineKind::Context => ' ',
            HunkLineKind::Delete => '-',
            HunkLineKind::Add => '+',
        };
        let content = String::from_utf8_lossy(&line.content);
        let _ = writeln!(out, "{prefix}{content}");
        if !line.has_newline {
            let _ = writeln!(out, "{NO_NEWLINE_MARKER}");
        }
    }
    out.push_str(
        "# ---\n\
         # To remove '-' lines, make them ' ' lines (context).\n\
         # To remove '+' lines, delete them.\n\
         # Lines starting with '#' will be removed.\n\
         # If the patch applies cleanly, the edited hunk will immediately be\n\
         # marked for selection.\n",
    );
    out
}

/// Parses an edited hunk text back into a recounted [`Hunk`].
pub(super) fn parse_edited_hunk(raw: &str, original: &Hunk) -> Result<Hunk, CliError> {
    let mut lines: Vec<HunkLine> = Vec::new();
    let mut old_start = original.old_start;
    let mut new_start = original.new_start;
    let mut saw_header = false;

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with("@@ ") && !saw_header {
            saw_header = true;
            if let Some((parsed_old, parsed_new)) = parse_hunk_starts(line) {
                old_start = parsed_old;
                new_start = parsed_new;
            }
            continue;
        }
        if line == NO_NEWLINE_MARKER {
            let Some(prev) = lines.last_mut() else {
                return Err(CliError::Integrate(
                    "edited hunk has '\\ No newline at end of file' before any line".to_owned(),
                ));
            };
            prev.has_newline = false;
            continue;
        }
        if line.is_empty() {
            // Treat an empty unprefixed line as a blank context line, matching git add -p.
            lines.push(HunkLine {
                kind: HunkLineKind::Context,
                content: Vec::new(),
                has_newline: true,
            });
            continue;
        }
        let mut chars = line.chars();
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
) -> Result<Hunk, CliError> {
    let spec = resolve_editor_command()?;
    let template = format_hunk_for_editor(path, hunk);
    let raw = prompt_raw_with(&spec, "ord-hunk-edit.diff", &template)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::file_diff::{diff_text_hunks, DEFAULT_CONTEXT_LINES};

    #[test]
    fn parse_edited_hunk_recounts_and_applies_cleanly() {
        let before = b"a\nb\nc\nd\n";
        let after = b"a\nB1\nB2\nc\nd\n";
        let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
        assert_eq!(hunks.len(), 1);

        let template = format_hunk_for_editor(b"demo.txt", &hunks[0]);
        // Drop the "+B2" line from the formatted hunk.
        let edited_text: String = template
            .lines()
            .filter(|l| *l != "+B2")
            .map(|l| format!("{l}\n"))
            .collect();

        let edited = parse_edited_hunk(&edited_text, &hunks[0]).unwrap();
        assert_eq!(edited.old_count, 4);
        assert_eq!(edited.new_count, 4);
        assert_eq!(
            apply_hunks_exact(before, &[edited]).unwrap(),
            b"a\nB1\nc\nd\n"
        );
    }

    #[test]
    fn parse_edited_hunk_rejects_invalid_prefix() {
        let before = b"a\nb\n";
        let after = b"a\nB\n";
        let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
        let err = parse_edited_hunk("@@ -1,2 +1,2 @@\n!bad line\n", &hunks[0]).unwrap_err();
        assert!(err.to_string().contains("unexpected line prefix"), "{err}");
    }
}
