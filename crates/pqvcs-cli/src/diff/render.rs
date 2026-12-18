//! Renderers for unified diffs, `--stat` histograms, and `--name-status`.

use std::fmt::Write as _;

use crate::display::escape;

use super::myers::{EditOp, Hunk};
use super::{DiffBody, DiffOptions, FileChangeKind, FileDiff};

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_RED: &str = "\x1b[31m";
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_CYAN: &str = "\x1b[36m";

/// Maximum histogram width in columns for `--stat`.
const STAT_BAR_WIDTH: usize = 40;

/// Renders a slice of [`FileDiff`]s as unified diff patches.
pub fn render_unified(diffs: &[FileDiff], opts: &DiffOptions) -> String {
    let mut out = String::new();
    for diff in diffs {
        render_file_unified(&mut out, diff, opts.color);
    }
    out
}

/// Renders a slice of [`FileDiff`]s as a `--stat` summary with histogram bars.
pub fn render_stat(diffs: &[FileDiff], opts: &DiffOptions) -> String {
    if diffs.is_empty() {
        return String::new();
    }

    let escaped_paths: Vec<String> = diffs.iter().map(|d| escape(&d.path)).collect();
    let max_path_len = escaped_paths
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .min(60);

    let max_changes = diffs
        .iter()
        .map(|d| d.stats.insertions.saturating_add(d.stats.deletions))
        .max()
        .unwrap_or(0);

    let mut out = String::new();
    let mut total_insertions: usize = 0;
    let mut total_deletions: usize = 0;

    for (diff, escaped_path) in diffs.iter().zip(escaped_paths.iter()) {
        let pad = max_path_len.saturating_sub(escaped_path.len());
        let _ = write!(out, " {escaped_path}{:pad$} | ", "");

        if let Some((old_len, new_len)) = diff.stats.binary {
            let _ = writeln!(out, "Bin {old_len} -> {new_len} bytes");
            continue;
        }

        let ins = diff.stats.insertions;
        let del = diff.stats.deletions;
        total_insertions = total_insertions.saturating_add(ins);
        total_deletions = total_deletions.saturating_add(del);
        let total = ins.saturating_add(del);

        if total == 0 {
            let _ = writeln!(out, "0");
            continue;
        }

        let _ = write!(out, "{total:>5} ");
        let (plus_cols, minus_cols) = scale_bar(ins, del, max_changes);
        if plus_cols > 0 {
            if opts.color {
                out.push_str(ANSI_GREEN);
            }
            for _ in 0..plus_cols {
                out.push('+');
            }
            if opts.color {
                out.push_str(ANSI_RESET);
            }
        }
        if minus_cols > 0 {
            if opts.color {
                out.push_str(ANSI_RED);
            }
            for _ in 0..minus_cols {
                out.push('-');
            }
            if opts.color {
                out.push_str(ANSI_RESET);
            }
        }
        out.push('\n');
    }

    let file_count = diffs.len();
    let _ = write!(
        out,
        " {file_count} {} changed",
        if file_count == 1 { "file" } else { "files" }
    );
    if total_insertions > 0 {
        let _ = write!(
            out,
            ", {total_insertions} {}(+)",
            if total_insertions == 1 {
                "insertion"
            } else {
                "insertions"
            }
        );
    }
    if total_deletions > 0 {
        let _ = write!(
            out,
            ", {total_deletions} {}(-)",
            if total_deletions == 1 {
                "deletion"
            } else {
                "deletions"
            }
        );
    }
    out.push('\n');
    out
}

/// Renders a slice of [`FileDiff`]s in `--name-status` format (`<CODE>\t<path>`).
pub fn render_name_status(diffs: &[FileDiff]) -> String {
    let mut out = String::new();
    for diff in diffs {
        let code = match diff.kind {
            FileChangeKind::Added => 'A',
            FileChangeKind::Deleted => 'D',
            FileChangeKind::Modified | FileChangeKind::ModeChanged => 'M',
            FileChangeKind::KindChanged => 'T',
            FileChangeKind::Conflict => 'U',
        };
        let _ = writeln!(out, "{code}\t{}", escape(&diff.path));
    }
    out
}

fn scale_bar(ins: usize, del: usize, max_changes: usize) -> (usize, usize) {
    let total = ins.saturating_add(del);
    if total == 0 || max_changes == 0 {
        return (0, 0);
    }
    if max_changes <= STAT_BAR_WIDTH {
        return (ins, del);
    }
    let scale = |count: usize| -> usize {
        if count == 0 {
            return 0;
        }
        let scaled = count
            .saturating_mul(STAT_BAR_WIDTH)
            .checked_div(max_changes)
            .unwrap_or(0);
        scaled.max(1)
    };
    (scale(ins), scale(del))
}

fn render_file_unified(out: &mut String, diff: &FileDiff, color: bool) {
    let path = escape(&diff.path);

    if color {
        out.push_str(ANSI_BOLD);
    }
    let _ = writeln!(out, "diff --git a/{path} b/{path}");

    match (diff.old_mode, diff.new_mode) {
        (None, Some(new_mode)) => {
            let _ = writeln!(out, "new file mode {new_mode}");
        }
        (Some(old_mode), None) => {
            let _ = writeln!(out, "deleted file mode {old_mode}");
        }
        (Some(old_mode), Some(new_mode)) if old_mode != new_mode => {
            let _ = writeln!(out, "old mode {old_mode}");
            let _ = writeln!(out, "new mode {new_mode}");
        }
        _ => {}
    }

    match &diff.body {
        DiffBody::ModeOnly => {
            if color {
                out.push_str(ANSI_RESET);
            }
        }
        DiffBody::Binary => {
            if color {
                out.push_str(ANSI_RESET);
            }
            let old_label = if diff.old_mode.is_some() {
                format!("a/{path}")
            } else {
                "/dev/null".to_owned()
            };
            let new_label = if diff.new_mode.is_some() {
                format!("b/{path}")
            } else {
                "/dev/null".to_owned()
            };
            let _ = writeln!(out, "Binary files {old_label} and {new_label} differ");
        }
        DiffBody::Notice(message) => {
            if color {
                out.push_str(ANSI_RESET);
            }
            let _ = writeln!(out, "{message}");
        }
        DiffBody::Text {
            old_bytes,
            new_bytes,
            context,
        } => {
            let old_lines = super::myers::split_lines(old_bytes);
            let new_lines = super::myers::split_lines(new_bytes);
            let ops = super::myers::diff_lines(&old_lines, &new_lines);
            let hunks = super::myers::group_hunks(&ops, *context);

            if hunks.is_empty() {
                if color {
                    out.push_str(ANSI_RESET);
                }
                return;
            }

            let old_header = if diff.old_mode.is_some() {
                format!("a/{path}")
            } else {
                "/dev/null".to_owned()
            };
            let new_header = if diff.new_mode.is_some() {
                format!("b/{path}")
            } else {
                "/dev/null".to_owned()
            };
            let _ = writeln!(out, "--- {old_header}");
            let _ = writeln!(out, "+++ {new_header}");
            if color {
                out.push_str(ANSI_RESET);
            }

            for hunk in &hunks {
                render_hunk(out, hunk, color);
            }
        }
    }
}

fn render_hunk(out: &mut String, hunk: &Hunk<'_>, color: bool) {
    if color {
        out.push_str(ANSI_CYAN);
    }
    let _ = writeln!(
        out,
        "@@ -{} +{} @@",
        format_range(hunk.old_start, hunk.old_count),
        format_range(hunk.new_start, hunk.new_count),
    );
    if color {
        out.push_str(ANSI_RESET);
    }

    for op in &hunk.ops {
        let (prefix, line, line_color) = match op {
            EditOp::Equal(line) => (' ', *line, None),
            EditOp::Delete(line) => ('-', *line, Some(ANSI_RED)),
            EditOp::Insert(line) => ('+', *line, Some(ANSI_GREEN)),
        };

        let has_nl = line.ends_with(b"\n");
        let body = if has_nl {
            line.get(..line.len().saturating_sub(1)).unwrap_or_default()
        } else {
            line
        };

        if color {
            if let Some(c) = line_color {
                out.push_str(c);
            }
        }
        out.push(prefix);
        push_sanitized_line(out, body);
        if color && line_color.is_some() {
            out.push_str(ANSI_RESET);
        }
        out.push('\n');

        if !has_nl {
            out.push_str("\\ No newline at end of file\n");
        }
    }
}

fn format_range(start: usize, count: usize) -> String {
    if count == 1 {
        format!("{start}")
    } else {
        format!("{start},{count}")
    }
}

/// Appends `bytes` to `out` without emitting raw terminal control sequences.
/// Valid UTF-8 non-control characters and `\t` are preserved verbatim; ASCII
/// control bytes (`< 0x20` except `\t`, and `0x7f`), C1 control characters
/// (`U+0080..=U+009F`), and invalid UTF-8 bytes are escaped as `\xHH`.
fn push_sanitized_line(out: &mut String, bytes: &[u8]) {
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                push_sanitized_str(out, valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if let Some(prefix) = rest.get(..valid_len) {
                    if let Ok(valid) = std::str::from_utf8(prefix) {
                        push_sanitized_str(out, valid);
                    }
                }
                let invalid_len = err
                    .error_len()
                    .unwrap_or(rest.len().saturating_sub(valid_len));
                let invalid_end = valid_len.saturating_add(invalid_len);
                if let Some(bad) = rest.get(valid_len..invalid_end) {
                    for &b in bad {
                        let _ = write!(out, "\\x{b:02x}");
                    }
                }
                rest = rest.get(invalid_end..).unwrap_or_default();
            }
        }
    }
}

fn push_sanitized_str(out: &mut String, text: &str) {
    for ch in text.chars() {
        if ch == '\t' || (!ch.is_control()) {
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
}
