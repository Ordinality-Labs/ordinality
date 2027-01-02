//! Shared `\n`-delimited patch line splitting with `\ ` no-newline lookahead
//! and single trailing CR stripping for terminal diff renderers.

use crate::display::escape;
use crate::term::Style;

/// One `\n`-delimited line from a unified or word-diff patch paired with
/// whether the source line ended with a newline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchLine<'a> {
    /// Raw line slice with its terminating `\n` removed (any trailing `\r` is
    /// left intact for the caller to strip or preserve).
    pub text: &'a str,
    /// `true` when the line was terminated by `\n` and is not immediately
    /// followed by a `\ ` no-newline-at-end-of-file marker.
    pub has_newline: bool,
}

/// Iterator over [`PatchLine`] entries produced by [`split_patch_lines`].
#[derive(Debug)]
pub struct PatchLines<'a> {
    rest: &'a str,
}

impl<'a> Iterator for PatchLines<'a> {
    type Item = PatchLine<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let (line, terminated_by_lf, next_rest) = match self.rest.find('\n') {
            Some(idx) => {
                let line = self.rest.get(..idx).unwrap_or("");
                let after = self.rest.get(idx.saturating_add(1)..).unwrap_or("");
                (line, true, after)
            }
            None => (self.rest, false, ""),
        };
        self.rest = next_rest;
        let next_is_no_newline_marker = next_rest.starts_with("\\ ");
        Some(PatchLine {
            text: line,
            has_newline: terminated_by_lf && !next_is_no_newline_marker,
        })
    }
}

/// Iterates over `\n`-delimited lines in `text` without stripping `\r` before
/// `\n` (unlike [`str::lines`]), recording in [`PatchLine::has_newline`]
/// whether each line ended with `\n` and is not immediately followed by a
/// `\ ` no-newline marker.
pub fn split_patch_lines(text: &str) -> PatchLines<'_> {
    PatchLines { rest: text }
}

/// Strips at most one trailing `\r` from `text` when `has_newline` is `true`,
/// matching the CRLF display normalization used by `render_hunk_styled` and
/// `iter_blame_lines`.
pub fn strip_single_trailing_cr(text: &str, has_newline: bool) -> &str {
    if has_newline {
        text.strip_suffix('\r').unwrap_or(text)
    } else {
        text
    }
}

fn is_single_trailing_add_span(rest: &str) -> bool {
    let Some(after_open) = rest.strip_prefix("{+") else {
        return false;
    };
    let Some(close) = after_open.find("+}") else {
        return false;
    };
    after_open
        .get(close.saturating_add(2)..)
        .is_some_and(str::is_empty)
}

pub(super) fn render_word_diff_line_styled(
    out: &mut String,
    line: &str,
    has_newline: bool,
    style: Style,
) {
    let (mut rest, strip_inner_eol_cr) = if has_newline {
        match line.strip_suffix('\r') {
            Some(stripped) => (stripped, false),
            None => (line, true),
        }
    } else {
        (line, false)
    };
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
                    let after_close = after_open.get(close.saturating_add(2)..).unwrap_or("");
                    let raw_inner = after_open.get(..close).unwrap_or("");
                    let inner = strip_single_trailing_cr(
                        raw_inner,
                        strip_inner_eol_cr
                            && (after_close.is_empty() || is_single_trailing_add_span(after_close)),
                    );
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.deleted(&format!("[-{escaped}-]")));
                    rest = after_close;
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
                    let after_close = after_open.get(close.saturating_add(2)..).unwrap_or("");
                    let raw_inner = after_open.get(..close).unwrap_or("");
                    let inner = strip_single_trailing_cr(
                        raw_inner,
                        strip_inner_eol_cr && after_close.is_empty(),
                    );
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.deleted(&format!("[-{escaped}-]")));
                    rest = after_close;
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
                    let after_close = after_open.get(close.saturating_add(2)..).unwrap_or("");
                    let raw_inner = after_open.get(..close).unwrap_or("");
                    let inner = strip_single_trailing_cr(
                        raw_inner,
                        strip_inner_eol_cr && after_close.is_empty(),
                    );
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.added(&format!("{{+{escaped}+}}")));
                    rest = after_close;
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

pub(super) fn stat_markers(entry: &super::FileDiff) -> Vec<String> {
    use pqvcs_kernel::history::EntryKind;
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
    for (kind, label) in [
        (EntryKind::Symlink, "symlink"),
        (EntryKind::Conflict, "conflict"),
        (EntryKind::Directory, "directory"),
        (EntryKind::Submodule, "submodule"),
    ] {
        if entry.before_kind == Some(kind) || entry.after_kind == Some(kind) {
            markers.push(label.to_owned());
        }
    }
    markers
}
