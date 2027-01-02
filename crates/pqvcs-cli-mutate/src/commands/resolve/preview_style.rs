//! Semantic ANSI styling for bounded inline diff3 conflict previews.

use pqvcs_cli_engine::commands::diff_core::{
    detect_language, highlight_escaped_line_with_base, Language,
};

use crate::term::Style;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreviewSection {
    Context,
    Current,
    Base,
    Other,
    MultiSide,
    MultiBase,
}

/// Applies semantic ANSI styles to an already-escaped inline conflict preview
/// without language-specific syntax highlighting.
///
/// When `style` is disabled, returns `plain` unchanged. When enabled, wraps
/// only exact substrings of `plain` so `strip_ansi(colored) == plain` holds
/// byte-for-byte.
#[cfg(test)]
pub(super) fn style_preview(plain: &str, style: Style) -> String {
    style_preview_with_language(plain, None, style)
}

/// Applies semantic ANSI styles and language-aware syntax highlighting (when
/// `path` maps to a built-in [`Language`]) to an already-escaped inline
/// conflict preview.
///
/// Conflict-side tinting is preserved on plain tokens while syntax tokens use
/// `Style::syntax_*`. When `style` is disabled, returns `plain` unchanged.
/// Guarantees `strip_ansi(colored) == plain` byte-for-byte.
pub(super) fn style_preview_for_path(plain: &str, path: &[u8], style: Style) -> String {
    style_preview_with_language(plain, detect_language(path), style)
}

fn style_preview_with_language(plain: &str, language: Option<Language>, style: Style) -> String {
    if !style.is_enabled() {
        return plain.to_owned();
    }
    let mut out = String::with_capacity(plain.len());
    let mut section = PreviewSection::Context;
    for raw_line in plain.split_inclusive('\n') {
        let (line, newline) = match raw_line.strip_suffix('\n') {
            Some(stripped) => (stripped, "\n"),
            None => (raw_line, ""),
        };
        if line.starts_with("@@ ") && line.ends_with(" @@") {
            out.push_str(&style.branch_badge(line));
            out.push_str(newline);
            continue;
        }
        if line.starts_with("...") {
            out.push_str(&style.dim(line));
            out.push_str(newline);
            continue;
        }
        if line.starts_with('(') && line.ends_with(": inline text preview unavailable)") {
            out.push_str(&style.warning(line));
            out.push_str(newline);
            continue;
        }

        let (gutter, content) = split_line_number_gutter(line);
        if let Some(num_part) = gutter {
            out.push_str(&style.line_number(num_part));
            out.push_str(&style.dim(" | "));
        }

        if is_open_marker(content) {
            section = if content.starts_with("<<<<<<< conflict (") {
                PreviewSection::Context
            } else {
                PreviewSection::Current
            };
            out.push_str(&style.conflict(content));
        } else if is_close_marker(content) {
            section = PreviewSection::Context;
            out.push_str(&style.conflict(content));
        } else if is_base_marker(content) {
            section = PreviewSection::Base;
            out.push_str(&style.warning(content));
        } else if content == "=======" {
            section = PreviewSection::Other;
            out.push_str(&style.warning(content));
        } else if content.starts_with("+++++++ side ") {
            section = PreviewSection::MultiSide;
            out.push_str(&style.branch_badge(content));
        } else if content.starts_with("------- base ") {
            section = PreviewSection::MultiBase;
            out.push_str(&style.warning(content));
        } else {
            let styled_content = match section {
                PreviewSection::Context => {
                    highlight_escaped_line_with_base(content, language, style, str::to_owned)
                }
                PreviewSection::Current | PreviewSection::MultiSide => {
                    highlight_escaped_line_with_base(content, language, style, |s| style.added(s))
                }
                PreviewSection::Base | PreviewSection::MultiBase => {
                    highlight_escaped_line_with_base(content, language, style, |s| style.dim(s))
                }
                PreviewSection::Other => {
                    highlight_escaped_line_with_base(content, language, style, |s| {
                        style.timestamp(s)
                    })
                }
            };
            out.push_str(&styled_content);
        }
        out.push_str(newline);
    }
    out
}

fn split_line_number_gutter(line: &str) -> (Option<&str>, &str) {
    if let Some((num_part, rest)) = line.split_once(" | ")
        && !num_part.is_empty()
        && num_part.bytes().all(|b| b == b' ' || b.is_ascii_digit())
        && num_part.bytes().any(|b| b.is_ascii_digit())
    {
        return (Some(num_part), rest);
    }
    (None, line)
}

fn is_open_marker(line: &str) -> bool {
    line == "<<<<<<< current"
        || line == "<<<<<<< ours"
        || line == "<<<<<<< ours (destination)"
        || (line.starts_with("<<<<<<< conflict (") && line.ends_with(" sides)"))
}

fn is_base_marker(line: &str) -> bool {
    line == "||||||| after agent run" || line == "||||||| base"
}

fn is_close_marker(line: &str) -> bool {
    line == ">>>>>>> before agent run"
        || line == ">>>>>>> theirs"
        || line == ">>>>>>> theirs (rebased)"
        || line == ">>>>>>> conflict ends"
}
