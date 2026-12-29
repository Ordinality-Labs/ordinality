//! Argument parsing and heuristic function-bound resolution for `ord log -L`.

use std::path::Path;

use pqvcs_cli_engine::commands::file_diff::is_hunk_context_line;
use pqvcs_cli_engine::commands::file_search::PatternMatcher;

use super::super::super::tree_path;
use super::project::LineInterval;
use crate::error::CliError;
use crate::repo::Repo;

/// Parsed `-L` specification targeting a file at the starting revision.
#[derive(Debug)]
pub(crate) struct LineRangeSpec {
    /// Original raw `-L` string for diagnostics.
    pub(crate) raw: String,
    /// Repo-relative path segments (normalized via `tree_path::repo_names`).
    pub(crate) segments: Vec<Vec<u8>>,
    /// Display path (`/`-joined).
    pub(crate) path_display: String,
    /// Line or function selector.
    pub(crate) selector: LineRangeSelector,
}

/// Line selector within a `-L` specification.
#[derive(Debug)]
pub(crate) enum LineRangeSelector {
    /// Inclusive 1-based numeric range `START..=END`.
    Lines { start: usize, end: usize },
    /// Heuristic function, type, or heading pattern `:FUNC:FILE`.
    Func {
        pattern: String,
        matcher: PatternMatcher,
    },
}

/// Parses one `-L` argument in `START,END:FILE`, `START,+COUNT:FILE`, or
/// `:FUNC:FILE` format and resolves `FILE` to repo-relative path segments.
pub(crate) fn parse_line_range_spec(
    raw: &str,
    repo: &Repo,
    work_dir: &Path,
) -> Result<LineRangeSpec, CliError> {
    let (selector, file_str) = if let Some(rest) = raw.strip_prefix(':') {
        let (pattern, file_str) = split_func_and_file(rest).ok_or_else(|| {
            CliError::InvalidUsage(format!(
                "invalid -L specification '{raw}': expected :FUNC:FILE"
            ))
        })?;
        if pattern.is_empty() {
            return Err(CliError::InvalidUsage(format!(
                "invalid -L specification '{raw}': function pattern must not be empty"
            )));
        }
        if file_str.is_empty() {
            return Err(CliError::InvalidUsage(format!(
                "invalid -L specification '{raw}': file path must not be empty"
            )));
        }
        let matcher = PatternMatcher::compile(pattern, false, false).map_err(|err| {
            CliError::InvalidUsage(format!("invalid -L function pattern '{pattern}': {err}"))
        })?;
        (
            LineRangeSelector::Func {
                pattern: pattern.to_owned(),
                matcher,
            },
            file_str,
        )
    } else {
        let (range_str, file_str) = raw.split_once(':').ok_or_else(|| {
            CliError::InvalidUsage(format!(
                "invalid -L specification '{raw}': expected START,END:FILE, START,+COUNT:FILE, or :FUNC:FILE"
            ))
        })?;
        if file_str.is_empty() {
            return Err(CliError::InvalidUsage(format!(
                "invalid -L specification '{raw}': file path must not be empty"
            )));
        }
        let (start, end) = parse_numeric_range(range_str, raw)?;
        (LineRangeSelector::Lines { start, end }, file_str)
    };

    let segments = tree_path::repo_names(
        repo.root(),
        work_dir,
        Path::new(file_str),
        repo.config().name_folding(),
    )
    .map_err(|err| CliError::InvalidUsage(format!("invalid -L path '{file_str}': {err}")))?;
    let path_display = String::from_utf8_lossy(&segments.join(&b'/')).into_owned();

    Ok(LineRangeSpec {
        raw: raw.to_owned(),
        segments,
        path_display,
        selector,
    })
}

/// Splits `FUNC:FILE` (after stripping the leading `:`), allowing `::` inside
/// `FUNC` (e.g. `Foo::bar:src/lib.rs`) and Windows drive letters (`C:\...`).
fn split_func_and_file(rest: &str) -> Option<(&str, &str)> {
    let bytes = rest.as_bytes();
    // Look for `:<drive>:\` or `:<drive>:/` first for Windows absolute paths.
    for idx in 0..bytes.len() {
        if bytes.get(idx) == Some(&b':')
            && bytes
                .get(idx.saturating_add(1))
                .is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(idx.saturating_add(2)) == Some(&b':')
            && matches!(bytes.get(idx.saturating_add(3)), Some(b'\\' | b'/'))
        {
            let func = rest.get(..idx)?;
            let file = rest.get(idx.saturating_add(1)..)?;
            return Some((func, file));
        }
    }
    let sep = rest.rfind(':')?;
    let func = rest.get(..sep)?;
    let file = rest.get(sep.saturating_add(1)..)?;
    Some((func, file))
}

fn parse_numeric_range(range_str: &str, raw: &str) -> Result<(usize, usize), CliError> {
    let (start_str, end_str) = range_str.split_once(',').ok_or_else(|| {
        CliError::InvalidUsage(format!(
            "invalid -L specification '{raw}': expected START,END:FILE or START,+COUNT:FILE"
        ))
    })?;
    let start: usize = start_str.parse().map_err(|_| {
        CliError::InvalidUsage(format!(
            "invalid -L specification '{raw}': start line must be a positive integer"
        ))
    })?;
    if start == 0 {
        return Err(CliError::InvalidUsage(format!(
            "invalid -L specification '{raw}': line numbers are 1-based (start must be >= 1)"
        )));
    }
    if let Some(count_str) = end_str.strip_prefix('+') {
        let count: usize = count_str.parse().map_err(|_| {
            CliError::InvalidUsage(format!(
                "invalid -L specification '{raw}': line count after '+' must be a positive integer"
            ))
        })?;
        if count == 0 {
            return Err(CliError::InvalidUsage(format!(
                "invalid -L specification '{raw}': line count must be >= 1"
            )));
        }
        let end = start.checked_add(count.saturating_sub(1)).ok_or_else(|| {
            CliError::InvalidUsage(format!(
                "invalid -L specification '{raw}': line range overflows"
            ))
        })?;
        return Ok((start, end));
    }
    let end: usize = end_str.parse().map_err(|_| {
        CliError::InvalidUsage(format!(
            "invalid -L specification '{raw}': end line must be a positive integer or +COUNT"
        ))
    })?;
    if end == 0 {
        return Err(CliError::InvalidUsage(format!(
            "invalid -L specification '{raw}': line numbers are 1-based (end must be >= 1)"
        )));
    }
    if end < start {
        return Err(CliError::InvalidUsage(format!(
            "invalid -L specification '{raw}': end line ({end}) must be >= start line ({start})"
        )));
    }
    Ok((start, end))
}

/// Resolves a [`LineRangeSpec`] against `lines` (0-indexed raw lines of the file
/// at the starting revision), returning a 0-based half-open [`LineInterval`].
pub(crate) fn resolve_spec_interval(
    spec: &LineRangeSpec,
    lines: &[&[u8]],
) -> Result<LineInterval, CliError> {
    if lines.is_empty() {
        return Err(CliError::InvalidUsage(format!(
            "cannot trace '{}': file '{}' is empty at the starting revision",
            spec.raw, spec.path_display
        )));
    }
    match &spec.selector {
        LineRangeSelector::Lines { start, end } => {
            if *start > lines.len() || *end > lines.len() {
                return Err(CliError::InvalidUsage(format!(
                    "line range {start},{end} is out of bounds for '{}' ({} lines)",
                    spec.path_display,
                    lines.len()
                )));
            }
            Ok(LineInterval::new(start.saturating_sub(1), *end))
        }
        LineRangeSelector::Func { pattern, matcher } => resolve_func_bounds(lines, matcher)
            .ok_or_else(|| {
                CliError::InvalidUsage(format!(
                    "no function, type, or heading matching '{pattern}' found in '{}'",
                    spec.path_display
                ))
            }),
    }
}

/// Locates the first declaration line matching `matcher` (as classified by
/// [`is_hunk_context_line`]) and computes its enclosing block bounds as a
/// 0-based half-open [`LineInterval`].
pub(crate) fn resolve_func_bounds(
    lines: &[&[u8]],
    matcher: &PatternMatcher,
) -> Option<LineInterval> {
    let mut start_idx: Option<usize> = None;
    for (idx, raw) in lines.iter().enumerate() {
        if !is_hunk_context_line(raw) {
            continue;
        }
        let no_nl = strip_line_ending(raw);
        if matcher.is_match(no_nl) {
            start_idx = Some(idx);
            break;
        }
    }
    let start = start_idx?;
    let first_raw = lines.get(start)?;
    let first_text = String::from_utf8_lossy(strip_line_ending(first_raw));

    // Case 1: Markdown ATX heading (`#`..`######` at column 0).
    if let Some(level) = markdown_heading_level(&first_text) {
        let mut end = lines.len();
        for (idx, raw) in lines.iter().enumerate().skip(start.saturating_add(1)) {
            let text = String::from_utf8_lossy(strip_line_ending(raw));
            if let Some(next_level) = markdown_heading_level(&text)
                && next_level <= level
            {
                end = idx;
                break;
            }
        }
        let trimmed_end = trim_trailing_blank_lines(lines, start, end);
        return Some(LineInterval::new(start, trimmed_end));
    }

    let base_indent = leading_indent(&first_text);

    // Case 2: Scan forward to distinguish brace-delimited, single-line `;`,
    // and indentation-delimited blocks.
    let mut brace_depth: usize = 0;
    let mut saw_open_brace = false;

    for (idx, raw) in lines.iter().enumerate().skip(start) {
        let text = String::from_utf8_lossy(strip_line_ending(raw));
        let trimmed = text.trim();

        if idx > start
            && !saw_open_brace
            && !trimmed.is_empty()
            && is_hunk_context_line(raw)
            && leading_indent(&text) <= base_indent
        {
            let trimmed_end = trim_trailing_blank_lines(lines, start, idx);
            return Some(LineInterval::new(start, trimmed_end));
        }

        let (opens, closes) = count_braces_in_line(&text);
        if opens > 0 {
            saw_open_brace = true;
        }
        brace_depth = brace_depth.saturating_add(opens);
        if saw_open_brace {
            if closes >= brace_depth {
                return Some(LineInterval::new(start, idx.saturating_add(1)));
            }
            brace_depth = brace_depth.saturating_sub(closes);
            continue;
        }

        // Single-line / semicolon-terminated declaration (e.g. `type Foo = Bar;`).
        if trimmed.ends_with(';') {
            return Some(LineInterval::new(start, idx.saturating_add(1)));
        }

        // Indentation-delimited header (e.g. Python `def foo(...):` / `class Bar:`).
        if trimmed.ends_with(':') {
            let body_end = scan_indented_block_end(lines, idx.saturating_add(1), base_indent);
            let trimmed_end = trim_trailing_blank_lines(lines, start, body_end);
            return Some(LineInterval::new(start, trimmed_end));
        }
    }

    let trimmed_end = trim_trailing_blank_lines(lines, start, lines.len());
    Some(LineInterval::new(start, trimmed_end))
}

fn strip_line_ending(raw: &[u8]) -> &[u8] {
    let no_lf = raw.strip_suffix(b"\n").unwrap_or(raw);
    no_lf.strip_suffix(b"\r").unwrap_or(no_lf)
}

fn markdown_heading_level(line: &str) -> Option<usize> {
    if !line.starts_with('#') {
        return None;
    }
    let hashes = line.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = line.get(hashes..)?;
    if rest.starts_with(' ') && !rest.trim().is_empty() {
        Some(hashes)
    } else {
        None
    }
}

fn leading_indent(line: &str) -> usize {
    let mut width = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => width = width.saturating_add(1),
            b'\t' => width = width.saturating_add(4),
            _ => break,
        }
    }
    width
}

fn scan_indented_block_end(lines: &[&[u8]], body_start: usize, base_indent: usize) -> usize {
    for (idx, raw) in lines.iter().enumerate().skip(body_start) {
        let text = String::from_utf8_lossy(strip_line_ending(raw));
        if text.trim().is_empty() {
            continue;
        }
        if leading_indent(&text) <= base_indent {
            return idx;
        }
    }
    lines.len()
}

fn trim_trailing_blank_lines(lines: &[&[u8]], start: usize, mut end: usize) -> usize {
    let min_end = start.saturating_add(1);
    while end > min_end {
        let prev = end.saturating_sub(1);
        let is_blank = lines
            .get(prev)
            .is_some_and(|raw| strip_line_ending(raw).iter().all(u8::is_ascii_whitespace));
        if is_blank {
            end = prev;
        } else {
            break;
        }
    }
    end
}

/// Counts `{` and `}` outside simple quoted literals and `//` line comments.
fn count_braces_in_line(line: &str) -> (usize, usize) {
    let bytes = line.as_bytes();
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;

    while let Some(&b) = bytes.get(i) {
        if in_double {
            if b == b'\\' {
                i = i.saturating_add(2);
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if in_single {
            if b == b'\\' {
                i = i.saturating_add(2);
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if b == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
            break;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => {
                // Only treat `'` as a char literal if a closing `'` appears within 4 bytes
                // (avoids confusing Rust lifetimes like `'a` with char literals).
                let has_close = bytes
                    .get(i.saturating_add(1)..bytes.len().min(i.saturating_add(5)))
                    .is_some_and(|slice| slice.contains(&b'\''));
                if has_close {
                    in_single = true;
                }
            }
            b'{' => opens = opens.saturating_add(1),
            b'}' => closes = closes.saturating_add(1),
            _ => {}
        }
        i = i.saturating_add(1);
    }
    (opens, closes)
}
