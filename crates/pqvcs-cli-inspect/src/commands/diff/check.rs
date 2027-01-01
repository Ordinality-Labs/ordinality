//! Hygiene checks for `ord diff --check` (trailing whitespace, space-before-tab
//! indentation, and unresolved conflict markers on added text lines).

use std::fmt::Write as _;

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::wc::merge::contains_conflict_markers;
use pqvcs_cli_engine::commands::diff_core::FileDiff;

use crate::json::{JsonObject, JsonSink};

/// Classification of a hygiene issue detected by `ord diff --check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckIssueKind {
    /// Added line contains an unresolved diff3 or standard conflict marker.
    ConflictMarker,
    /// Added line has one or more spaces before a tab in leading indentation.
    SpaceBeforeTab,
    /// Added line ends with trailing space or tab characters.
    TrailingWhitespace,
}

impl CheckIssueKind {
    /// Stable machine-readable issue kind for JSON output.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ConflictMarker => "conflict_marker",
            Self::SpaceBeforeTab => "space_before_tab",
            Self::TrailingWhitespace => "trailing_whitespace",
        }
    }

    /// Concise human-readable diagnostic message for this issue kind.
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::ConflictMarker => "leftover conflict marker",
            Self::SpaceBeforeTab => "space before tab in indent",
            Self::TrailingWhitespace => "trailing whitespace",
        }
    }
}

/// One hygiene finding reported by `ord diff --check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckIssue {
    /// Escaped repository-relative path of the file containing the issue.
    pub(crate) path: String,
    /// 1-based line number in the target file.
    pub(crate) line: usize,
    /// Machine-readable issue classification.
    pub(crate) kind: CheckIssueKind,
    /// Human-readable diagnostic message.
    pub(crate) message: &'static str,
}

/// Scans added lines in a text [`FileDiff`] patch and appends any hygiene
/// findings to `out`. Binary files and non-text entries are skipped.
pub(crate) fn scan_file_diff_check_issues(entry: &FileDiff, out: &mut Vec<CheckIssue>) {
    if entry.binary || entry.insertions.is_none() {
        return;
    }
    let Some(patch) = entry.patch.as_deref() else {
        return;
    };

    let escaped_path = escape(&entry.path);
    let mut in_hunk = false;
    let mut new_line = 0usize;

    for raw_line in patch.lines() {
        if let Some(start) = parse_hunk_new_start(raw_line) {
            in_hunk = true;
            new_line = start;
            continue;
        }
        if !in_hunk {
            continue;
        }
        if let Some(added) = raw_line.strip_prefix('+') {
            if contains_conflict_markers(added.as_bytes()) {
                out.push(CheckIssue {
                    path: escaped_path.clone(),
                    line: new_line,
                    kind: CheckIssueKind::ConflictMarker,
                    message: CheckIssueKind::ConflictMarker.message(),
                });
            }
            if has_space_before_tab_indent(added) {
                out.push(CheckIssue {
                    path: escaped_path.clone(),
                    line: new_line,
                    kind: CheckIssueKind::SpaceBeforeTab,
                    message: CheckIssueKind::SpaceBeforeTab.message(),
                });
            }
            if has_trailing_whitespace(added) {
                out.push(CheckIssue {
                    path: escaped_path.clone(),
                    line: new_line,
                    kind: CheckIssueKind::TrailingWhitespace,
                    message: CheckIssueKind::TrailingWhitespace.message(),
                });
            }
            new_line = new_line.saturating_add(1);
        } else if raw_line.starts_with(' ') {
            new_line = new_line.saturating_add(1);
        } else if raw_line.starts_with('-') || raw_line.starts_with('\\') {
            // Deleted lines and "\ No newline at end of file" markers do not
            // advance the target file line counter.
        } else {
            in_hunk = false;
        }
    }
}

/// Renders check findings in `<path>:<line>: <message>` format.
pub(crate) fn render_check_issues(out: &mut String, issues: &[CheckIssue]) {
    for issue in issues {
        let _ = writeln!(out, "{}:{}: {}", issue.path, issue.line, issue.message);
    }
}

/// Appends additive `check_issues` and `check_summary` fields to a diff JSON
/// envelope payload object.
pub(crate) fn write_check_issues_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    issues: &[CheckIssue],
) {
    obj.field_array("check_issues", |arr| {
        for issue in issues {
            arr.object(|item| {
                item.field_str("path", &issue.path);
                item.field_u64("line", u64::try_from(issue.line).unwrap_or(u64::MAX));
                item.field_str("kind", issue.kind.as_str());
                item.field_str("message", issue.message);
            });
        }
    });
    obj.field_object("check_summary", |summary| {
        summary.field_u64("issues", u64::try_from(issues.len()).unwrap_or(u64::MAX));
    });
}

fn parse_hunk_new_start(line: &str) -> Option<usize> {
    let rest = line.strip_prefix("@@ ")?;
    let header = rest.split(" @@").next()?;
    let plus_token = header
        .split_whitespace()
        .find(|token: &&str| token.starts_with('+'))?;
    let digits = plus_token.strip_prefix('+')?.split(',').next()?;
    digits.parse::<usize>().ok()
}

fn has_trailing_whitespace(line: &str) -> bool {
    line.ends_with([' ', '\t'])
}

fn has_space_before_tab_indent(line: &str) -> bool {
    let mut saw_space = false;
    for byte in line.bytes() {
        match byte {
            b' ' => saw_space = true,
            b'\t' => {
                if saw_space {
                    return true;
                }
            }
            _ => break,
        }
    }
    false
}
