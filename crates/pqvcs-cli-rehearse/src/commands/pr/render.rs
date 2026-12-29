//! Shared semantic styling and terminal-safe sanitization helpers for `ord pr`.

use crate::display::{escape, escape_preserving_tabs};
use crate::term::Style;

/// Sanitizes a multi-line untrusted text block (such as a PR/MR body),
/// preserving line breaks (`\n`) and horizontal tabs (`\t`) while escaping
/// C0/C1 controls, ANSI escape sequences, `\r`, and Unicode bidirectional
/// overrides on each line.
pub(super) fn sanitize_multiline(text: &str) -> String {
    text.split('\n')
        .map(|line| escape_preserving_tabs(line.as_bytes()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Escapes each argument of a planned forge command and joins them with spaces.
pub(super) fn escape_command(cmd: &[String]) -> String {
    cmd.iter()
        .map(|arg| escape(arg.as_bytes()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Styles a `<PR|MR> #<number>` identifier with [`Style::revision_id_unique`].
pub(super) fn style_pr_id(style: Style, label: &str, number: u64) -> String {
    style.revision_id_unique(&format!("{label} #{number}"))
}

/// Styles a padded `<PR|MR> #<number>` identifier for `ord pr list` rows while
/// keeping identical plain-text alignment.
pub(super) fn style_pr_id_padded(style: Style, label: &str, number: u64) -> String {
    style.revision_id_unique(&format!("{label} #{number:<5}"))
}

/// Styles a pull/merge request state token (`OPEN`, `DRAFT`, `MERGED`, `CLOSED`, …)
/// after escaping untrusted bytes.
pub(super) fn style_request_state(style: Style, state: &str, is_draft: bool) -> String {
    let escaped = escape(state.as_bytes());
    paint_request_state(style, &escaped, state, is_draft)
}

/// Styles a bracketed `[STATE]` badge for pull/merge request list and status rows.
pub(super) fn style_state_badge(style: Style, state: &str, is_draft: bool) -> String {
    let badge = format!("[{}]", escape(state.as_bytes()));
    paint_request_state(style, &badge, state, is_draft)
}

fn paint_request_state(style: Style, text: &str, state: &str, is_draft: bool) -> String {
    if is_draft {
        return style.dim(text);
    }
    match state.trim().to_ascii_uppercase().as_str() {
        "OPEN" | "OPENED" => style.ok(text),
        "DRAFT" => style.dim(text),
        "MERGED" => style.kind_changed(text),
        "CLOSED" => style.deleted(text),
        _ => style.dim(text),
    }
}

/// Styles a bracketed `[STATE]` badge for a CI check using [`CheckStatus::bucket`],
/// mapping passing, failing, pending, and skipped/other buckets distinctly to
/// `ok`, `conflict`, `warning`, and `dim`.
pub(super) fn style_check_badge(style: Style, bucket: &str, state: &str) -> String {
    let badge = format!("[{}]", escape(state.as_bytes()));
    let key = if bucket.trim().is_empty() {
        state.trim()
    } else {
        bucket.trim()
    };
    match key.to_ascii_lowercase().as_str() {
        "pass" | "passed" | "success" => style.ok(&badge),
        "fail" | "failed" | "failure" | "error" | "timed_out" | "action_required" => {
            style.conflict(&badge)
        }
        "pending" | "running" | "queued" | "in_progress" | "waiting" => style.warning(&badge),
        _ => style.dim(&badge),
    }
}

/// Escapes and styles a branch reference with [`Style::branch_badge`].
pub(super) fn style_branch(style: Style, name: &str) -> String {
    style.branch_badge(&escape(name.as_bytes()))
}

/// Formats `base <- head` with escaped, branch-styled refs.
pub(super) fn style_refs_left(style: Style, base_ref: &str, head_ref: &str) -> String {
    format!(
        "{} <- {}",
        style_branch(style, base_ref),
        style_branch(style, head_ref)
    )
}

/// Formats `head -> base` with escaped, branch-styled refs.
pub(super) fn style_refs_right(style: Style, head_ref: &str, base_ref: &str) -> String {
    format!(
        "{} -> {}",
        style_branch(style, head_ref),
        style_branch(style, base_ref)
    )
}
