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

/// Sanitizes a multi-line untrusted comment body by normalizing CRLF (`\r\n`)
/// line endings to LF (`\n`) before delegating to [`sanitize_multiline`].
///
/// Preserves `\n` and `\t` while still escaping bare mid-line or trailing `\r`,
/// ANSI escape sequences, C0/C1 controls, and Unicode bidirectional overrides.
pub(super) fn sanitize_multiline_comment(text: &str) -> String {
    if text.contains("\r\n") {
        sanitize_multiline(&text.replace("\r\n", "\n"))
    } else {
        sanitize_multiline(text)
    }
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

/// Styles an aggregate review decision (`APPROVED`, `CHANGES_REQUESTED`,
/// `REVIEW_REQUIRED`, or `none`) after escaping untrusted bytes.
pub(super) fn style_review_decision(style: Style, decision: Option<&str>) -> String {
    let Some(raw) = decision else {
        return style.dim("none");
    };
    let escaped = escape(raw.as_bytes());
    match raw.trim().to_ascii_uppercase().as_str() {
        "APPROVED" => style.ok(&escaped),
        "CHANGES_REQUESTED" => style.conflict(&escaped),
        "REVIEW_REQUIRED" => style.warning(&escaped),
        _ => style.dim(&escaped),
    }
}

/// Styles a bracketed `[STATE]` badge for an individual review entry
/// (`APPROVED`, `CHANGES_REQUESTED`, `PENDING`, `COMMENTED`, `DISMISSED`, …)
/// after escaping untrusted bytes.
pub(super) fn style_review_state_badge(style: Style, state: &str) -> String {
    let badge = format!("[{}]", escape(state.as_bytes()));
    match state.trim().to_ascii_uppercase().as_str() {
        "APPROVED" => style.ok(&badge),
        "CHANGES_REQUESTED" => style.conflict(&badge),
        "PENDING" => style.warning(&badge),
        "COMMENTED" => style.hint(&badge),
        _ => style.dim(&badge),
    }
}

/// Styles an inline review thread resolution badge (`[resolved]` vs `[unresolved]`).
pub(super) fn style_thread_status_badge(style: Style, is_resolved: bool) -> String {
    if is_resolved {
        style.ok("[resolved]")
    } else {
        style.warning("[unresolved]")
    }
}

/// Styles an aggregated CI check summary for `ord pr status --stack`,
/// matching the semantic palette of [`style_check_badge`].
pub(super) fn style_stack_checks_summary(
    style: Style,
    overall_status: &str,
    total: usize,
    pass: usize,
    fail: usize,
    pending: usize,
) -> String {
    if total == 0 {
        return style.dim("none");
    }
    let escaped_status = escape(overall_status.as_bytes());
    let status_styled = match overall_status.trim().to_ascii_lowercase().as_str() {
        "pass" => style.ok(&escaped_status),
        "fail" => style.conflict(&escaped_status),
        "pending" => style.warning(&escaped_status),
        _ => style.dim(&escaped_status),
    };
    format!(
        "{status_styled} {}",
        style.dim(&format!("(pass={pass} fail={fail} pending={pending})"))
    )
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

pub(super) fn write_summary_json<S: crate::json::JsonSink>(
    obj: &mut crate::json::JsonObject<'_, S>,
    item: &crate::forge::ChangeRequestSummary,
) {
    obj.field_u64("number", item.number);
    obj.field_str("title", &item.title);
    obj.field_str("state", &item.state);
    obj.field_str("author", &item.author);
    obj.field_str("base_ref", &item.base_ref);
    obj.field_str("head_ref", &item.head_ref);
    obj.field_str("head_oid", &item.head_oid);
    obj.field_str("url", &item.url);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn write_view_json<S: crate::json::JsonSink>(
    obj: &mut crate::json::JsonObject<'_, S>,
    target: &crate::forge::ForgeTarget,
    item: &crate::forge::ChangeRequestView,
    diff: Option<&str>,
    reviews: Option<&crate::forge::ReviewFeedback>,
    unresolved_only: bool,
    warnings: &[String],
) {
    let repo_arg = target.repo_arg();
    obj.field_str("forge", target.kind.as_str());
    obj.field_str("repo", &repo_arg);
    obj.field_u64("number", item.number);
    obj.field_str("title", &item.title);
    obj.field_str("state", &item.state);
    obj.field_str("author", &item.author);
    obj.field_str("base_ref", &item.base_ref);
    obj.field_str("head_ref", &item.head_ref);
    obj.field_str("head_oid", &item.head_oid);
    obj.field_str("url", &item.url);
    obj.field_str("body", &item.body);
    obj.field_bool("draft", item.is_draft);
    obj.field_opt_str("diff", diff);
    if let Some(feedback) = reviews {
        super::comments::write_reviews_json_fields(obj, feedback, unresolved_only);
    }
    if !warnings.is_empty() {
        obj.field_array("warnings", |arr| {
            for warning in warnings {
                arr.str(warning);
            }
        });
    }
}
