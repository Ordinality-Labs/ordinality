//! Diagnostic formatting helpers for agent delegation scope violations.

use crate::error::ScopeViolationDisposition;

pub(super) fn format_agent_scope_summary(
    paths: &[String],
    allow_patterns: &[String],
    deny_patterns: &[String],
) -> String {
    let rejected = if paths.is_empty() {
        "(unknown path)".to_owned()
    } else {
        paths.join(", ")
    };
    let allow = if allow_patterns.is_empty() {
        "(none)".to_owned()
    } else {
        allow_patterns.join(", ")
    };
    let mut details = format!("allowed: {allow}");
    if !deny_patterns.is_empty() {
        details.push_str("; denied: ");
        details.push_str(&deny_patterns.join(", "));
    }
    format!("path(s) out of delegation scope: {rejected} ({details})")
}

pub(super) fn format_agent_scope_hint(
    paths: &[String],
    disposition: ScopeViolationDisposition,
) -> String {
    match disposition {
        ScopeViolationDisposition::Reverted => {
            "rejected path(s) were automatically reverted on disk to their pre-run state; pass '--on-scope-violation keep' to preserve them for inspection".to_owned()
        }
        ScopeViolationDisposition::PendingRevert => {
            "ord agent will automatically revert rejected path(s) on disk when this run closes; pass '--on-scope-violation keep' to preserve them for inspection".to_owned()
        }
        ScopeViolationDisposition::Kept => match paths.first() {
            Some(first) if paths.len() == 1 => {
                format!("rejected path(s) were kept on disk; run 'ord restore {first}'")
            }
            Some(first) => format!(
                "rejected path(s) were kept on disk; run 'ord restore {first}' (or restore each out-of-scope path)"
            ),
            None => "rejected path(s) were kept on disk; run 'ord restore <path>'".to_owned(),
        },
    }
}
