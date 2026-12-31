//! Message formatting helpers for [`super::CliError`].

use std::time::Duration;

use super::ScopeViolationDisposition;

pub(super) fn format_locked(
    waited: Duration,
    holder_pid: Option<u32>,
    holder_command: Option<&str>,
    holder_timestamp: Option<u64>,
) -> String {
    let waited_text = if waited < Duration::from_secs(1) {
        format!("{}ms", waited.as_millis())
    } else {
        format!("{:.1}s", waited.as_secs_f64())
    };
    let mut holder_parts = Vec::new();
    if let Some(pid) = holder_pid {
        holder_parts.push(format!("pid {pid}"));
    }
    if let Some(cmd) = holder_command.filter(|c| !c.is_empty()) {
        holder_parts.push(format!(
            "command '{}'",
            crate::display::escape(cmd.as_bytes())
        ));
    }
    if let Some(ts) = holder_timestamp {
        holder_parts.push(format!("since unix {ts}"));
    }
    if holder_parts.is_empty() {
        format!("the repository is locked by another ord process (waited {waited_text})")
    } else {
        format!(
            "the repository is locked by another ord process (waited {waited_text}; held by {})",
            holder_parts.join(", ")
        )
    }
}

pub(super) fn format_agent_scope_violation(
    paths: &[String],
    allow_patterns: &[String],
    deny_patterns: &[String],
    disposition: ScopeViolationDisposition,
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
    let hint = match disposition {
        ScopeViolationDisposition::Reverted => {
            "rejected path(s) were automatically reverted to their pre-run state; pass '--on-scope-violation keep' to inspect them".to_owned()
        }
        ScopeViolationDisposition::PendingRevert => {
            "ord agent will automatically revert rejected path(s) when this run closes; pass '--on-scope-violation keep' to inspect them".to_owned()
        }
        ScopeViolationDisposition::Kept => match paths.first() {
            Some(first) if paths.len() == 1 => {
                format!("rejected path(s) kept on disk; run 'ord restore {first}'")
            }
            Some(first) => format!(
                "rejected path(s) kept on disk; run 'ord restore {first}' (or restore each out-of-scope path)"
            ),
            None => "rejected path(s) kept on disk; run 'ord restore <path>'".to_owned(),
        },
    };
    format!("path(s) out of delegation scope: {rejected} ({details}; hint: {hint})")
}
