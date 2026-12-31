//! Formatting helpers shared by CLI diagnostic renderers.

use std::io::ErrorKind;

use crate::display::escape_controls;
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

pub(crate) fn format_agent_blast_radius_summary(
    changed_files: u64,
    max_files: Option<u64>,
    changed_lines: u64,
    max_lines: Option<u64>,
    diff_bytes: u64,
    max_bytes: Option<u64>,
) -> String {
    let mut breached = Vec::new();
    if let Some(limit) = max_files
        && changed_files > limit
    {
        breached.push(format!("files {changed_files} > max_files {limit}"));
    }
    if let Some(limit) = max_lines
        && changed_lines > limit
    {
        breached.push(format!("lines {changed_lines} > max_lines {limit}"));
    }
    if let Some(limit) = max_bytes
        && diff_bytes > limit
    {
        breached.push(format!("bytes {diff_bytes} > max_bytes {limit}"));
    }
    let detail = if breached.is_empty() {
        format!("files {changed_files}, lines {changed_lines}, bytes {diff_bytes}")
    } else {
        breached.join(", ")
    };
    format!("agent run exceeded blast-radius budget: {detail}")
}

pub(crate) fn format_agent_blast_radius_hint(disposition: ScopeViolationDisposition) -> String {
    match disposition {
        ScopeViolationDisposition::Reverted => {
            "all run changes were automatically reverted on disk to their pre-run state; narrow the task, raise '--max-files'/'--max-lines'/'--max-bytes', or pass '--on-scope-violation keep' to inspect changes".to_owned()
        }
        ScopeViolationDisposition::PendingRevert => {
            "ord agent will automatically revert run changes on disk when this run closes; pass '--on-scope-violation keep' to preserve them for inspection".to_owned()
        }
        ScopeViolationDisposition::Kept => {
            "run changes were kept unrecorded on disk; inspect with 'ord diff', save manually, or run 'ord restore .' to revert".to_owned()
        }
    }
}

pub(crate) fn format_agent_scope_violation(
    paths: &[String],
    allow_patterns: &[String],
    deny_patterns: &[String],
    disposition: ScopeViolationDisposition,
) -> String {
    let summary = format_agent_scope_summary(paths, allow_patterns, deny_patterns);
    let hint = format_agent_scope_hint(paths, disposition);
    summary
        .strip_suffix(')')
        .map(|s| format!("{s}; hint: {hint})"))
        .unwrap_or_else(|| format!("{summary} (hint: {hint})"))
}

pub(crate) fn format_agent_blast_radius_violation(
    changed_files: u64,
    max_files: Option<u64>,
    changed_lines: u64,
    max_lines: Option<u64>,
    diff_bytes: u64,
    max_bytes: Option<u64>,
    disposition: ScopeViolationDisposition,
) -> String {
    let summary = format_agent_blast_radius_summary(
        changed_files,
        max_files,
        changed_lines,
        max_lines,
        diff_bytes,
        max_bytes,
    );
    let hint = format_agent_blast_radius_hint(disposition);
    format!("{summary} (hint: {hint})")
}

pub(super) fn agent_blast_radius_diagnostic(
    changed_files: u64,
    max_files: Option<u64>,
    changed_lines: u64,
    max_lines: Option<u64>,
    diff_bytes: u64,
    max_bytes: Option<u64>,
    disposition: ScopeViolationDisposition,
) -> super::CliDiagnostic {
    super::CliDiagnostic::with_hint(
        format_agent_blast_radius_summary(
            changed_files,
            max_files,
            changed_lines,
            max_lines,
            diff_bytes,
            max_bytes,
        ),
        format_agent_blast_radius_hint(disposition),
    )
}

pub(crate) fn format_not_conflicted(path: &str, conflicted: &[String]) -> String {
    if conflicted.is_empty() {
        format!("{path} is not conflicted (there are no conflicted paths)")
    } else {
        format!(
            "{path} is not conflicted; conflicted paths: {}",
            conflicted.join(", ")
        )
    }
}

pub(super) fn untrusted_signer_hint(key_ids: &[String]) -> String {
    match key_ids.first() {
        Some(first) if key_ids.len() == 1 => {
            format!("verify the key ID out of band, then run 'ord key trust {first}'")
        }
        _ => {
            "verify each key ID out of band, then trust it with 'ord key trust <key-id>'".to_owned()
        }
    }
}

pub(super) fn format_io_summary(source: &std::io::Error) -> String {
    escape_controls(&source.to_string())
}

pub(super) fn io_recovery_hint(source: &std::io::Error) -> &'static str {
    match source.kind() {
        ErrorKind::NotFound => "check that the file or directory exists and retry",
        ErrorKind::PermissionDenied => "check file and directory permissions and retry",
        ErrorKind::AlreadyExists => "remove or rename the existing path and retry",
        ErrorKind::IsADirectory => "pass a file path instead of a directory and retry",
        ErrorKind::NotADirectory => "check the parent directory path and retry",
        ErrorKind::ReadOnlyFilesystem => {
            "run on a writable filesystem or adjust mount permissions and retry"
        }
        ErrorKind::InvalidInput | ErrorKind::InvalidData => {
            "check the path or file contents and retry"
        }
        _ => "check filesystem permissions, available disk space, and path validity, then retry",
    }
}

pub(super) fn is_corrupt_shelf_message(msg: &str) -> bool {
    msg.contains("damaged shelf")
        || msg.contains("unsupported shelf manifest")
        || msg.contains("is not valid UTF-8")
        || msg.contains("exceeds maximum size")
        || msg.contains("unexpected non-file entry in shelves")
        || msg.contains("unexpected non-directory shelves path")
}
