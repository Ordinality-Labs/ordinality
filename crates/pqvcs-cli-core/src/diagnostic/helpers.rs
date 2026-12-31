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
