//! Formatting helpers shared by CLI diagnostic renderers.

use std::io::ErrorKind;
use std::path::Path;

use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::error::{DecodeError, ProofError};
use pqvcs_kernel::identity::KeyState;

use super::CliDiagnostic;
use crate::display::{escape, escape_controls};
use crate::error::{EntityKind, ScopeViolationDisposition};

/// Maximum number of untrusted bytes shown in a diagnostic message.
const SHOW_LIMIT: usize = 64;

/// Formats a [`crate::error::CliError::EntityNotFound`] diagnostic with an
/// optional typo suggestion prefix before the entity's standard recovery hint.
pub(super) fn format_entity_not_found_diagnostic(
    kind: EntityKind,
    name: &str,
    suggestion: Option<&str>,
) -> CliDiagnostic {
    let (summary, hint) = match kind {
        EntityKind::Branch => {
            let hint = match suggestion {
                Some(s) => format!(
                    "did you mean '{s}'? Run 'ord branch list' to inspect existing local branches"
                ),
                None => "run 'ord branch list' to inspect existing local branches".to_owned(),
            };
            (format!("branch '{name}' does not exist"), hint)
        }
        EntityKind::SwitchBranch => {
            let hint = match suggestion {
                Some(s) => format!(
                    "did you mean '{s}'? You can also pass --create (-c) to create it or --detach to switch to a revision, or run 'ord branch list' to inspect existing local branches"
                ),
                None => "pass --create (-c) to create it or --detach to switch to a revision, or run 'ord branch list' to inspect existing local branches".to_owned(),
            };
            (format!("branch '{name}' does not exist"), hint)
        }
        EntityKind::Tag => {
            let hint = match suggestion {
                Some(s) => {
                    format!("did you mean '{s}'? Run 'ord tag list' to inspect existing tags")
                }
                None => "run 'ord tag list' to inspect existing tags".to_owned(),
            };
            (format!("tag '{name}' does not exist"), hint)
        }
        EntityKind::Workspace => {
            let hint = match suggestion {
                Some(s) => format!(
                    "did you mean '{s}'? Run 'ord workspace list' to inspect workspaces tracked in this repository"
                ),
                None => {
                    "run 'ord workspace list' to inspect workspaces tracked in this repository"
                        .to_owned()
                }
            };
            (format!("workspace '{name}' does not exist"), hint)
        }
    };
    CliDiagnostic::with_hint(summary, hint)
}

pub(super) fn profile_label(profile: Profile) -> &'static str {
    match profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    }
}

pub(super) fn key_state_label(state: KeyState) -> &'static str {
    match state {
        KeyState::Valid => "valid",
        KeyState::NotYetAdded => "not yet registered",
        KeyState::Revoked => "revoked",
        KeyState::Expired => "expired",
    }
}

pub(super) fn no_location_hint() -> &'static str {
    #[cfg(windows)]
    {
        "set ORD_KEY_DIR to a private directory (for example: $env:ORD_KEY_DIR = 'C:\\path\\to\\keys') or ensure LOCALAPPDATA is set"
    }
    #[cfg(not(windows))]
    {
        "set ORD_KEY_DIR to a private directory (for example: export ORD_KEY_DIR=/path/to/keys) or ensure HOME or XDG_DATA_HOME is set"
    }
}

pub(super) fn escape_path(path: &Path) -> String {
    escape(path.as_os_str().as_encoded_bytes())
}

pub(super) fn escape_truncated(bytes: &[u8]) -> String {
    let shown = bytes.get(..SHOW_LIMIT).unwrap_or(bytes);
    let mut out = escape(shown);
    if bytes.len() > SHOW_LIMIT {
        out.push_str("...");
    }
    out
}

pub(super) fn containing_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

pub(super) fn format_not_conflicted(path: &str, conflicted: &[String]) -> String {
    if conflicted.is_empty() {
        format!("{path} is not conflicted (there are no conflicted paths)")
    } else {
        format!(
            "{path} is not conflicted; conflicted paths: {}",
            conflicted.join(", ")
        )
    }
}

pub(super) fn path_not_changed_diag(
    kind: &str,
    path: &[u8],
    target: &str,
    show_cmd: Option<&str>,
) -> CliDiagnostic {
    let escaped_target = escape(target.as_bytes());
    let hint = match show_cmd {
        Some(cmd) => format!("run '{cmd} {escaped_target}' to see paths changed by that {kind}"),
        None => "run 'ord op log' to see recorded operations and their changed paths".to_owned(),
    };
    CliDiagnostic::with_hint(
        format!(
            "path {} was not changed by {kind} {escaped_target}",
            escape(path),
        ),
        hint,
    )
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

pub(super) fn format_proof_diagnostic(error: &ProofError) -> CliDiagnostic {
    match error {
        ProofError::IndexOutOfRange { index, size } => CliDiagnostic::with_hint(
            format!("proof entry index {index} is outside the log of size {size}"),
            "run 'ord verify' or regenerate the proof bundle with 'ord proof create'",
        ),
        ProofError::InvalidSizes { old, new } => CliDiagnostic::with_hint(
            format!("invalid proof log sizes ({old} to {new})"),
            "regenerate the proof bundle with 'ord proof create'",
        ),
        ProofError::WrongLength => CliDiagnostic::with_hint(
            "Merkle proof has an unexpected number of hashes",
            "regenerate or re-download the proof bundle and retry verification",
        ),
        ProofError::HashLength => CliDiagnostic::with_hint(
            "proof hash has an invalid length for the hash algorithm",
            "regenerate or re-download the proof bundle and retry verification",
        ),
        ProofError::RootMismatch => CliDiagnostic::with_hint(
            "proof root hash does not match the expected log root",
            "the proof bundle does not match the repository history; run 'ord verify'",
        ),
    }
}

pub(super) fn format_decode_reason(error: &DecodeError) -> String {
    match error {
        DecodeError::TrailingBytes => "unexpected trailing bytes".to_owned(),
        DecodeError::Truncated => "incomplete or truncated data".to_owned(),
        DecodeError::UnknownRecord { tag } => {
            format!("unrecognized record format '{}'", escape_truncated(tag))
        }
        DecodeError::LengthExceedsInput => "invalid length field".to_owned(),
        DecodeError::CountExceedsInput => "invalid item count".to_owned(),
        DecodeError::InvalidValue { field } => format!("invalid value in field '{field}'"),
    }
}
