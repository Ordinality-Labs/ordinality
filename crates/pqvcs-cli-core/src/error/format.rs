//! Private display-formatting helpers for [`super::CliError`].

use std::error::Error;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStoreError;

use super::{CliError, EntityKind, InvalidPathReason};

impl fmt::Display for InvalidPathReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutsideRepository => "path is outside the repository",
            Self::InvalidUnicode => "path is not valid Unicode on this platform",
            Self::InvalidTreeEntryName => "path contains a name a tree cannot hold",
            Self::RepositoryAlias => "path contains a repository directory alias",
        })
    }
}

/// The directory that holds `path` (the path itself if it has no parent).
fn containing_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

fn format_ambiguous_operation(prefix: &str, candidates: &[String]) -> String {
    let escaped = crate::display::escape(prefix.as_bytes());
    if candidates.is_empty() {
        format!("ambiguous operation {escaped}")
    } else {
        format!("ambiguous operation {escaped}: {}", candidates.join(", "))
    }
}

fn format_locked(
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

fn format_entity_not_found(kind: EntityKind, name: &str) -> String {
    let label = match kind {
        EntityKind::Branch | EntityKind::SwitchBranch => "branch",
        EntityKind::Tag => "tag",
        EntityKind::Workspace => "workspace",
    };
    format!("{label} '{name}' does not exist")
}

fn format_not_conflicted(path: &str, conflicted: &[String]) -> String {
    if conflicted.is_empty() {
        format!("{path} is not conflicted (there are no conflicted paths)")
    } else {
        format!(
            "{path} is not conflicted; conflicted paths: {}",
            conflicted.join(", ")
        )
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRepository => {
                f.write_str("not in an ord repository (no .ord directory here or above)")
            }
            Self::RepositoryExists(path) => write!(
                f,
                "a repository already exists at {}; if it is an empty directory left by an interrupted init, remove it by running 'rmdir .ord' in {}",
                path.display(),
                containing_dir(path).display()
            ),
            Self::Config { key, value } => write!(f, "invalid config entry {key} = {value}"),
            Self::ConfigUnknownKey(key) => {
                write!(f, "unknown config key '{}'", crate::display::escape(key.as_bytes()))
            }
            Self::ConfigImmutable { key, reason } => write!(
                f,
                "config key '{key}' cannot be changed after repository initialization: {reason}"
            ),
            Self::Locked {
                waited,
                holder_pid,
                holder_command,
                holder_timestamp,
            } => write!(
                f,
                "{}",
                format_locked(
                    *waited,
                    *holder_pid,
                    holder_command.as_deref(),
                    *holder_timestamp
                )
            ),
            Self::Kernel(err) => fmt::Display::fmt(err, f),
            Self::KeyStore(err) => fmt::Display::fmt(err, f),
            Self::KeyStoreInWorkingCopy {
                key_dir,
                repo_root,
                guidance,
            } => write!(
                f,
                "refusing to use key store {key_dir} inside working copy {repo_root}: {guidance}"
            ),
            Self::NothingToSave => f.write_str("nothing to save"),
            Self::ProofNothingToCapture => {
                f.write_str("no uncommitted working-copy changes to include in proof")
            }
            Self::AgentNoVerify => f.write_str(
                "refusing --no-verify during an agent run: repository hooks are mandatory for agents",
            ),
            Self::AgentRemoteActionBlocked {
                action,
                policy,
                reason,
            } => write!(
                f,
                "refusing '{}' during an agent run (agent.remote_actions = {}): {}",
                crate::display::escape(action.as_bytes()),
                crate::display::escape(policy.as_bytes()),
                crate::display::escape(reason.as_bytes())
            ),
            Self::AgentGcForce => f.write_str(
                "refusing 'ord gc --force' inside an agent run; kept all objects, temp files, and sidecars untouched; run 'ord doctor' or re-run 'ord gc --force' outside the agent run",
            ),
            Self::AgentCleanForce => f.write_str(
                "refusing 'ord clean --force' inside an agent run; kept all working-copy files untouched; use 'ord clean --dry-run' to preview or re-run 'ord clean --force' outside the agent run",
            ),
            Self::GcBlocked(msg)
            | Self::OpAbandonBlocked(msg)
            | Self::WitnessTrustAnchors(msg)
            | Self::UndoRevision(msg)
            | Self::Resolve(msg)
            | Self::DiffTool(msg)
            | Self::Integrate(msg)
            | Self::Apply(msg)
            | Self::Editor(msg)
            | Self::Tag(msg)
            | Self::Workspace(msg)
            | Self::Branch(msg)
            | Self::Switch(msg)
            | Self::Stash(msg)
            | Self::Shelve(msg)
            | Self::Key(msg)
            | Self::Rehearse(msg)
            | Self::Forge(msg)
            | Self::Bisect(msg)
            | Self::AgentRunBoundary(msg) => f.write_str(msg),
            Self::AgentOpAbandon => f.write_str(
                "refusing 'ord op abandon' inside an agent run; checkpoints require a device key and cannot be signed by an agent key; re-run outside the agent run",
            ),
            Self::HookFailed {
                stage,
                hook,
                reason,
            } => write!(
                f,
                "{} hook '{}' failed: {}",
                crate::display::escape(stage.as_bytes()),
                crate::display::escape(hook.as_bytes()),
                crate::display::escape(reason.as_bytes())
            ),
            Self::Proof(msg) => write!(f, "proof creation failed: {msg}"),
            Self::ProofVerification(msg) => write!(f, "proof verification failed: {msg}"),
            Self::ProofProtect(msg) => write!(f, "proof protection failed: {msg}"),
            Self::NothingToUndo => f.write_str("nothing to undo"),
            Self::NothingToRedo => f.write_str("nothing to redo"),
            Self::PathNotFound(path) => {
                write!(f, "path not found: {}", crate::display::escape(path))
            }
            Self::InvalidPath { path, reason } => write!(
                f,
                "{}: {reason}",
                crate::display::escape(path.as_os_str().as_encoded_bytes())
            ),
            Self::RestoreFromWorkingCopy => f.write_str(
                "cannot restore from the working copy (@); pass '--from @-' or omit '--from' to restore from the parent revision",
            ),
            Self::PathConflicted(path) => write!(
                f,
                "path is conflicted: {}; run `ord resolve --list` or `ord resolve --extract <dest> --side <side> {}` to inspect conflict sides",
                crate::display::escape(path),
                crate::display::shell_quote(&crate::display::escape(path))
            ),
            Self::BinaryFile(path) => {
                write!(f, "cannot annotate binary file: {}", crate::display::escape(path))
            }
            Self::InvalidUsage(msg) => write!(f, "{}", crate::display::escape_controls(msg)),
            Self::AmbiguousPath(path) => write!(
                f,
                "ambiguous path differing only in case: {}",
                crate::display::escape(path)
            ),
            Self::UnknownOperation(op) => {
                write!(f, "unknown operation {}", crate::display::escape(op.as_bytes()))
            }
            Self::AmbiguousOperation { prefix, candidates } => {
                write!(f, "{}", format_ambiguous_operation(prefix, candidates))
            }
            Self::NotAFile(path) => {
                write!(f, "path is not a file: {}", crate::display::escape(path))
            }
            Self::UnknownRevision(rev) => write!(f, "unknown revision {rev}"),
            Self::InvalidPattern(msg) => write!(f, "invalid pattern: {msg}"),
            Self::InvalidRevset(msg) => write!(f, "invalid revset: {msg}"),
            Self::InvalidTemplate(msg) => write!(f, "invalid log template: {msg}"),
            Self::AmbiguousRevision { prefix, candidates } => {
                write!(f, "ambiguous revision {prefix}: {}", candidates.join(", "))
            }
            Self::UnknownRun(run) => write!(f, "unknown agent run {run}"),
            Self::PathNotChangedByRun { path, run } => write!(
                f,
                "path {} was not changed by agent run {run}",
                crate::display::escape(path)
            ),
            Self::UndoRunExistingConflict { path } => write!(
                f,
                "undo --run refused at {path}; resolve the conflict, then run 'ord save'"
            ),
            Self::PathNotChangedByRevision { path, revision } => write!(
                f,
                "path {} was not changed by revision {revision}",
                crate::display::escape(path)
            ),
            Self::PathNotChangedByOperation { path, op } => write!(
                f,
                "path {} was not changed by operation {op}",
                crate::display::escape(path)
            ),
            Self::UndoRevisionExistingConflict { path } => write!(
                f,
                "undo --revision refused at {path}; resolve the conflict, then run 'ord save'"
            ),
            Self::NotConflicted { path, conflicted } => {
                write!(f, "{}", format_not_conflicted(path, conflicted))
            }
            Self::RebaseExecFailed { command, status } => {
                let exit_status =
                    status.map_or_else(|| "signal".to_owned(), |code| code.to_string());
                write!(
                    f,
                    "exec command failed (exit status {exit_status}): {}",
                    crate::display::escape(command.as_bytes())
                )
            }
            Self::InteractiveRequired { message, .. } => f.write_str(message),
            Self::EntityNotFound { kind, name, .. } => {
                write!(f, "{}", format_entity_not_found(*kind, name))
            }
            Self::StaleWorkspace { workspace } => write!(
                f,
                "workspace '{}' working copy is stale; run 'ord workspace update-stale' to update it",
                crate::display::escape(workspace.as_bytes())
            ),
            Self::WorkspaceForgotten(workspace) => write!(
                f,
                "workspace '{}' has been forgotten from the repository",
                crate::display::escape(workspace.as_bytes())
            ),
            Self::ConcurrentViewConflict {
                category,
                name,
                reason,
            } => write!(
                f,
                "concurrent update conflict on {category} '{}': {reason}; inspect the latest state and retry",
                crate::display::escape(name)
            ),
            Self::UntrustedSigner { key_ids } => {
                write!(f, "untrusted signer key(s): {}", key_ids.join(", "))
            }
            Self::RevokedSigner { entries } => {
                write!(f, "revoked signer key(s): {}", entries.join(", "))
            }
            Self::BisectInProgress => f.write_str(
                "a bisect session is in progress; your bisect state and working copy were kept unchanged; run 'ord bisect reset' to end the session before running this command",
            ),
            Self::AgentEnv(msg) => write!(f, "agent environment: {msg}"),
            Self::DeadRunRecovery => f.write_str(
                "a dead agent run needs recovery by a device-mode writing command, or by an agent whose own delegating device key is available; otherwise run 'ord agent close <prefix>' outside the agent first",
            ),
            Self::AgentWindow => f.write_str("the agent run's delegation is not valid now"),
            Self::AgentTimeout {
                limit,
                reason,
                forced_kill,
            } => {
                let kill = if *forced_kill {
                    "; terminated with SIGKILL"
                } else {
                    ""
                };
                write!(f, "agent run timed out after {limit} ({reason}{kill})")
            }
            Self::AgentScopeViolation {
                paths,
                allow_patterns,
                deny_patterns,
                disposition,
            } => write!(
                f,
                "{}",
                crate::diagnostic::helpers::format_agent_scope_violation(
                    paths,
                    allow_patterns,
                    deny_patterns,
                    *disposition
                )
            ),
            Self::AgentBlastRadiusViolation {
                changed_files,
                max_files,
                changed_lines,
                max_lines,
                diff_bytes,
                max_bytes,
                disposition,
            } => write!(
                f,
                "{}",
                crate::diagnostic::helpers::format_agent_blast_radius_violation(
                    *changed_files,
                    *max_files,
                    *changed_lines,
                    *max_lines,
                    *diff_bytes,
                    *max_bytes,
                    *disposition,
                )
            ),
            Self::BadAgentArgs(msg) => write!(f, "invalid agent arguments: {msg}"),
            Self::UnknownAgentProfile(profile) => write!(
                f,
                "unknown agent profile '{}'",
                crate::display::escape(profile.as_bytes())
            ),
            Self::SandboxUnavailable {
                mode,
                reason,
                remediation,
            } => write!(
                f,
                "OS sandbox ({mode}) is unavailable on this host: {reason}; {remediation}"
            ),
            Self::NeedsYes => f.write_str("refusing to apply without confirmation: pass --yes"),
            Self::Verify { position, reason } => write!(
                f,
                "verification failed at operation {position}: {reason}\nhint: keep .ord intact; run 'ord verify --repair --dry-run' to check if the operation log prefix can be salvaged, or run 'ord bugreport' to collect sanitized diagnostics"
            ),
            Self::VerifyUnrepairable { position, reason } => write!(
                f,
                "verification failed at operation {position}: {reason}\nhint: keep .ord intact; restore from a backup or remote clone, or run 'ord bugreport' to collect sanitized diagnostics"
            ),
            Self::ProofShowInvalid(msg) => write!(f, "invalid proof bundle: {msg}"),
            Self::RecordedThenFailed { op, source } => {
                write!(f, "recorded operation {op}; run 'ord undo' to take it back: {source}")
            }
            Self::Git {
                command,
                status,
                stderr,
            } => {
                let exit_status =
                    status.map_or_else(|| "unavailable".to_owned(), |code| code.to_string());
                write!(
                    f,
                    "Git command '{}' failed (exit status {exit_status}): {}; review the Git error and retry",
                    crate::display::escape(command.as_bytes()),
                    crate::display::escape(stderr.as_bytes())
                )
            }
            Self::GitOwnershipRefused(msg) => write!(
                f,
                "Git refused this repository: {}; add it to safe.directory or fix ownership, then run 'ord git sync'",
                crate::display::escape(msg.as_bytes())
            ),
            Self::GitData(msg) => write!(
                f,
                "invalid Git data: {msg}; check the Git repository and its configuration, then retry"
            ),
            Self::GitBusy => f.write_str(
                "Git refs kept changing; wait for other Git commands, then run 'ord git sync'",
            ),
            Self::GitInProgress(op) => write!(
                f,
                "Git {op} is in progress; finish or abort it in Git, or pass --force to proceed"
            ),
            Self::NotColocatable(reason) => write!(
                f,
                "cannot colocate with Git: {reason}; use a regular Git clone or keep using ord without Git"
            ),
            Self::NotColocated => {
                f.write_str("repository is not colocated with Git; run 'ord git colocate' to set it up")
            }
            Self::HostedEnrollment(msg) => write!(f, "hosted enrollment failed: {msg}"),
            Self::CorruptLocalMetadata { path, reason } => write!(
                f,
                "corrupt local metadata {}: {reason}",
                crate::display::escape(path.as_os_str().as_encoded_bytes())
            ),
            Self::Io { path, source } => write!(
                f,
                "{}: {source}",
                crate::display::escape(path.as_os_str().as_encoded_bytes())
            ),
            Self::ProofCreate { .. } => f.write_str("proof creation failed"),
            Self::ProofVerify { .. } => f.write_str("proof verification failed"),
            Self::JsonUnsupported { command } => {
                write!(f, "command '{command}' does not support --json output")
            }
            Self::RehearseExit { exit_code } => {
                write!(f, "rehearsal exited with status {exit_code}")
            }
            Self::DoctorExit { exit_code } => write!(f, "doctor exited with status {exit_code}"),
            Self::ForgeExit { exit_code } => {
                write!(f, "forge command exited with status {exit_code}")
            }
            Self::AgentExit { exit_code } => {
                write!(f, "agent child exited with status {exit_code}")
            }
            Self::DiffExit { exit_code } => write!(f, "diff exited with status {exit_code}"),
            Self::Bundle(msg) => write!(f, "bundle error: {msg}"),
        }
    }
}

impl Error for CliError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Kernel(err) => Error::source(err),
            Self::KeyStore(err) => Error::source(err),
            Self::RecordedThenFailed { source, .. } => Some(source.as_ref()),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<KernelError> for CliError {
    fn from(err: KernelError) -> Self {
        Self::Kernel(err)
    }
}

impl From<KeyStoreError> for CliError {
    fn from(err: KeyStoreError) -> Self {
        Self::KeyStore(err)
    }
}

impl super::CliError {
    /// The stable machine-readable kind used in JSON error envelopes.
    ///
    /// These values are intentionally broad. They identify the failure
    /// category for programmatic handling without making every message word
    /// part of the stable interface.
    pub fn stable_kind(&self) -> &'static str {
        match self {
            Self::NoRepository => "no_repository",
            Self::RepositoryExists(_) => "repository_exists",
            Self::Config { .. } => "invalid_config",
            Self::ConfigUnknownKey(_) => "unknown_config_key",
            Self::ConfigImmutable { .. } => "immutable_config_key",
            Self::Locked { .. } => "locked",
            Self::Kernel(_) => "kernel_error",
            Self::KeyStore(_) => "key_store_error",
            Self::KeyStoreInWorkingCopy { .. } => "key_store_in_working_copy",
            Self::NothingToSave | Self::ProofNothingToCapture => "nothing_to_save",
            Self::AgentNoVerify => "agent_no_verify",
            Self::AgentRemoteActionBlocked { .. } => "agent_remote_action_blocked",
            Self::AgentGcForce => "agent_gc_force",
            Self::AgentCleanForce => "agent_clean_force",
            Self::GcBlocked(_) => "gc_blocked_by_orphans",
            Self::AgentOpAbandon => "agent_op_abandon",
            Self::OpAbandonBlocked(_) => "op_abandon_blocked",
            Self::HookFailed { .. } => "hook_failed",
            Self::Proof(_) => "proof_error",
            Self::WitnessTrustAnchors(_) => "witness_trust_anchors_error",
            Self::ProofVerification(_) => "proof_verification_error",
            Self::ProofProtect(_) => "proof_protection_failed",
            Self::NothingToUndo => "nothing_to_undo",
            Self::NothingToRedo => "nothing_to_redo",
            Self::PathNotFound(_) => "path_not_found",
            Self::InvalidPath { .. } => "invalid_path",
            Self::RestoreFromWorkingCopy => "restore_from_working_copy",
            Self::PathConflicted(_) => "path_conflicted",
            Self::BinaryFile(_) => "binary_file",
            Self::InvalidUsage(_) => "invalid_usage",
            Self::AmbiguousPath(_) => "ambiguous_path",
            Self::UnknownOperation(_) => "unknown_operation",
            Self::AmbiguousOperation { .. } => "ambiguous_operation",
            Self::NotAFile(_) => "not_a_file",
            Self::UnknownRevision(_) => "unknown_revision",
            Self::InvalidPattern(_) => "invalid_pattern",
            Self::InvalidRevset(_) => "invalid_revset",
            Self::InvalidTemplate(_) => "invalid_template",
            Self::AmbiguousRevision { .. } => "ambiguous_revision",
            Self::UnknownRun(_) => "unknown_run",
            Self::PathNotChangedByRun { .. } => "path_not_changed_by_run",
            Self::UndoRunExistingConflict { .. } => "undo_run_existing_conflict",
            Self::PathNotChangedByRevision { .. } => "path_not_changed_by_revision",
            Self::PathNotChangedByOperation { .. } => "path_not_changed_by_operation",
            Self::UndoRevisionExistingConflict { .. } => "undo_revision_existing_conflict",
            Self::UndoRevision(_) => "undo_revision_error",
            Self::NotConflicted { .. } => "not_conflicted",
            Self::Resolve(_) => "resolve_error",
            Self::DiffTool(_) => "diff_tool_error",
            Self::Integrate(_) => "integration_error",
            Self::RebaseExecFailed { .. } => "rebase_exec_failed",
            Self::Apply(_) => "apply_error",
            Self::Editor(_) => "editor_error",
            Self::InteractiveRequired { .. } => "interactive_required",
            Self::EntityNotFound { kind, .. } => match kind {
                EntityKind::Branch => "branch_error",
                EntityKind::SwitchBranch => "switch_error",
                EntityKind::Tag => "tag_error",
                EntityKind::Workspace => "workspace_error",
            },
            Self::Tag(_) => "tag_error",
            Self::Workspace(_) => "workspace_error",
            Self::StaleWorkspace { .. } => "stale_workspace",
            Self::WorkspaceForgotten(_) => "workspace_forgotten",
            Self::ConcurrentViewConflict { .. } => "concurrent_view_conflict",
            Self::Branch(_) => "branch_error",
            Self::Switch(_) => "switch_error",
            Self::Stash(_) => "stash_error",
            Self::Shelve(_) => "shelve_error",
            Self::Key(_) => "key_error",
            Self::UntrustedSigner { .. } => "untrusted_signer",
            Self::RevokedSigner { .. } => "revoked_signer",
            Self::Rehearse(_) => "rehearse_error",
            Self::Forge(_) => "forge_error",
            Self::Bisect(_) => "bisect_error",
            Self::BisectInProgress => "bisect_in_progress",
            Self::AgentEnv(_) => "agent_environment",
            Self::DeadRunRecovery => "dead_run_recovery",
            Self::AgentWindow => "agent_window",
            Self::AgentRunBoundary(_) => "agent_run_boundary",
            Self::AgentTimeout { .. } => "agent_timeout",
            Self::AgentScopeViolation { .. } => "agent_scope_violation",
            Self::AgentBlastRadiusViolation { .. } => "agent_blast_radius_violation",
            Self::BadAgentArgs(_) => "invalid_agent_arguments",
            Self::UnknownAgentProfile(_) => "unknown_agent_profile",
            Self::SandboxUnavailable { .. } => "sandbox_unavailable",
            Self::NeedsYes => "confirmation_required",
            Self::Verify { .. } | Self::VerifyUnrepairable { .. } => "verification_failed",
            Self::ProofShowInvalid(_) => "invalid_proof_bundle",
            Self::RecordedThenFailed { .. } => "recorded_then_failed",
            Self::Git { .. } => "git_command_failed",
            Self::GitOwnershipRefused(_) => "git_ownership_refused",
            Self::GitData(_) => "invalid_git_data",
            Self::GitBusy => "git_busy",
            Self::GitInProgress(_) => "git_in_progress",
            Self::NotColocatable(_) => "not_colocatable",
            Self::NotColocated => "not_colocated",
            Self::HostedEnrollment(_) => "hosted_enrollment_failed",
            Self::CorruptLocalMetadata { .. } => "corrupt_local_metadata",
            Self::Io { .. } => "io",
            Self::ProofCreate { .. } => "proof_creation_failed",
            Self::ProofVerify { .. } => "proof_verification_failed",
            Self::JsonUnsupported { .. } => "json_unsupported",
            Self::RehearseExit { .. } => "rehearse_exit",
            Self::DoctorExit { .. } => "doctor_exit",
            Self::ForgeExit { .. } => "forge_exit",
            Self::AgentExit { .. } => "agent_exit",
            Self::DiffExit { .. } => "diff_exit",
            Self::Bundle(_) => "bundle_error",
        }
    }
}
