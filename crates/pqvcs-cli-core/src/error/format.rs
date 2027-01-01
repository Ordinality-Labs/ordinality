//! Private display-formatting helpers for [`super::CliError`].

use std::path::Path;
use std::time::Duration;

use super::{EntityKind, InvalidPathReason};

impl std::fmt::Display for InvalidPathReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OutsideRepository => "path is outside the repository",
            Self::InvalidUnicode => "path is not valid Unicode on this platform",
            Self::InvalidTreeEntryName => "path contains a name a tree cannot hold",
            Self::RepositoryAlias => "path contains a repository directory alias",
        })
    }
}

/// The directory that holds `path` (the path itself if it has no parent).
pub(super) fn containing_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

pub(super) fn format_ambiguous_operation(prefix: &str, candidates: &[String]) -> String {
    let escaped = crate::display::escape(prefix.as_bytes());
    if candidates.is_empty() {
        format!("ambiguous operation {escaped}")
    } else {
        format!("ambiguous operation {escaped}: {}", candidates.join(", "))
    }
}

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

pub(super) fn format_entity_not_found(kind: EntityKind, name: &str) -> String {
    let label = match kind {
        EntityKind::Branch | EntityKind::SwitchBranch => "branch",
        EntityKind::Tag => "tag",
        EntityKind::Workspace => "workspace",
    };
    format!("{label} '{name}' does not exist")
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
