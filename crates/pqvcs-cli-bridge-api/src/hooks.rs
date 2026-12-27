//! Hook stage and signer-kind types plus provider-backed hook entry points.

use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Config;

use crate::provider;

/// Native hook stages supported by `ord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookStage {
    /// Before `ord save` / `ord apply` records a commit.
    PreSave,
    /// Commit-message validation/transformation during `ord save` / `ord apply`.
    CommitMsg,
    /// After `ord save` completes.
    PostSave,
    /// Before `ord git push` pushes refs.
    PrePush,
}

impl HookStage {
    /// Stable lowercase stage name exported in `ORD_HOOK_STAGE`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreSave => "pre-save",
            Self::CommitMsg => "commit-msg",
            Self::PostSave => "post-save",
            Self::PrePush => "pre-push",
        }
    }

    /// Repository-relative display label for the native tracked hook file.
    pub const fn native_label(self) -> &'static str {
        match self {
            Self::PreSave => ".ord/hooks/pre-save",
            Self::CommitMsg => ".ord/hooks/commit-msg",
            Self::PostSave => ".ord/hooks/post-save",
            Self::PrePush => ".ord/hooks/pre-push",
        }
    }

    /// `.ord/config` key label for the configured shell hook command.
    pub const fn config_label(self) -> &'static str {
        match self {
            Self::PreSave => "config pre_save_hook",
            Self::CommitMsg => "config commit_msg_hook",
            Self::PostSave => "config post_save_hook",
            Self::PrePush => "config pre_push_hook",
        }
    }

    /// Returns the base path `<repo_root>/.ord/hooks/<stage>`.
    pub fn native_base_path(self, repo_root: &Path) -> PathBuf {
        repo_root.join(".ord").join("hooks").join(self.as_str())
    }

    /// Returns whether tracked native hooks are allowed for this stage.
    pub fn tracked_allowed(self, config: &Config) -> bool {
        match self {
            Self::PreSave => config.tracked_pre_save_allowed(),
            Self::CommitMsg | Self::PostSave | Self::PrePush => config.allow_tracked_hooks,
        }
    }

    /// Returns the configured shell hook command for this stage, if any.
    pub fn configured_command(self, config: &Config) -> Option<&str> {
        match self {
            Self::PreSave => config.pre_save_hook.as_deref(),
            Self::CommitMsg => config.commit_msg_hook.as_deref(),
            Self::PostSave => config.post_save_hook.as_deref(),
            Self::PrePush => config.pre_push_hook.as_deref(),
        }
    }
}

/// Signer category exposed to hooks via `ORD_SIGNER_KIND`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerKind {
    /// Human device signer (`Signer::Device`).
    Device,
    /// Delegated `ord agent` signer (`Signer::Agent`).
    Agent,
}

impl SignerKind {
    /// Stable lowercase string value exported in `ORD_SIGNER_KIND`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Agent => "agent",
        }
    }
}

/// Returns `true` if any pre-save hook may need to run.
pub fn has_pre_save_hooks(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
) -> Result<bool, CliError> {
    if let Some(p) = provider() {
        return p.has_pre_save_hooks(repo_root, config, colocated);
    }
    Ok(false)
}

/// Returns `true` if any pre-save or commit-msg hook may need to run.
pub fn has_save_hooks(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
) -> Result<bool, CliError> {
    if let Some(p) = provider() {
        return p.has_save_hooks(repo_root, config, colocated);
    }
    Ok(false)
}

/// Returns `true` if any `post-save` hook may need to run.
pub fn has_post_save_hooks(repo_root: &Path, config: &Config) -> Result<bool, CliError> {
    if let Some(p) = provider() {
        return p.has_post_save_hooks(repo_root, config);
    }
    Ok(false)
}

/// Emits a warning if a tracked native hook file exists for `stage` while
/// tracked hooks for that stage are disabled in `config`.
pub fn warn_skipped_tracked_hook(repo_root: &Path, config: &Config, stage: HookStage) {
    if let Some(p) = provider() {
        p.warn_skipped_tracked_hook(repo_root, config, stage);
    }
}

/// Runs pre-save hooks for `repo_root`.
pub fn run_pre_save(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
    signer_kind: SignerKind,
) -> Result<(), CliError> {
    if let Some(p) = provider() {
        return p.run_pre_save(repo_root, config, colocated, signer_kind);
    }
    Ok(())
}

/// Runs colocated Git `prepare-commit-msg` hook when enabled.
pub fn run_prepare_commit_msg(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
    signer_kind: SignerKind,
    message: &str,
    source: Option<&str>,
) -> Result<String, CliError> {
    if let Some(p) = provider() {
        return p.run_prepare_commit_msg(
            repo_root,
            config,
            colocated,
            signer_kind,
            message,
            source,
        );
    }
    Ok(message.to_owned())
}

/// Runs `commit-msg` hooks and returns the (possibly rewritten) message.
pub fn run_commit_msg(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
    signer_kind: SignerKind,
    message: &str,
) -> Result<String, CliError> {
    if let Some(p) = provider() {
        return p.run_commit_msg(repo_root, config, colocated, signer_kind, message);
    }
    Ok(message.to_owned())
}

/// Runs `post-save` hooks for `repo_root`.
pub fn run_post_save(
    repo_root: &Path,
    config: &Config,
    signer_kind: SignerKind,
) -> Result<(), CliError> {
    if let Some(p) = provider() {
        return p.run_post_save(repo_root, config, signer_kind);
    }
    Ok(())
}
