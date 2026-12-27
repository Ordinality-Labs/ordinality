//! Unified local lifecycle hook runner and opt-in colocated Git hook bridge.
//!
//! Supports four lifecycle stages:
//! - `pre-save`: runs before `ord save` acquires `LockMode::Write`, snapshots
//!   the working copy, mints an agent proof, or appends `op_type::SAVE`.
//! - `commit-msg`: runs before `ord save` stages `op_type::SAVE`, passing a
//!   private temporary message file so hooks can validate or rewrite the message.
//! - `post-save`: runs after `ord save` finishes and drops `LockMode::Write`;
//!   failures warn on stderr without rolling back the recorded save.
//! - `pre-push`: runs in `ord git push` after dropping `LockMode::Write` and
//!   before invoking Git remote transport.
//!
//! Every hook subprocess runs with:
//! - the repository root as its working directory (regardless of `-C` / `-R`),
//! - `ORD_AGENT_KEY`, `ORD_AGENT_RUN`, and Git repository/config override
//!   variables scrubbed from its environment,
//! - deterministic metadata variables (`ORD_REPO_ROOT`, `ORD_SIGNER_KIND`,
//!   `ORD_HOOK_STAGE`),
//! - inherited stdout/stderr so hook output streams directly to the caller,
//! - configurable timeout enforcement via `hook_timeout_seconds` (`0` disables).

mod exec;
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub mod shebang;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::git::binary::{Git, GitHooksPath};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Config;

#[doc(hidden)]
pub use self::exec::verify_no_symlink_components;
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub use self::exec::{
    build_powershell_hook_command, build_windows_batch_hook_command, build_windows_shell_command,
    windows_hook_candidates, TempHookCmdWrapper,
};
use self::exec::{
    has_any_hook_candidate, hook_failed, resolve_hook_executable, run_hook_file, run_shell_command,
    TempHookMessageFile,
};

/// Colocated Git hooks bridged by Ordinality.
pub const BRIDGED_GIT_HOOKS: &[&str] =
    &["pre-commit", "prepare-commit-msg", "commit-msg", "pre-push"];

/// Directory at the repository root holding tracked native hooks.
const TRACKED_HOOKS_DIR: &str = ".ordhooks";

/// All native lifecycle hook stages in deterministic order.
const NATIVE_HOOK_STAGES: [HookStage; 4] = [
    HookStage::PreSave,
    HookStage::CommitMsg,
    HookStage::PostSave,
    HookStage::PrePush,
];

/// Repository-root metadata variable passed to every hook subprocess.
pub(crate) const HOOK_REPO_ROOT_ENV: &str = "ORD_REPO_ROOT";
/// Signer kind metadata variable (`"device"` or `"agent"`) passed to hooks.
pub(crate) const HOOK_SIGNER_KIND_ENV: &str = "ORD_SIGNER_KIND";
/// Lifecycle stage metadata variable (`"pre-save"`, `"commit-msg"`, `"post-save"`, `"pre-push"`).
pub(crate) const HOOK_STAGE_ENV: &str = "ORD_HOOK_STAGE";
/// Temporary commit-message file path variable exported to `commit-msg` hooks.
pub(crate) const HOOK_COMMIT_MSG_FILE_ENV: &str = "ORD_COMMIT_MSG_FILE";

/// Lifecycle hook stage supported by the unified local hook runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookStage {
    /// Runs before `ord save` acquires `LockMode::Write` and snapshots.
    PreSave,
    /// Runs before `ord save` stages `op_type::SAVE` with a message file path.
    CommitMsg,
    /// Runs after `ord save` completes and releases `LockMode::Write`.
    PostSave,
    /// Runs in `ord git push` after dropping `LockMode::Write` and before transport.
    PrePush,
}

impl HookStage {
    /// Stable lowercase stage name used in paths, env vars, and errors.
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
            Self::PreSave => ".ordhooks/pre-save",
            Self::CommitMsg => ".ordhooks/commit-msg",
            Self::PostSave => ".ordhooks/post-save",
            Self::PrePush => ".ordhooks/pre-push",
        }
    }

    /// Repository-relative display label for the deprecated legacy native hook path.
    pub const fn legacy_native_label(self) -> &'static str {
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

    /// Returns the base path `<repo_root>/.ordhooks/<stage>`.
    pub fn native_base_path(self, repo_root: &Path) -> PathBuf {
        repo_root.join(TRACKED_HOOKS_DIR).join(self.as_str())
    }

    /// Returns the deprecated legacy base path `<repo_root>/.ord/hooks/<stage>`.
    pub fn legacy_native_base_path(self, repo_root: &Path) -> PathBuf {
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

/// Signer category exposed to hooks via [`HOOK_SIGNER_KIND_ENV`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerKind {
    /// Human device signer (`Signer::Device`).
    Device,
    /// Delegated `ord agent` signer (`Signer::Agent`).
    Agent,
}

impl SignerKind {
    /// Stable lowercase string value exported in [`HOOK_SIGNER_KIND_ENV`].
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Agent => "agent",
        }
    }
}

/// Returns `true` if any pre-save hook may need to run (native `.ord/hooks/pre-save`,
/// configured `pre_save_hook`, or opt-in colocated Git `pre-commit`).
///
/// Spawns no subprocesses so callers holding `LockMode::Write` can check hook
/// presence first, drop the lock only when hooks are active, and avoid
/// reopening the repository on the common no-hook path. Invalid native hook
/// files (non-regular files or broken symlinks) fail immediately when tracked
/// pre-save hooks are enabled.
pub fn has_pre_save_hooks(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
) -> Result<bool, CliError> {
    if has_stage_native_or_config(repo_root, config, HookStage::PreSave)? {
        return Ok(true);
    }
    if config.has_any_git_save_hook_enabled() && colocated {
        return Ok(true);
    }
    Ok(false)
}

/// Returns `true` if any `commit-msg` hook may need to run (native
/// `.ord/hooks/commit-msg`, configured `commit_msg_hook`, or opt-in colocated
/// Git `commit-msg`).
pub fn has_commit_msg_hooks(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
) -> Result<bool, CliError> {
    if has_stage_native_or_config(repo_root, config, HookStage::CommitMsg)? {
        return Ok(true);
    }
    if config.git_commit_msg_enabled() && colocated {
        return Ok(true);
    }
    Ok(false)
}

/// Returns `true` if any save-time pre-commit hook (`pre-save`,
/// `prepare-commit-msg`, or `commit-msg`) may need to run before `ord save`
/// acquires `LockMode::Write`.
pub fn has_save_hooks(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
) -> Result<bool, CliError> {
    Ok(has_pre_save_hooks(repo_root, config, colocated)?
        || has_commit_msg_hooks(repo_root, config, colocated)?)
}

/// Returns `true` if any `post-save` hook may need to run (native
/// `.ord/hooks/post-save` or configured `post_save_hook`).
pub fn has_post_save_hooks(repo_root: &Path, config: &Config) -> Result<bool, CliError> {
    has_stage_native_or_config(repo_root, config, HookStage::PostSave)
}

struct ResolvedNativeHook {
    path: PathBuf,
    label: &'static str,
    is_legacy: bool,
}

fn resolve_native_hook_executable(
    repo_root: &Path,
    stage: HookStage,
) -> Result<Option<ResolvedNativeHook>, CliError> {
    let tracked_dir = repo_root.join(TRACKED_HOOKS_DIR);
    match std::fs::symlink_metadata(&tracked_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || pqvcs_cli_core::helpers::is_reparse_point(&meta) {
                return Err(hook_failed(
                    stage.as_str(),
                    stage.native_label(),
                    format!("refusing symlink at {}", tracked_dir.display()),
                ));
            }
            let native_base = stage.native_base_path(repo_root);
            if has_any_hook_candidate(&native_base) {
                return Ok(resolve_hook_executable(
                    &native_base,
                    stage.as_str(),
                    stage.native_label(),
                    false,
                )?
                .map(|path| ResolvedNativeHook {
                    path,
                    label: stage.native_label(),
                    is_legacy: false,
                }));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(hook_failed(
                stage.as_str(),
                stage.native_label(),
                format!("cannot inspect {}: {err}", tracked_dir.display()),
            ));
        }
    }

    let legacy_base = stage.legacy_native_base_path(repo_root);
    Ok(resolve_hook_executable(
        &legacy_base,
        stage.as_str(),
        stage.legacy_native_label(),
        false,
    )?
    .map(|path| ResolvedNativeHook {
        path,
        label: stage.legacy_native_label(),
        is_legacy: true,
    }))
}

fn warn_deprecated_legacy_hook(stage: HookStage) {
    pqvcs_cli_core::helpers::write_warning(&format!(
        "{} is deprecated; move it to {}",
        stage.legacy_native_label(),
        stage.native_label(),
    ));
}

/// Emits a warning if a tracked native hook file exists for `stage` while
/// tracked hooks for that stage are disabled in `config`.
pub fn warn_skipped_tracked_hook(repo_root: &Path, config: &Config, stage: HookStage) {
    if stage.tracked_allowed(config) {
        return;
    }
    let native_base = stage.native_base_path(repo_root);
    let legacy_base = stage.legacy_native_base_path(repo_root);
    let label = if has_any_hook_candidate(&native_base) {
        Some(stage.native_label())
    } else if has_any_hook_candidate(&legacy_base) {
        Some(stage.legacy_native_label())
    } else {
        None
    };
    if let Some(label) = label {
        let enable_key = match stage {
            HookStage::PreSave => "allow_tracked_pre_save_hook",
            HookStage::CommitMsg | HookStage::PostSave | HookStage::PrePush => {
                "allow_tracked_hooks"
            }
        };
        pqvcs_cli_core::helpers::write_warning(&format!(
            "skipping {label} (run `ord config set {enable_key} true` to enable)",
        ));
    }
}

fn has_stage_native_or_config(
    repo_root: &Path,
    config: &Config,
    stage: HookStage,
) -> Result<bool, CliError> {
    if stage.tracked_allowed(config) && resolve_native_hook_executable(repo_root, stage)?.is_some()
    {
        return Ok(true);
    }
    Ok(stage.configured_command(config).is_some())
}

fn run_native_stage_hook(
    repo_root: &Path,
    config: &Config,
    stage: HookStage,
    signer_kind: SignerKind,
    extra_args: &[OsString],
    extra_env: &[(&str, &OsStr)],
) -> Result<(), CliError> {
    if stage.tracked_allowed(config) {
        if let Some(hook) = resolve_native_hook_executable(repo_root, stage)? {
            if hook.is_legacy {
                warn_deprecated_legacy_hook(stage);
            }
            run_hook_file(
                repo_root,
                &hook.path,
                stage.as_str(),
                hook.label,
                signer_kind,
                extra_args,
                extra_env,
                config.hook_timeout(),
            )?;
        }
    } else {
        warn_skipped_tracked_hook(repo_root, config, stage);
    }
    Ok(())
}

/// Runs all active pre-save hooks in deterministic order:
/// 1. Native `.ord/hooks/pre-save` executable (when `allow_tracked_hooks` or
///    `allow_tracked_pre_save_hook` is `true` and the hook is present).
/// 2. Configured `pre_save_hook` shell command from `.ord/config` (when set).
/// 3. Colocated Git `pre-commit` hook (when `config.git_pre_commit_enabled()`
///    and `colocated` are both `true`).
pub fn run_pre_save(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
    signer_kind: SignerKind,
) -> Result<(), CliError> {
    run_native_stage_hook(repo_root, config, HookStage::PreSave, signer_kind, &[], &[])?;

    if let Some(command) = &config.pre_save_hook {
        run_shell_command(
            repo_root,
            command,
            HookStage::PreSave.as_str(),
            HookStage::PreSave.config_label(),
            signer_kind,
            &[],
            &[],
            config.hook_timeout(),
        )?;
    }

    if config.git_pre_commit_enabled()
        && colocated
        && let Some(git_hook) = resolve_git_hook(repo_root, "pre-commit")?
    {
        let label = format!("git pre-commit ({})", git_hook.display());
        run_hook_file(
            repo_root,
            &git_hook,
            HookStage::PreSave.as_str(),
            &label,
            signer_kind,
            &[],
            &[],
            config.hook_timeout(),
        )?;
    }

    Ok(())
}

/// Runs the colocated Git `prepare-commit-msg` hook when enabled in `config`.
///
/// Writes `message` to a private temporary file, passes its path (and optional
/// Git commit-message `source`, such as `"message"`) to the hook, and returns
/// the resulting message text.
pub fn run_prepare_commit_msg(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
    signer_kind: SignerKind,
    message: &str,
    source: Option<&str>,
) -> Result<String, CliError> {
    if !config.git_prepare_commit_msg_enabled() || !colocated {
        return Ok(message.to_owned());
    }
    let Some(git_hook) = resolve_git_hook(repo_root, "prepare-commit-msg")? else {
        return Ok(message.to_owned());
    };
    let stage = "prepare-commit-msg";
    let label = format!("git prepare-commit-msg ({})", git_hook.display());
    let temp = TempHookMessageFile::write(message, stage, &label)?;
    let mut extra_args: Vec<OsString> = vec![temp.path().as_os_str().to_os_string()];
    if let Some(src) = source {
        extra_args.push(OsString::from(src));
    }
    run_hook_file(
        repo_root,
        &git_hook,
        stage,
        &label,
        signer_kind,
        &extra_args,
        &[(HOOK_COMMIT_MSG_FILE_ENV, temp.path().as_os_str())],
        config.hook_timeout(),
    )?;
    temp.read_back(stage, &label)
}

/// Runs all active `commit-msg` hooks in deterministic order:
/// 1. Native `.ord/hooks/commit-msg` executable (when `config.allow_tracked_hooks`
///    is `true` and the hook is present).
/// 2. Configured `commit_msg_hook` shell command from `.ord/config` (when set).
/// 3. Colocated Git `commit-msg` hook (when `config.git_commit_msg_enabled()`
///    and `colocated` are both `true`).
///
/// Writes `message` to a private temporary file, passes its path as `$1` on
/// Unix, `%1` on Windows, and via `ORD_COMMIT_MSG_FILE` on all platforms, and
/// returns the resulting message text (or aborts if any hook exits non-zero or
/// times out).
pub fn run_commit_msg(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
    signer_kind: SignerKind,
    message: &str,
) -> Result<String, CliError> {
    let stage = HookStage::CommitMsg;
    let native_hook = if stage.tracked_allowed(config) {
        resolve_native_hook_executable(repo_root, stage)?
    } else {
        warn_skipped_tracked_hook(repo_root, config, stage);
        None
    };
    let git_hook = if config.git_commit_msg_enabled() && colocated {
        resolve_git_hook(repo_root, "commit-msg")?
    } else {
        None
    };

    if native_hook.is_none() && config.commit_msg_hook.is_none() && git_hook.is_none() {
        return Ok(message.to_owned());
    }

    let temp_label = native_hook
        .as_ref()
        .map_or(stage.native_label(), |h| h.label);
    let temp = TempHookMessageFile::write(message, stage.as_str(), temp_label)?;
    let extra_args = [temp.path().as_os_str().to_os_string()];
    let extra_env = [(HOOK_COMMIT_MSG_FILE_ENV, temp.path().as_os_str())];

    if let Some(hook) = native_hook {
        if hook.is_legacy {
            warn_deprecated_legacy_hook(stage);
        }
        run_hook_file(
            repo_root,
            &hook.path,
            stage.as_str(),
            hook.label,
            signer_kind,
            &extra_args,
            &extra_env,
            config.hook_timeout(),
        )?;
    }

    if let Some(command) = &config.commit_msg_hook {
        run_shell_command(
            repo_root,
            command,
            stage.as_str(),
            stage.config_label(),
            signer_kind,
            &extra_args,
            &extra_env,
            config.hook_timeout(),
        )?;
    }

    if let Some(git_hook) = git_hook {
        let label = format!("git commit-msg ({})", git_hook.display());
        run_hook_file(
            repo_root,
            &git_hook,
            stage.as_str(),
            &label,
            signer_kind,
            &extra_args,
            &extra_env,
            config.hook_timeout(),
        )?;
    }

    temp.read_back(stage.as_str(), temp_label)
}

/// Runs all active `post-save` hooks in deterministic order:
/// 1. Native `.ord/hooks/post-save` executable (when `config.allow_tracked_hooks`
///    is `true` and the hook is present).
/// 2. Configured `post_save_hook` shell command from `.ord/config` (when set).
///
/// Must be called after `LockMode::Write` has been released.
pub fn run_post_save(
    repo_root: &Path,
    config: &Config,
    signer_kind: SignerKind,
) -> Result<(), CliError> {
    run_native_stage_hook(
        repo_root,
        config,
        HookStage::PostSave,
        signer_kind,
        &[],
        &[],
    )?;

    if let Some(command) = &config.post_save_hook {
        run_shell_command(
            repo_root,
            command,
            HookStage::PostSave.as_str(),
            HookStage::PostSave.config_label(),
            signer_kind,
            &[],
            &[],
            config.hook_timeout(),
        )?;
    }

    Ok(())
}

/// Runs all active native and configured `pre-push` hooks in deterministic order:
/// 1. Native `.ord/hooks/pre-push` executable (when `config.allow_tracked_hooks`
///    is `true` and the hook is present).
/// 2. Configured `pre_push_hook` shell command from `.ord/config` (when set).
///
/// Must be called after `LockMode::Write` has been released and before invoking
/// Git push transport.
pub fn run_pre_push(
    repo_root: &Path,
    config: &Config,
    signer_kind: SignerKind,
) -> Result<(), CliError> {
    run_native_stage_hook(repo_root, config, HookStage::PrePush, signer_kind, &[], &[])?;

    if let Some(command) = &config.pre_push_hook {
        run_shell_command(
            repo_root,
            command,
            HookStage::PrePush.as_str(),
            HookStage::PrePush.config_label(),
            signer_kind,
            &[],
            &[],
            config.hook_timeout(),
        )?;
    }

    Ok(())
}

/// Validates that any active Git hook named `hook_name` is a regular,
/// non-symlinked file with no symlinked parent components.
pub fn validate_git_hook(repo_root: &Path, hook_name: &str) -> Result<(), CliError> {
    if let Some(hook_path) = resolve_git_hook(repo_root, hook_name)? {
        let label = format!("git {hook_name} ({})", hook_path.display());
        verify_no_symlink_components(repo_root, &hook_path, hook_name, &label)?;
    }
    Ok(())
}

/// Best-effort check whether an executable regular Git hook named `hook_name`
/// exists in the repository's active hooks directory (`core.hooksPath` or
/// `.git/hooks`).
pub fn has_git_hook(repo_root: &Path, hook_name: &str) -> bool {
    matches!(resolve_git_hook(repo_root, hook_name), Ok(Some(_)))
}

/// Best-effort detection of executable regular tracked hooks in
/// `<repo_root>/.ordhooks/`.
///
/// Refuses symlinked `.ordhooks/` directories and never fails initialization
/// or cloning if a hook directory cannot be read.
pub fn detect_tracked_hooks(repo_root: &Path) -> Vec<&'static str> {
    let hooks_dir = repo_root.join(TRACKED_HOOKS_DIR);
    let Ok(meta) = std::fs::symlink_metadata(&hooks_dir) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink()
        || pqvcs_cli_core::helpers::is_reparse_point(&meta)
        || !meta.is_dir()
    {
        return Vec::new();
    }
    let mut found = Vec::new();
    for stage in NATIVE_HOOK_STAGES {
        let candidate = stage.native_base_path(repo_root);
        if let Ok(Some(_)) =
            resolve_hook_executable(&candidate, stage.as_str(), stage.native_label(), true)
        {
            found.push(stage.as_str());
        }
    }
    found
}

/// Returns `true` when a cached `core.hooksPath` value still contains Git
/// path-interpolation syntax (`~`, `~user/`, `%(prefix)/`, etc.) that
/// [`crate::git::config`]'s `expand_tilde_path` does not resolve.
fn hooks_path_needs_git_expansion(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    bytes.starts_with(b"~") || bytes.starts_with(b"%(prefix)/") || bytes.starts_with(b"%(prefix)\\")
}

/// Result of mapping a cached `GitConfig.hooks_path` to a hooks directory.
enum CachedHooksDir {
    /// Concrete hooks directory resolved in-process from warm `config-cache`.
    Dir(PathBuf),
    /// `core.hooksPath` is explicitly empty (Git hooks disabled).
    Disabled,
    /// `core.hooksPath` requires full Git path expansion (`git config --path`).
    NeedsGitExpansion,
}

fn resolve_cached_hooks_dir(git: &Git, hooks_path: Option<&Path>) -> CachedHooksDir {
    match hooks_path {
        None => CachedHooksDir::Dir(git.hooks_dir()),
        Some(path) if path.as_os_str().is_empty() => CachedHooksDir::Disabled,
        Some(path) if hooks_path_needs_git_expansion(path) => CachedHooksDir::NeedsGitExpansion,
        Some(path) if path.is_absolute() => CachedHooksDir::Dir(path.to_path_buf()),
        Some(path) => CachedHooksDir::Dir(git.work_tree().join(path)),
    }
}

fn detect_git_hooks_via_git(repo_root: &Path) -> Vec<&'static str> {
    let Ok(git) = Git::find(repo_root) else {
        return Vec::new();
    };
    detect_git_hooks_from_git(&git)
}

fn detect_git_hooks_from_git(git: &Git) -> Vec<&'static str> {
    let hooks_dir = match git.read_hooks_path() {
        Ok(GitHooksPath::Unset) => git.hooks_dir(),
        Ok(GitHooksPath::Disabled) | Err(_) => return Vec::new(),
        Ok(GitHooksPath::Custom(path)) => path,
    };
    detect_git_hooks_in_dir(&hooks_dir)
}

/// Best-effort detection of executable regular Git hooks in the repository's
/// active hooks directory (`core.hooksPath` or `.git/hooks`).
///
/// Consults `.ord/git/config-cache` read-only before spawning `git`. Never
/// fails initialization or colocation if Git is unavailable or a hook
/// directory cannot be read.
pub fn detect_git_hooks(repo_root: &Path) -> Vec<&'static str> {
    match crate::git::config::read_cache_valid_at(repo_root) {
        Ok(Some((git, config))) => {
            match resolve_cached_hooks_dir(&git, config.hooks_path.as_deref()) {
                CachedHooksDir::Dir(hooks_dir) => detect_git_hooks_in_dir(&hooks_dir),
                CachedHooksDir::Disabled => Vec::new(),
                CachedHooksDir::NeedsGitExpansion => detect_git_hooks_from_git(&git),
            }
        }
        Ok(None) => detect_git_hooks_via_git(repo_root),
        Err(_) => Vec::new(),
    }
}

/// Best-effort detection of executable regular Git hooks using an already
/// resolved shared common Git directory (`common_dir`) and optional
/// `core.hooksPath` value (avoiding extra Git subprocesses during `ord init`
/// and `ord git colocate`).
pub fn detect_git_hooks_in(
    repo_root: &Path,
    common_dir: &Path,
    configured_hooks_path: Option<&Path>,
) -> Vec<&'static str> {
    let hooks_dir = match configured_hooks_path {
        None => common_dir.join("hooks"),
        Some(path) if path.as_os_str().is_empty() => return Vec::new(),
        Some(path) if hooks_path_needs_git_expansion(path) => {
            return detect_git_hooks_via_git(repo_root);
        }
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => repo_root.join(path),
    };
    detect_git_hooks_in_dir(&hooks_dir)
}

fn detect_git_hooks_in_dir(hooks_dir: &Path) -> Vec<&'static str> {
    let mut found = Vec::new();
    for &hook_name in BRIDGED_GIT_HOOKS {
        let candidate = hooks_dir.join(hook_name);
        if let Ok(Some(_)) = resolve_hook_executable(&candidate, hook_name, hook_name, true) {
            found.push(hook_name);
        }
    }
    found
}

/// Resolves the active Git hook named `hook_name` for a colocated repository,
/// honoring `core.hooksPath` without applying `HOOKS_OVERRIDE`.
///
/// Consults `.ord/git/config-cache` read-only before falling back to
/// [`Git::find`] and [`Git::read_hooks_path`].
pub fn resolve_git_hook(repo_root: &Path, hook_name: &str) -> Result<Option<PathBuf>, CliError> {
    let label = format!("git {hook_name}");
    let hooks_dir = match crate::git::config::read_cache_valid_at(repo_root)? {
        Some((git, config)) => match resolve_cached_hooks_dir(&git, config.hooks_path.as_deref()) {
            CachedHooksDir::Dir(dir) => dir,
            CachedHooksDir::Disabled => return Ok(None),
            CachedHooksDir::NeedsGitExpansion => match git.read_hooks_path()? {
                GitHooksPath::Unset => git.hooks_dir(),
                GitHooksPath::Disabled => return Ok(None),
                GitHooksPath::Custom(path) => path,
            },
        },
        None => {
            let git = Git::find(repo_root)
                .map_err(|unavailable| hook_failed(hook_name, &label, unavailable.0.to_owned()))?;
            match git.read_hooks_path()? {
                GitHooksPath::Unset => git.hooks_dir(),
                GitHooksPath::Disabled => return Ok(None),
                GitHooksPath::Custom(path) => path,
            }
        }
    };
    let candidate = hooks_dir.join(hook_name);
    resolve_hook_executable(&candidate, hook_name, &label, true)
}

/// Resolves the active Git `pre-commit` hook path for a colocated repository,
/// honoring `core.hooksPath` without applying `HOOKS_OVERRIDE`.
#[doc(hidden)]
pub fn resolve_git_pre_commit_hook(repo_root: &Path) -> Result<Option<PathBuf>, CliError> {
    resolve_git_hook(repo_root, "pre-commit")
}
