//! Per-command Git hooks-directory resolver and multi-stage hook runner.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::git::binary::{Git, GitHooksPath};
use crate::git::config::{hooks_path_needs_git_expansion, GitConfig};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Config;

use super::exec::{
    hook_failed, resolve_hook_executable, run_hook_file, run_shell_command,
    verify_no_symlink_components, TempHookMessageFile,
};
use super::staged::{
    PreSaveChanges, SyntheticGitIndex, TempChangedFilesManifest, GIT_INDEX_FILE_ENV,
    HOOK_CHANGED_FILES_FILE_ENV,
};
use super::{
    warn_skipped_tracked_hook, HookStage, SignerKind, BRIDGED_GIT_HOOKS, HOOK_COMMIT_MSG_FILE_ENV,
};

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

/// Per-command cache for resolving colocated Git hook paths and reusing warm
/// `config-cache` metadata across multi-stage hook runs (such as `pre-commit`,
/// `prepare-commit-msg`, and `commit-msg` in `ord save` / `ord apply --save`,
/// or `validate_git_hook` and `has_git_hook` in `ord git push`).
#[derive(Debug, Default)]
pub struct GitHookResolver {
    resolved: Option<ResolvedHooksState>,
}

#[derive(Debug)]
struct ResolvedHooksState {
    /// Concrete hooks directory, or `None` when `core.hooksPath` is explicitly disabled.
    hooks_dir: Option<PathBuf>,
    /// Cached `(Git, Box<GitConfig>)` when populated from a valid `config-cache`.
    cached_git_config: Option<(Git, Box<GitConfig>)>,
    /// Cached `Git` handle when resolved via cold `Git::find` fallback.
    fallback_git: Option<Git>,
}

impl GitHookResolver {
    /// Creates an empty per-command Git hook resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns cached `(Git, &GitConfig)` if populated from a warm `config-cache`.
    pub(super) fn cached_git_config(&self) -> Option<(&Git, &GitConfig)> {
        self.resolved
            .as_ref()
            .and_then(|state| state.cached_git_config.as_ref())
            .map(|(git, cfg)| (git, cfg.as_ref()))
    }

    /// Returns the cached fallback `Git` handle if populated on a cold cache.
    pub(super) fn fallback_git(&self) -> Option<&Git> {
        self.resolved
            .as_ref()
            .and_then(|state| state.fallback_git.as_ref())
    }

    fn resolve_hooks_dir(
        &mut self,
        repo_root: &Path,
        hook_name: &str,
        label: &str,
    ) -> Result<Option<&Path>, CliError> {
        if self.resolved.is_none() {
            let state = match crate::git::config::read_cache_valid_at(repo_root)? {
                Some((git, config)) => {
                    let hooks_dir =
                        match resolve_cached_hooks_dir(&git, config.hooks_path.as_deref()) {
                            CachedHooksDir::Dir(dir) => Some(dir),
                            CachedHooksDir::Disabled => None,
                            CachedHooksDir::NeedsGitExpansion => match git.read_hooks_path()? {
                                GitHooksPath::Unset => Some(git.hooks_dir()),
                                GitHooksPath::Disabled => None,
                                GitHooksPath::Custom(path) => Some(path),
                            },
                        };
                    ResolvedHooksState {
                        hooks_dir,
                        cached_git_config: Some((git, Box::new(config))),
                        fallback_git: None,
                    }
                }
                None => {
                    let git = Git::find(repo_root).map_err(|unavailable| {
                        hook_failed(hook_name, label, unavailable.0.to_owned())
                    })?;
                    let hooks_dir = match git.read_hooks_path()? {
                        GitHooksPath::Unset => Some(git.hooks_dir()),
                        GitHooksPath::Disabled => None,
                        GitHooksPath::Custom(path) => Some(path),
                    };
                    ResolvedHooksState {
                        hooks_dir,
                        cached_git_config: None,
                        fallback_git: Some(git),
                    }
                }
            };
            self.resolved = Some(state);
        }
        Ok(self
            .resolved
            .as_ref()
            .and_then(|state| state.hooks_dir.as_deref()))
    }

    /// Resolves the active Git hook named `hook_name` for `repo_root`, reusing
    /// any previously resolved hooks directory cached in `self`.
    pub fn resolve_git_hook(
        &mut self,
        repo_root: &Path,
        hook_name: &str,
    ) -> Result<Option<PathBuf>, CliError> {
        let label = format!("git {hook_name}");
        let Some(hooks_dir) = self.resolve_hooks_dir(repo_root, hook_name, &label)? else {
            return Ok(None);
        };
        let candidate = hooks_dir.join(hook_name);
        resolve_hook_executable(&candidate, hook_name, &label, true)
    }

    /// Validates that any active Git hook named `hook_name` is a regular,
    /// non-symlinked file with no symlinked parent components, reusing the
    /// cached hooks directory in `self`.
    pub fn validate_git_hook(&mut self, repo_root: &Path, hook_name: &str) -> Result<(), CliError> {
        if let Some(hook_path) = self.resolve_git_hook(repo_root, hook_name)? {
            let label = format!("git {hook_name} ({})", hook_path.display());
            verify_no_symlink_components(repo_root, &hook_path, hook_name, &label)?;
        }
        Ok(())
    }

    /// Best-effort check whether an executable regular Git hook named
    /// `hook_name` exists, reusing the cached hooks directory in `self`.
    pub fn has_git_hook(&mut self, repo_root: &Path, hook_name: &str) -> bool {
        matches!(self.resolve_git_hook(repo_root, hook_name), Ok(Some(_)))
    }

    /// Runs all active pre-save hooks in deterministic order while reusing
    /// cached hooks-directory and `config-cache` resolution in `self`.
    pub fn run_pre_save_with_changes(
        &mut self,
        repo_root: &Path,
        config: &Config,
        colocated: bool,
        signer_kind: SignerKind,
        changes: Option<&PreSaveChanges>,
    ) -> Result<(), CliError> {
        let stage = HookStage::PreSave;
        let native_hook = if stage.tracked_allowed(config) {
            let native_base = stage.native_base_path(repo_root);
            resolve_hook_executable(&native_base, stage.as_str(), stage.native_label(), false)?
        } else {
            warn_skipped_tracked_hook(repo_root, config, stage);
            None
        };
        let git_hook = if config.git_pre_commit_enabled() && colocated {
            self.resolve_git_hook(repo_root, "pre-commit")?
        } else {
            None
        };

        if native_hook.is_none() && config.pre_save_hook.is_none() && git_hook.is_none() {
            return Ok(());
        }

        let manifest = match changes {
            Some(changes) => Some(TempChangedFilesManifest::write(
                &changes.changed_paths,
                stage.as_str(),
                stage.native_label(),
            )?),
            None => None,
        };

        let mut base_env: Vec<(&str, &OsStr)> = Vec::new();
        if let Some(ref manifest) = manifest {
            base_env.push((HOOK_CHANGED_FILES_FILE_ENV, manifest.path().as_os_str()));
        }

        if let Some(hook_path) = native_hook {
            run_hook_file(
                repo_root,
                &hook_path,
                stage.as_str(),
                stage.native_label(),
                signer_kind,
                &[],
                &base_env,
                config.hook_timeout(),
            )?;
        }

        if let Some(command) = &config.pre_save_hook {
            run_shell_command(
                repo_root,
                command,
                stage.as_str(),
                stage.config_label(),
                signer_kind,
                &[],
                &base_env,
                config.hook_timeout(),
            )?;
        }

        if let Some(git_hook) = git_hook {
            let label = format!("git pre-commit ({})", git_hook.display());
            let synthetic_index = match changes {
                Some(changes) => Some(SyntheticGitIndex::build_with_resolver(
                    repo_root,
                    &changes.staged_updates,
                    stage.as_str(),
                    &label,
                    Some(self),
                )?),
                None => None,
            };
            let index_path = synthetic_index.as_ref().map(SyntheticGitIndex::path);
            let mut git_env = base_env;
            if let Some(ref index_path) = index_path {
                git_env.push((GIT_INDEX_FILE_ENV, index_path.as_os_str()));
            }
            run_hook_file(
                repo_root,
                &git_hook,
                stage.as_str(),
                &label,
                signer_kind,
                &[],
                &git_env,
                config.hook_timeout(),
            )?;
        }

        Ok(())
    }

    /// Runs the colocated Git `prepare-commit-msg` hook when enabled, reusing
    /// cached hooks-directory resolution in `self`.
    pub fn run_prepare_commit_msg(
        &mut self,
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
        let Some(git_hook) = self.resolve_git_hook(repo_root, "prepare-commit-msg")? else {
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

    /// Runs all active `commit-msg` hooks in deterministic order while reusing
    /// cached hooks-directory resolution in `self`.
    pub fn run_commit_msg(
        &mut self,
        repo_root: &Path,
        config: &Config,
        colocated: bool,
        signer_kind: SignerKind,
        message: &str,
    ) -> Result<String, CliError> {
        let stage = HookStage::CommitMsg;
        let native_hook = if stage.tracked_allowed(config) {
            let native_base = stage.native_base_path(repo_root);
            resolve_hook_executable(&native_base, stage.as_str(), stage.native_label(), false)?
        } else {
            warn_skipped_tracked_hook(repo_root, config, stage);
            None
        };
        let git_hook = if config.git_commit_msg_enabled() && colocated {
            self.resolve_git_hook(repo_root, "commit-msg")?
        } else {
            None
        };

        if native_hook.is_none() && config.commit_msg_hook.is_none() && git_hook.is_none() {
            return Ok(message.to_owned());
        }

        let temp = TempHookMessageFile::write(message, stage.as_str(), stage.native_label())?;
        let extra_args = [temp.path().as_os_str().to_os_string()];
        let extra_env = [(HOOK_COMMIT_MSG_FILE_ENV, temp.path().as_os_str())];

        if let Some(hook_path) = native_hook {
            run_hook_file(
                repo_root,
                &hook_path,
                stage.as_str(),
                stage.native_label(),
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

        temp.read_back(stage.as_str(), stage.native_label())
    }
}

pub(super) fn detect_git_hooks_impl(repo_root: &Path) -> Vec<&'static str> {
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

pub(super) fn detect_git_hooks_in_impl(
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
