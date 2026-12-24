//! Explicit directory and presentation context for running an `ord` command.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_cli_core::executable::{override_git_executable, GitExecutableGuard};
use pqvcs_cli_core::keys::{
    signer_with_credentials, AgentCredentials, LazySigner, Signer, AGENT_KEY_VAR, AGENT_RUN_VAR,
};
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::error::CliError;
use crate::term::Presentation;

/// Explicit directory, key-store, agent-credential, and Git-executable context
/// for running an `ord` command without mutating the process working directory
/// (`std::env::set_current_dir`) or process-global environment variables.
///
/// - Default (neither `-C` nor `-R`): `repo_dir` and `external_dir` both equal
///   the caller's current directory; child commands inherit the caller's cwd.
/// - `-C <path>` (repeatable, Git-style): resolves each path relative to the
///   previous directory, validates that each step is an existing directory, and
///   uses that directory for repository discovery, repository-relative paths,
///   external paths, and `ord agent` child working directory.
/// - `-R` / `--repository <path>` (Jujutsu-style): validates and uses the
///   target directory for repository discovery and repository-relative paths,
///   while preserving the caller's current directory for external paths (such
///   as proof bundle outputs and `PQVCS_KEY_DIR`) and `ord agent` child
///   working directory.
/// - Key store, agent credentials, and Git executable default to `None`, which
///   falls back to [`KeyStore::device_default`], process-global `ORD_AGENT_RUN`
///   / `ORD_AGENT_KEY`, and `ORD_GIT` / `PATH` lookup. Explicit agent
///   credentials are redacted in `Debug` output and keep secret key text in
///   [`zeroize::Zeroizing`] buffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunContext {
    repo_dir: PathBuf,
    external_dir: PathBuf,
    child_dir: Option<PathBuf>,
    presentation: Presentation,
    lock_timeout: Option<Duration>,
    command_label: Option<&'static str>,
    key_store_dir: Option<PathBuf>,
    agent_credentials: Option<AgentCredentials>,
    git_executable: Option<PathBuf>,
}

impl RunContext {
    /// Builds a context from the process's current working directory with no
    /// `-C` or `-R` overrides.
    pub fn current() -> Result<Self, CliError> {
        Self::resolve(&[], None)
    }

    /// Resolves a context from global `-C` directories and/or `-R`/`--repository`
    /// without calling `std::env::set_current_dir`.
    pub fn resolve(directories: &[PathBuf], repository: Option<&Path>) -> Result<Self, CliError> {
        let caller_cwd = std::env::current_dir().map_err(|source| CliError::Io {
            path: PathBuf::from("<current directory>"),
            source,
        })?;
        Self::resolve_from(&caller_cwd, directories, repository)
    }

    /// Resolves a context starting from an explicit caller working directory.
    pub fn resolve_from(
        caller_cwd: &Path,
        directories: &[PathBuf],
        repository: Option<&Path>,
    ) -> Result<Self, CliError> {
        if !directories.is_empty() && repository.is_some() {
            return Err(KernelError::InvalidParams(
                "-C and -R/--repository cannot be used together",
            )
            .into());
        }
        let caller_abs = std::path::absolute(caller_cwd).map_err(|source| CliError::Io {
            path: caller_cwd.to_path_buf(),
            source,
        })?;
        if !directories.is_empty() {
            let mut effective = caller_abs;
            for dir in directories {
                effective = if dir.is_absolute() {
                    dir.clone()
                } else {
                    effective.join(dir)
                };
                ensure_existing_dir(&effective)?;
            }
            let effective = std::path::absolute(&effective).map_err(|source| CliError::Io {
                path: effective,
                source,
            })?;
            return Ok(Self {
                repo_dir: effective.clone(),
                external_dir: effective.clone(),
                child_dir: Some(effective),
                presentation: Presentation::plain(),
                lock_timeout: None,
                command_label: None,
                key_store_dir: None,
                agent_credentials: None,
                git_executable: None,
            });
        }
        if let Some(repo_path) = repository {
            let candidate = if repo_path.is_absolute() {
                repo_path.to_path_buf()
            } else {
                caller_abs.join(repo_path)
            };
            ensure_existing_dir(&candidate)?;
            let repo_dir = std::path::absolute(&candidate).map_err(|source| CliError::Io {
                path: candidate,
                source,
            })?;
            return Ok(Self {
                repo_dir,
                external_dir: caller_abs,
                child_dir: None,
                presentation: Presentation::plain(),
                lock_timeout: None,
                command_label: None,
                key_store_dir: None,
                agent_credentials: None,
                git_executable: None,
            });
        }
        Ok(Self {
            repo_dir: caller_abs.clone(),
            external_dir: caller_abs,
            child_dir: None,
            presentation: Presentation::plain(),
            lock_timeout: None,
            command_label: None,
            key_store_dir: None,
            agent_credentials: None,
            git_executable: None,
        })
    }

    /// Directory passed to [`crate::repo::Repo::open`] for repository discovery.
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Effective working directory for resolving repository-relative paths.
    pub fn work_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Base directory for resolving external file paths (caller cwd under
    /// default and `-R`; effective `-C` directory under `-C`).
    pub fn external_dir(&self) -> &Path {
        &self.external_dir
    }

    /// Working directory override for `ord agent` child commands (`Some` under
    /// `-C`, `None` otherwise so the child inherits the caller's cwd).
    pub fn child_dir(&self) -> Option<&Path> {
        self.child_dir.as_deref()
    }

    /// Resolves an external path against [`Self::external_dir`] when relative.
    pub fn resolve_external(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.external_dir.join(path)
        }
    }

    /// Attaches resolved terminal presentation settings to this run context.
    pub const fn with_presentation(mut self, presentation: Presentation) -> Self {
        self.presentation = presentation;
        self
    }

    /// Resolved terminal presentation settings (color, pager, and timestamp format).
    pub const fn presentation(&self) -> Presentation {
        self.presentation
    }

    /// Attaches an optional CLI `--lock-timeout` override to this run context.
    pub const fn with_lock_timeout(mut self, lock_timeout: Option<Duration>) -> Self {
        self.lock_timeout = lock_timeout;
        self
    }

    /// CLI `--lock-timeout` override, if provided.
    pub const fn lock_timeout(&self) -> Option<Duration> {
        self.lock_timeout
    }

    /// Attaches the invoked CLI command label (recorded in `.ord/lock.info` on write locks).
    pub const fn with_command_label(mut self, label: &'static str) -> Self {
        self.command_label = Some(label);
        self
    }

    /// Invoked CLI command label, if attached.
    pub const fn command_label(&self) -> Option<&'static str> {
        self.command_label
    }

    /// Opens the repository at [`Self::repo_dir`] using this context's lock
    /// timeout override and command label.
    pub fn open_repo(&self, mode: LockMode) -> Result<Repo, CliError> {
        Repo::open_with_options(self.repo_dir(), mode, self.lock_timeout, self.command_label)
    }

    /// Attaches an explicit device key-store directory, bypassing
    /// [`KeyStore::device_default`] environment lookup.
    pub fn with_key_store_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.key_store_dir = Some(dir.into());
        self
    }

    /// Attaches an explicit [`KeyStore`] by recording its directory, bypassing
    /// [`KeyStore::device_default`] environment lookup.
    pub fn with_key_store(mut self, store: &KeyStore) -> Self {
        self.key_store_dir = Some(store.dir().to_path_buf());
        self
    }

    /// Explicit key-store directory override, if configured.
    pub fn key_store_dir(&self) -> Option<&Path> {
        self.key_store_dir.as_deref()
    }

    /// Resolves the [`KeyStore`] for this run context, using the explicit
    /// directory override when set and falling back to
    /// [`KeyStore::device_default`] otherwise.
    pub fn key_store(&self) -> Result<KeyStore, CliError> {
        match &self.key_store_dir {
            Some(dir) => Ok(KeyStore::file(dir.clone())),
            None => Ok(KeyStore::device_default()?),
        }
    }

    /// Attaches explicit agent credentials, bypassing process-global
    /// `ORD_AGENT_RUN` and `ORD_AGENT_KEY` environment lookup.
    pub fn with_agent_credentials(mut self, credentials: AgentCredentials) -> Self {
        self.agent_credentials = Some(credentials);
        self
    }

    /// Forces device-only signing for this run context, ignoring any
    /// process-global `ORD_AGENT_RUN` or `ORD_AGENT_KEY` environment variables.
    pub fn without_agent_credentials(self) -> Self {
        self.with_agent_credentials(AgentCredentials::device_only())
    }

    /// Explicit agent-credential override, if configured.
    pub fn agent_credentials(&self) -> Option<&AgentCredentials> {
        self.agent_credentials.as_ref()
    }

    /// Returns whether this run context is inside an agent run, consulting
    /// explicit [`Self::agent_credentials`] when set and falling back to
    /// `ORD_AGENT_RUN` / `ORD_AGENT_KEY` environment variables otherwise.
    pub fn in_agent_run(&self) -> bool {
        match &self.agent_credentials {
            Some(creds) => creds.has_agent_credentials(),
            None => [AGENT_RUN_VAR, AGENT_KEY_VAR].iter().any(|name| {
                pqvcs_cli_core::env::var_os(name).is_some_and(|value| !value.is_empty())
            }),
        }
    }

    /// Builds a [`LazySigner`] using this run context's explicit agent
    /// credentials when configured, falling back to process environment
    /// variables otherwise.
    pub fn lazy_signer<'a>(
        &self,
        repo: &'a Repo,
        key_store: &'a KeyStore,
        now: u64,
    ) -> Result<LazySigner<'a>, CliError> {
        LazySigner::with_credentials(repo, key_store, now, self.agent_credentials.as_ref())
    }

    /// Resolves a [`Signer`] using this run context's explicit agent
    /// credentials when configured, falling back to process environment
    /// variables otherwise.
    pub fn signer(&self, repo: &Repo, key_store: &KeyStore, now: u64) -> Result<Signer, CliError> {
        signer_with_credentials(repo, key_store, now, self.agent_credentials.as_ref())
    }

    /// Attaches an explicit Git executable path override, bypassing `ORD_GIT`
    /// and `PATH` lookup for the duration of commands executed with this context.
    pub fn with_git_executable(mut self, exe: impl Into<PathBuf>) -> Self {
        self.git_executable = Some(exe.into());
        self
    }

    /// Explicit Git executable override, if configured.
    pub fn git_executable(&self) -> Option<&Path> {
        self.git_executable.as_deref()
    }

    /// Installs a thread-local Git executable override guard for this context's
    /// [`Self::git_executable`], returning `None` when no override is configured.
    pub fn scope_git_executable(&self) -> Option<GitExecutableGuard> {
        self.git_executable.clone().map(override_git_executable)
    }
}

fn ensure_existing_dir(path: &Path) -> Result<(), CliError> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::NotADirectory,
                "target path is not a directory",
            ),
        });
    }
    Ok(())
}
