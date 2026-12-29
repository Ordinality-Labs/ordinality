//! Explicit directory and presentation context for running an `ord` command.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(any(test, debug_assertions))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pqvcs_cli_core::executable::{override_git_executable, GitExecutableGuard};
#[cfg(not(any(test, debug_assertions)))]
use pqvcs_cli_core::keys::device_key_store;
use pqvcs_cli_core::keys::{
    signer_with_credentials_and_notice, AgentCredentials, LazySigner, Signer, VerifiedKeyStore,
    AGENT_KEY_VAR, AGENT_RUN_VAR,
};
use pqvcs_cli_core::prefs::LayeredPreferences;
use pqvcs_cli_core::repo::{DiscoveredRepo, LockMode, Repo, VerifiedRepoDiscovery};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;
#[cfg(any(test, debug_assertions))]
use pqvcs_keystore::{DeviceKeyDirSource, KeyStoreError};

#[cfg(any(test, debug_assertions))]
static FORBID_PLATFORM_DEFAULT_KEY_STORE: AtomicBool = AtomicBool::new(false);

use crate::error::CliError;
use crate::term::Presentation;

/// Environment variable that disables interactive prompts and editor launches
/// when set to any non-empty value (matching `NO_COLOR` convention).
pub const NON_INTERACTIVE_VAR: &str = "ORD_NON_INTERACTIVE";

/// Shared in-memory byte buffer used by [`RunContext`] to capture stdout or
/// stderr during in-process execution.
#[derive(Debug, Clone, Default)]
pub struct OutputBuffer {
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl OutputBuffer {
    /// Creates an empty capture buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned handle to the underlying shared capture buffer.
    pub fn shared_buffer(&self) -> Arc<Mutex<Vec<u8>>> {
        Arc::clone(&self.bytes)
    }

    /// Drains and returns all captured bytes.
    pub fn take_bytes(&self) -> Vec<u8> {
        match self.bytes.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
    }

    pub(crate) fn append(&self, data: &[u8]) {
        match self.bytes.lock() {
            Ok(mut guard) => guard.extend_from_slice(data),
            Err(poisoned) => poisoned.into_inner().extend_from_slice(data),
        }
    }
}

impl PartialEq for OutputBuffer {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for OutputBuffer {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OutputSink {
    Stdout,
    Stderr,
    Buffer(OutputBuffer),
}

impl OutputSink {
    fn write_all_and_flush(&self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Stdout => {
                let mut out = io::stdout().lock();
                out.write_all(bytes).and_then(|()| out.flush())
            }
            Self::Stderr => {
                let mut err = io::stderr().lock();
                err.write_all(bytes).and_then(|()| err.flush())
            }
            Self::Buffer(buf) => {
                buf.append(bytes);
                Ok(())
            }
        }
    }
}

/// [`io::Write`] adapter targeting a [`RunContext`] stdout or stderr sink.
#[derive(Debug, Clone)]
pub struct SinkWriter {
    sink: OutputSink,
}

impl Write for SinkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &self.sink {
            OutputSink::Stdout => io::stdout().lock().write(buf),
            OutputSink::Stderr => io::stderr().lock().write(buf),
            OutputSink::Buffer(buffer) => {
                buffer.append(buf);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &self.sink {
            OutputSink::Stdout => io::stdout().lock().flush(),
            OutputSink::Stderr => io::stderr().lock().flush(),
            OutputSink::Buffer(_) => Ok(()),
        }
    }
}

#[derive(Debug, Default)]
struct CachedContextState {
    /// Cached repository discovery result:
    /// - `None`: discovery has not been performed yet.
    /// - `Some(None)`: discovery ran and found no repository.
    /// - `Some(Some(repo))`: discovery ran and found `repo`.
    discovered_repo: Option<Option<DiscoveredRepo>>,
    /// One-shot verified discovery handoff consumed by the first `open_repo*`
    /// call after discovery and cleared on cache invalidation or drop.
    verified_handoff: Option<VerifiedRepoDiscovery>,
    /// Cached layered preferences paired with the `repo_dir` they were loaded for.
    layered_preferences: Option<(Option<PathBuf>, LayeredPreferences)>,
}

/// Interior-mutable, clone-shared memoization cache attached to [`RunContext`].
///
/// Equality treats the cache as transparent so two logically identical contexts
/// compare equal regardless of whether caches have been populated.
#[derive(Debug, Clone, Default)]
struct RunContextCache {
    state: Arc<Mutex<CachedContextState>>,
}

impl RunContextCache {
    fn lock(&self) -> std::sync::MutexGuard<'_, CachedContextState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl PartialEq for RunContextCache {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for RunContextCache {}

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
    pager_cmd: Option<String>,
    stdout: OutputSink,
    stderr: OutputSink,
    stdin_bytes: Option<Vec<u8>>,
    lock_timeout: Option<Duration>,
    command_label: Option<&'static str>,
    key_store_dir: Option<PathBuf>,
    agent_credentials: Option<AgentCredentials>,
    git_executable: Option<PathBuf>,
    non_interactive: bool,
    cache: RunContextCache,
}

impl RunContext {
    /// Builds a context from the process's current working directory with no
    /// `-C` or `-R` overrides.
    pub fn current() -> Result<Self, CliError> {
        Self::resolve(&[], None)
    }

    /// Builds a lightweight context with the given [`Presentation`] and
    /// standard output/error sinks without querying the process working
    /// directory (`std::env::current_dir`).
    ///
    /// Intended only for commands (such as `ord version`) that never read
    /// [`Self::repo_dir`] or [`Self::external_dir`].
    pub fn without_directory(presentation: Presentation) -> Self {
        Self {
            repo_dir: PathBuf::new(),
            external_dir: PathBuf::new(),
            child_dir: None,
            presentation,
            pager_cmd: None,
            stdout: OutputSink::Stdout,
            stderr: OutputSink::Stderr,
            stdin_bytes: None,
            lock_timeout: None,
            command_label: None,
            key_store_dir: None,
            agent_credentials: None,
            git_executable: None,
            non_interactive: false,
            cache: RunContextCache::default(),
        }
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
        let caller_abs = if pqvcs_cli_core::repo::is_clean_absolute_path(caller_cwd) {
            caller_cwd.to_path_buf()
        } else {
            std::path::absolute(caller_cwd).map_err(|source| CliError::Io {
                path: caller_cwd.to_path_buf(),
                source,
            })?
        };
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
                pager_cmd: None,
                stdout: OutputSink::Stdout,
                stderr: OutputSink::Stderr,
                stdin_bytes: None,
                lock_timeout: None,
                command_label: None,
                key_store_dir: None,
                agent_credentials: None,
                git_executable: None,
                non_interactive: false,
                cache: RunContextCache::default(),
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
                pager_cmd: None,
                stdout: OutputSink::Stdout,
                stderr: OutputSink::Stderr,
                stdin_bytes: None,
                lock_timeout: None,
                command_label: None,
                key_store_dir: None,
                agent_credentials: None,
                git_executable: None,
                non_interactive: false,
                cache: RunContextCache::default(),
            });
        }
        Ok(Self {
            repo_dir: caller_abs.clone(),
            external_dir: caller_abs,
            child_dir: None,
            presentation: Presentation::plain(),
            pager_cmd: None,
            stdout: OutputSink::Stdout,
            stderr: OutputSink::Stderr,
            stdin_bytes: None,
            lock_timeout: None,
            command_label: None,
            key_store_dir: None,
            agent_credentials: None,
            git_executable: None,
            non_interactive: false,
            cache: RunContextCache::default(),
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
    pub fn with_presentation(mut self, presentation: Presentation) -> Self {
        self.presentation = presentation;
        self
    }

    /// Attaches a configured `ui.pager` preference value to this run context.
    pub fn with_pager_cmd(mut self, pager_cmd: Option<String>) -> Self {
        self.pager_cmd = pager_cmd;
        self
    }

    /// Configured `ui.pager` preference value, if any.
    pub fn pager_cmd(&self) -> Option<&str> {
        self.pager_cmd.as_deref()
    }

    /// Enables or disables machine-readable JSON output on this run context.
    pub const fn with_json(mut self, json: bool) -> Self {
        self.presentation = if json {
            Presentation::json()
        } else {
            Presentation {
                json: false,
                ..self.presentation
            }
        };
        self
    }

    /// Resolved terminal presentation settings (color, pager, timestamp format, and JSON mode).
    pub const fn presentation(&self) -> Presentation {
        self.presentation
    }

    /// Whether machine-readable JSON output (`--json`) is active.
    pub const fn is_json(&self) -> bool {
        self.presentation.json
    }

    /// Enables or disables non-interactive mode (`--non-interactive`) on this
    /// run context.
    pub const fn with_non_interactive(mut self, non_interactive: bool) -> Self {
        self.non_interactive = non_interactive;
        self
    }

    /// Whether non-interactive mode (`--non-interactive`) was explicitly enabled
    /// on this run context.
    pub const fn non_interactive(&self) -> bool {
        self.non_interactive
    }

    /// Attaches explicit in-memory capture buffers for stdout and stderr.
    pub fn with_output_buffers(mut self, stdout: OutputBuffer, stderr: OutputBuffer) -> Self {
        self.stdout = OutputSink::Buffer(stdout);
        self.stderr = OutputSink::Buffer(stderr);
        self
    }

    /// Attaches an explicit in-memory byte buffer to serve as standard input
    /// during in-process execution instead of reading `io::stdin()`.
    pub fn with_stdin_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.stdin_bytes = Some(bytes);
        self
    }

    /// Reads all bytes from the attached in-memory stdin buffer if present, or
    /// from the process's standard input otherwise.
    pub fn read_stdin_bytes(&self) -> Result<Vec<u8>, CliError> {
        if let Some(bytes) = &self.stdin_bytes {
            return Ok(bytes.clone());
        }
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<stdin>"),
                source,
            })?;
        Ok(buf)
    }

    /// Returns whether the configured stdout sink is an interactive terminal.
    /// Captured in-memory sinks always report `false` so styling matches piped output.
    pub fn stdout_is_terminal(&self) -> bool {
        matches!(self.stdout, OutputSink::Stdout) && io::stdout().is_terminal()
    }

    /// Returns whether the configured stderr sink is an interactive terminal.
    /// Captured in-memory sinks always report `false` so progress output matches piped output.
    pub fn stderr_is_terminal(&self) -> bool {
        matches!(self.stderr, OutputSink::Stderr) && io::stderr().is_terminal()
    }

    /// Returns a [`Write`] handle targeting this context's stdout sink.
    pub fn stdout_writer(&self) -> SinkWriter {
        SinkWriter {
            sink: self.stdout.clone(),
        }
    }

    /// Returns a [`Write`] handle targeting this context's stderr sink.
    pub fn stderr_writer(&self) -> SinkWriter {
        SinkWriter {
            sink: self.stderr.clone(),
        }
    }

    /// Writes `text` to stdout as one flushed operation, returning an I/O error
    /// if writing fails.
    pub fn write_stdout(&self, text: &str) -> Result<(), CliError> {
        self.write_stdout_bytes(text.as_bytes())
    }

    /// Writes raw `bytes` to stdout as one flushed operation, returning an I/O
    /// error if writing fails.
    pub fn write_stdout_bytes(&self, bytes: &[u8]) -> Result<(), CliError> {
        self.stdout
            .write_all_and_flush(bytes)
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard output>"),
                source,
            })
    }

    /// Writes `text` directly to stdout, ignoring `BrokenPipe` quietly (matching
    /// piped streaming commands such as `ord log | head`).
    pub fn print_stdout(&self, text: &str) -> Result<(), CliError> {
        match self.stdout.write_all_and_flush(text.as_bytes()) {
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
                path: PathBuf::from("standard output"),
                source: e,
            }),
            _ => Ok(()),
        }
    }

    /// Writes human-readable `text` directly to stdout unless
    /// `presentation.is_quiet()` is enabled, ignoring `BrokenPipe` quietly.
    pub fn print_human(&self, text: &str) -> Result<(), CliError> {
        if self.presentation.is_quiet() {
            return Ok(());
        }
        self.print_stdout(text)
    }

    /// Opens a streaming writer that pipes output directly through a pager when
    /// enabled by [`Self::presentation`] and writing to real process stdout, or
    /// directly to the stdout sink otherwise. Quiet mode suppresses all output,
    /// and `BrokenPipe` ends streaming cleanly.
    pub fn paged_writer(&self) -> crate::term::PagedWriter {
        if self.presentation.is_quiet() {
            return crate::term::PagedWriter::quiet();
        }
        match &self.stdout {
            OutputSink::Buffer(buf) => crate::term::PagedWriter::buffered(buf.clone()),
            OutputSink::Stdout | OutputSink::Stderr => crate::term::PagedWriter::stdout_or_pager(
                self.presentation,
                self.pager_cmd.as_deref(),
            ),
        }
    }

    /// Writes `text` through a pager when enabled by [`Self::presentation`] and
    /// writing to real process stdout; otherwise writes directly to the stdout sink.
    /// Suppressed when `presentation.is_quiet()` is true.
    pub fn print_paged(&self, text: &str) -> Result<(), CliError> {
        if self.presentation.is_quiet() || text.is_empty() {
            return Ok(());
        }
        let mut writer = self.paged_writer();
        writer.write_str(text)?;
        writer.finish()
    }

    /// Writes `text` to stderr (best-effort, matching `eprint!`).
    pub fn write_stderr(&self, text: &str) {
        let _ = self.stderr.write_all_and_flush(text.as_bytes());
    }

    /// Writes `line` followed by a newline to stderr (best-effort, matching `eprintln!`).
    pub fn write_stderr_line(&self, line: &str) {
        let _ = self.stderr.write_all_and_flush(line.as_bytes());
        let _ = self.stderr.write_all_and_flush(b"\n");
    }

    /// Writes a warning line to stderr (best-effort), styling the
    /// `ord: warning:` prefix when interactive stderr color is active.
    pub fn write_warning(&self, text: &str) {
        self.write_stderr_line(&self.presentation.stderr_style().format_warning(text));
    }

    /// Writes an error line to stderr (best-effort), styling the `ord:`
    /// prefix when interactive stderr color is active.
    pub fn write_error(&self, text: &str) {
        self.write_stderr_line(&self.presentation.stderr_style().format_error(text));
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

    /// Attaches a pre-discovered repository result so subsequent repository
    /// discovery and [`Self::open_repo`] calls skip repeated ancestor walks.
    pub fn with_discovered_repo(self, discovered: Option<DiscoveredRepo>) -> Self {
        let mut guard = self.cache.lock();
        guard.discovered_repo = Some(discovered);
        guard.verified_handoff = None;
        drop(guard);
        self
    }

    /// Attaches a pre-discovered repository result together with its one-shot
    /// [`VerifiedRepoDiscovery`] handoff so the first [`Self::open_repo`] call
    /// reuses verified discovery state without repeating directory probes or
    /// ownership checks.
    pub fn with_verified_discovered_repo(
        self,
        discovered: Option<(DiscoveredRepo, VerifiedRepoDiscovery)>,
    ) -> Self {
        let mut guard = self.cache.lock();
        match discovered {
            Some((repo, handoff)) => {
                guard.discovered_repo = Some(Some(repo));
                guard.verified_handoff = Some(handoff);
            }
            None => {
                guard.discovered_repo = Some(None);
                guard.verified_handoff = None;
            }
        }
        drop(guard);
        self
    }

    #[cfg(test)]
    pub(crate) fn has_verified_handoff(&self) -> bool {
        self.cache.lock().verified_handoff.is_some()
    }

    /// Attaches preloaded [`LayeredPreferences`] for `repo_dir` so downstream
    /// commands reuse the parsed preferences without reopening preference files.
    pub fn with_layered_preferences(
        self,
        repo_dir: Option<PathBuf>,
        prefs: LayeredPreferences,
    ) -> Self {
        self.cache.lock().layered_preferences = Some((repo_dir, prefs));
        self
    }

    /// Discovers the nearest `.ord` shared repository directory above
    /// [`Self::repo_dir`], returning the cached discovery result when available
    /// and caching it on first lookup.
    pub fn discover_repo_dir(&self) -> Result<Option<PathBuf>, CliError> {
        let cached = self.cache.lock().discovered_repo.clone();
        if let Some(found) = cached {
            return Ok(found.map(|d| d.repo_dir));
        }
        let found = Repo::discover_repo_with_handoff(self.repo_dir())?;
        let repo_dir = found.as_ref().map(|(d, _)| d.repo_dir.clone());
        let mut guard = self.cache.lock();
        match found {
            Some((discovered, handoff)) => {
                guard.discovered_repo = Some(Some(discovered));
                guard.verified_handoff = Some(handoff);
            }
            None => {
                guard.discovered_repo = Some(None);
                guard.verified_handoff = None;
            }
        }
        Ok(repo_dir)
    }

    /// Returns [`LayeredPreferences`] for `repo_dir`, reusing the cached
    /// preferences when already loaded for the same `repo_dir` and lazily
    /// loading and caching them on first access otherwise.
    pub fn layered_preferences(
        &self,
        repo_dir: Option<&Path>,
    ) -> Result<LayeredPreferences, CliError> {
        if let Some((cached_dir, prefs)) = self.cache.lock().layered_preferences.as_ref()
            && cached_dir.as_deref() == repo_dir
        {
            return Ok(prefs.clone());
        }
        let loaded = LayeredPreferences::load(repo_dir)?;
        self.cache.lock().layered_preferences =
            Some((repo_dir.map(Path::to_path_buf), loaded.clone()));
        Ok(loaded)
    }

    /// Clears any cached [`LayeredPreferences`] (for example after mutating
    /// preferences with `ord config set` or `ord config unset`).
    pub fn invalidate_preferences(&self) {
        self.cache.lock().layered_preferences = None;
    }

    /// Clears both cached repository discovery and cached preferences (for
    /// example after creating a new repository with `ord init`).
    pub fn invalidate_repo_cache(&self) {
        let mut guard = self.cache.lock();
        guard.discovered_repo = None;
        guard.verified_handoff = None;
        guard.layered_preferences = None;
    }

    /// Opens the repository at [`Self::repo_dir`] using this context's lock
    /// timeout override and command label, deferring `.ord/oplog` ownership
    /// verification until `OpIndex` verifies the opened oplog handle or
    /// [`Repo::verify_oplog_owner`] is called.
    pub fn open_repo(&self, mode: LockMode) -> Result<Repo, CliError> {
        self.open_repo_without_oplog_check(mode)
    }

    /// Opens the repository at [`Self::repo_dir`] in a single discovery pass,
    /// selecting the [`LockMode`] via `select_mode` once the shared `.ord`
    /// directory is located (before acquiring `.ord/lock`).
    pub fn open_repo_with_mode_selector(
        &self,
        select_mode: impl FnOnce(&Path) -> LockMode,
    ) -> Result<Repo, CliError> {
        let (cached, verified) = {
            let mut guard = self.cache.lock();
            (guard.discovered_repo.clone(), guard.verified_handoff.take())
        };
        match cached {
            Some(Some(discovered)) => Repo::open_discovered_without_oplog_check_with_mode_selector(
                &discovered,
                verified,
                select_mode,
                self.lock_timeout,
                self.command_label,
            ),
            Some(None) => Err(CliError::NoRepository),
            None => {
                let repo = Repo::open_without_oplog_check_with_mode_selector(
                    self.repo_dir(),
                    select_mode,
                    self.lock_timeout,
                    self.command_label,
                )?;
                let discovered = DiscoveredRepo::new(
                    repo.root().to_path_buf(),
                    repo.workspace_dir().to_path_buf(),
                    repo.dir().to_path_buf(),
                );
                let mut guard = self.cache.lock();
                guard.discovered_repo = Some(Some(discovered));
                guard.verified_handoff = None;
                Ok(repo)
            }
        }
    }

    /// Opens the repository at [`Self::repo_dir`] using this context's lock
    /// timeout override and command label while deferring `.ord/oplog`
    /// ownership verification until [`Repo::verify_oplog_owner`] is called.
    pub fn open_repo_without_oplog_check(&self, mode: LockMode) -> Result<Repo, CliError> {
        let (cached, verified) = {
            let mut guard = self.cache.lock();
            (guard.discovered_repo.clone(), guard.verified_handoff.take())
        };
        match cached {
            Some(Some(discovered)) => Repo::open_discovered_without_oplog_check_with_options(
                &discovered,
                verified,
                mode,
                self.lock_timeout,
                self.command_label,
            ),
            Some(None) => Err(CliError::NoRepository),
            None => {
                let repo = Repo::open_without_oplog_check_with_options(
                    self.repo_dir(),
                    mode,
                    self.lock_timeout,
                    self.command_label,
                )?;
                let discovered = DiscoveredRepo::new(
                    repo.root().to_path_buf(),
                    repo.workspace_dir().to_path_buf(),
                    repo.dir().to_path_buf(),
                );
                let mut guard = self.cache.lock();
                guard.discovered_repo = Some(Some(discovered));
                guard.verified_handoff = None;
                Ok(repo)
            }
        }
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

    /// Test-only guardrail (debug and test builds only): instructs
    /// [`Self::key_store`] to fail fast instead of falling back to the real
    /// user home / platform default key directory when no explicit
    /// `with_key_store_dir`, `ORD_KEY_DIR`, or `PQVCS_KEY_DIR` override is set.
    #[cfg(any(test, debug_assertions))]
    pub fn forbid_platform_default_key_store_for_test() {
        FORBID_PLATFORM_DEFAULT_KEY_STORE.store(true, Ordering::Release);
    }

    /// Resolves the [`KeyStore`] for this run context, using the explicit
    /// directory override when set and falling back to
    /// [`pqvcs_cli_core::keys::device_key_store`] otherwise.
    pub fn key_store(&self) -> Result<KeyStore, CliError> {
        if let Some(dir) = &self.key_store_dir {
            return Ok(KeyStore::file(dir.clone()));
        }
        #[cfg(not(any(test, debug_assertions)))]
        let store = device_key_store()?;
        #[cfg(any(test, debug_assertions))]
        let store = match KeyStore::locate_device_with_source(pqvcs_cli_core::env::var_os) {
            Some((_, DeviceKeyDirSource::PlatformDefault))
                if FORBID_PLATFORM_DEFAULT_KEY_STORE.load(Ordering::Acquire) =>
            {
                return Err(KernelError::InvalidParams(
                    "in-process test attempted to resolve the platform default device key \
                     directory without an explicit key-store override; use \
                     OrdHarness::run_context(), RunContext::with_key_store_dir(...), or set \
                     ORD_KEY_DIR",
                )
                .into());
            }
            Some((store, _)) => store,
            None => return Err(KeyStoreError::NoLocation.into()),
        };
        if store.dir().is_relative() {
            Ok(KeyStore::file(self.external_dir.join(store.dir())))
        } else {
            Ok(store)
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
        Ok(
            LazySigner::with_credentials(repo, key_store, now, self.agent_credentials.as_ref())?
                .with_notice(self.stderr_writer()),
        )
    }

    /// Builds a [`LazySigner`] from an already-verified key store token using
    /// this run context's explicit agent credentials when configured.
    pub fn lazy_signer_from_verified<'a>(
        &self,
        repo: &'a Repo,
        key_store: VerifiedKeyStore<'a>,
        now: u64,
    ) -> Result<LazySigner<'a>, CliError> {
        Ok(LazySigner::from_verified_with_credentials(
            repo,
            key_store,
            now,
            self.agent_credentials.as_ref(),
        )?
        .with_notice(self.stderr_writer()))
    }

    /// Resolves a [`Signer`] using this run context's explicit agent
    /// credentials when configured, falling back to process environment
    /// variables otherwise.
    pub fn signer(&self, repo: &Repo, key_store: &KeyStore, now: u64) -> Result<Signer, CliError> {
        let mut stderr = self.stderr_writer();
        signer_with_credentials_and_notice(
            repo,
            key_store,
            now,
            self.agent_credentials.as_ref(),
            &mut stderr,
        )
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

mod interactive;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::EnvGuard;

    #[test]
    fn is_interactive_gates_on_tty_flag_env_and_agent_run() {
        let mut env = EnvGuard::new();
        env.remove(NON_INTERACTIVE_VAR);
        env.remove(AGENT_RUN_VAR);
        env.remove(AGENT_KEY_VAR);

        let ctx = RunContext::without_directory(Presentation::plain());
        assert!(!ctx.non_interactive());
        assert!(!ctx.is_interactive(false));
        assert!(ctx.is_interactive(true));

        // Explicit --non-interactive disables interactivity even on a TTY.
        let non_interactive_ctx = ctx.clone().with_non_interactive(true);
        assert!(non_interactive_ctx.non_interactive());
        assert!(!non_interactive_ctx.is_interactive(true));
        assert!(!non_interactive_ctx.is_interactive(false));

        // Non-empty ORD_NON_INTERACTIVE disables interactivity on a TTY.
        env.set(NON_INTERACTIVE_VAR, "1");
        assert!(!ctx.is_interactive(true));

        // Empty ORD_NON_INTERACTIVE="" is treated as unset (matching NO_COLOR).
        env.set(NON_INTERACTIVE_VAR, "");
        assert!(ctx.is_interactive(true));
        env.remove(NON_INTERACTIVE_VAR);

        // Explicit agent credentials disable interactivity on a TTY.
        let agent_ctx = ctx
            .clone()
            .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
        assert!(agent_ctx.in_agent_run());
        assert!(!agent_ctx.is_interactive(true));

        // ORD_AGENT_RUN / ORD_AGENT_KEY env vars disable interactivity on a TTY.
        env.set(AGENT_RUN_VAR, "00112233");
        assert!(ctx.in_agent_run());
        assert!(!ctx.is_interactive(true));

        // Explicit device-only credentials ignore process-global agent env vars.
        let device_ctx = ctx.clone().without_agent_credentials();
        assert!(!device_ctx.in_agent_run());
        assert!(device_ctx.is_interactive(true));

        env.remove(AGENT_RUN_VAR);
        env.set(AGENT_KEY_VAR, "secret-key");
        assert!(ctx.in_agent_run());
        assert!(!ctx.is_interactive(true));
        env.remove(AGENT_KEY_VAR);

        assert!(ctx.is_interactive(true));
    }
}
