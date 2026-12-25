//! One module per command (design.md, "CLI: commands"). Each command's
//! arguments are defined next to it, so `main.rs` only dispatches.

pub mod abandon;
pub mod agent;
pub mod apply;
pub(crate) mod auto_pack;
pub(crate) mod bisect;
pub(crate) mod branch;
pub(crate) mod bugreport;
pub(crate) mod completions;
pub(crate) mod config;
pub mod describe;
pub mod diff;
pub(crate) mod difftool;
pub(crate) mod doctor;
pub(crate) mod dry_run;
pub mod duplicate;
pub(crate) mod editor;
pub(crate) mod evolog;
pub(crate) mod ext_tool;
pub mod file;
pub(crate) mod file_diff;
pub(crate) mod file_search;
pub mod gc;
pub mod git;
pub(crate) mod hosted;
pub(crate) mod hosted_bundle;
#[cfg(feature = "hosted-client")]
pub(crate) mod hosted_online;
pub mod init;
pub(crate) mod integrate;
pub mod key;
pub mod log;
pub(crate) mod log_export;
pub(crate) mod log_export_html;
pub(crate) mod log_graph;
pub mod merge;
pub(crate) mod mergetool;
pub mod op;
pub(crate) mod orphan;
pub(crate) mod proof_create;
pub(crate) mod proof_output;
pub(crate) mod proof_protect;
pub(crate) mod proof_show;
pub(crate) mod proof_verify;
pub(crate) mod proof_verify_decode;
pub mod provenance;
pub(crate) mod range_diff;
pub mod rebase;
pub mod redo;
pub(crate) mod rehearse;
pub(crate) mod reshape;
pub mod resolve;
pub mod restore;
pub mod save;
pub(crate) mod shelve;
pub mod show;
pub mod split;
pub mod squash;
pub(crate) mod stash;
pub mod status;
pub(crate) mod switch;
pub mod tag;
pub(crate) use crate::tree_path;
pub mod undo;
pub(crate) mod undo_engine;
pub(crate) mod undo_revision;
pub mod undo_run;
pub(crate) mod undo_selective;
pub mod verify;
pub(crate) mod verify_output;
pub(crate) mod verify_repair;
pub mod version;
pub mod who;
pub(crate) mod workspace;

use std::collections::HashSet;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pqvcs_cli_core::keys::{AgentCredentials, LazySigner, Signer, SignerProvider};
use pqvcs_cli_git::git::binary::{override_executable, GitExecutableGuard};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

pub use crate::bridge_context::BridgeContext;
use crate::error::CliError;
use crate::git::import::ImportSummary;
use crate::git::mapping::{self, Mapping};
use crate::git::sync::ExportSummary;
use crate::git::GitUnavailablePolicy;
use crate::ops::OpIndex;
pub(crate) use crate::ops::{open_index_read_only, open_index_write};
use std::time::Duration;

use crate::repo::{LockMode, Repo};
use crate::term::Presentation;
use crate::wc;
use crate::wc::scan::SnapshotReport;

/// Shared in-memory byte buffer used by [`RunContext`] to capture stdout or
/// stderr during in-process execution.
#[derive(Debug, Clone, Default)]
pub(crate) struct OutputBuffer {
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl OutputBuffer {
    /// Creates an empty capture buffer.
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn shared_buffer(&self) -> Arc<Mutex<Vec<u8>>> {
        Arc::clone(&self.bytes)
    }

    /// Drains and returns all captured bytes.
    pub fn take_bytes(&self) -> Vec<u8> {
        match self.bytes.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
    }

    fn append(&self, data: &[u8]) {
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
pub(crate) struct SinkWriter {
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
    stdout: OutputSink,
    stderr: OutputSink,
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
                stdout: OutputSink::Stdout,
                stderr: OutputSink::Stderr,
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
                stdout: OutputSink::Stdout,
                stderr: OutputSink::Stderr,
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
            stdout: OutputSink::Stdout,
            stderr: OutputSink::Stderr,
            lock_timeout: None,
            command_label: None,
            key_store_dir: None,
            agent_credentials: None,
            git_executable: None,
        })
    }

    /// Directory passed to [`Repo::open`] for repository discovery.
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

    /// Resolved terminal presentation settings (color, pager, and timestamp format).
    pub const fn presentation(&self) -> Presentation {
        self.presentation
    }

    /// Attaches explicit in-memory capture buffers for stdout and stderr.
    pub(crate) fn with_output_buffers(
        mut self,
        stdout: OutputBuffer,
        stderr: OutputBuffer,
    ) -> Self {
        self.stdout = OutputSink::Buffer(stdout);
        self.stderr = OutputSink::Buffer(stderr);
        self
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
    pub(crate) fn stdout_writer(&self) -> SinkWriter {
        SinkWriter {
            sink: self.stdout.clone(),
        }
    }

    /// Returns a [`Write`] handle targeting this context's stderr sink.
    pub(crate) fn stderr_writer(&self) -> SinkWriter {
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
    pub(crate) fn print_human(&self, text: &str) -> Result<(), CliError> {
        if self.presentation.is_quiet() {
            return Ok(());
        }
        self.print_stdout(text)
    }

    /// Writes `text` through a pager when enabled by [`Self::presentation`] and
    /// writing to real process stdout; otherwise writes directly to the stdout sink.
    /// Suppressed when `presentation.is_quiet()` is true.
    pub fn print_paged(&self, text: &str) -> Result<(), CliError> {
        if self.presentation.is_quiet() || text.is_empty() {
            return Ok(());
        }
        if !matches!(self.stdout, OutputSink::Stdout) || !self.presentation.pager {
            return self.print_stdout(text);
        }
        crate::term::print_paged(text, self.presentation)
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
    /// [`crate::keys::device_key_store`] environment lookup.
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
    /// [`crate::keys::device_key_store`] otherwise.
    pub fn key_store(&self) -> Result<KeyStore, CliError> {
        match &self.key_store_dir {
            Some(dir) => Ok(KeyStore::file(dir.clone())),
            None => Ok(crate::keys::device_key_store()?),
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
    pub(crate) fn in_agent_run(&self) -> bool {
        match &self.agent_credentials {
            Some(creds) => creds.has_agent_credentials(),
            None => [crate::keys::AGENT_RUN_VAR, crate::keys::AGENT_KEY_VAR]
                .iter()
                .any(|name| crate::env::var_os(name).is_some_and(|value| !value.is_empty())),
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

    /// Resolves a [`Signer`] using this run context's explicit agent
    /// credentials when configured, falling back to process environment
    /// variables otherwise.
    pub fn signer(&self, repo: &Repo, key_store: &KeyStore, now: u64) -> Result<Signer, CliError> {
        let mut stderr = self.stderr_writer();
        crate::keys::signer_with_credentials_and_notice(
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
        self.git_executable.clone().map(override_executable)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportResumePolicy {
    Strict,
    AllowRecoverySupersede,
}
/// Pre-snapshot recovery and colocated Git import run before scanning the
/// working copy (M3 design.md, "Architecture"): verify the key store is
/// outside the repository, retry Pending_Paths, resume a pending Checkout,
/// resume a colocated Git export, close dead Agent_Runs (signed by the
/// Device_Key from `key_store`), and import from colocated Git.
pub fn prepare_before_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
) -> Result<BridgeContext, CliError> {
    prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::Strict,
        GitUnavailablePolicy::WarnAndContinue,
    )
    .map(|(_, ctx)| ctx)
}

fn prepare_before_snapshot_with_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
    resume_policy: ExportResumePolicy,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(ImportSummary, BridgeContext), CliError> {
    let verified: Option<pqvcs_cli_core::keys::VerifiedKeyStore<'_>> = signer.verified_key_store();
    if !verified.is_some_and(|verified| verified.matches(repo.root(), key_store)) {
        crate::keys::ensure_key_store_outside_repo(repo.root(), key_store)?;
    }
    let (_, mut cached_state) = wc::checkout::retry_pending_with_state(repo, idx, signer)?;
    if wc::checkout::resume_report(repo, idx, signer)?.is_some() {
        cached_state = None;
    }
    let mut ctx = BridgeContext::default();
    let colocated = ctx.is_colocated(repo);
    if colocated {
        let ops_before = idx.ops().len();
        match resume_policy {
            ExportResumePolicy::Strict => {
                crate::git::sync::resume_export_with_context_and_unavailable_policy(
                    repo,
                    idx,
                    signer,
                    &mut ctx,
                    unavailable_policy,
                )?;
            }
            ExportResumePolicy::AllowRecoverySupersede => {
                crate::git::sync::resume_export_for_recovery_with_context(
                    repo, idx, signer, &mut ctx,
                )?;
            }
        }
        if idx.ops().len() != ops_before {
            cached_state = None;
        }
    }
    let ops_before = idx.ops().len();
    agent::close_dead_runs(repo, idx, key_store, signer)?;
    if idx.ops().len() != ops_before {
        cached_state = None;
    }
    if let Some(state) = cached_state {
        ctx.set_wc_state(state);
    }
    let summary = if colocated {
        let ops_before = idx.ops().len();
        let summary = crate::git::sync::import_before_snapshot_with_context_and_policy(
            repo,
            idx,
            signer,
            &mut ctx,
            unavailable_policy,
        )?;
        if idx.ops().len() != ops_before || !summary.is_empty() {
            ctx.invalidate_wc_state();
        }
        summary
    } else {
        ImportSummary::default()
    };
    Ok((summary, ctx))
}

/// What every writing command does before its own work, in this order
/// (M3 design.md, "Architecture"): retry Pending_Paths, resume a pending
/// Checkout, resume a colocated Git export, close dead Agent_Runs (signed by
/// the Device_Key from `key_store`), import from colocated Git, then Snapshot.
/// `include` is `ord save --include`'s paths, relative to the root and
/// `/`-separated, and empty for every other command.
pub fn prepare(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let mut ctx = prepare_before_snapshot(repo, idx, signer, key_store)?;
    let report = wc::scan::snapshot_with_context(repo, idx, signer, include, &mut ctx)?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], tailored for `ord status`:
/// skips the snapshot's `portability_warnings` pass because `collect_status`
/// computes full-repository portability warnings once over the working-copy
/// tree.
pub(crate) fn prepare_for_status(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let mut ctx = prepare_before_snapshot(repo, idx, signer, key_store)?;
    let report = wc::scan::snapshot_with_context_options(repo, idx, signer, &[], &mut ctx, false)?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], but allows recovery commands
/// (`ord undo`, `ord tag delete`) to proceed when a pending Git export is
/// blocked by an unexportable reference conflict so their replacement export
/// can supersede it.
pub(crate) fn prepare_for_recovery(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let (_, mut ctx) = prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::AllowRecoverySupersede,
        GitUnavailablePolicy::WarnAndContinue,
    )?;
    let report = wc::scan::snapshot_with_context(repo, idx, signer, include, &mut ctx)?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], returning the Git import
/// summary for `ord git sync`.
pub(crate) fn prepare_sync(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(SnapshotReport, ImportSummary, BridgeContext), CliError> {
    let (import_summary, mut ctx) = prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::Strict,
        unavailable_policy,
    )?;
    let snapshot = wc::scan::snapshot_with_context(repo, idx, signer, &[], &mut ctx)?;
    Ok((snapshot, import_summary, ctx))
}

/// Whether the Bridge runs for this Repository (Requirement 4.8).
fn has_colocated_git(repo: &Repo) -> bool {
    crate::git::colocate::is_colocated(repo)
}

fn load_object<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

/// Whether any Revision reachable from the View, apart from the working-copy
/// change itself, has no mapped Git commit. Mapped revisions end the walk,
/// matching export's ancestry search.
fn mapping_lacks_exportable_revision(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    view: &View,
    working_copy: Option<&Change>,
) -> Result<bool, CliError> {
    let loaded_working;
    let working = match working_copy {
        Some(change) => change,
        None => {
            loaded_working = load_object(repo, repo.workspace_working_copy(view)?)?;
            &loaded_working
        }
    };
    let mut work: Vec<ObjectId> = working.parents.clone();
    work.extend(view.branches().iter().map(|(_, revision)| revision.clone()));
    work.extend(view.tags().iter().map(|(_, revision)| revision.clone()));
    let mut seen = HashSet::new();
    while let Some(revision) = work.pop() {
        if !seen.insert(revision.clone()) {
            continue;
        }
        if idx
            .creator(&revision)
            .is_some_and(|operation| operation.undone)
        {
            continue;
        }
        if mapping.git_for_revision(&revision).is_some() {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

/// Fast-path check that avoids loading `.ord/git/mapping-cache` or decoding
/// `View`/`Change` when cheap preconditions prove no Git export is needed:
/// a header-only `sync_point` is present, no export is pending, no explicit
/// `desired_head` is set, the latest Git sync operation is `GIT_EXPORT` with
/// `output_view == current_view`, and skip-worktree marks are up to date.
fn can_skip_export_without_mapping(
    repo: &Repo,
    idx: &OpIndex,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<bool, CliError> {
    let Some(ctx_ref) = ctx.as_deref() else {
        return Ok(false);
    };
    if ctx_ref.sync_point(idx).is_none() || ctx_ref.desired_head().is_some() {
        return Ok(false);
    }
    let current_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    let exported_current_view = idx
        .ops()
        .iter()
        .rev()
        .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .is_some_and(|op| op.op_type == op_type::GIT_EXPORT && op.output_view == *current_id);
    if !exported_current_view {
        return Ok(false);
    }
    if ctx.as_deref_mut().is_some_and(|c| c.export_pending(repo)) {
        return Ok(false);
    }
    let wc_state = ctx.as_deref().and_then(BridgeContext::wc_state);
    let bridge_marked = ctx.as_deref().and_then(BridgeContext::bridge_marked);
    Ok(!crate::git::sync::marks_need_update_with_cache(
        repo,
        wc_state,
        bridge_marked,
    )?)
}

fn load_mapping_with_context(
    repo: &Repo,
    idx: &OpIndex,
    ctx: Option<&mut BridgeContext>,
) -> Result<Mapping, CliError> {
    let config_format = match ctx {
        Some(ctx) => ctx.bridge_config(repo)?.map(|bridge| bridge.object_format),
        None => crate::git::colocate::read_config(repo)?.map(|bridge| bridge.object_format),
    };
    mapping::load_with_format(repo, idx, config_format)
}

/// Whether this successful writing command needs a Git export: the first
/// sync, a View different from the last Git sync boundary, or an Exportable
/// Revision missing from the mapping.
fn export_needed(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<bool, CliError> {
    let has_pending = match ctx.as_deref_mut() {
        Some(ctx) => ctx.export_pending(repo),
        None => crate::git::sync::has_pending_export(repo),
    };
    if mapping.sync_point().is_none() || has_pending {
        return Ok(true);
    }
    let current_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    let changed_since_import = idx
        .ops()
        .iter()
        .rev()
        .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .is_none_or(|op| op.output_view != *current_id);
    if changed_since_import {
        return Ok(true);
    }
    let wc_state = ctx.as_deref().and_then(BridgeContext::wc_state);
    let bridge_marked = ctx.as_deref().and_then(BridgeContext::bridge_marked);
    if crate::git::sync::marks_need_update_with_cache(repo, wc_state, bridge_marked)? {
        return Ok(true);
    }
    if ctx
        .as_deref()
        .and_then(BridgeContext::desired_head)
        .is_some()
    {
        return Ok(true);
    }
    if let Some((view, working_copy)) = ctx.as_deref().and_then(|c| c.view_change(current_id)) {
        return mapping_lacks_exportable_revision(repo, idx, mapping, view, Some(working_copy));
    }
    let view: View = load_object(repo, current_id)?;
    mapping_lacks_exportable_revision(repo, idx, mapping, &view, None)
}

/// Completes a successful writing command while its repository lock is held:
/// export to colocated Git when the View, skip-worktree marks, or exportable
/// revision set requires it. Read-only commands never call this hook.
pub fn finish(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    finish_with_context(repo, idx, signer, None)
}

/// Same as [`finish`], reusing cached [`Mapping`], [`WcState`], and
/// `bridge_marked` state from `ctx` when still valid.
pub(crate) fn finish_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mut ctx: Option<&mut BridgeContext>,
) -> Result<(), CliError> {
    let colocated = match ctx.as_deref_mut() {
        Some(ctx) => ctx.is_colocated(repo),
        None => has_colocated_git(repo),
    };
    if !colocated {
        return Ok(());
    }
    let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
    if cached_mapping.is_none() && can_skip_export_without_mapping(repo, idx, ctx.as_deref_mut())? {
        return Ok(());
    }
    let mapping = match cached_mapping {
        Some(mapping) => mapping,
        None => load_mapping_with_context(repo, idx, ctx.as_deref_mut())?,
    };
    if export_needed(repo, idx, &mapping, ctx.as_deref_mut())? {
        if let Some(ctx) = ctx.as_deref_mut() {
            ctx.invalidate_export_pending();
        }
        crate::git::sync::export_with_context(repo, idx, signer, &mapping, ctx.as_deref_mut())?;
        if let Some(ctx) = ctx {
            ctx.invalidate_after_export();
        }
    } else if let Some(ctx) = ctx {
        ctx.set_mapping(idx, mapping);
    }
    Ok(())
}

/// Runs an explicit Git export for `ord git sync`, bypassing the fast-path
/// View/mapping gate so deferred ref updates retry once a blocking Git
/// operation finishes, reusing cached [`BridgeContext`] state when valid.
pub(crate) fn finish_sync_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mut ctx: Option<&mut BridgeContext>,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<ExportSummary, CliError> {
    let colocated = match ctx.as_deref_mut() {
        Some(ctx) => ctx.is_colocated(repo),
        None => has_colocated_git(repo),
    };
    if !colocated {
        return Err(CliError::NotColocated);
    }
    let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
    let mapping = match cached_mapping {
        Some(mapping) => mapping,
        None => load_mapping_with_context(repo, idx, ctx.as_deref_mut())?,
    };
    if let Some(ctx) = ctx.as_deref_mut() {
        ctx.invalidate_export_pending();
    }
    let summary = crate::git::sync::export_with_context_and_policy(
        repo,
        idx,
        signer,
        &mapping,
        ctx.as_deref_mut(),
        unavailable_policy,
    )?;
    if let Some(ctx) = ctx {
        ctx.invalidate_after_export();
    }
    Ok(summary)
}

#[cfg(test)]
mod tests;
