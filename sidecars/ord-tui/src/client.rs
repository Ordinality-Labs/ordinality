//! Subprocess client for invoking `ord --json` and parsing `ordinality.cli.v1` envelopes.

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use serde::de::DeserializeOwned;

use crate::client_args::{
    build_abandon_args, build_branch_create_args, build_branch_delete_args, build_describe_args,
    build_log_args, build_op_log_args, build_op_restore_args, build_op_show_args,
    build_rebase_args, build_redo_args, build_resolve_mark_resolved_args, build_resolve_take_args,
    build_restore_args, build_save_args, build_squash_args, build_switch_args, build_undo_args,
};
use crate::model::{
    AbandonData, AgentListData, AgentShowData, BlameData, BranchCreateData, BranchDeleteData,
    BranchListData, CliEnvelope, DescribeData, DiffData, EnvelopeError, EvologData, FileListData,
    LogData, OpLogData, OpRestoreData, OpShowData, ProofShowData, RebaseData, RedoOpData,
    RehearsePlanData, ResolveApplyData, ResolveListData, RestoreData, SaveData, SquashData,
    StatusData, SwitchData, UndoOpData, UndoPlanData, VerifyData, ENVELOPE_SCHEMA,
};

/// Upper bound on bytes read from a single `ord --json` stdout pipe (32 MiB).
pub(crate) const MAX_STDOUT_BYTES: usize = 32 * 1024 * 1024;
/// Upper bound on bytes read from a single `ord --json` stderr pipe (4 MiB).
pub(crate) const MAX_STDERR_BYTES: usize = 4 * 1024 * 1024;

/// Cooperative and preemptive cancellation handle for a single spawned `ord` subprocess.
#[derive(Debug, Default)]
pub struct ProcessHandle {
    cancelled: AtomicBool,
    child: Mutex<Option<Child>>,
}

impl ProcessHandle {
    /// Creates a fresh uncancelled process handle.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Returns `true` if cancellation or shutdown has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Attaches a freshly spawned child process. Returns `false` (after killing and
    /// reaping the child) if cancellation was already requested before attachment.
    pub(crate) fn attach(&self, mut child: Child) -> bool {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        *guard = Some(child);
        true
    }

    /// Marks the handle cancelled and immediately kills any attached child process
    /// without blocking to reap it (the owning worker thread reaps it on unwind).
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
    }

    /// Marks the handle cancelled and immediately kills and reaps any attached child
    /// process. Used during clean shutdown so no orphan child process survives exit.
    pub fn terminate_and_reap(&self) {
        self.cancelled.store(true, Ordering::Release);
        let child = {
            let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Takes ownership of the attached child (if not already reaped by shutdown) and waits for it.
    pub(crate) fn reap(&self) -> Option<io::Result<ExitStatus>> {
        let child = {
            let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        child.map(|mut c| c.wait())
    }
}

/// Errors returned by [`OrdClient`] when invoking `ord --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// Failed to spawn the `ord` process.
    Spawn { binary: String, detail: String },
    /// `ord` returned a structured `ordinality.cli.v1` error envelope.
    Envelope {
        command: String,
        error: EnvelopeError,
    },
    /// Output was not a valid `ordinality.cli.v1` JSON envelope.
    Protocol { command: String, detail: String },
    /// Request was cancelled because a newer request superseded it or the app exited.
    Cancelled { command: String },
}

impl ClientError {
    /// Returns the structured recovery hint if the CLI provided one.
    pub fn hint(&self) -> Option<&str> {
        match self {
            Self::Envelope { error, .. } => error.hint.as_deref(),
            Self::Spawn { .. } => Some("ensure `ord` is on PATH or pass `--ord-bin /path/to/ord`"),
            Self::Protocol { .. } | Self::Cancelled { .. } => None,
        }
    }

    /// Returns the stable machine-readable error kind when available.
    pub fn kind(&self) -> &str {
        match self {
            Self::Envelope { error, .. } => error.kind.as_str(),
            Self::Spawn { .. } => "spawn_failed",
            Self::Protocol { .. } => "protocol_error",
            Self::Cancelled { .. } => "cancelled",
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn { binary, detail } => {
                write!(f, "failed to launch `{binary}`: {detail}")
            }
            Self::Envelope { command, error } => {
                write!(
                    f,
                    "ord {command} failed [{}]: {}",
                    error.kind, error.message
                )
            }
            Self::Protocol { command, detail } => {
                write!(f, "invalid JSON from `ord {command}`: {detail}")
            }
            Self::Cancelled { command } => {
                write!(f, "ord {command} cancelled")
            }
        }
    }
}

impl std::error::Error for ClientError {}

/// Options for `ord switch --non-interactive --json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwitchOptions {
    pub create: bool,
    pub detach: bool,
    pub carry: bool,
    pub discard: bool,
    pub dry_run: bool,
}

/// Thin JSON-over-subprocess client for `ord`.
#[derive(Debug, Clone)]
pub struct OrdClient {
    binary: PathBuf,
    repo_dir: PathBuf,
    lock_timeout: String,
}

impl OrdClient {
    /// Creates a new client targeting `repo_dir` via `binary`.
    pub fn new(binary: PathBuf, repo_dir: PathBuf, lock_timeout: String) -> Self {
        Self {
            binary,
            repo_dir,
            lock_timeout,
        }
    }

    /// Returns the configured repository directory.
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Runs an `ord` command with `--json` and parses the `ordinality.cli.v1` envelope.
    pub fn call_json<T: DeserializeOwned>(&self, args: &[&str]) -> Result<T, ClientError> {
        self.call_json_with_handle(args, None)
    }

    /// Runs an `ord` command with `--json`, binding the spawned subprocess to `handle`
    /// so it can be cancelled or terminated cleanly by the worker coordinator.
    pub fn call_json_cancellable<T: DeserializeOwned>(
        &self,
        args: &[&str],
        handle: &Arc<ProcessHandle>,
    ) -> Result<T, ClientError> {
        self.call_json_with_handle(args, Some(handle))
    }

    fn call_json_with_handle<T: DeserializeOwned>(
        &self,
        args: &[&str],
        handle: Option<&Arc<ProcessHandle>>,
    ) -> Result<T, ClientError> {
        let label = args.first().copied().unwrap_or("ord");
        if handle.is_some_and(|h| h.is_cancelled()) {
            return Err(ClientError::Cancelled {
                command: label.to_owned(),
            });
        }

        let mut child = Command::new(&self.binary)
            .arg("-C")
            .arg(&self.repo_dir)
            .arg("--lock-timeout")
            .arg(&self.lock_timeout)
            .arg("--no-pager")
            .arg("--json")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| ClientError::Spawn {
                binary: self.binary.display().to_string(),
                detail: err.to_string(),
            })?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let mut local_child = if let Some(h) = handle {
            if !h.attach(child) {
                return Err(ClientError::Cancelled {
                    command: label.to_owned(),
                });
            }
            None
        } else {
            Some(child)
        };

        let stderr_thread =
            stderr_pipe.map(|pipe| thread::spawn(move || read_bounded(pipe, MAX_STDERR_BYTES)));

        let (stdout_bytes, stdout_truncated) = match stdout_pipe {
            Some(pipe) => {
                read_bounded(pipe, MAX_STDOUT_BYTES).unwrap_or_else(|_| (Vec::new(), false))
            }
            None => (Vec::new(), false),
        };

        if stdout_truncated {
            if let Some(h) = handle {
                h.cancel();
            } else if let Some(c) = local_child.as_mut() {
                let _ = c.kill();
            }
        }

        let status = if let Some(h) = handle {
            h.reap().and_then(Result::ok)
        } else {
            local_child.as_mut().and_then(|c| c.wait().ok())
        };

        let (stderr_bytes, _stderr_truncated) = match stderr_thread {
            Some(t) => t
                .join()
                .ok()
                .and_then(Result::ok)
                .unwrap_or_else(|| (Vec::new(), false)),
            None => (Vec::new(), false),
        };

        if handle.is_some_and(|h| h.is_cancelled()) && !stdout_truncated {
            return Err(ClientError::Cancelled {
                command: label.to_owned(),
            });
        }

        if stdout_truncated {
            return Err(ClientError::Protocol {
                command: label.to_owned(),
                detail: format!("stdout exceeded {MAX_STDOUT_BYTES} byte limit"),
            });
        }

        let stdout = String::from_utf8_lossy(&stdout_bytes);
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        parse_envelope(label, &stdout, &stderr, status.and_then(|s| s.code()))
    }

    pub(crate) fn status_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<StatusData, ClientError> {
        self.call_json_cancellable(&["status", "--no-snapshot"], handle)
    }

    pub(crate) fn log_revset_cancellable(
        &self,
        revset: Option<&str>,
        limit: usize,
        handle: &Arc<ProcessHandle>,
    ) -> Result<LogData, ClientError> {
        let args = build_log_args(revset, limit);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn diff_cancellable(
        &self,
        revision: Option<&str>,
        path: Option<&str>,
        handle: &Arc<ProcessHandle>,
    ) -> Result<DiffData, ClientError> {
        let mut args: Vec<&str> = vec!["diff"];
        if let Some(rev) = revision {
            args.push("-r");
            args.push(rev);
        }
        if let Some(p) = path {
            args.push("--");
            args.push(p);
        }
        self.call_json_cancellable(&args, handle)
    }

    pub(crate) fn file_list_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<FileListData, ClientError> {
        self.call_json_cancellable(&["file", "list"], handle)
    }

    pub(crate) fn blame_cancellable(
        &self,
        path: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<BlameData, ClientError> {
        self.call_json_cancellable(&["blame", "--", path], handle)
    }

    pub(crate) fn evolog_cancellable(
        &self,
        revision: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<EvologData, ClientError> {
        self.call_json_cancellable(&["evolog", "-r", revision], handle)
    }

    pub(crate) fn conflicts_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<ResolveListData, ClientError> {
        self.call_json_cancellable(&["resolve", "--list"], handle)
    }

    pub(crate) fn agent_list_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<AgentListData, ClientError> {
        self.call_json_cancellable(&["agent", "list"], handle)
    }

    pub(crate) fn agent_show_cancellable(
        &self,
        run_id: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<AgentShowData, ClientError> {
        self.call_json_cancellable(&["agent", "show", run_id], handle)
    }

    pub(crate) fn undo_run_dry_run_cancellable(
        &self,
        run_id: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<UndoPlanData, ClientError> {
        self.call_json_cancellable(&["undo", "--run", run_id, "--dry-run"], handle)
    }

    pub(crate) fn undo_run_confirm_cancellable(
        &self,
        run_id: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<UndoPlanData, ClientError> {
        self.call_json_cancellable(&["undo", "--run", run_id, "--yes"], handle)
    }

    pub(crate) fn verify_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<VerifyData, ClientError> {
        self.call_json_cancellable(&["verify"], handle)
    }

    pub(crate) fn proof_show_cancellable(
        &self,
        path: &Path,
        handle: &Arc<ProcessHandle>,
    ) -> Result<ProofShowData, ClientError> {
        let p = path.to_string_lossy();
        self.call_json_cancellable(&["proof", "show", "--", &p], handle)
    }

    pub(crate) fn rehearse_plan_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<RehearsePlanData, ClientError> {
        self.call_json_cancellable(&["rehearse", "plan"], handle)
    }

    pub(crate) fn save_cancellable(
        &self,
        message: &str,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<SaveData, ClientError> {
        let args = build_save_args(message, dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn describe_cancellable(
        &self,
        revision: Option<&str>,
        message: &str,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<DescribeData, ClientError> {
        let args = build_describe_args(revision, message, dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn branch_list_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<BranchListData, ClientError> {
        self.call_json_cancellable(&["branch", "list"], handle)
    }

    pub(crate) fn branch_create_cancellable(
        &self,
        name: &str,
        revision: Option<&str>,
        handle: &Arc<ProcessHandle>,
    ) -> Result<BranchCreateData, ClientError> {
        let args = build_branch_create_args(name, revision);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn branch_delete_cancellable(
        &self,
        name: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<BranchDeleteData, ClientError> {
        let args = build_branch_delete_args(name);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn switch_cancellable(
        &self,
        target: &str,
        options: SwitchOptions,
        handle: &Arc<ProcessHandle>,
    ) -> Result<SwitchData, ClientError> {
        let args = build_switch_args(target, options);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn restore_cancellable(
        &self,
        path: Option<&str>,
        from: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<RestoreData, ClientError> {
        let args = build_restore_args(path, from, dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn resolve_take_cancellable(
        &self,
        path: &str,
        side: &str,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<ResolveApplyData, ClientError> {
        let args = build_resolve_take_args(path, side, dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn resolve_mark_resolved_cancellable(
        &self,
        path: &str,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<ResolveApplyData, ClientError> {
        let args = build_resolve_mark_resolved_args(path, dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn squash_cancellable(
        &self,
        from: Option<&str>,
        into: Option<&str>,
        revision: Option<&str>,
        message: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<SquashData, ClientError> {
        let args = build_squash_args(from, into, revision, message, dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn rebase_cancellable(
        &self,
        destination: &str,
        revision: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<RebaseData, ClientError> {
        let args = build_rebase_args(destination, revision, dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn abandon_cancellable(
        &self,
        revision: &str,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<AbandonData, ClientError> {
        let args = build_abandon_args(revision, dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn undo_cancellable(
        &self,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<UndoOpData, ClientError> {
        let args = build_undo_args(dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn redo_cancellable(
        &self,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<RedoOpData, ClientError> {
        let args = build_redo_args(dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn op_log_cancellable(
        &self,
        limit: usize,
        handle: &Arc<ProcessHandle>,
    ) -> Result<OpLogData, ClientError> {
        let args = build_op_log_args(limit);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn op_show_cancellable(
        &self,
        op: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<OpShowData, ClientError> {
        let args = build_op_show_args(op);
        self.call_json_owned_cancellable(&args, handle)
    }

    pub(crate) fn op_restore_cancellable(
        &self,
        op: &str,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<OpRestoreData, ClientError> {
        let args = build_op_restore_args(op, dry_run);
        self.call_json_owned_cancellable(&args, handle)
    }

    fn call_json_owned_cancellable<T: DeserializeOwned>(
        &self,
        args: &[String],
        handle: &Arc<ProcessHandle>,
    ) -> Result<T, ClientError> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    /// Read-only working-copy status (`ord status --no-snapshot --json`).
    pub fn status(&self) -> Result<StatusData, ClientError> {
        self.call_json(&["status", "--no-snapshot"])
    }

    /// Revision log graph (`ord log --all --json`).
    pub fn log(&self, limit: usize) -> Result<LogData, ClientError> {
        self.log_revset(None, limit)
    }

    /// Revision log graph with optional revset filter (`ord log -r <revset> --json` or `--all`).
    pub fn log_revset(&self, revset: Option<&str>, limit: usize) -> Result<LogData, ClientError> {
        let args = build_log_args(revset, limit);
        self.call_json_owned(&args)
    }

    /// Unified diff for working copy or a specific revision (`ord diff --json`).
    pub fn diff(
        &self,
        revision: Option<&str>,
        path: Option<&str>,
    ) -> Result<DiffData, ClientError> {
        let mut args: Vec<&str> = vec!["diff"];
        if let Some(rev) = revision {
            args.push("-r");
            args.push(rev);
        }
        if let Some(p) = path {
            args.push("--");
            args.push(p);
        }
        self.call_json(&args)
    }

    /// Tracked files in the working copy (`ord file list --json`).
    pub fn file_list(&self) -> Result<FileListData, ClientError> {
        self.call_json(&["file", "list"])
    }

    /// Line-level blame (`ord blame -- <path> --json`).
    pub fn blame(&self, path: &str) -> Result<BlameData, ClientError> {
        self.call_json(&["blame", "--", path])
    }

    /// Evolution log for a revision (`ord evolog -r <rev> --json`).
    pub fn evolog(&self, revision: &str) -> Result<EvologData, ClientError> {
        self.call_json(&["evolog", "-r", revision])
    }

    /// Active conflicts list (`ord resolve --list --json`).
    pub fn conflicts(&self) -> Result<ResolveListData, ClientError> {
        self.call_json(&["resolve", "--list"])
    }

    /// Recorded agent runs (`ord agent list --json`).
    pub fn agent_list(&self) -> Result<AgentListData, ClientError> {
        self.call_json(&["agent", "list"])
    }

    /// Detailed summary of one agent run (`ord agent show <run> --json`).
    pub fn agent_show(&self, run_id: &str) -> Result<AgentShowData, ClientError> {
        self.call_json(&["agent", "show", run_id])
    }

    /// Read-only dry-run preview of `ord undo --run <run> --dry-run --json`.
    pub fn undo_run_dry_run(&self, run_id: &str) -> Result<UndoPlanData, ClientError> {
        self.call_json(&["undo", "--run", run_id, "--dry-run"])
    }

    /// Confirmed execution of `ord undo --run <run> --yes --json`.
    pub fn undo_run_confirm(&self, run_id: &str) -> Result<UndoPlanData, ClientError> {
        self.call_json(&["undo", "--run", run_id, "--yes"])
    }

    /// Offline repository verification (`ord verify --json`).
    pub fn verify(&self) -> Result<VerifyData, ClientError> {
        self.call_json(&["verify"])
    }

    /// Diagnostic inspection of an `.ocp` proof bundle (`ord proof show -- <path> --json`).
    pub fn proof_show(&self, path: &Path) -> Result<ProofShowData, ClientError> {
        let p = path.to_string_lossy();
        self.call_json(&["proof", "show", "--", &p])
    }

    /// M9a read-only rehearsal plan (`ord rehearse plan --json`).
    pub fn rehearse_plan(&self) -> Result<RehearsePlanData, ClientError> {
        self.call_json(&["rehearse", "plan"])
    }

    /// Save working copy (`ord save -m <msg> --non-interactive [--dry-run] --json`).
    pub fn save(&self, message: &str, dry_run: bool) -> Result<SaveData, ClientError> {
        let args = build_save_args(message, dry_run);
        self.call_json_owned(&args)
    }

    /// Update revision description (`ord describe [-r <rev>] -m <msg> [--dry-run] --json`).
    pub fn describe(
        &self,
        revision: Option<&str>,
        message: &str,
        dry_run: bool,
    ) -> Result<DescribeData, ClientError> {
        let args = build_describe_args(revision, message, dry_run);
        self.call_json_owned(&args)
    }

    /// List local branches (`ord branch list --json`).
    pub fn branch_list(&self) -> Result<BranchListData, ClientError> {
        self.call_json(&["branch", "list"])
    }

    /// Create a local branch (`ord branch create [-r <rev>] -- <name> --json`).
    pub fn branch_create(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<BranchCreateData, ClientError> {
        let args = build_branch_create_args(name, revision);
        self.call_json_owned(&args)
    }

    /// Delete a local branch (`ord branch delete -- <name> --json`).
    pub fn branch_delete(&self, name: &str) -> Result<BranchDeleteData, ClientError> {
        let args = build_branch_delete_args(name);
        self.call_json_owned(&args)
    }

    /// Switch branch or revision (`ord switch --non-interactive [...] -- <target> --json`).
    pub fn switch(&self, target: &str, options: SwitchOptions) -> Result<SwitchData, ClientError> {
        let args = build_switch_args(target, options);
        self.call_json_owned(&args)
    }

    /// Restore file(s) (`ord restore [--from <rev>] [--dry-run] [-- <path>] --json`).
    pub fn restore(
        &self,
        path: Option<&str>,
        from: Option<&str>,
        dry_run: bool,
    ) -> Result<RestoreData, ClientError> {
        let args = build_restore_args(path, from, dry_run);
        self.call_json_owned(&args)
    }

    /// Resolve a conflicted path by taking a side (`ord resolve --take <side> [--dry-run] -- <path> --json`).
    pub fn resolve_take(
        &self,
        path: &str,
        side: &str,
        dry_run: bool,
    ) -> Result<ResolveApplyData, ClientError> {
        let args = build_resolve_take_args(path, side, dry_run);
        self.call_json_owned(&args)
    }

    /// Mark a conflicted path resolved using its on-disk state (`ord resolve --mark-resolved [--dry-run] -- <path> --json`).
    pub fn resolve_mark_resolved(
        &self,
        path: &str,
        dry_run: bool,
    ) -> Result<ResolveApplyData, ClientError> {
        let args = build_resolve_mark_resolved_args(path, dry_run);
        self.call_json_owned(&args)
    }

    /// Squash changes into another revision (`ord squash [...] [--dry-run] --json`).
    pub fn squash(
        &self,
        from: Option<&str>,
        into: Option<&str>,
        revision: Option<&str>,
        message: Option<&str>,
        dry_run: bool,
    ) -> Result<SquashData, ClientError> {
        let args = build_squash_args(from, into, revision, message, dry_run);
        self.call_json_owned(&args)
    }

    /// Rebase revision onto destination (`ord rebase [-r <rev>] -d <dest> [--dry-run] --json`).
    pub fn rebase(
        &self,
        destination: &str,
        revision: Option<&str>,
        dry_run: bool,
    ) -> Result<RebaseData, ClientError> {
        let args = build_rebase_args(destination, revision, dry_run);
        self.call_json_owned(&args)
    }

    /// Abandon a revision (`ord abandon [--dry-run] -- <rev> --json`).
    pub fn abandon(&self, revision: &str, dry_run: bool) -> Result<AbandonData, ClientError> {
        let args = build_abandon_args(revision, dry_run);
        self.call_json_owned(&args)
    }

    /// Undo the latest operation (`ord undo [--dry-run] --json`).
    pub fn undo(&self, dry_run: bool) -> Result<UndoOpData, ClientError> {
        let args = build_undo_args(dry_run);
        self.call_json_owned(&args)
    }

    /// Redo the latest undone operation (`ord redo [--dry-run] --json`).
    pub fn redo(&self, dry_run: bool) -> Result<RedoOpData, ClientError> {
        let args = build_redo_args(dry_run);
        self.call_json_owned(&args)
    }

    /// Operation log (`ord op log -n <limit> --json`).
    pub fn op_log(&self, limit: usize) -> Result<OpLogData, ClientError> {
        let args = build_op_log_args(limit);
        self.call_json_owned(&args)
    }

    /// Detailed summary of one operation (`ord op show -- <op> --json`).
    pub fn op_show(&self, op: &str) -> Result<OpShowData, ClientError> {
        let args = build_op_show_args(op);
        self.call_json_owned(&args)
    }

    /// Restore repository to a past operation (`ord op restore [--dry-run] -- <op> --json`).
    pub fn op_restore(&self, op: &str, dry_run: bool) -> Result<OpRestoreData, ClientError> {
        let args = build_op_restore_args(op, dry_run);
        self.call_json_owned(&args)
    }

    fn call_json_owned<T: DeserializeOwned>(&self, args: &[String]) -> Result<T, ClientError> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
    }
}

/// Reads from `reader` up to `limit` bytes. Returns `(bytes, truncated)`.
pub(crate) fn read_bounded<R: Read>(mut reader: R, limit: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let remaining = limit.saturating_sub(out.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        if n > remaining {
            out.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok((out, truncated))
}

/// Parses `ordinality.cli.v1` JSON from stdout or stderr.
pub fn parse_envelope<T: DeserializeOwned>(
    command: &str,
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> Result<T, ClientError> {
    let trimmed_out = stdout.trim();
    if !trimmed_out.is_empty()
        && let Ok(env) = serde_json::from_str::<CliEnvelope<T>>(trimmed_out)
    {
        if env.schema != ENVELOPE_SCHEMA {
            return Err(ClientError::Protocol {
                command: command.to_owned(),
                detail: format!("unexpected schema `{}`", env.schema),
            });
        }
        if env.ok {
            return env.data.ok_or_else(|| ClientError::Protocol {
                command: command.to_owned(),
                detail: "success envelope missing `data`".to_owned(),
            });
        }
        if let Some(error) = env.error {
            return Err(ClientError::Envelope {
                command: env.command,
                error,
            });
        }
    }

    let trimmed_err = stderr.trim();
    if !trimmed_err.is_empty() {
        for line in trimmed_err.lines().rev() {
            let line = line.trim();
            if line.starts_with('{')
                && let Ok(env) = serde_json::from_str::<CliEnvelope<serde_json::Value>>(line)
                && env.schema == ENVELOPE_SCHEMA
                && let Some(error) = env.error
            {
                return Err(ClientError::Envelope {
                    command: env.command,
                    error,
                });
            }
        }
    }

    let detail = if !trimmed_err.is_empty() {
        trimmed_err.to_owned()
    } else if !trimmed_out.is_empty() {
        format!("unrecognized stdout: {trimmed_out}")
    } else {
        format!("process exited with code {:?}", exit_code)
    };
    Err(ClientError::Protocol {
        command: command.to_owned(),
        detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::StatusData;

    #[test]
    fn parses_success_envelope() {
        let raw = r#"{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{"working_copy":"abc123","working_copy_prefix":"abc1","changes":[],"conflicts":[],"warnings":[]}}"#;
        let data: StatusData = parse_envelope("status", raw, "", Some(0)).expect("valid");
        assert_eq!(data.working_copy, "abc123");
        assert_eq!(data.working_copy_prefix, "abc1");
    }

    #[test]
    fn parses_error_envelope_with_hint() {
        let err_json = r#"{"schema":"ordinality.cli.v1","command":"status","ok":false,"error":{"kind":"lock_busy","message":"repository lock is busy","hint":"wait or pass --lock-timeout 10s"}}"#;
        let err = parse_envelope::<StatusData>("status", "", err_json, Some(1)).unwrap_err();
        assert_eq!(err.kind(), "lock_busy");
        assert_eq!(err.hint(), Some("wait or pass --lock-timeout 10s"));
    }

    #[test]
    fn rejects_unknown_schema() {
        let raw = r#"{"schema":"unknown.v9","command":"status","ok":true,"data":{}}"#;
        let err = parse_envelope::<StatusData>("status", raw, "", Some(0)).unwrap_err();
        assert_eq!(err.kind(), "protocol_error");
    }
}
