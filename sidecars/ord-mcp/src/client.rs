//! Subprocess client for invoking `ord --json` and parsing `ordinality.cli.v1` envelopes.

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread;

use serde_json::Value;

/// Expected `schema` field on every `ord --json` envelope.
pub const ENVELOPE_SCHEMA: &str = "ordinality.cli.v1";

/// Environment variable holding the active agent run ID.
pub const AGENT_RUN_VAR: &str = "ORD_AGENT_RUN";
/// Environment variable holding the delegated agent signing key (never logged).
pub const AGENT_KEY_VAR: &str = "ORD_AGENT_KEY";
/// Environment variable disabling interactive prompts and editor launches.
pub const NON_INTERACTIVE_VAR: &str = "ORD_NON_INTERACTIVE";

/// Upper bound on bytes read from a single `ord --json` stdout pipe (32 MiB).
pub const MAX_STDOUT_BYTES: usize = 32 * 1024 * 1024;
/// Upper bound on bytes read from a single `ord --json` stderr pipe (4 MiB).
pub const MAX_STDERR_BYTES: usize = 4 * 1024 * 1024;

/// Structured error payload from an `ordinality.cli.v1` error envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeError {
    pub kind: String,
    pub message: String,
    pub hint: Option<String>,
}

/// Top-level `ordinality.cli.v1` envelope.
#[derive(Debug, Clone)]
pub struct CliEnvelope {
    pub schema: String,
    pub command: String,
    pub ok: bool,
    pub data: Option<Value>,
    pub error: Option<EnvelopeError>,
}

/// Parsed success result from an `ord --json` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrdSuccess {
    pub schema: &'static str,
    pub command: String,
    pub ok: bool,
    pub data: Value,
}

/// Cooperative and preemptive cancellation handle for a single spawned `ord` subprocess,
/// with optional child handles that inherit cancellation and termination.
#[derive(Debug, Default)]
pub struct ProcessHandle {
    cancelled: AtomicBool,
    child: Mutex<Option<Child>>,
    children: Mutex<Vec<Weak<ProcessHandle>>>,
}

impl ProcessHandle {
    /// Creates a fresh uncancelled process handle.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Creates a child handle linked to this parent handle so `cancel` and
    /// `terminate_and_reap` propagate to every active child handle.
    pub(crate) fn child_handle(&self) -> Arc<Self> {
        let child = Self::new();
        let mut guard = self.children.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_cancelled() {
            child.cancelled.store(true, Ordering::Release);
            return child;
        }
        guard.retain(|weak| weak.strong_count() > 0);
        guard.push(Arc::downgrade(&child));
        child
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
    /// (and all registered child handles) without blocking to reap them.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.kill_child();
        let children: Vec<Arc<ProcessHandle>> = {
            let mut guard = self.children.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|weak| weak.strong_count() > 0);
            guard.iter().filter_map(Weak::upgrade).collect()
        };
        for child_handle in children {
            child_handle.cancel();
        }
    }

    /// Immediately kills any attached child process without marking the request
    /// cancelled (used when terminating a subprocess that exceeded its output budget).
    pub(crate) fn kill_child(&self) {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
    }

    /// Marks the handle cancelled and immediately kills and reaps any attached child
    /// process and all registered child handles. Used during cancellation and clean
    /// shutdown so no orphan process survives.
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
        let children: Vec<Arc<ProcessHandle>> = {
            let mut guard = self.children.lock().unwrap_or_else(|e| e.into_inner());
            let live = guard.iter().filter_map(Weak::upgrade).collect();
            guard.clear();
            live
        };
        for child_handle in children {
            child_handle.terminate_and_reap();
        }
    }

    /// Takes ownership of the attached child (if not already reaped) and waits for it.
    pub(crate) fn reap(&self) -> Option<io::Result<ExitStatus>> {
        let child = {
            let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        child.map(|mut c| c.wait())
    }
}

/// Callback invoked for each incremental non-empty stderr line emitted by an `ord` subprocess.
pub type StderrLineCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Boxed payload for [`ClientError::Root`] to keep `Result<_, ClientError>` compact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootErrorDetail {
    pub command: String,
    pub kind: String,
    pub message: String,
    pub hint: String,
    pub details: Option<Value>,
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
    /// Subprocess stdout exceeded the configured byte ceiling.
    BudgetExceeded {
        command: String,
        limit_bytes: usize,
        hint: String,
    },
    /// MCP root validation or multi-root disambiguation error.
    Root(Box<RootErrorDetail>),
    /// Request was cancelled by the MCP client or shutdown.
    Cancelled { command: String },
}

fn budget_exceeded_hint(command: &str) -> String {
    match command {
        "diff" => "output exceeded the stdout budget; use `ord_context` with `max_bytes` for bounded orientation, or narrow `ord_diff` with `stat: true`, `name_only: true`, or `paths` filters".to_owned(),
        "log" => "output exceeded the stdout budget; use `ord_context` with `max_bytes` for bounded orientation, or pass a smaller `limit` to `ord_log`".to_owned(),
        "show" => "output exceeded the stdout budget; use `ord_context` with `max_bytes` for bounded orientation, or pass `stat: true` to `ord_show`".to_owned(),
        _ => format!(
            "output from `ord {command}` exceeded the stdout budget; use `ord_context` with `max_bytes` for bounded orientation, or narrow the request with `stat: true` or path filters"
        ),
    }
}

impl ClientError {
    /// Constructs a structured workspace validation or resolution error that serializes
    /// as an `ordinality.cli.v1` error envelope with a recovery hint.
    pub fn workspace_error(
        command: impl Into<String>,
        kind: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self::Envelope {
            command: command.into(),
            error: EnvelopeError {
                kind: kind.into(),
                message: message.into(),
                hint: Some(hint.into()),
            },
        }
    }

    /// Constructs a structured root resolution error with optional machine-readable details.
    pub fn root_error(
        command: impl Into<String>,
        kind: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
        details: Option<Value>,
    ) -> Self {
        Self::Root(Box::new(RootErrorDetail {
            command: command.into(),
            kind: kind.into(),
            message: message.into(),
            hint: hint.into(),
            details,
        }))
    }

    /// Returns optional structured error details if present.
    pub fn details(&self) -> Option<&Value> {
        match self {
            Self::Root(root) => root.details.as_ref(),
            _ => None,
        }
    }

    /// Returns the structured recovery hint if available.
    pub fn hint(&self) -> Option<&str> {
        match self {
            Self::Envelope { error, .. } => error.hint.as_deref(),
            Self::Spawn { .. } => Some("ensure `ord` is on PATH or pass `--ord-bin /path/to/ord`"),
            Self::BudgetExceeded { hint, .. } => Some(hint.as_str()),
            Self::Root(root) => Some(root.hint.as_str()),
            Self::Protocol { .. } | Self::Cancelled { .. } => None,
        }
    }

    /// Returns the stable machine-readable error kind.
    pub fn kind(&self) -> &str {
        match self {
            Self::Envelope { error, .. } => error.kind.as_str(),
            Self::Root(root) => root.kind.as_str(),
            Self::Spawn { .. } => "spawn_failed",
            Self::Protocol { .. } => "protocol_error",
            Self::BudgetExceeded { .. } => "budget_exceeded",
            Self::Cancelled { .. } => "cancelled",
        }
    }

    /// Returns the human-readable error message.
    pub fn message(&self) -> String {
        match self {
            Self::Envelope { error, .. } => error.message.clone(),
            Self::Root(root) => root.message.clone(),
            Self::Spawn { binary, detail } => format!("failed to launch `{binary}`: {detail}"),
            Self::Protocol { command, detail } => {
                format!("invalid JSON from `ord {command}`: {detail}")
            }
            Self::BudgetExceeded {
                command,
                limit_bytes,
                ..
            } => format!("`ord {command}` stdout exceeded {limit_bytes} byte limit"),
            Self::Cancelled { command } => format!("ord {command} cancelled"),
        }
    }

    /// Returns the command label associated with this error.
    pub fn command(&self) -> &str {
        match self {
            Self::Envelope { command, .. }
            | Self::Protocol { command, .. }
            | Self::BudgetExceeded { command, .. }
            | Self::Cancelled { command } => command.as_str(),
            Self::Root(root) => root.command.as_str(),
            Self::Spawn { .. } => "ord",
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
            Self::Root(root) => {
                write!(
                    f,
                    "ord {} failed [{}]: {}",
                    root.command, root.kind, root.message
                )
            }
            Self::Protocol { command, detail } => {
                write!(f, "invalid JSON from `ord {command}`: {detail}")
            }
            Self::BudgetExceeded {
                command,
                limit_bytes,
                ..
            } => {
                write!(
                    f,
                    "`ord {command}` stdout exceeded {limit_bytes} byte limit"
                )
            }
            Self::Cancelled { command } => {
                write!(f, "ord {command} cancelled")
            }
        }
    }
}

impl std::error::Error for ClientError {}

/// Thin JSON-over-subprocess client for `ord`.
#[derive(Clone)]
pub struct OrdClient {
    binary: PathBuf,
    repo_dir: PathBuf,
    lock_timeout: String,
    agent_run: Option<String>,
    agent_key: Option<String>,
    max_stdout_bytes: usize,
}

impl fmt::Debug for OrdClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrdClient")
            .field("binary", &self.binary)
            .field("repo_dir", &self.repo_dir)
            .field("lock_timeout", &self.lock_timeout)
            .field("agent_run", &self.agent_run)
            .field("agent_key", &self.agent_key.as_ref().map(|_| "[REDACTED]"))
            .field("max_stdout_bytes", &self.max_stdout_bytes)
            .finish()
    }
}

impl OrdClient {
    /// Creates a new client without explicit agent delegation overrides.
    pub fn new(binary: PathBuf, repo_dir: PathBuf, lock_timeout: String) -> Self {
        Self {
            binary,
            repo_dir,
            lock_timeout,
            agent_run: None,
            agent_key: None,
            max_stdout_bytes: MAX_STDOUT_BYTES,
        }
    }

    /// Creates a new client, capturing `ORD_AGENT_RUN` and `ORD_AGENT_KEY` from the
    /// current process environment when present.
    pub fn from_env(binary: PathBuf, repo_dir: PathBuf, lock_timeout: String) -> Self {
        let agent_run = std::env::var(AGENT_RUN_VAR).ok().filter(|v| !v.is_empty());
        let agent_key = std::env::var(AGENT_KEY_VAR).ok().filter(|v| !v.is_empty());
        Self {
            binary,
            repo_dir,
            lock_timeout,
            agent_run,
            agent_key,
            max_stdout_bytes: MAX_STDOUT_BYTES,
        }
    }

    /// Configures a custom stdout ceiling (clamped to `[1, MAX_STDOUT_BYTES]`).
    pub fn with_max_stdout_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stdout_bytes = max_bytes.clamp(1, MAX_STDOUT_BYTES);
        self
    }

    /// Configures delegated agent credentials on this client.
    pub fn with_agent_env(mut self, run: Option<String>, key: Option<String>) -> Self {
        self.agent_run = run.filter(|v| !v.is_empty());
        self.agent_key = key.filter(|v| !v.is_empty());
        self
    }

    /// Returns a client targeting `repo_dir` while preserving the binary path,
    /// lock timeout, delegated agent environment, and stdout ceiling.
    pub fn with_repo_dir(mut self, repo_dir: PathBuf) -> Self {
        self.repo_dir = repo_dir;
        self
    }

    /// Returns the configured `ord` binary path.
    pub fn binary(&self) -> &Path {
        &self.binary
    }

    /// Returns the configured repository directory.
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Runs an `ord` command with `--json`, binding the spawned subprocess to `handle`
    /// so it can be cancelled or terminated cleanly.
    pub fn call_json_cancellable(
        &self,
        args: &[String],
        handle: &Arc<ProcessHandle>,
    ) -> Result<OrdSuccess, ClientError> {
        self.call_json_cancellable_with_stderr(args, handle, None)
    }

    /// Runs an `ord` command with `--json`, streaming non-empty stderr lines to
    /// `on_stderr_line` as they arrive while keeping stdout and stderr strictly bounded.
    pub fn call_json_cancellable_with_stderr(
        &self,
        args: &[String],
        handle: &Arc<ProcessHandle>,
        on_stderr_line: Option<StderrLineCallback>,
    ) -> Result<OrdSuccess, ClientError> {
        let label = args.first().map(String::as_str).unwrap_or("ord");
        if handle.is_cancelled() {
            return Err(ClientError::Cancelled {
                command: label.to_owned(),
            });
        }

        let mut cmd = Command::new(&self.binary);
        cmd.arg("-C")
            .arg(&self.repo_dir)
            .arg("--lock-timeout")
            .arg(&self.lock_timeout)
            .arg("--no-pager")
            .arg("--json")
            .args(args)
            .env(NON_INTERACTIVE_VAR, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(run) = &self.agent_run {
            cmd.env(AGENT_RUN_VAR, run);
        }
        if let Some(key) = &self.agent_key {
            cmd.env(AGENT_KEY_VAR, key);
        }

        let mut child = cmd.spawn().map_err(|err| ClientError::Spawn {
            binary: self.binary.display().to_string(),
            detail: err.to_string(),
        })?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        if !handle.attach(child) {
            return Err(ClientError::Cancelled {
                command: label.to_owned(),
            });
        }

        let stderr_thread = stderr_pipe.map(|pipe| {
            let cb = on_stderr_line;
            thread::spawn(move || read_bounded_with_lines(pipe, MAX_STDERR_BYTES, cb))
        });

        let (stdout_bytes, stdout_truncated) = match stdout_pipe {
            Some(pipe) => {
                read_bounded(pipe, self.max_stdout_bytes).unwrap_or_else(|_| (Vec::new(), false))
            }
            None => (Vec::new(), false),
        };

        if stdout_truncated {
            handle.kill_child();
        }

        let status = handle.reap().and_then(Result::ok);

        let (stderr_bytes, _stderr_truncated) = match stderr_thread {
            Some(t) => t
                .join()
                .ok()
                .and_then(Result::ok)
                .unwrap_or_else(|| (Vec::new(), false)),
            None => (Vec::new(), false),
        };

        if handle.is_cancelled() && !stdout_truncated {
            return Err(ClientError::Cancelled {
                command: label.to_owned(),
            });
        }

        if stdout_truncated {
            return Err(ClientError::BudgetExceeded {
                command: label.to_owned(),
                limit_bytes: self.max_stdout_bytes,
                hint: budget_exceeded_hint(label),
            });
        }

        let stdout = String::from_utf8_lossy(&stdout_bytes);
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        parse_envelope(label, &stdout, &stderr, status.and_then(|s| s.code()))
    }
}

/// Reads from `reader` up to `limit` bytes, invoking `on_line` for each complete
/// non-empty line (excluding JSON error envelopes) when a callback is provided.
fn read_bounded_with_lines<R: Read>(
    mut reader: R,
    limit: usize,
    on_line: Option<StderrLineCallback>,
) -> io::Result<(Vec<u8>, bool)> {
    let Some(cb) = on_line else {
        return read_bounded(reader, limit);
    };
    let mut out = Vec::new();
    let mut line_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let remaining = limit.saturating_sub(out.len());
        let to_take = if n > remaining {
            truncated = true;
            remaining
        } else {
            n
        };
        let slice = &chunk[..to_take];
        out.extend_from_slice(slice);

        for &b in slice {
            if b == b'\n' {
                emit_progress_line(&line_buf, &cb);
                line_buf.clear();
            } else if line_buf.len() < 4096 {
                line_buf.push(b);
            }
        }
        if truncated {
            break;
        }
    }
    if !line_buf.is_empty() {
        emit_progress_line(&line_buf, &cb);
    }
    Ok((out, truncated))
}

fn emit_progress_line(buf: &[u8], cb: &StderrLineCallback) {
    let text = String::from_utf8_lossy(buf);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    // Skip raw JSON CLI error envelopes or any line referencing delegated secret env var.
    if trimmed.starts_with('{') && trimmed.contains(ENVELOPE_SCHEMA) {
        return;
    }
    if trimmed.contains(AGENT_KEY_VAR) {
        return;
    }
    cb(trimmed);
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
pub fn parse_envelope(
    command: &str,
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> Result<OrdSuccess, ClientError> {
    let trimmed_out = stdout.trim();
    if !trimmed_out.is_empty()
        && let Ok(env) = serde_json::from_str::<CliEnvelope>(trimmed_out)
    {
        if env.schema != ENVELOPE_SCHEMA {
            return Err(ClientError::Protocol {
                command: command.to_owned(),
                detail: format!("unexpected schema `{}`", env.schema),
            });
        }
        if env.ok {
            let data = env.data.ok_or_else(|| ClientError::Protocol {
                command: command.to_owned(),
                detail: "success envelope missing `data`".to_owned(),
            })?;
            return Ok(OrdSuccess {
                schema: ENVELOPE_SCHEMA,
                command: env.command,
                ok: true,
                data,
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
                && let Ok(env) = serde_json::from_str::<CliEnvelope>(line)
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
