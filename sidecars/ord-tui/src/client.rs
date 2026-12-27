//! Subprocess client for invoking `ord --json` and parsing `ordinality.cli.v1` envelopes.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::de::DeserializeOwned;

use crate::model::{
    AgentListData, AgentShowData, BlameData, CliEnvelope, DiffData, EnvelopeError, EvologData,
    FileListData, LogData, ProofShowData, RehearsePlanData, ResolveListData, StatusData,
    UndoPlanData, VerifyData, ENVELOPE_SCHEMA,
};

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
}

impl ClientError {
    /// Returns the structured recovery hint if the CLI provided one.
    pub fn hint(&self) -> Option<&str> {
        match self {
            Self::Envelope { error, .. } => error.hint.as_deref(),
            Self::Spawn { .. } => Some("ensure `ord` is on PATH or pass `--ord-bin /path/to/ord`"),
            Self::Protocol { .. } => None,
        }
    }

    /// Returns the stable machine-readable error kind when available.
    pub fn kind(&self) -> &str {
        match self {
            Self::Envelope { error, .. } => error.kind.as_str(),
            Self::Spawn { .. } => "spawn_failed",
            Self::Protocol { .. } => "protocol_error",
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
        }
    }
}

impl std::error::Error for ClientError {}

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
        let label = args.first().copied().unwrap_or("ord");
        let output = Command::new(&self.binary)
            .arg("-C")
            .arg(&self.repo_dir)
            .arg("--lock-timeout")
            .arg(&self.lock_timeout)
            .arg("--no-pager")
            .arg("--json")
            .args(args)
            .output()
            .map_err(|err| ClientError::Spawn {
                binary: self.binary.display().to_string(),
                detail: err.to_string(),
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        parse_envelope(label, &stdout, &stderr, output.status.code())
    }

    /// Read-only working-copy status (`ord status --no-snapshot --json`).
    pub fn status(&self) -> Result<StatusData, ClientError> {
        self.call_json(&["status", "--no-snapshot"])
    }

    /// Revision log graph (`ord log --all --json`).
    pub fn log(&self, limit: usize) -> Result<LogData, ClientError> {
        let limit_str = limit.to_string();
        self.call_json(&["log", "--all", "-n", &limit_str])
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
