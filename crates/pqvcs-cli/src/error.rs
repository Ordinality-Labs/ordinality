//! The CLI's error type (design.md, "Error Handling").
//!
//! Every failed command maps to exit status 1 (Requirement 18.1). Messages
//! never contain key bytes or Secret_Key_Text (Requirement 7.9).

use std::path::{Path, PathBuf};

use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStoreError;

/// Everything a `ord` command can fail with.
#[derive(thiserror::Error, Debug)]
pub enum CliError {
    /// No `.sor` directory here or in any parent directory.
    #[error(
        "not in an ord repository (no .sor directory here or above); run 'ord init' to create one"
    )]
    NoRepository,
    /// `ord init` found an existing repository.
    ///
    /// The recovery hint names the literal `rmdir .sor` and the directory to
    /// run it in, never a shell command with the path interpolated: a path
    /// with spaces would split into several operands.
    #[error("a repository already exists at {}; if it is an empty directory left by an interrupted init, remove it by running 'rmdir .sor' in {}", .0.display(), containing_dir(.0).display())]
    RepositoryExists(PathBuf),
    /// `.sor/config` has an unknown, repeated or invalid entry.
    #[error("invalid config entry {key} = {value}")]
    Config {
        /// The key, as read.
        key: String,
        /// The value, as read.
        value: String,
    },
    /// Another `ord` process held the repository lock for 30 seconds.
    #[error("{}", format_locked(.path, *.holder_pid))]
    Locked {
        /// The path to `.sor/lock`.
        path: PathBuf,
        /// The PID recorded in `.sor/lock`, if available.
        holder_pid: Option<u32>,
    },
    /// A kernel operation failed.
    #[error(transparent)]
    Kernel(#[from] KernelError),
    /// A Device_Key file can't be found, read, loaded or created.
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    /// The Device_Key directory resolves inside the working copy.
    #[error("refusing to use key store {key_dir} inside working copy {repo_root}: {guidance}")]
    KeyStoreInWorkingCopy {
        /// The escaped key store directory that resolved inside the working copy.
        key_dir: String,
        /// The escaped working copy root.
        repo_root: String,
        /// Actionable `PQVCS_KEY_DIR` setting to fix the configuration.
        guidance: String,
    },
    /// `ord save` found no change against the parent Revision.
    #[error("nothing to save; run 'ord save --allow-empty' to record an empty revision")]
    NothingToSave,
    /// A local proof artifact could not be constructed.
    #[error("proof creation failed: {0}")]
    Proof(String),
    /// `ord undo` found no Operation that can be undone.
    #[error("nothing to undo; run 'ord log --ops' to inspect recorded operations")]
    NothingToUndo,
    /// A path given to `ord restore` does not exist in the working copy or
    /// source revision.
    #[error("path not found: {}", crate::display::escape(.0))]
    PathNotFound(Vec<u8>),
    /// A revision expression names nothing.
    #[error("unknown revision {0}; run 'ord log' to list revisions")]
    UnknownRevision(String),
    /// A revision prefix names more than one Revision.
    #[error("ambiguous revision {prefix}: {}", .candidates.join(", "))]
    AmbiguousRevision {
        /// The prefix given.
        prefix: String,
        /// Up to five matching candidates.
        candidates: Vec<String>,
    },
    /// No Agent_Run has this Run_ID prefix.
    #[error("unknown agent run {0}; run 'ord log --ops' to list agent runs")]
    UnknownRun(String),
    /// `ord undo --run` met an existing conflict entry it cannot nest.
    #[error("undo --run refused at {path}; resolve the conflict, then run 'ord save'")]
    UndoRunExistingConflict {
        /// The escaped path already holding a conflict.
        path: String,
    },
    /// The agent environment variables are inconsistent.
    #[error("agent environment: {0}")]
    AgentEnv(&'static str),
    /// A dead run cannot be attributed safely from this agent process.
    #[error("a dead agent run needs recovery by a device-mode writing command, or by an agent whose own delegating device key is available; otherwise run a writing ord command outside the agent first")]
    DeadRunRecovery,
    /// The current time is outside the agent's Delegation window.
    #[error("the agent run's delegation is not valid now")]
    AgentWindow,
    /// `ord agent` was given arguments it refuses.
    #[error("invalid agent arguments: {0}")]
    BadAgentArgs(&'static str),
    /// Standard input is not a terminal and `--yes` was not given.
    #[error("refusing to apply without confirmation: pass --yes")]
    NeedsYes,
    /// `ord verify` found a problem.
    #[error("verification failed at operation {position}: {reason}")]
    Verify {
        /// The Operation's position in the Operation_Log.
        position: u64,
        /// Why it failed.
        reason: String,
    },
    /// A proof bundle could not be decoded for diagnostic display.
    #[error("invalid proof bundle: {0}")]
    ProofShowInvalid(String),
    /// A command failed after it appended an Operation (Requirement 18.4).
    #[error("recorded operation {op}; run 'ord undo' to take it back: {source}")]
    RecordedThenFailed {
        /// The recorded Operation's Op_ID prefix.
        op: String,
        /// What failed afterwards.
        source: Box<CliError>,
    },
    /// A Git command failed.
    #[error(
        "Git command '{}' failed (exit status {exit_status}): {}; review the Git error and retry",
        crate::display::escape(.command.as_bytes()),
        crate::display::escape(.stderr.as_bytes()),
        exit_status = .status.map_or_else(|| "unavailable".to_owned(), |code| code.to_string())
    )]
    Git {
        /// The Git command that failed, before display escaping.
        command: String,
        /// The exit status, if Git returned one.
        status: Option<i32>,
        /// Git's standard error, before display escaping.
        stderr: String,
    },
    /// Git refused to discover the repository because of its ownership policy
    /// (`safe.directory`, Requirement 3.7).
    #[error(
        "Git refused this repository: {}; add it to safe.directory or fix ownership, then run 'ord git sync'",
        crate::display::escape(.0.as_bytes())
    )]
    GitOwnershipRefused(String),
    /// A Git object, ref, setting or command result was malformed.
    #[error("invalid Git data: {0}; check the Git repository and its configuration, then retry")]
    GitData(&'static str),
    /// Ref transactions repeatedly found that Git refs had moved.
    #[error("Git refs kept changing; wait for other Git commands, then run 'ord git sync'")]
    GitBusy,
    /// Git is in the middle of an operation that blocks restore or undo.
    #[error("Git {0} is in progress; finish or abort it in Git, or pass --force to proceed")]
    GitInProgress(&'static str),
    /// The Git layout does not support colocation.
    #[error(
        "cannot colocate with Git: {0}; use a regular Git clone or keep using ord without Git"
    )]
    NotColocatable(&'static str),
    /// Hosted enrollment preview, pinning or local sync-state handling failed.
    #[error("hosted enrollment failed: {0}")]
    HostedEnrollment(String),
    /// A file system operation failed. The path is escaped for display
    /// (Requirement 18.3): a repository or file name can hold control bytes.
    #[error("{}: {source}", crate::display::escape(.path.as_os_str().as_encoded_bytes()))]
    Io {
        /// The path the operation was on.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A proof creation refusal that carries its process exit status.
    #[error("proof creation failed")]
    ProofCreate {
        /// Proof-create exit status.
        exit_code: u8,
    },
    /// A proof verifier verdict that carries its stable JSON projection.
    #[error("proof verification failed")]
    ProofVerify {
        /// Stable verifier output to print.
        output: String,
        /// Verifier contract exit status.
        exit_code: u8,
    },
}

impl CliError {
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
            Self::Locked { .. } => "locked",
            Self::Kernel(_) => "kernel_error",
            Self::KeyStore(_) => "key_store_error",
            Self::KeyStoreInWorkingCopy { .. } => "key_store_in_working_copy",
            Self::NothingToSave => "nothing_to_save",
            Self::Proof(_) => "proof_error",
            Self::NothingToUndo => "nothing_to_undo",
            Self::PathNotFound(_) => "path_not_found",
            Self::UnknownRevision(_) => "unknown_revision",
            Self::AmbiguousRevision { .. } => "ambiguous_revision",
            Self::UnknownRun(_) => "unknown_run",
            Self::UndoRunExistingConflict { .. } => "undo_run_existing_conflict",
            Self::AgentEnv(_) => "agent_environment",
            Self::DeadRunRecovery => "dead_run_recovery",
            Self::AgentWindow => "agent_window",
            Self::BadAgentArgs(_) => "invalid_agent_arguments",
            Self::NeedsYes => "confirmation_required",
            Self::Verify { .. } => "verification_failed",
            Self::ProofShowInvalid(_) => "invalid_proof_bundle",
            Self::RecordedThenFailed { .. } => "recorded_then_failed",
            Self::Git { .. } => "git_command_failed",
            Self::GitOwnershipRefused(_) => "git_ownership_refused",
            Self::GitData(_) => "invalid_git_data",
            Self::GitBusy => "git_busy",
            Self::GitInProgress(_) => "git_in_progress",
            Self::NotColocatable(_) => "not_colocatable",
            Self::HostedEnrollment(_) => "hosted_enrollment_failed",
            Self::Io { .. } => "io_error",
            Self::ProofCreate { .. } => "proof_creation_failed",
            Self::ProofVerify { .. } => "proof_verification_failed",
        }
    }
}

/// Formats [`CliError::Locked`] with the escaped lock path, optional holder
/// PID, and guidance to wait for or stop the holding process.
fn format_locked(path: &Path, holder_pid: Option<u32>) -> String {
    let escaped = crate::display::escape(path.as_os_str().as_encoded_bytes());
    match holder_pid {
        Some(pid) => format!(
            "the repository is locked by another ord process (PID {pid}, lock {escaped}); wait for that process to finish or stop it and retry"
        ),
        None => format!(
            "the repository is locked by another ord process (lock {escaped}); wait for that process to finish or stop it and retry"
        ),
    }
}

/// The directory that holds `path` (the path itself if it has no parent).
fn containing_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_exists_hint_does_not_interpolate_path_into_rmdir() {
        let err = CliError::RepositoryExists(PathBuf::from("/home/alex/My Project/.sor"));
        let shown = err.to_string();
        assert!(
            shown.contains("'rmdir .sor' in /home/alex/My Project"),
            "{shown}"
        );
        assert!(!shown.contains("rmdir /"), "{shown}");
    }

    #[test]
    fn git_error_escapes_command_and_stderr() {
        let error = CliError::Git {
            command: "update-ref\n".to_owned(),
            status: Some(1),
            stderr: "ref locked\x1b[31m\n".to_owned(),
        };
        let shown = error.to_string();
        assert!(shown.contains(r"update-ref\x0a"), "{shown}");
        assert!(shown.contains("exit status 1"), "{shown}");
        assert!(shown.contains(r"ref locked\x1b[31m\x0a"), "{shown}");
        assert!(!shown.contains(['\x1b', '\n']));
    }

    #[test]
    fn io_error_paths_are_escaped() {
        let err = CliError::Io {
            path: PathBuf::from("repo\x1b[31m\n"),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        };
        let shown = err.to_string();
        assert!(shown.starts_with("repo\\x1b[31m\\x0a: "), "{shown}");
        assert!(!shown.contains('\x1b'));
    }

    #[test]
    fn locked_error_formats_escaped_path_optional_pid_and_stable_kind() {
        let with_pid = CliError::Locked {
            path: PathBuf::from("/tmp/repo\x1b[31m/.sor/lock"),
            holder_pid: Some(4242),
        };
        assert_eq!(with_pid.stable_kind(), "locked");
        let shown = with_pid.to_string();
        assert!(shown.contains("locked by another ord process"), "{shown}");
        assert!(shown.contains("PID 4242"), "{shown}");
        assert!(shown.contains(r"/tmp/repo\x1b[31m/.sor/lock"), "{shown}");
        assert!(shown.contains("wait for that process"), "{shown}");
        assert!(!shown.contains('\x1b'));

        let without_pid = CliError::Locked {
            path: PathBuf::from("/tmp/repo/.sor/lock"),
            holder_pid: None,
        };
        assert_eq!(without_pid.stable_kind(), "locked");
        let shown = without_pid.to_string();
        assert!(shown.contains("lock /tmp/repo/.sor/lock"), "{shown}");
        assert!(!shown.contains("PID "), "{shown}");
    }

    #[test]
    fn common_errors_include_recovery_hints_and_keep_stable_kinds() {
        let no_repo = CliError::NoRepository;
        assert_eq!(no_repo.stable_kind(), "no_repository");
        assert!(no_repo.to_string().contains("not in an ord repository"));
        assert!(no_repo.to_string().contains("ord init"));

        let nothing_save = CliError::NothingToSave;
        assert_eq!(nothing_save.stable_kind(), "nothing_to_save");
        assert!(nothing_save.to_string().contains("ord save --allow-empty"));

        let nothing_undo = CliError::NothingToUndo;
        assert_eq!(nothing_undo.stable_kind(), "nothing_to_undo");
        assert!(nothing_undo.to_string().contains("ord log --ops"));

        let unknown_rev = CliError::UnknownRevision("abc".to_owned());
        assert_eq!(unknown_rev.stable_kind(), "unknown_revision");
        assert!(unknown_rev.to_string().contains("ord log"));

        let unknown_run = CliError::UnknownRun("deadbeef".to_owned());
        assert_eq!(unknown_run.stable_kind(), "unknown_run");
        assert!(unknown_run.to_string().contains("ord log --ops"));
    }

    #[test]
    fn path_not_found_escapes_control_bytes_and_has_stable_kind() {
        let err = CliError::PathNotFound(b"line\nfeed\x1b[31m".to_vec());
        let shown = err.to_string();
        assert_eq!(shown, "path not found: line\\x0afeed\\x1b[31m");
        assert!(!shown.contains(['\n', '\x1b']));
        assert_eq!(err.stable_kind(), "path_not_found");
    }
}
