//! The CLI's error type (design.md, "Error Handling").
//!
//! Every failed command maps to exit status 1 (Requirement 18.1). Messages
//! never contain key bytes or Secret_Key_Text (Requirement 7.9).

use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStoreError;

pub use crate::diagnostic::CliDiagnostic;

/// Why a user-supplied repository path was rejected before command execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidPathReason {
    /// The resolved path lies outside the repository root.
    OutsideRepository,
    /// A path component is not valid Unicode on this platform.
    InvalidUnicode,
    /// A path component is not a valid Merkle tree entry name (for example,
    /// `.ord`, `.git`, a NUL byte, or an overly long component).
    InvalidTreeEntryName,
    /// A path component is an HFS+ ignorable-codepoint alias for `.ord` or `.git`.
    RepositoryAlias,
}

impl std::fmt::Display for InvalidPathReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OutsideRepository => "path is outside the repository",
            Self::InvalidUnicode => "path is not valid Unicode on this platform",
            Self::InvalidTreeEntryName => "path contains a name a tree cannot hold",
            Self::RepositoryAlias => "path contains a repository directory alias",
        })
    }
}

/// What happened (or will happen) on disk to out-of-scope paths rejected during an agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeViolationDisposition {
    /// Rejected paths were kept on disk for manual inspection or `ord restore`.
    Kept,
    /// Rejected paths are currently on disk, and `ord agent` will automatically revert them when the run closes.
    PendingRevert,
    /// `ord agent` already reverted the rejected paths on disk to their pre-run state.
    Reverted,
}

/// Everything an `ord` command can fail with.
#[derive(thiserror::Error, Debug)]
pub enum CliError {
    /// No `.ord` directory here or in any parent directory.
    #[error("not in an ord repository (no .ord directory here or above)")]
    NoRepository,
    /// `ord init` found an existing repository.
    ///
    /// The recovery hint names the literal `rmdir .ord` and the directory to
    /// run it in, never a shell command with the path interpolated: a path
    /// with spaces would split into several operands.
    #[error("a repository already exists at {}; if it is an empty directory left by an interrupted init, remove it by running 'rmdir .ord' in {}", .0.display(), containing_dir(.0).display())]
    RepositoryExists(PathBuf),
    /// `.ord/config` has an unknown, repeated or invalid entry.
    #[error("invalid config entry {key} = {value}")]
    Config {
        /// The key, as read.
        key: String,
        /// The value, as read.
        value: String,
    },
    /// `ord config` was given a key that `.ord/config` does not define.
    #[error("unknown config key '{}'", crate::display::escape(.0.as_bytes()))]
    ConfigUnknownKey(String),
    /// `ord config set` or `unset` targeted a key fixed at repository initialization.
    #[error("config key '{key}' cannot be changed after repository initialization: {reason}")]
    ConfigImmutable {
        /// The immutable configuration key.
        key: &'static str,
        /// Why the key cannot change after initialization.
        reason: &'static str,
    },
    /// Another `ord` process held the repository lock past the configured timeout.
    #[error(
        "{}",
        format_locked(
            *.waited,
            *.holder_pid,
            .holder_command.as_deref(),
            *.holder_timestamp
        )
    )]
    Locked {
        /// How long this process waited before timing out.
        waited: Duration,
        /// PID of the process holding the write lock, if known.
        holder_pid: Option<u32>,
        /// Command name of the process holding the write lock, if known (raw, escaped on display).
        holder_command: Option<String>,
        /// Unix timestamp (seconds) when the holder acquired the lock, if known.
        holder_timestamp: Option<u64>,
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
        /// Actionable `ORD_KEY_DIR` setting to fix the configuration.
        guidance: String,
    },
    /// `ord save` found no change against the parent Revision.
    #[error("nothing to save")]
    NothingToSave,
    /// `ord proof create` found no uncommitted working-copy changes to capture.
    #[error("no uncommitted working-copy changes to include in proof")]
    ProofNothingToCapture,
    /// `--no-verify` was passed during an `ord agent` session.
    #[error("refusing --no-verify during an agent run: repository hooks are mandatory for agents")]
    AgentNoVerify,
    /// A remote mutation (`ord git push`, `ord pr create`, or `ord pr merge`) was blocked during an `ord agent` session.
    #[error(
        "refusing '{}' during an agent run (agent.remote_actions = {}): {}",
        crate::display::escape(.action.as_bytes()),
        crate::display::escape(.policy.as_bytes()),
        crate::display::escape(.reason.as_bytes())
    )]
    AgentRemoteActionBlocked {
        /// The gated command or action label (e.g. `ord git push`).
        action: String,
        /// The resolved `agent.remote_actions` policy value (`deny` or `prompt`).
        policy: String,
        /// Specific reason the action was blocked (denied by policy, non-interactive, or declined).
        reason: String,
    },
    /// `ord gc --force` was passed during an `ord agent` session.
    #[error(
        "refusing 'ord gc --force' inside an agent run; kept all objects, temp files, and sidecars untouched; run 'ord doctor' or re-run 'ord gc --force' outside the agent run"
    )]
    AgentGcForce,
    /// `ord clean --force` was passed during an `ord agent` session.
    #[error(
        "refusing 'ord clean --force' inside an agent run; kept all working-copy files untouched; use 'ord clean --dry-run' to preview or re-run 'ord clean --force' outside the agent run"
    )]
    AgentCleanForce,
    /// `ord gc` refused to prune because locally-only promised work or active recovery markers exist.
    #[error("{0}")]
    GcBlocked(String),
    /// A lifecycle hook could not be validated, started, timed out, or exited non-zero.
    #[error(
        "{} hook '{}' failed: {}",
        crate::display::escape(.stage.as_bytes()),
        crate::display::escape(.hook.as_bytes()),
        crate::display::escape(.reason.as_bytes())
    )]
    HookFailed {
        /// The lifecycle hook stage (e.g. `pre-save`, `commit-msg`, `post-save`, `pre-push`).
        stage: String,
        /// The hook identifier or path, before display escaping.
        hook: String,
        /// Why the hook failed, before display escaping.
        reason: String,
    },
    /// A local proof artifact could not be constructed.
    #[error("proof creation failed: {0}")]
    Proof(String),
    /// A witness trust-anchors file could not be loaded or decoded.
    #[error("{0}")]
    WitnessTrustAnchors(String),
    /// Proof verification failed before a structured verifier verdict could be rendered.
    #[error("proof verification failed: {0}")]
    ProofVerification(String),
    /// Offline protected proof composition (`ord proof protect`) failed.
    #[error("proof protection failed: {0}")]
    ProofProtect(String),
    /// `ord undo` found no Operation that can be undone.
    #[error("nothing to undo")]
    NothingToUndo,
    /// `ord redo` found no undone Operation that can be redone.
    #[error("nothing to redo")]
    NothingToRedo,
    /// A path given to `ord restore` does not exist in the working copy or
    /// source revision.
    #[error("path not found: {}", crate::display::escape(.0))]
    PathNotFound(Vec<u8>),
    /// A user-supplied path could not be resolved to a valid repository-relative path.
    #[error("{}: {reason}", crate::display::escape(.path.as_os_str().as_encoded_bytes()))]
    InvalidPath {
        /// The user-supplied path that was rejected.
        path: PathBuf,
        /// Why the path was rejected.
        reason: InvalidPathReason,
    },
    /// `ord restore --from` resolved to the working-copy revision (`@`).
    #[error(
        "cannot restore from the working copy (@); pass '--from @-' or omit '--from' to restore from the parent revision"
    )]
    RestoreFromWorkingCopy,
    /// A file inspection command targeted a conflicted path.
    #[error(
        "path is conflicted: {}; run `ord resolve --list` or `ord resolve --extract <dest> --side <side> {}` to inspect conflict sides",
        crate::display::escape(.0),
        crate::display::shell_quote(&crate::display::escape(.0))
    )]
    PathConflicted(Vec<u8>),
    /// `ord file annotate` / `ord blame` was given a binary file.
    #[error("cannot annotate binary file: {}", crate::display::escape(.0))]
    BinaryFile(Vec<u8>),
    /// Command flags or positional arguments are incompatible or invalid.
    #[error("{}", crate::display::escape_controls(.0))]
    InvalidUsage(String),
    /// A path matches multiple repository entries differing only in case or normalization.
    #[error(
        "ambiguous path differing only in case: {}",
        crate::display::escape(.0)
    )]
    AmbiguousPath(Vec<u8>),
    /// An operation ID selector does not match any recorded Operation.
    #[error("unknown operation {}", crate::display::escape(.0.as_bytes()))]
    UnknownOperation(String),
    /// An operation ID prefix matches more than one Operation.
    #[error("{}", format_ambiguous_operation(.prefix, .candidates))]
    AmbiguousOperation {
        /// The prefix given.
        prefix: String,
        /// Up to five matching candidates.
        candidates: Vec<String>,
    },
    /// A file inspection command targeted a directory or other non-file entry.
    #[error("path is not a file: {}", crate::display::escape(.0))]
    NotAFile(Vec<u8>),
    /// A revision expression names nothing.
    #[error("unknown revision {0}")]
    UnknownRevision(String),
    /// A search pattern or line range specification could not be parsed.
    #[error("invalid pattern: {0}")]
    InvalidPattern(String),
    /// A revset expression could not be parsed.
    #[error("invalid revset: {0}")]
    InvalidRevset(String),
    /// A CLI log template (`-T` / `--template`) could not be parsed.
    #[error("invalid log template: {0}")]
    InvalidTemplate(String),
    /// A revision prefix names more than one Revision.
    #[error("ambiguous revision {prefix}: {}", .candidates.join(", "))]
    AmbiguousRevision {
        /// The prefix given.
        prefix: String,
        /// Up to five matching candidates.
        candidates: Vec<String>,
    },
    /// No Agent_Run has this Run_ID prefix.
    #[error("unknown agent run {0}")]
    UnknownRun(String),
    /// A path requested for `ord agent diff` or `ord undo --run` was not changed by that run.
    #[error("path {} was not changed by agent run {run}", crate::display::escape(.path))]
    PathNotChangedByRun {
        /// The repository-relative path that was requested.
        path: Vec<u8>,
        /// The run prefix or ID being inspected or undone.
        run: String,
    },
    /// `ord undo --run` met an existing conflict entry it cannot nest.
    #[error("undo --run refused at {path}; resolve the conflict, then run 'ord save'")]
    UndoRunExistingConflict {
        /// The escaped path already holding a conflict.
        path: String,
    },
    /// A path requested for `ord undo --revision` was not changed by that revision.
    #[error("path {} was not changed by revision {revision}", crate::display::escape(.path))]
    PathNotChangedByRevision {
        /// The repository-relative path that was requested.
        path: Vec<u8>,
        /// The revision expression or ID prefix being undone.
        revision: String,
    },
    /// `ord undo --revision` met an existing conflict entry it cannot nest.
    #[error("undo --revision refused at {path}; resolve the conflict, then run 'ord save'")]
    UndoRevisionExistingConflict {
        /// The escaped path already holding a conflict.
        path: String,
    },
    /// `ord undo --revision` could not select a valid parent for the target revision.
    #[error("{0}")]
    UndoRevision(String),
    /// `ord resolve` was given a path that is not currently conflicted.
    #[error("{}", format_not_conflicted(.path, .conflicted))]
    NotConflicted {
        /// The escaped path that is not conflicted.
        path: String,
        /// The escaped paths that are currently conflicted.
        conflicted: Vec<String>,
    },
    /// `ord resolve` was given invalid arguments or an unsupported side operation.
    #[error("{0}")]
    Resolve(String),
    /// `ord diff --tool` failed due to an invalid diff tool selector, launch failure, or non-zero exit.
    #[error("{0}")]
    DiffTool(String),
    /// `ord rebase`, `ord merge`, or `ord duplicate` failed.
    #[error("{0}")]
    Integrate(String),
    /// A shell command run via `ord rebase --exec` or an `exec` todo step failed.
    #[error(
        "exec command failed (exit status {exit_status}): {}",
        crate::display::escape(.command.as_bytes()),
        exit_status = .status.map_or_else(|| "signal".to_owned(), |code| code.to_string())
    )]
    RebaseExecFailed {
        /// The shell command that failed, before display escaping.
        command: String,
        /// The exit status, if the command exited normally rather than by signal.
        status: Option<i32>,
    },
    /// `ord apply` failed to parse, validate, or apply a patch.
    #[error("{0}")]
    Apply(String),
    /// Launching or reading the interactive description editor failed.
    #[error("{0}")]
    Editor(String),
    /// A command or flag requires an interactive terminal or editor, which is
    /// unavailable or disabled (for example by `--non-interactive`,
    /// `ORD_NON_INTERACTIVE`, or an active agent run).
    #[error("{message}")]
    InteractiveRequired {
        /// Plain-language explanation of what required an interactive terminal.
        message: String,
        /// Command-specific recovery hint.
        hint: String,
    },
    /// `ord tag` failed.
    #[error("{0}")]
    Tag(String),
    /// `ord workspace` failed.
    #[error("{0}")]
    Workspace(String),
    /// This workspace's working copy is out of sync with the repository view.
    #[error(
        "workspace '{}' working copy is stale; run 'ord workspace update-stale' to update it",
        crate::display::escape(.workspace.as_bytes())
    )]
    StaleWorkspace {
        /// The name of the stale workspace.
        workspace: String,
    },
    /// This workspace was forgotten from the repository view.
    #[error(
        "workspace '{}' has been forgotten from the repository",
        crate::display::escape(.0.as_bytes())
    )]
    WorkspaceForgotten(String),
    /// Another workspace updated an overlapping view entry concurrently.
    #[error(
        "concurrent update conflict on {category} '{}': {reason}; inspect the latest state and retry",
        crate::display::escape(.name)
    )]
    ConcurrentViewConflict {
        /// The conflicting view entry category (`working copy`, `branch`, `tag`, `workspace`, or `view`).
        category: &'static str,
        /// The raw conflicting entry name (escaped on display).
        name: Vec<u8>,
        /// Short plain-language description of the conflict.
        reason: String,
    },
    /// `ord branch` failed.
    #[error("{0}")]
    Branch(String),
    /// `ord switch` failed.
    #[error("{0}")]
    Switch(String),
    /// `ord stash` failed.
    #[error("{0}")]
    Stash(String),
    /// `ord shelve` failed.
    #[error("{0}")]
    Shelve(String),
    /// `ord key` or local trust store handling failed.
    #[error("{0}")]
    Key(String),
    /// `ord verify --trusted-only` found one or more untrusted signers or delegators.
    #[error("untrusted signer key(s): {}", .key_ids.join(", "))]
    UntrustedSigner {
        /// Hex-encoded `Key_ID` values of the untrusted device signers or delegators.
        key_ids: Vec<String>,
    },
    /// `ord verify --trusted-only` found one or more revoked signers or delegators.
    #[error("revoked signer key(s): {}", .entries.join(", "))]
    RevokedSigner {
        /// Formatted revoked signer entries (`<key_id>` or `<key_id> (<escaped_reason>)`).
        entries: Vec<String>,
    },
    /// `ord rehearse` was given an argument it cannot use.
    #[error("{0}")]
    Rehearse(String),
    /// A forge or pull/merge request operation (`ord pr`) failed.
    #[error("{0}")]
    Forge(String),
    /// `ord bisect` failed due to invalid arguments, state, or run abort.
    #[error("{0}")]
    Bisect(String),
    /// A mutating command was invoked while a bisect session is active.
    #[error(
        "a bisect session is in progress; your bisect state and working copy were kept unchanged; run 'ord bisect reset' to end the session before running this command"
    )]
    BisectInProgress,
    /// The agent environment variables are inconsistent.
    #[error("agent environment: {0}")]
    AgentEnv(&'static str),
    /// A dead run cannot be attributed safely from this agent process.
    #[error("a dead agent run needs recovery by a device-mode writing command, or by an agent whose own delegating device key is available; otherwise run 'ord agent close <prefix>' outside the agent first")]
    DeadRunRecovery,
    /// The current time is outside the agent's Delegation window.
    #[error("the agent run's delegation is not valid now")]
    AgentWindow,
    /// An agent operation attempted to undo or restore across its `RUN_START` boundary.
    #[error("{0}")]
    AgentRunBoundary(String),
    /// An agent run exceeded its configured wall-clock timeout or delegation deadline.
    #[error(
        "agent run timed out after {limit} ({reason}{kill})",
        kill = if *.forced_kill { "; terminated with SIGKILL" } else { "" }
    )]
    AgentTimeout {
        /// Human-readable duration limit that was exceeded (e.g. `2s`, `15m`).
        limit: String,
        /// Whether the wall-clock `--timeout` or the delegation `ttl` expired.
        reason: &'static str,
        /// Whether the child process had to be force-killed after the grace period.
        forced_kill: bool,
    },
    /// An agent operation attempted to modify paths outside its signed delegation scope.
    #[error(
        "{}",
        format_agent_scope_violation(.paths, .allow_patterns, .deny_patterns, *.disposition)
    )]
    AgentScopeViolation {
        /// Escaped repository-relative paths rejected by the delegation scope.
        paths: Vec<String>,
        /// Escaped active allow patterns from the delegation scope.
        allow_patterns: Vec<String>,
        /// Escaped active deny patterns from the delegation scope.
        deny_patterns: Vec<String>,
        /// What happened (or will happen) on disk to the rejected paths.
        disposition: ScopeViolationDisposition,
    },
    /// `ord agent` was given arguments it refuses.
    #[error("invalid agent arguments: {0}")]
    BadAgentArgs(&'static str),
    /// `ord agent --profile` or `ord agent policy --profile` named an undefined profile.
    #[error("unknown agent profile '{}'", crate::display::escape(.0.as_bytes()))]
    UnknownAgentProfile(String),
    /// Standard input is not a terminal and `--yes` was not given.
    #[error("refusing to apply without confirmation: pass --yes")]
    NeedsYes,
    /// `ord verify` found a problem.
    #[error(
        "verification failed at operation {position}: {reason}\nhint: keep .ord intact; run 'ord verify --repair --dry-run' to check if the operation log prefix can be salvaged, or run 'ord bugreport' to collect sanitized diagnostics"
    )]
    Verify {
        /// The Operation's position in the Operation_Log.
        position: u64,
        /// Why it failed.
        reason: String,
    },
    /// `ord verify --repair` determined the repository cannot be safely repaired automatically.
    #[error(
        "verification failed at operation {position}: {reason}\nhint: keep .ord intact; restore from a backup or remote clone, or run 'ord bugreport' to collect sanitized diagnostics"
    )]
    VerifyUnrepairable {
        /// The Operation's position in the Operation_Log.
        position: u64,
        /// Why safe repair is not possible.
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
    /// `ord git sync` was run in a repository without Git colocation.
    #[error("repository is not colocated with Git; run 'ord git colocate' to set it up")]
    NotColocated,
    /// Hosted enrollment preview, pinning or local sync-state handling failed.
    #[error("hosted enrollment failed: {0}")]
    HostedEnrollment(String),
    /// Local working-copy metadata under `.ord/` is corrupt or unreadable.
    #[error(
        "corrupt local metadata {}: {reason}",
        crate::display::escape(.path.as_os_str().as_encoded_bytes())
    )]
    CorruptLocalMetadata {
        /// Path to the damaged local metadata file (e.g. `.ord/wc-state`, `.ord/wc-rev`).
        path: PathBuf,
        /// Short description of the corruption.
        reason: String,
    },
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
        /// Formatted refusal output (human text or `ordinality.cli.v1` JSON error envelope).
        output: String,
        /// Proof-create exit status.
        exit_code: u8,
        /// Whether to write `output` to standard error (true in JSON mode).
        to_stderr: bool,
    },
    /// A proof verifier verdict that carries its formatted projection.
    #[error("proof verification failed")]
    ProofVerify {
        /// Stable verifier output to print.
        output: String,
        /// Verifier contract exit status (1 refused, 3 incomplete).
        exit_code: u8,
        /// Whether to write `output` to standard error (true in JSON mode).
        to_stderr: bool,
    },
    /// Global `--json` was passed to a command that does not support JSON output.
    #[error("command '{command}' does not support --json output")]
    JsonUnsupported {
        /// Canonical command name that rejected `--json`.
        command: &'static str,
    },
    /// A rehearsal run that already printed its report and exits with a
    /// non-zero contract status (for example, 2 for incomplete or 1 for error).
    #[error("rehearsal exited with status {exit_code}")]
    RehearseExit {
        /// Rehearsal contract exit status.
        exit_code: u8,
    },
    /// A `doctor` run that already printed its report and exits with a
    /// non-zero contract status (for example, 1 when a check errored or
    /// `--strict` found unhealthy state).
    #[error("doctor exited with status {exit_code}")]
    DoctorExit {
        /// Doctor contract exit status.
        exit_code: u8,
    },
    /// A forge command (such as `ord pr checks --watch`) that already printed
    /// its report and exits with a deterministic non-zero status (for example,
    /// 1 for failing checks or 124 on watch timeout).
    #[error("forge command exited with status {exit_code}")]
    ForgeExit {
        /// Deterministic non-zero exit status.
        exit_code: u8,
    },
    /// A signed history bundle operation (`ord bundle`) failed.
    #[error("bundle error: {0}")]
    Bundle(String),
}

impl CliError {
    /// Builds a structured user-facing [`CliDiagnostic`] with a plain-language
    /// summary and optional recovery hint.
    pub fn diagnostic(&self) -> CliDiagnostic {
        crate::diagnostic::format_cli_diagnostic(self)
    }

    /// Constructs a [`CliError::CorruptLocalMetadata`] from a path-like value and reason.
    pub fn corrupt_local_metadata(path: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        Self::CorruptLocalMetadata {
            path: path.into(),
            reason: reason.into(),
        }
    }

    /// Constructs a [`CliError::InvalidPath`] from a path-like value and reason.
    pub(crate) fn invalid_path(path: impl Into<PathBuf>, reason: InvalidPathReason) -> Self {
        Self::InvalidPath {
            path: path.into(),
            reason,
        }
    }

    /// Constructs a [`CliError::InteractiveRequired`] with a summary message
    /// and a command-specific recovery hint.
    pub fn interactive_required(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::InteractiveRequired {
            message: message.into(),
            hint: hint.into(),
        }
    }

    /// Constructs a [`CliError::Io`] from a path-like value and underlying I/O error.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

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
            Self::ConfigUnknownKey(_) => "unknown_config_key",
            Self::ConfigImmutable { .. } => "immutable_config_key",
            Self::Locked { .. } => "locked",
            Self::Kernel(_) => "kernel_error",
            Self::KeyStore(_) => "key_store_error",
            Self::KeyStoreInWorkingCopy { .. } => "key_store_in_working_copy",
            Self::NothingToSave | Self::ProofNothingToCapture => "nothing_to_save",
            Self::AgentNoVerify => "agent_no_verify",
            Self::AgentRemoteActionBlocked { .. } => "agent_remote_action_blocked",
            Self::AgentGcForce => "agent_gc_force",
            Self::AgentCleanForce => "agent_clean_force",
            Self::GcBlocked(_) => "gc_blocked_by_orphans",
            Self::HookFailed { .. } => "hook_failed",
            Self::Proof(_) => "proof_error",
            Self::WitnessTrustAnchors(_) => "witness_trust_anchors_error",
            Self::ProofVerification(_) => "proof_verification_error",
            Self::ProofProtect(_) => "proof_protection_failed",
            Self::NothingToUndo => "nothing_to_undo",
            Self::NothingToRedo => "nothing_to_redo",
            Self::PathNotFound(_) => "path_not_found",
            Self::InvalidPath { .. } => "invalid_path",
            Self::RestoreFromWorkingCopy => "restore_from_working_copy",
            Self::PathConflicted(_) => "path_conflicted",
            Self::BinaryFile(_) => "binary_file",
            Self::InvalidUsage(_) => "invalid_usage",
            Self::AmbiguousPath(_) => "ambiguous_path",
            Self::UnknownOperation(_) => "unknown_operation",
            Self::AmbiguousOperation { .. } => "ambiguous_operation",
            Self::NotAFile(_) => "not_a_file",
            Self::UnknownRevision(_) => "unknown_revision",
            Self::InvalidPattern(_) => "invalid_pattern",
            Self::InvalidRevset(_) => "invalid_revset",
            Self::InvalidTemplate(_) => "invalid_template",
            Self::AmbiguousRevision { .. } => "ambiguous_revision",
            Self::UnknownRun(_) => "unknown_run",
            Self::PathNotChangedByRun { .. } => "path_not_changed_by_run",
            Self::UndoRunExistingConflict { .. } => "undo_run_existing_conflict",
            Self::PathNotChangedByRevision { .. } => "path_not_changed_by_revision",
            Self::UndoRevisionExistingConflict { .. } => "undo_revision_existing_conflict",
            Self::UndoRevision(_) => "undo_revision_error",
            Self::NotConflicted { .. } => "not_conflicted",
            Self::Resolve(_) => "resolve_error",
            Self::DiffTool(_) => "diff_tool_error",
            Self::Integrate(_) => "integration_error",
            Self::RebaseExecFailed { .. } => "rebase_exec_failed",
            Self::Apply(_) => "apply_error",
            Self::Editor(_) => "editor_error",
            Self::InteractiveRequired { .. } => "interactive_required",
            Self::Tag(_) => "tag_error",
            Self::Workspace(_) => "workspace_error",
            Self::StaleWorkspace { .. } => "stale_workspace",
            Self::WorkspaceForgotten(_) => "workspace_forgotten",
            Self::ConcurrentViewConflict { .. } => "concurrent_view_conflict",
            Self::Branch(_) => "branch_error",
            Self::Switch(_) => "switch_error",
            Self::Stash(_) => "stash_error",
            Self::Shelve(_) => "shelve_error",
            Self::Key(_) => "key_error",
            Self::UntrustedSigner { .. } => "untrusted_signer",
            Self::RevokedSigner { .. } => "revoked_signer",
            Self::Rehearse(_) => "rehearse_error",
            Self::Forge(_) => "forge_error",
            Self::Bisect(_) => "bisect_error",
            Self::BisectInProgress => "bisect_in_progress",
            Self::AgentEnv(_) => "agent_environment",
            Self::DeadRunRecovery => "dead_run_recovery",
            Self::AgentWindow => "agent_window",
            Self::AgentRunBoundary(_) => "agent_run_boundary",
            Self::AgentTimeout { .. } => "agent_timeout",
            Self::AgentScopeViolation { .. } => "agent_scope_violation",
            Self::BadAgentArgs(_) => "invalid_agent_arguments",
            Self::UnknownAgentProfile(_) => "unknown_agent_profile",
            Self::NeedsYes => "confirmation_required",
            Self::Verify { .. } | Self::VerifyUnrepairable { .. } => "verification_failed",
            Self::ProofShowInvalid(_) => "invalid_proof_bundle",
            Self::RecordedThenFailed { .. } => "recorded_then_failed",
            Self::Git { .. } => "git_command_failed",
            Self::GitOwnershipRefused(_) => "git_ownership_refused",
            Self::GitData(_) => "invalid_git_data",
            Self::GitBusy => "git_busy",
            Self::GitInProgress(_) => "git_in_progress",
            Self::NotColocatable(_) => "not_colocatable",
            Self::NotColocated => "not_colocated",
            Self::HostedEnrollment(_) => "hosted_enrollment_failed",
            Self::CorruptLocalMetadata { .. } => "corrupt_local_metadata",
            Self::Io { .. } => "io",
            Self::ProofCreate { .. } => "proof_creation_failed",
            Self::ProofVerify { .. } => "proof_verification_failed",
            Self::JsonUnsupported { .. } => "json_unsupported",
            Self::RehearseExit { .. } => "rehearse_exit",
            Self::DoctorExit { .. } => "doctor_exit",
            Self::ForgeExit { .. } => "forge_exit",
            Self::Bundle(_) => "bundle_error",
        }
    }
}

/// The directory that holds `path` (the path itself if it has no parent).
fn containing_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

fn format_ambiguous_operation(prefix: &str, candidates: &[String]) -> String {
    let escaped = crate::display::escape(prefix.as_bytes());
    if candidates.is_empty() {
        format!("ambiguous operation {escaped}")
    } else {
        format!("ambiguous operation {escaped}: {}", candidates.join(", "))
    }
}

fn format_locked(
    waited: Duration,
    holder_pid: Option<u32>,
    holder_command: Option<&str>,
    holder_timestamp: Option<u64>,
) -> String {
    let waited_text = if waited < Duration::from_secs(1) {
        format!("{}ms", waited.as_millis())
    } else {
        format!("{:.1}s", waited.as_secs_f64())
    };
    let mut holder_parts = Vec::new();
    if let Some(pid) = holder_pid {
        holder_parts.push(format!("pid {pid}"));
    }
    if let Some(cmd) = holder_command.filter(|c| !c.is_empty()) {
        holder_parts.push(format!(
            "command '{}'",
            crate::display::escape(cmd.as_bytes())
        ));
    }
    if let Some(ts) = holder_timestamp {
        holder_parts.push(format!("since unix {ts}"));
    }
    if holder_parts.is_empty() {
        format!("the repository is locked by another ord process (waited {waited_text})")
    } else {
        format!(
            "the repository is locked by another ord process (waited {waited_text}; held by {})",
            holder_parts.join(", ")
        )
    }
}

fn format_not_conflicted(path: &str, conflicted: &[String]) -> String {
    if conflicted.is_empty() {
        format!("{path} is not conflicted (there are no conflicted paths)")
    } else {
        format!(
            "{path} is not conflicted; conflicted paths: {}",
            conflicted.join(", ")
        )
    }
}

fn format_agent_scope_violation(
    paths: &[String],
    allow_patterns: &[String],
    deny_patterns: &[String],
    disposition: ScopeViolationDisposition,
) -> String {
    let rejected = if paths.is_empty() {
        "(unknown path)".to_owned()
    } else {
        paths.join(", ")
    };
    let allow = if allow_patterns.is_empty() {
        "(none)".to_owned()
    } else {
        allow_patterns.join(", ")
    };
    let mut details = format!("allowed: {allow}");
    if !deny_patterns.is_empty() {
        details.push_str("; denied: ");
        details.push_str(&deny_patterns.join(", "));
    }
    let hint = match disposition {
        ScopeViolationDisposition::Reverted => {
            "rejected path(s) were automatically reverted to their pre-run state; pass '--on-scope-violation keep' to inspect them".to_owned()
        }
        ScopeViolationDisposition::PendingRevert => {
            "ord agent will automatically revert rejected path(s) when this run closes; pass '--on-scope-violation keep' to inspect them".to_owned()
        }
        ScopeViolationDisposition::Kept => match paths.first() {
            Some(first) if paths.len() == 1 => {
                format!("rejected path(s) kept on disk; run 'ord restore {first}'")
            }
            Some(first) => format!(
                "rejected path(s) kept on disk; run 'ord restore {first}' (or restore each out-of-scope path)"
            ),
            None => "rejected path(s) kept on disk; run 'ord restore <path>'".to_owned(),
        },
    };
    format!("path(s) out of delegation scope: {rejected} ({details}; hint: {hint})")
}

#[cfg(test)]
mod tests;
