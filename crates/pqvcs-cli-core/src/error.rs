//! The CLI's error type (design.md, "Error Handling").
//!
//! Every failed command maps to exit status 1 (Requirement 18.1). Messages
//! never contain key bytes or Secret_Key_Text (Requirement 7.9).

use std::path::PathBuf;
use std::time::Duration;

use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStoreError;

pub use crate::diagnostic::CliDiagnostic;

/// Named repository entity category for [`CliError::EntityNotFound`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntityKind {
    /// A local branch targeted by `ord branch` subcommands.
    Branch,
    /// A local branch targeted by `ord switch`.
    SwitchBranch,
    /// A repository tag targeted by `ord tag` subcommands.
    Tag,
    /// A repository workspace targeted by `ord workspace` subcommands.
    Workspace,
}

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
#[derive(Debug)]
pub enum CliError {
    /// No `.ord` directory here or in any parent directory.
    NoRepository,
    /// `ord init` found an existing repository.
    ///
    /// The recovery hint names the literal `rmdir .ord` and the directory to
    /// run it in, never a shell command with the path interpolated: a path
    /// with spaces would split into several operands.
    RepositoryExists(PathBuf),
    /// `.ord/config` has an unknown, repeated or invalid entry.
    Config {
        /// The key, as read.
        key: String,
        /// The value, as read.
        value: String,
    },
    /// `ord config` was given a key that `.ord/config` does not define.
    ConfigUnknownKey(String),
    /// `ord config set` or `unset` targeted a key fixed at repository initialization.
    ConfigImmutable {
        /// The immutable configuration key.
        key: &'static str,
        /// Why the key cannot change after initialization.
        reason: &'static str,
    },
    /// Another `ord` process held the repository lock past the configured timeout.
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
    Kernel(KernelError),
    /// A Device_Key file can't be found, read, loaded or created.
    KeyStore(KeyStoreError),
    /// The Device_Key directory resolves inside the working copy.
    KeyStoreInWorkingCopy {
        /// The escaped key store directory that resolved inside the working copy.
        key_dir: String,
        /// The escaped working copy root.
        repo_root: String,
        /// Actionable `ORD_KEY_DIR` setting to fix the configuration.
        guidance: String,
    },
    /// `ord save` found no change against the parent Revision.
    NothingToSave,
    /// `ord proof create` found no uncommitted working-copy changes to capture.
    ProofNothingToCapture,
    /// `--no-verify` was passed during an `ord agent` session.
    AgentNoVerify,
    /// A remote mutation (`ord git push`, `ord pr create`, or `ord pr merge`) was blocked during an `ord agent` session.
    AgentRemoteActionBlocked {
        /// The gated command or action label (e.g. `ord git push`).
        action: String,
        /// The resolved `agent.remote_actions` policy value (`deny` or `prompt`).
        policy: String,
        /// Specific reason the action was blocked (denied by policy, non-interactive, or declined).
        reason: String,
    },
    /// `ord gc --force` was passed during an `ord agent` session.
    AgentGcForce,
    /// `ord clean --force` was passed during an `ord agent` session.
    AgentCleanForce,
    /// `ord gc` refused to prune because locally-only promised work or active recovery markers exist.
    GcBlocked(String),
    /// `ord op abandon` or `ord op abandon --force` was invoked inside an `ord agent` session.
    AgentOpAbandon,
    /// `ord op abandon` refused to prune because open agent runs, active stashes, or blocking orphans exist.
    OpAbandonBlocked(String),
    /// A lifecycle hook could not be validated, started, timed out, or exited non-zero.
    HookFailed {
        /// The lifecycle hook stage (e.g. `pre-save`, `commit-msg`, `post-save`, `pre-push`).
        stage: String,
        /// The hook identifier or path, before display escaping.
        hook: String,
        /// Why the hook failed, before display escaping.
        reason: String,
    },
    /// A local proof artifact could not be constructed.
    Proof(String),
    /// A witness trust-anchors file could not be loaded or decoded.
    WitnessTrustAnchors(String),
    /// Proof verification failed before a structured verifier verdict could be rendered.
    ProofVerification(String),
    /// Offline protected proof composition (`ord proof protect`) failed.
    ProofProtect(String),
    /// `ord undo` found no Operation that can be undone.
    NothingToUndo,
    /// `ord redo` found no undone Operation that can be redone.
    NothingToRedo,
    /// A path given to `ord restore` does not exist in the working copy or
    /// source revision.
    PathNotFound(Vec<u8>),
    /// A user-supplied path could not be resolved to a valid repository-relative path.
    InvalidPath {
        /// The user-supplied path that was rejected.
        path: PathBuf,
        /// Why the path was rejected.
        reason: InvalidPathReason,
    },
    /// `ord restore --from` resolved to the working-copy revision (`@`).
    RestoreFromWorkingCopy,
    /// A file inspection command targeted a conflicted path.
    PathConflicted(Vec<u8>),
    /// `ord file annotate` / `ord blame` was given a binary file.
    BinaryFile(Vec<u8>),
    /// Command flags or positional arguments are incompatible or invalid.
    InvalidUsage(String),
    /// A path matches multiple repository entries differing only in case or normalization.
    AmbiguousPath(Vec<u8>),
    /// An operation ID selector does not match any recorded Operation.
    UnknownOperation(String),
    /// An operation ID prefix matches more than one Operation.
    AmbiguousOperation {
        /// The prefix given.
        prefix: String,
        /// Up to five matching candidates.
        candidates: Vec<String>,
    },
    /// A file inspection command targeted a directory or other non-file entry.
    NotAFile(Vec<u8>),
    /// A revision expression names nothing.
    UnknownRevision(String),
    /// A search pattern or line range specification could not be parsed.
    InvalidPattern(String),
    /// A revset expression could not be parsed.
    InvalidRevset(String),
    /// A CLI log template (`-T` / `--template`) could not be parsed.
    InvalidTemplate(String),
    /// A revision prefix names more than one Revision.
    AmbiguousRevision {
        /// The prefix given.
        prefix: String,
        /// Up to five matching candidates.
        candidates: Vec<String>,
    },
    /// No Agent_Run has this Run_ID prefix.
    UnknownRun(String),
    /// A path requested for `ord agent diff` or `ord undo --run` was not changed by that run.
    PathNotChangedByRun {
        /// The repository-relative path that was requested.
        path: Vec<u8>,
        /// The run prefix or ID being inspected or undone.
        run: String,
    },
    /// `ord undo --run` met an existing conflict entry it cannot nest.
    UndoRunExistingConflict {
        /// The escaped path already holding a conflict.
        path: String,
    },
    /// A path requested for `ord undo --revision` was not changed by that revision.
    PathNotChangedByRevision {
        /// The repository-relative path that was requested.
        path: Vec<u8>,
        /// The revision expression or ID prefix being undone.
        revision: String,
    },
    /// A path requested for `ord undo --op <OP> --selective` was not changed by that operation.
    PathNotChangedByOperation {
        /// The repository-relative path that was requested.
        path: Vec<u8>,
        /// The operation prefix or ID being selectively undone.
        op: String,
    },
    /// `ord undo --revision` met an existing conflict entry it cannot nest.
    UndoRevisionExistingConflict {
        /// The escaped path already holding a conflict.
        path: String,
    },
    /// `ord undo --revision` could not select a valid parent for the target revision.
    UndoRevision(String),
    /// `ord resolve` was given a path that is not currently conflicted.
    NotConflicted {
        /// The escaped path that is not conflicted.
        path: String,
        /// The escaped paths that are currently conflicted.
        conflicted: Vec<String>,
    },
    /// `ord resolve` was given invalid arguments or an unsupported side operation.
    Resolve(String),
    /// `ord diff --tool` failed due to an invalid diff tool selector, launch failure, or non-zero exit.
    DiffTool(String),
    /// `ord rebase`, `ord merge`, or `ord duplicate` failed.
    Integrate(String),
    /// A shell command run via `ord rebase --exec` or an `exec` todo step failed.
    RebaseExecFailed {
        /// The shell command that failed, before display escaping.
        command: String,
        /// The exit status, if the command exited normally rather than by signal.
        status: Option<i32>,
    },
    /// `ord apply` failed to parse, validate, or apply a patch.
    Apply(String),
    /// Launching or reading the interactive description editor failed.
    Editor(String),
    /// A command or flag requires an interactive terminal or editor, which is
    /// unavailable or disabled (for example by `--non-interactive`,
    /// `ORD_NON_INTERACTIVE`, or an active agent run).
    InteractiveRequired {
        /// Plain-language explanation of what required an interactive terminal.
        message: String,
        /// Command-specific recovery hint.
        hint: String,
    },
    /// A named branch, tag, or workspace does not exist in the repository view.
    EntityNotFound {
        /// Which entity category was looked up.
        kind: EntityKind,
        /// The display-escaped missing entity name.
        name: String,
        /// Optional display-escaped closest matching entity name within edit distance 2.
        suggestion: Option<String>,
    },
    /// `ord tag` failed.
    Tag(String),
    /// `ord workspace` failed.
    Workspace(String),
    /// This workspace's working copy is out of sync with the repository view.
    StaleWorkspace {
        /// The name of the stale workspace.
        workspace: String,
    },
    /// This workspace was forgotten from the repository view.
    WorkspaceForgotten(String),
    /// Another workspace updated an overlapping view entry concurrently.
    ConcurrentViewConflict {
        /// The conflicting view entry category (`working copy`, `branch`, `tag`, `workspace`, or `view`).
        category: &'static str,
        /// The raw conflicting entry name (escaped on display).
        name: Vec<u8>,
        /// Short plain-language description of the conflict.
        reason: String,
    },
    /// `ord branch` failed.
    Branch(String),
    /// `ord switch` failed.
    Switch(String),
    /// `ord stash` failed.
    Stash(String),
    /// `ord shelve` failed.
    Shelve(String),
    /// `ord key` or local trust store handling failed.
    Key(String),
    /// `ord verify --trusted-only` found one or more untrusted signers or delegators.
    UntrustedSigner {
        /// Hex-encoded `Key_ID` values of the untrusted device signers or delegators.
        key_ids: Vec<String>,
    },
    /// `ord verify --trusted-only` found one or more revoked signers or delegators.
    RevokedSigner {
        /// Formatted revoked signer entries (`<key_id>` or `<key_id> (<escaped_reason>)`).
        entries: Vec<String>,
    },
    /// `ord rehearse` was given an argument it cannot use.
    Rehearse(String),
    /// A forge or pull/merge request operation (`ord pr`) failed.
    Forge(String),
    /// `ord bisect` failed due to invalid arguments, state, or run abort.
    Bisect(String),
    /// A mutating command was invoked while a bisect session is active.
    BisectInProgress,
    /// The agent environment variables are inconsistent.
    AgentEnv(&'static str),
    /// A dead run cannot be attributed safely from this agent process.
    DeadRunRecovery,
    /// The current time is outside the agent's Delegation window.
    AgentWindow,
    /// An agent operation attempted to undo or restore across its `RUN_START` boundary.
    AgentRunBoundary(String),
    /// An agent run exceeded its configured wall-clock timeout or delegation deadline.
    AgentTimeout {
        /// Human-readable duration limit that was exceeded (e.g. `2s`, `15m`).
        limit: String,
        /// Whether the wall-clock `--timeout` or the delegation `ttl` expired.
        reason: &'static str,
        /// Whether the child process had to be force-killed after the grace period.
        forced_kill: bool,
    },
    /// An agent operation attempted to modify paths outside its signed delegation scope.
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
    /// An agent run exceeded one or more configured blast-radius limits at run close.
    AgentBlastRadiusViolation {
        /// Total changed files measured between pre-run and post-run trees.
        changed_files: u64,
        /// Configured file-count limit, if any.
        max_files: Option<u64>,
        /// Total added and deleted lines across regular text files.
        changed_lines: u64,
        /// Configured line-churn limit, if any.
        max_lines: Option<u64>,
        /// Total diff byte size measured between pre-run and post-run trees.
        diff_bytes: u64,
        /// Configured diff byte-size limit, if any.
        max_bytes: Option<u64>,
        /// What happened on disk to the run's changes.
        disposition: ScopeViolationDisposition,
    },
    /// `ord agent` was given arguments it refuses.
    BadAgentArgs(&'static str),
    /// `ord agent --profile` or `ord agent policy --profile` named an undefined profile.
    UnknownAgentProfile(String),
    /// Requested OS sandbox mode cannot be enforced on this host (fail closed).
    SandboxUnavailable {
        /// Requested sandbox mode (`strict` or `workspace`).
        mode: &'static str,
        /// Specific kernel or OS prerequisite that failed.
        reason: String,
        /// Actionable remediation guidance (including explicit `--sandbox off` opt-out).
        remediation: String,
    },
    /// Standard input is not a terminal and `--yes` was not given.
    NeedsYes,
    /// `ord verify` found a problem.
    Verify {
        /// The Operation's position in the Operation_Log.
        position: u64,
        /// Why it failed.
        reason: String,
    },
    /// `ord verify --repair` determined the repository cannot be safely repaired automatically.
    VerifyUnrepairable {
        /// The Operation's position in the Operation_Log.
        position: u64,
        /// Why safe repair is not possible.
        reason: String,
    },
    /// A proof bundle could not be decoded for diagnostic display.
    ProofShowInvalid(String),
    /// A command failed after it appended an Operation (Requirement 18.4).
    RecordedThenFailed {
        /// The recorded Operation's Op_ID prefix.
        op: String,
        /// What failed afterwards.
        source: Box<CliError>,
    },
    /// A Git command failed.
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
    GitOwnershipRefused(String),
    /// A Git object, ref, setting or command result was malformed.
    GitData(&'static str),
    /// Ref transactions repeatedly found that Git refs had moved.
    GitBusy,
    /// Git is in the middle of an operation that blocks restore or undo.
    GitInProgress(&'static str),
    /// The Git layout does not support colocation.
    NotColocatable(&'static str),
    /// `ord git sync` was run in a repository without Git colocation.
    NotColocated,
    /// Hosted enrollment preview, pinning or local sync-state handling failed.
    HostedEnrollment(String),
    /// Local working-copy metadata under `.ord/` is corrupt or unreadable.
    CorruptLocalMetadata {
        /// Path to the damaged local metadata file (e.g. `.ord/wc-state`, `.ord/wc-rev`).
        path: PathBuf,
        /// Short description of the corruption.
        reason: String,
    },
    /// A file system operation failed. The path is escaped for display
    /// (Requirement 18.3): a repository or file name can hold control bytes.
    Io {
        /// The path the operation was on.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A proof creation refusal that carries its process exit status.
    ProofCreate {
        /// Formatted refusal output (human text or `ordinality.cli.v1` JSON error envelope).
        output: String,
        /// Proof-create exit status.
        exit_code: u8,
        /// Whether to write `output` to standard error (true in JSON mode).
        to_stderr: bool,
    },
    /// A proof verifier verdict that carries its formatted projection.
    ProofVerify {
        /// Stable verifier output to print.
        output: String,
        /// Verifier contract exit status (1 refused, 3 incomplete).
        exit_code: u8,
        /// Whether to write `output` to standard error (true in JSON mode).
        to_stderr: bool,
    },
    /// Global `--json` was passed to a command that does not support JSON output.
    JsonUnsupported {
        /// Canonical command name that rejected `--json`.
        command: &'static str,
    },
    /// A rehearsal run that already printed its report and exits with a
    /// non-zero contract status (for example, 2 for incomplete or 1 for error).
    RehearseExit {
        /// Rehearsal contract exit status.
        exit_code: u8,
    },
    /// A `doctor` run that already printed its report and exits with a
    /// non-zero contract status (for example, 1 when a check errored or
    /// `--strict` found unhealthy state).
    DoctorExit {
        /// Doctor contract exit status.
        exit_code: u8,
    },
    /// A forge command (such as `ord pr checks --watch`) that already printed
    /// its report and exits with a deterministic non-zero status (for example,
    /// 1 for failing checks or 124 on watch timeout).
    ForgeExit {
        /// Deterministic non-zero exit status.
        exit_code: u8,
    },
    /// An in-process `ord agent` invocation whose child exited with a non-zero
    /// status code that must be propagated without calling `std::process::exit`.
    AgentExit {
        /// Propagated non-zero child exit status.
        exit_code: u8,
    },
    /// A `diff` run that already printed its output and exits with a
    /// non-zero contract status (for example, 1 for `--exit-code` when
    /// differences exist or 2 for `--check` when hygiene issues are found).
    DiffExit {
        /// Diff contract exit status.
        exit_code: u8,
    },
    /// A signed history bundle operation (`ord bundle`) failed.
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

    /// Constructs a [`CliError::EntityNotFound`] from a raw entity name and
    /// candidate byte slices, escaping both through [`crate::display::escape`]
    /// and computing a bounded typo suggestion within edit distance 2.
    pub fn entity_not_found<'a>(
        kind: EntityKind,
        name: &[u8],
        candidates: impl IntoIterator<Item = &'a [u8]>,
    ) -> Self {
        Self::EntityNotFound {
            kind,
            name: crate::display::escape(name),
            suggestion: crate::diag::suggest_entity_name(name, candidates),
        }
    }

    /// Constructs a [`CliError::Io`] from a path-like value and underlying I/O error.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

mod format;
#[cfg(test)]
mod tests;
