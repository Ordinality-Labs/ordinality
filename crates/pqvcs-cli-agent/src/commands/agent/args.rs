//! CLI argument definition for `ord agent`.

use std::ffi::OsString;
use std::time::Duration;

use clap::{Args, ValueEnum};

use pqvcs_cli_core::prefs::{AgentDuration, NetworkPolicy, SandboxMode, ScopeViolationAction};

use super::AgentCommand;

/// Lifecycle status of an agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RunStatus {
    /// The run is open in the log and its active lock is currently held.
    Active,
    /// The run ended normally with a `run end` operation.
    Ended,
    /// The run was closed as dead by a later writing command.
    Closed,
    /// The run is open in the log, but its active lock is not held.
    Dead,
}

impl RunStatus {
    /// The stable lowercase status name used in text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Ended => "ended",
            Self::Closed => "closed",
            Self::Dead => "dead",
        }
    }
}

/// CLI value for `--on-scope-violation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OnScopeViolation {
    /// Automatically revert rejected out-of-scope paths on disk to their pre-run state.
    Revert,
    /// Preserve rejected out-of-scope paths on disk and print the `ord restore` hint.
    Keep,
    /// Prompt on an interactive terminal to approve under the local device key, revert, or keep on disk; falls back to `revert` when non-interactive.
    Prompt,
}

impl From<OnScopeViolation> for ScopeViolationAction {
    fn from(value: OnScopeViolation) -> Self {
        match value {
            OnScopeViolation::Revert => Self::Revert,
            OnScopeViolation::Keep => Self::Keep,
            OnScopeViolation::Prompt => Self::Prompt,
        }
    }
}

/// CLI value for `--sandbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SandboxModeArg {
    /// Strict OS containment: read-only system paths, writable workspace/temp only, scrubbed environment, no network by default.
    Strict,
    /// Workspace OS containment: writable active/isolated workspace, `.ord`, and temp dir; blocks device key store and deny-paths.
    Workspace,
    /// Explicit opt-out: run the child process unconfined on the host OS.
    Off,
}

impl From<SandboxModeArg> for SandboxMode {
    fn from(value: SandboxModeArg) -> Self {
        match value {
            SandboxModeArg::Strict => Self::Strict,
            SandboxModeArg::Workspace => Self::Workspace,
            SandboxModeArg::Off => Self::Off,
        }
    }
}

/// CLI value for `--network`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NetworkPolicyArg {
    /// Block outbound network access inside the sandbox (default).
    Off,
    /// Allow outbound HTTP/HTTPS only to hosts specified via `--allow-host` or `agent.network_allowlist`.
    Allowlist,
    /// Allow unrestricted host network access.
    Host,
}

impl From<NetworkPolicyArg> for NetworkPolicy {
    fn from(value: NetworkPolicyArg) -> Self {
        match value {
            NetworkPolicyArg::Off => Self::Off,
            NetworkPolicyArg::Allowlist => Self::Allowlist,
            NetworkPolicyArg::Host => Self::Host,
        }
    }
}

fn parse_ttl_arg(raw: &str) -> Result<Duration, String> {
    AgentDuration::parse_ttl_arg(raw)
}

fn parse_timeout_arg(raw: &str) -> Result<Duration, String> {
    AgentDuration::parse_timeout_arg(raw)
}

/// Arguments of `ord agent`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct AgentArgs {
    /// Optional subcommand (`list`, `show`, `diff`, `policy`, `close`, `watch`, `review`, `checkpoint`, `rollback`, `compare`, or `promote`).
    #[command(subcommand)]
    pub subcommand: Option<AgentCommand>,
    /// Named guardrail profile defined in user-global or repository-local preferences.
    #[arg(long = "profile", value_name = "NAME")]
    pub profile: Option<String>,
    /// The agent's name, recorded as the workload ID `local:<name>` (defaults to configured preference or `"agent"`).
    #[arg(long)]
    pub name: Option<String>,
    /// How long the agent's delegation lasts, 1 to 168 hours (backward-compatible alias for `--ttl`; conflicts with `--ttl`).
    #[arg(long, conflicts_with = "ttl")]
    pub hours: Option<u64>,
    /// How long the agent's delegation lasts, supporting `s`, `m`, and `h` units from 1s to 168h (defaults to configured preference or `8h`).
    #[arg(long = "ttl", value_name = "DURATION", value_parser = parse_ttl_arg, conflicts_with = "hours")]
    pub ttl: Option<Duration>,
    /// Maximum wall-clock runtime for the child command, supporting `s`, `m`, and `h` units (for example `30s`, `15m`, `2h`).
    #[arg(long = "timeout", value_name = "DURATION", value_parser = parse_timeout_arg)]
    pub timeout: Option<Duration>,
    /// Action when the run ends with out-of-scope edits (`revert`, `keep`, or `prompt`; defaults to configured preference or `revert`).
    #[arg(long = "on-scope-violation", value_enum, value_name = "MODE")]
    pub on_scope_violation: Option<OnScopeViolation>,
    /// Maximum number of changed files permitted in this run (must be >= 1; overrides configured preferences).
    #[arg(long = "max-files", value_name = "N")]
    pub max_files: Option<u64>,
    /// Maximum total added and deleted lines across regular files permitted in this run (must be >= 1; overrides configured preferences).
    #[arg(long = "max-lines", value_name = "N")]
    pub max_lines: Option<u64>,
    /// Maximum total diff byte size permitted in this run (must be >= 1; overrides configured preferences).
    #[arg(long = "max-bytes", value_name = "N")]
    pub max_bytes: Option<u64>,
    /// Allowed repository-relative path glob(s) (repeatable; defaults to configured preference or `**`).
    #[arg(long = "scope", value_name = "GLOB")]
    pub scope: Vec<String>,
    /// Denied repository-relative path glob(s) overriding `--scope` (repeatable; merged additively with configured deny paths).
    #[arg(long = "deny-path", value_name = "GLOB")]
    pub deny_path: Vec<String>,
    /// Optional human-readable description or task label for this agent run.
    #[arg(short = 'm', long = "message", value_name = "TEXT")]
    pub message: Option<String>,
    /// Clear inherited preference and profile deny paths for this run only.
    #[arg(long = "no-default-deny")]
    pub no_default_deny: bool,
    /// Preserve the child process exit status even if the delegation expires before the run closes.
    #[arg(long = "allow-expired-exit")]
    pub allow_expired_exit: bool,
    /// Provision and run inside an isolated ephemeral secondary workspace (and linked Git worktree when colocated).
    #[arg(long)]
    pub isolated: bool,
    /// Explicit name for the isolated workspace provisioned by `--isolated` (defaults to `agent-<run_prefix>`).
    #[arg(long = "workspace", value_name = "NAME", requires = "isolated")]
    pub workspace: Option<String>,
    /// Base revision for the isolated workspace provisioned by `--isolated` (defaults to `@-`, or the initial root).
    #[arg(long = "base", value_name = "REV", requires = "isolated")]
    pub base: Option<String>,
    /// Native OS sandbox mode (`strict`, `workspace`, or `off`; defaults to configured preference or `workspace`).
    #[arg(long = "sandbox", value_enum, value_name = "MODE")]
    pub sandbox: Option<SandboxModeArg>,
    /// Outbound network policy for sandboxed runs (`off`, `allowlist`, or `host`; defaults to configured preference or `off`).
    #[arg(long = "network", value_enum, value_name = "POLICY")]
    pub network: Option<NetworkPolicyArg>,
    /// Allowed outbound host (`HOST` or `HOST:PORT`) when `--network allowlist` is active (repeatable).
    #[arg(long = "allow-host", value_name = "HOST")]
    pub allow_host: Vec<String>,
    /// Additional host filesystem path permitted for read access inside the sandbox (repeatable).
    #[arg(long = "allow-read", value_name = "PATH")]
    pub allow_read: Vec<String>,
    /// Additional host filesystem path permitted for write access inside the sandbox (repeatable).
    #[arg(long = "allow-write", value_name = "PATH")]
    pub allow_write: Vec<String>,
    /// Additional host environment variable name permitted in the sandboxed child (repeatable).
    #[arg(long = "allow-env", value_name = "VAR")]
    pub allow_env: Vec<String>,
    /// The command to run, after `--`.
    #[arg(last = true, required = true)]
    pub command: Vec<OsString>,
}

impl AgentArgs {
    /// Constructs default run arguments for executing `command` under `ord agent`.
    pub fn for_command(command: Vec<OsString>) -> Self {
        Self {
            subcommand: None,
            profile: None,
            name: None,
            hours: None,
            ttl: None,
            timeout: None,
            on_scope_violation: None,
            max_files: None,
            max_lines: None,
            max_bytes: None,
            scope: Vec::new(),
            deny_path: Vec::new(),
            message: None,
            no_default_deny: false,
            allow_expired_exit: false,
            isolated: false,
            workspace: None,
            base: None,
            sandbox: None,
            network: None,
            allow_host: Vec::new(),
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            allow_env: Vec::new(),
            command,
        }
    }
}

/// Arguments of `ord agent list`.
#[derive(Debug, Args)]
pub struct AgentListArgs {
    /// Show at most this many agent runs.
    #[arg(short = 'n', value_name = "N")]
    pub count: Option<u64>,
    /// Filter by run status.
    #[arg(long, value_enum)]
    pub status: Option<RunStatus>,
    /// Show only runs that exited with a non-zero exit code.
    #[arg(long)]
    pub failed: bool,
}

/// Arguments of `ord agent show`.
#[derive(Debug, Args)]
pub struct AgentShowArgs {
    /// The agent run to inspect (a Run_ID hex prefix).
    #[arg(value_name = "PREFIX")]
    pub run: String,
    /// Include per-file change kinds and line counts.
    #[arg(long)]
    pub stat: bool,
    /// Include unified patch diffs for changed files.
    #[arg(long)]
    pub patch: bool,
}
