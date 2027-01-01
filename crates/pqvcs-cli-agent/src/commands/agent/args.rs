//! CLI argument definition for `ord agent`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use pqvcs_cli_core::prefs::{AgentDuration, NetworkPolicy, SandboxMode, ScopeViolationAction};

use super::AgentCommand;

/// Lifecycle status of an agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug)]
pub struct AgentArgs {
    /// Optional subcommand (`list`, `show`, `diff`, `policy`, `close`, `watch`, `review`, `checkpoint`, `rollback`, `compare`, or `promote`).
    pub subcommand: Option<AgentCommand>,
    /// Named guardrail profile defined in user-global or repository-local preferences.
    pub profile: Option<String>,
    /// The agent's name, recorded as the workload ID `local:<name>` (defaults to configured preference or `"agent"`).
    pub name: Option<String>,
    /// How long the agent's delegation lasts, 1 to 168 hours (backward-compatible alias for `--ttl`; conflicts with `--ttl`).
    pub hours: Option<u64>,
    /// How long the agent's delegation lasts, supporting `s`, `m`, and `h` units from 1s to 168h (defaults to configured preference or `8h`).
    pub ttl: Option<Duration>,
    /// Maximum wall-clock runtime for the child command, supporting `s`, `m`, and `h` units (for example `30s`, `15m`, `2h`).
    pub timeout: Option<Duration>,
    /// Action when the run ends with out-of-scope edits (`revert`, `keep`, or `prompt`; defaults to configured preference or `revert`).
    pub on_scope_violation: Option<OnScopeViolation>,
    /// Maximum number of changed files permitted in this run (must be >= 1; overrides configured preferences).
    pub max_files: Option<u64>,
    /// Maximum total added and deleted lines across regular files permitted in this run (must be >= 1; overrides configured preferences).
    pub max_lines: Option<u64>,
    /// Maximum total diff byte size permitted in this run (must be >= 1; overrides configured preferences).
    pub max_bytes: Option<u64>,
    /// Allowed repository-relative path glob(s) (repeatable; defaults to configured preference or `**`).
    pub scope: Vec<String>,
    /// Denied repository-relative path glob(s) overriding `--scope` (repeatable; merged additively with configured deny paths).
    pub deny_path: Vec<String>,
    /// Optional human-readable description or task label for this agent run.
    pub message: Option<String>,
    /// Clear inherited preference and profile deny paths for this run only.
    pub no_default_deny: bool,
    /// Preserve the child process exit status even if the delegation expires before the run closes.
    pub allow_expired_exit: bool,
    /// Provision and run inside an isolated ephemeral secondary workspace (and linked Git worktree when colocated).
    pub isolated: bool,
    /// Explicit name for the isolated workspace provisioned by `--isolated` (defaults to `agent-<run_prefix>`).
    pub workspace: Option<String>,
    /// Base revision for the isolated workspace provisioned by `--isolated` (defaults to `@-`, or the initial root).
    pub base: Option<String>,
    /// Native OS sandbox mode (`strict`, `workspace`, or `off`; defaults to configured preference or `workspace`).
    pub sandbox: Option<SandboxModeArg>,
    /// Outbound network policy for sandboxed runs (`off`, `allowlist`, or `host`; defaults to configured preference or `off`).
    pub network: Option<NetworkPolicyArg>,
    /// Allowed outbound host (`HOST` or `HOST:PORT`) when `--network allowlist` is active (repeatable).
    pub allow_host: Vec<String>,
    /// Additional host filesystem path permitted for read access inside the sandbox (repeatable).
    pub allow_read: Vec<String>,
    /// Additional host filesystem path permitted for write access inside the sandbox (repeatable).
    pub allow_write: Vec<String>,
    /// Additional host environment variable name permitted in the sandboxed child (repeatable).
    pub allow_env: Vec<String>,
    /// Write the 32-character hex run ID to this file right after the run starts.
    pub run_id_file: Option<PathBuf>,
    /// The command to run, after `--`.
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
            run_id_file: None,
            command,
        }
    }

    /// Configures `--sandbox=off` on these run arguments.
    pub fn disable_sandbox(&mut self) {
        self.sandbox = Some(SandboxModeArg::Off);
    }
}

/// Arguments of `ord agent list`.
#[derive(Debug)]
pub struct AgentListArgs {
    /// Show at most this many agent runs.
    pub count: Option<u64>,
    /// Filter by run status.
    pub status: Option<RunStatus>,
    /// Show only runs that exited with a non-zero exit code.
    pub failed: bool,
}

/// Arguments of `ord agent show`.
#[derive(Debug)]
pub struct AgentShowArgs {
    /// The agent run to inspect (a Run_ID hex prefix).
    pub run: String,
    /// Include per-file change kinds and line counts.
    pub stat: bool,
    /// Include unified patch diffs for changed files.
    pub patch: bool,
}

impl clap::ValueEnum for RunStatus {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Active, Self::Ended, Self::Closed, Self::Dead]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Active => clap::builder::PossibleValue::new("active")
                .help("The run is open in the log and its active lock is currently held"),
            Self::Ended => clap::builder::PossibleValue::new("ended")
                .help("The run ended normally with a `run end` operation"),
            Self::Closed => clap::builder::PossibleValue::new("closed")
                .help("The run was closed as dead by a later writing command"),
            Self::Dead => clap::builder::PossibleValue::new("dead")
                .help("The run is open in the log, but its active lock is not held"),
        })
    }
}

impl clap::ValueEnum for OnScopeViolation {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Revert, Self::Keep, Self::Prompt]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Revert => clap::builder::PossibleValue::new("revert").help("Automatically revert rejected out-of-scope paths on disk to their pre-run state"),
            Self::Keep => clap::builder::PossibleValue::new("keep").help("Preserve rejected out-of-scope paths on disk and print the `ord restore` hint"),
            Self::Prompt => clap::builder::PossibleValue::new("prompt").help("Prompt on an interactive terminal to approve under the local device key, revert, or keep on disk; falls back to `revert` when non-interactive"),
        })
    }
}

impl clap::ValueEnum for SandboxModeArg {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Strict, Self::Workspace, Self::Off]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Strict => clap::builder::PossibleValue::new("strict").help("Strict OS containment: read-only system paths, writable workspace/temp only, scrubbed environment, no network by default"),
            Self::Workspace => clap::builder::PossibleValue::new("workspace").help("Workspace OS containment: writable active/isolated workspace, `.ord`, and temp dir; blocks device key store and deny-paths"),
            Self::Off => clap::builder::PossibleValue::new("off").help("Explicit opt-out: run the child process unconfined on the host OS"),
        })
    }
}

impl clap::ValueEnum for NetworkPolicyArg {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Off, Self::Allowlist, Self::Host]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Off => clap::builder::PossibleValue::new("off").help("Block outbound network access inside the sandbox (default)"),
            Self::Allowlist => clap::builder::PossibleValue::new("allowlist").help("Allow outbound HTTP/HTTPS only to hosts specified via `--allow-host` or `agent.network_allowlist`"),
            Self::Host => clap::builder::PossibleValue::new("host").help("Allow unrestricted host network access"),
        })
    }
}

impl clap::Args for AgentArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.args_conflicts_with_subcommands(true);
        cmd = cmd.subcommand_negates_reqs(true);
        cmd = <AgentCommand as clap::Subcommand>::augment_subcommands(cmd);
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("profile").long("profile").value_name("NAME").help("Named guardrail profile defined in user-global or repository-local preferences"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("name").long("name").value_name("NAME").help("The agent's name, recorded as the workload ID `local:<name>` (defaults to configured preference or `\"agent\"`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("hours").long("hours").value_name("HOURS").conflicts_with("ttl").help("How long the agent's delegation lasts, 1 to 168 hours (backward-compatible alias for `--ttl`; conflicts with `--ttl`)"));
        cmd = cmd.arg(clap::Arg::new("ttl").value_parser(clap::builder::ValueParser::new(parse_ttl_arg)).long("ttl").value_name("DURATION").conflicts_with("hours").help("How long the agent's delegation lasts, supporting `s`, `m`, and `h` units from 1s to 168h (defaults to configured preference or `8h`)"));
        cmd = cmd.arg(clap::Arg::new("timeout").value_parser(clap::builder::ValueParser::new(parse_timeout_arg)).long("timeout").value_name("DURATION").help("Maximum wall-clock runtime for the child command, supporting `s`, `m`, and `h` units (for example `30s`, `15m`, `2h`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<OnScopeViolation>("on_scope_violation").long("on-scope-violation").value_name("MODE").help("Action when the run ends with out-of-scope edits (`revert`, `keep`, or `prompt`; defaults to configured preference or `revert`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("max_files").long("max-files").value_name("N").help("Maximum number of changed files permitted in this run (must be >= 1; overrides configured preferences)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("max_lines").long("max-lines").value_name("N").help("Maximum total added and deleted lines across regular files permitted in this run (must be >= 1; overrides configured preferences)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("max_bytes").long("max-bytes").value_name("N").help("Maximum total diff byte size permitted in this run (must be >= 1; overrides configured preferences)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("scope").long("scope").value_name("GLOB").help("Allowed repository-relative path glob(s) (repeatable; defaults to configured preference or `**`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("deny_path").long("deny-path").value_name("GLOB").help("Denied repository-relative path glob(s) overriding `--scope` (repeatable; merged additively with configured deny paths)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("TEXT")
                .help("Optional human-readable description or task label for this agent run"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_default_deny")
                .long("no-default-deny")
                .help("Clear inherited preference and profile deny paths for this run only"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("allow_expired_exit").long("allow-expired-exit").help("Preserve the child process exit status even if the delegation expires before the run closes"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("isolated").long("isolated").help("Provision and run inside an isolated ephemeral secondary workspace (and linked Git worktree when colocated)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("workspace").long("workspace").value_name("NAME").requires("isolated").help("Explicit name for the isolated workspace provisioned by `--isolated` (defaults to `agent-<run_prefix>`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("base").long("base").value_name("REV").requires("isolated").help("Base revision for the isolated workspace provisioned by `--isolated` (defaults to `@-`, or the initial root)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<SandboxModeArg>("sandbox").long("sandbox").value_name("MODE").help("Native OS sandbox mode (`strict`, `workspace`, or `off`; defaults to configured preference or `workspace`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<NetworkPolicyArg>("network").long("network").value_name("POLICY").help("Outbound network policy for sandboxed runs (`off`, `allowlist`, or `host`; defaults to configured preference or `off`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("allow_host").long("allow-host").value_name("HOST").help("Allowed outbound host (`HOST` or `HOST:PORT`) when `--network allowlist` is active (repeatable)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("allow_read").long("allow-read").value_name("PATH").help("Additional host filesystem path permitted for read access inside the sandbox (repeatable)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("allow_write").long("allow-write").value_name("PATH").help("Additional host filesystem path permitted for write access inside the sandbox (repeatable)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("allow_env").long("allow-env").value_name("VAR").help("Additional host environment variable name permitted in the sandboxed child (repeatable)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("run_id_file")
                .long("run-id-file")
                .value_name("PATH")
                .help("Write the 32-character hex run ID to this file right after the run starts"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::os_strings("command")
                .required(true)
                .num_args(1..)
                .value_name("COMMAND")
                .last(true)
                .help("The command to run, after `--`"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            subcommand: if matches.subcommand().is_some() {
                Some(<AgentCommand as clap::FromArgMatches>::from_arg_matches_mut(matches)?)
            } else {
                None
            },
            profile: pqvcs_cli_runtime::cli_args::take_opt(matches, "profile")?,
            name: pqvcs_cli_runtime::cli_args::take_opt(matches, "name")?,
            hours: pqvcs_cli_runtime::cli_args::take_opt(matches, "hours")?,
            ttl: pqvcs_cli_runtime::cli_args::take_opt(matches, "ttl")?,
            timeout: pqvcs_cli_runtime::cli_args::take_opt(matches, "timeout")?,
            on_scope_violation: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "on_scope_violation",
            )?,
            max_files: pqvcs_cli_runtime::cli_args::take_opt(matches, "max_files")?,
            max_lines: pqvcs_cli_runtime::cli_args::take_opt(matches, "max_lines")?,
            max_bytes: pqvcs_cli_runtime::cli_args::take_opt(matches, "max_bytes")?,
            scope: pqvcs_cli_runtime::cli_args::take_vec(matches, "scope")?,
            deny_path: pqvcs_cli_runtime::cli_args::take_vec(matches, "deny_path")?,
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
            no_default_deny: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_default_deny"),
            allow_expired_exit: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "allow_expired_exit",
            ),
            isolated: pqvcs_cli_runtime::cli_args::take_flag(matches, "isolated"),
            workspace: pqvcs_cli_runtime::cli_args::take_opt(matches, "workspace")?,
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            sandbox: pqvcs_cli_runtime::cli_args::take_opt(matches, "sandbox")?,
            network: pqvcs_cli_runtime::cli_args::take_opt(matches, "network")?,
            allow_host: pqvcs_cli_runtime::cli_args::take_vec(matches, "allow_host")?,
            allow_read: pqvcs_cli_runtime::cli_args::take_vec(matches, "allow_read")?,
            allow_write: pqvcs_cli_runtime::cli_args::take_vec(matches, "allow_write")?,
            allow_env: pqvcs_cli_runtime::cli_args::take_vec(matches, "allow_env")?,
            run_id_file: pqvcs_cli_runtime::cli_args::take_opt(matches, "run_id_file")?,
            command: pqvcs_cli_runtime::cli_args::take_vec(matches, "command")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for AgentListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("count")
                .short('n')
                .value_name("N")
                .help("Show at most this many agent runs"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<RunStatus>("status")
                .long("status")
                .value_name("STATUS")
                .help("Filter by run status"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("failed")
                .long("failed")
                .help("Show only runs that exited with a non-zero exit code"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            count: pqvcs_cli_runtime::cli_args::take_opt(matches, "count")?,
            status: pqvcs_cli_runtime::cli_args::take_opt(matches, "status")?,
            failed: pqvcs_cli_runtime::cli_args::take_flag(matches, "failed"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for AgentShowArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .required(true)
                .value_name("PREFIX")
                .help("The agent run to inspect (a Run_ID hex prefix)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Include per-file change kinds and line counts"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .long("patch")
                .help("Include unified patch diffs for changed files"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentShowArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            run: pqvcs_cli_runtime::cli_args::take_req(matches, "run")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
