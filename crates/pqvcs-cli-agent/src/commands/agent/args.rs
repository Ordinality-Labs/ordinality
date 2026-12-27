//! CLI argument definition for `ord agent`.

use std::ffi::OsString;

use clap::Args;

use super::AgentCommand;

/// Arguments of `ord agent`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct AgentArgs {
    /// Optional subcommand (`list`, `show`, `diff`, `policy`, or `close`).
    #[command(subcommand)]
    pub subcommand: Option<AgentCommand>,
    /// Named guardrail profile defined in user-global or repository-local preferences.
    #[arg(long = "profile", value_name = "NAME")]
    pub profile: Option<String>,
    /// The agent's name, recorded as the workload ID `local:<name>` (defaults to configured preference or `"agent"`).
    #[arg(long)]
    pub name: Option<String>,
    /// How long the agent's delegation lasts, 1 to 168 hours (defaults to configured preference or 8).
    #[arg(long)]
    pub hours: Option<u64>,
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
    /// Run the agent in a newly provisioned managed secondary workspace (kept on disk after exit).
    #[arg(long, conflicts_with_all = ["ephemeral", "workspace"])]
    pub isolated: bool,
    /// Run the agent in a temporary managed secondary workspace and delete it after capturing signed history.
    #[arg(long, conflicts_with_all = ["isolated", "workspace"])]
    pub ephemeral: bool,
    /// Run the agent in an existing named workspace.
    #[arg(long, value_name = "NAME", conflicts_with_all = ["isolated", "ephemeral", "base"])]
    pub workspace: Option<String>,
    /// Base revision for a newly created `--isolated` or `--ephemeral` workspace (defaults to `@-`, or the initial root).
    #[arg(long, value_name = "REV", conflicts_with = "workspace")]
    pub base: Option<String>,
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
            scope: Vec::new(),
            deny_path: Vec::new(),
            message: None,
            no_default_deny: false,
            allow_expired_exit: false,
            isolated: false,
            ephemeral: false,
            workspace: None,
            base: None,
            command,
        }
    }
}
