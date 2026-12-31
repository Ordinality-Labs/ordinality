//! Manual `clap` trait implementations for `policy`.

use super::AgentPolicyArgs;

impl clap::Args for AgentPolicyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("profile")
                .long("profile")
                .value_name("NAME")
                .help("Resolve guardrails with this named profile active"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("check_path").long("check-path").value_name("PATH").help("Check whether one or more candidate repository-relative paths are permitted by the effective policy (read-only)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentPolicyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            profile: pqvcs_cli_runtime::cli_args::take_opt(matches, "profile")?,
            check_path: pqvcs_cli_runtime::cli_args::take_vec(matches, "check_path")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
