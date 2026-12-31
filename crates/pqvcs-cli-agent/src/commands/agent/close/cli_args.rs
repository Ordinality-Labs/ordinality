//! Manual `clap` trait implementations for `close`.

use super::AgentCloseArgs;

impl clap::Args for AgentCloseArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .value_name("PREFIX")
                .conflicts_with("all")
                .required_unless_present("all")
                .help("The dead agent run to close (a Run_ID hex prefix)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("all")
                .long("all")
                .conflicts_with("run")
                .help("Close all dead agent runs"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("snapshot").long("snapshot").help("Snapshot the current working copy into `RUN_CLOSED` instead of recording a zero-revision close"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentCloseArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            run: pqvcs_cli_runtime::cli_args::take_opt(matches, "run")?,
            all: pqvcs_cli_runtime::cli_args::take_flag(matches, "all"),
            snapshot: pqvcs_cli_runtime::cli_args::take_flag(matches, "snapshot"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
