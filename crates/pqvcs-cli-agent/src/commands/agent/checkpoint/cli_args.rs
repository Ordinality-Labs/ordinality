//! Manual `clap` trait implementations for `checkpoint`.

use super::{AgentCheckpointArgs, AgentCheckpointCommand, AgentCheckpointListArgs};

impl clap::Subcommand for AgentCheckpointCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<AgentCheckpointListArgs as clap::Args>::augment_args(
            clap::Command::new("list").about("List recorded checkpoints for an agent run"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "list")
    }
}

impl clap::FromArgMatches for AgentCheckpointCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "list" => Ok(Self::List(
                <AgentCheckpointListArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for AgentCheckpointListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("run").long("run").value_name("PREFIX").help("The agent run to inspect (a Run_ID hex prefix; defaults to the active agent run)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentCheckpointListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            run: pqvcs_cli_runtime::cli_args::take_opt(matches, "run")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for AgentCheckpointArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.args_conflicts_with_subcommands(true);
        cmd = cmd.subcommand_negates_reqs(true);
        cmd = <AgentCheckpointCommand as clap::Subcommand>::augment_subcommands(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the checkpoint to record for the active agent run"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("TEXT")
                .help("Optional human-readable note for this checkpoint"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentCheckpointArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            subcommand: if matches.subcommand().is_some() {
                Some(
                    <AgentCheckpointCommand as clap::FromArgMatches>::from_arg_matches_mut(
                        matches,
                    )?,
                )
            } else {
                None
            },
            name: pqvcs_cli_runtime::cli_args::take_opt(matches, "name")?,
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
