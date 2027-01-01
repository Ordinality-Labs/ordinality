//! Manual `clap` trait implementations for `checkpoint`.

use super::{
    AgentCheckpointArgs, AgentCheckpointCommand, AgentCheckpointDiffArgs, AgentCheckpointListArgs,
    AgentCheckpointShowArgs,
};

impl clap::Subcommand for AgentCheckpointCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<AgentCheckpointListArgs as clap::Args>::augment_args(
            clap::Command::new("list").about("List recorded checkpoints for an agent run"),
        ));
        cmd = cmd.subcommand(<AgentCheckpointShowArgs as clap::Args>::augment_args(
            clap::Command::new("show")
                .about("Inspect metadata and optional diff for a single checkpoint"),
        ));
        cmd = cmd.subcommand(<AgentCheckpointDiffArgs as clap::Args>::augment_args(
            clap::Command::new("diff")
                .about("Show unified diffs or file stats between checkpoints or current run state"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "list" | "show" | "diff")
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
            "show" => Ok(Self::Show(Box::new(
                <AgentCheckpointShowArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            ))),
            "diff" => Ok(Self::Diff(Box::new(
                <AgentCheckpointDiffArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            ))),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for AgentCheckpointShowArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the checkpoint to inspect"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .long("run")
                .value_name("PREFIX")
                .help("The agent run to inspect (a Run_ID hex prefix; defaults to the active agent run)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("stat").long("stat").help(
            "Show per-file change kinds and line counts from the previous checkpoint or run start",
        ));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .long("patch")
                .help("Show unified patch diffs from the previous checkpoint or run start"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentCheckpointShowArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            run: pqvcs_cli_runtime::cli_args::take_opt(matches, "run")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for AgentCheckpointDiffArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("from")
                .required(true)
                .value_name("FROM")
                .help("Starting checkpoint name"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("to")
                .value_name("TO")
                .help("Ending checkpoint name (defaults to live working copy for active runs or run end for finished runs)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .long("run")
                .value_name("PREFIX")
                .help("The agent run to inspect (a Run_ID hex prefix; defaults to the active agent run)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-file change kinds and line counts instead of unified hunks"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .last(true)
                .value_name("PATH")
                .help("Limit diff output to these file or directory paths (pass after `--`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentCheckpointDiffArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            from: pqvcs_cli_runtime::cli_args::take_req(matches, "from")?,
            to: pqvcs_cli_runtime::cli_args::take_opt(matches, "to")?,
            run: pqvcs_cli_runtime::cli_args::take_opt(matches, "run")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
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
