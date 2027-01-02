//! Manual `clap` trait implementations for `agent`.

use super::{
    AgentCheckpointArgs, AgentCloseArgs, AgentCommand, AgentCompareArgs, AgentDiffArgs,
    AgentListArgs, AgentPolicyArgs, AgentPromoteArgs, AgentReviewArgs, AgentRollbackArgs,
    AgentShowArgs, AgentWatchArgs,
};

impl clap::Subcommand for AgentCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<AgentListArgs as clap::Args>::augment_args(
            clap::Command::new("list").about("List recorded agent runs"),
        ));
        cmd = cmd.subcommand(<AgentShowArgs as clap::Args>::augment_args(
            clap::Command::new("show").about("Show metadata and changed files for one agent run"),
        ));
        cmd = cmd.subcommand(<AgentDiffArgs as clap::Args>::augment_args(
            clap::Command::new("diff").about("Show unified diffs or file stats for one agent run"),
        ));
        cmd = cmd.subcommand(<AgentPolicyArgs as clap::Args>::augment_args(
            clap::Command::new("policy")
                .about("Show the resolved effective agent guardrails and their source layers"),
        ));
        cmd = cmd.subcommand(<AgentCloseArgs as clap::Args>::augment_args(
            clap::Command::new("close").about("Explicitly close one or all dead agent runs"),
        ));
        cmd = cmd.subcommand(<AgentWatchArgs as clap::Args>::augment_args(
            clap::Command::new("watch")
                .about("Watch an active agent run and stream live read-only working-copy changes"),
        ));
        cmd = cmd.subcommand(<AgentReviewArgs as clap::Args>::augment_args(
            clap::Command::new("review")
                .about("Interactively review hunks from a finished agent run and optionally save"),
        ));
        cmd = cmd.subcommand(<AgentCheckpointArgs as clap::Args>::augment_args(
            clap::Command::new("checkpoint")
                .about("Create, list, show, or diff named checkpoints for an agent run"),
        ));
        cmd = cmd.subcommand(<AgentRollbackArgs as clap::Args>::augment_args(
            clap::Command::new("rollback")
                .about("Roll back an agent run to a named checkpoint or run start"),
        ));
        cmd = cmd.subcommand(<AgentCompareArgs as clap::Args>::augment_args(
            clap::Command::new("compare")
                .about("Compare two or more recorded agent runs side by side"),
        ));
        cmd = cmd.subcommand(<AgentPromoteArgs as clap::Args>::augment_args(
            clap::Command::new("promote")
                .about("Promote a finished winning agent run into the current workspace"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "list"
                | "show"
                | "diff"
                | "policy"
                | "close"
                | "watch"
                | "review"
                | "checkpoint"
                | "rollback"
                | "compare"
                | "promote"
        )
    }
}

impl clap::FromArgMatches for AgentCommand {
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
                <AgentListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "show" => Ok(Self::Show(
                <AgentShowArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "diff" => Ok(Self::Diff(
                <AgentDiffArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "policy" => Ok(Self::Policy(
                <AgentPolicyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "close" => Ok(Self::Close(
                <AgentCloseArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "watch" => Ok(Self::Watch(
                <AgentWatchArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "review" => Ok(Self::Review(
                <AgentReviewArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "checkpoint" => Ok(Self::Checkpoint(
                <AgentCheckpointArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "rollback" => Ok(Self::Rollback(
                <AgentRollbackArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "compare" => Ok(Self::Compare(
                <AgentCompareArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "promote" => Ok(Self::Promote(
                <AgentPromoteArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
