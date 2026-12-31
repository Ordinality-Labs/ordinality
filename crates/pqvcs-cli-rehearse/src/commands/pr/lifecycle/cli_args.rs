//! Manual `clap` trait implementations for `lifecycle`.

use super::{
    ForgeOverrideArgs, PrCheckoutArgs, PrCloseArgs, PrDiffArgs, PrEditArgs, PrReadyArgs,
    PrReopenArgs, PrStatusArgs,
};

impl clap::Args for PrCheckoutArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("number")
                .required(true)
                .value_name("NUMBER")
                .help("Pull request or merge request number"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Print the planned forge command without contacting the network or mutating local state"));
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrCheckoutArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_req(matches, "number")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrEditArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").help("Pull request or merge request number (inferred from current branch when omitted)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("title")
                .short('t')
                .long("title")
                .value_name("TITLE")
                .help("Update the request title"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("body")
                .short('b')
                .long("body")
                .value_name("BODY")
                .help("Update the request description body"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("base")
                .long("base")
                .value_name("BRANCH")
                .help("Update the target / base branch"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("add_labels")
                .long("add-label")
                .value_name("LABEL")
                .alias("label")
                .help("Add one or more labels"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("remove_labels")
                .long("remove-label")
                .value_name("LABEL")
                .help("Remove one or more labels"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("add_reviewers")
                .long("add-reviewer")
                .value_name("USER")
                .alias("reviewer")
                .help("Add one or more reviewers"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("remove_reviewers")
                .long("remove-reviewer")
                .value_name("USER")
                .help("Remove one or more reviewers"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("add_assignees")
                .long("add-assignee")
                .value_name("USER")
                .alias("assignee")
                .help("Add one or more assignees"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("remove_assignees")
                .long("remove-assignee")
                .value_name("USER")
                .help("Remove one or more assignees"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("milestone")
                .short('m')
                .long("milestone")
                .value_name("MILESTONE")
                .help("Update the milestone"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("web")
                .short('w')
                .long("web")
                .help("Open in the web browser"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Print the planned forge command without contacting the network"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrEditArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            title: pqvcs_cli_runtime::cli_args::take_opt(matches, "title")?,
            body: pqvcs_cli_runtime::cli_args::take_opt(matches, "body")?,
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            add_labels: pqvcs_cli_runtime::cli_args::take_vec(matches, "add_labels")?,
            remove_labels: pqvcs_cli_runtime::cli_args::take_vec(matches, "remove_labels")?,
            add_reviewers: pqvcs_cli_runtime::cli_args::take_vec(matches, "add_reviewers")?,
            remove_reviewers: pqvcs_cli_runtime::cli_args::take_vec(matches, "remove_reviewers")?,
            add_assignees: pqvcs_cli_runtime::cli_args::take_vec(matches, "add_assignees")?,
            remove_assignees: pqvcs_cli_runtime::cli_args::take_vec(matches, "remove_assignees")?,
            milestone: pqvcs_cli_runtime::cli_args::take_opt(matches, "milestone")?,
            web: pqvcs_cli_runtime::cli_args::take_flag(matches, "web"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrCloseArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").help("Pull request or merge request number (inferred from current branch when omitted)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("comment")
                .short('c')
                .long("comment")
                .value_name("TEXT")
                .help("Optional closing comment"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("delete_branch")
                .long("delete-branch")
                .help("Delete the source/head branch after closing"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Print the planned forge command without contacting the network"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrCloseArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            comment: pqvcs_cli_runtime::cli_args::take_opt(matches, "comment")?,
            delete_branch: pqvcs_cli_runtime::cli_args::take_flag(matches, "delete_branch"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrReopenArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").help("Pull request or merge request number (inferred from current branch when omitted)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("comment")
                .short('c')
                .long("comment")
                .value_name("TEXT")
                .help("Optional comment when reopening"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Print the planned forge command without contacting the network"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrReopenArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            comment: pqvcs_cli_runtime::cli_args::take_opt(matches, "comment")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrReadyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").help("Pull request or merge request number (inferred from current branch when omitted)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("undo")
                .long("undo")
                .help("Convert the request back to draft instead of marking it ready"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Print the planned forge command without contacting the network"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrReadyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            undo: pqvcs_cli_runtime::cli_args::take_flag(matches, "undo"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrDiffArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").help("Pull request or merge request number (inferred from current branch when omitted)"));
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrDiffArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrStatusArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("stack").long("stack").help("Show the local branch stack in bottom-to-top order with PR state, CI checks, and reviews"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("base").long("base").value_name("BRANCH").requires("stack").help("Override the trunk / base branch for `--stack` (defaults to remote trunk or `main`)"));
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrStatusArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            stack: pqvcs_cli_runtime::cli_args::take_flag(matches, "stack"),
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
