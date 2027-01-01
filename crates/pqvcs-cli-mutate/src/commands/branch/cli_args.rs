//! Manual `clap` trait implementations for `branch`.

use super::{
    BranchArgs, BranchCommand, BranchCreateArgs, BranchDeleteArgs, BranchListArgs,
    BranchRenameArgs, BranchSetArgs, BranchTrackArgs, BranchUntrackArgs,
};

impl clap::Args for BranchArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = <BranchCommand as clap::Subcommand>::augment_subcommands(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BranchArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            subcommand: if matches.subcommand().is_some() {
                Some(<BranchCommand as clap::FromArgMatches>::from_arg_matches_mut(matches)?)
            } else {
                None
            },
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Subcommand for BranchCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<BranchListArgs as clap::Args>::augment_args(
            clap::Command::new("list").about("List local branches in the current view"),
        ));
        cmd = cmd.subcommand(<BranchCreateArgs as clap::Args>::augment_args(
            clap::Command::new("create")
                .about("Create a new local branch pointing to a saved revision"),
        ));
        cmd = cmd.subcommand(<BranchSetArgs as clap::Args>::augment_args(
            clap::Command::new("set")
                .about("Create or move a local branch pointing to a saved revision"),
        ));
        cmd = cmd.subcommand(<BranchRenameArgs as clap::Args>::augment_args(
            clap::Command::new("rename").about(
                "Rename a local branch (defaults to the active branch when `<old>` is omitted)",
            ),
        ));
        cmd = cmd.subcommand(<BranchTrackArgs as clap::Args>::augment_args(
            clap::Command::new("track")
                .about("Configure upstream tracking for a local branch in colocated `.git/config`"),
        ));
        cmd = cmd.subcommand(<BranchUntrackArgs as clap::Args>::augment_args(
            clap::Command::new("untrack")
                .about("Clear upstream tracking for a local branch in colocated `.git/config`"),
        ));
        cmd = cmd.subcommand(<BranchDeleteArgs as clap::Args>::augment_args(
            clap::Command::new("delete").about("Delete a local branch from the current view"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "list" | "create" | "set" | "rename" | "track" | "untrack" | "delete"
        )
    }
}

impl clap::FromArgMatches for BranchCommand {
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
                <BranchListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "create" => Ok(Self::Create(
                <BranchCreateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "set" => Ok(Self::Set(
                <BranchSetArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "rename" => Ok(Self::Rename(
                <BranchRenameArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "track" => Ok(Self::Track(
                <BranchTrackArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "untrack" => Ok(Self::Untrack(
                <BranchUntrackArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "delete" => Ok(Self::Delete(
                <BranchDeleteArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BranchListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("verbose")
                .short('v')
                .long("verbose")
                .help("Show upstream tracking branch, ahead/behind counts, and `[gone]` status"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BranchListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            verbose: pqvcs_cli_runtime::cli_args::take_flag(matches, "verbose"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BranchCreateArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Branch name (must be a valid Git branch ref name)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Target revision (defaults to `@-`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("track")
                .long("track")
                .value_name("UPSTREAM")
                .help("Configure upstream tracking for the new branch (e.g. `origin/main`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BranchCreateArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            track: pqvcs_cli_runtime::cli_args::take_opt(matches, "track")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BranchSetArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Branch name (must be a valid Git branch ref name)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Target revision (defaults to `@-`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .short('f')
                .long("force")
                .help("Move an existing branch with the same name"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview the branch update without modifying repository state"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BranchSetArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BranchRenameArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("first").required(true).value_name("OLD_OR_NEW").help("Existing branch name to rename (omit to rename the currently active branch), or new branch name when only one argument is given"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("second")
                .value_name("NEW")
                .help("New branch name (when renaming a named branch)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Overwrite an existing target branch or rename a branch checked out in another workspace"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview the branch rename without modifying repository state"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BranchRenameArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            first: pqvcs_cli_runtime::cli_args::take_req(matches, "first")?,
            second: pqvcs_cli_runtime::cli_args::take_opt(matches, "second")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BranchTrackArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("upstream")
                .required(true)
                .value_name("UPSTREAM")
                .help("Upstream ref to track (e.g. `origin/main` or `refs/remotes/origin/main`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("branch")
                .value_name("BRANCH")
                .help("Local branch to configure (defaults to the currently active branch)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BranchTrackArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            upstream: pqvcs_cli_runtime::cli_args::take_req(matches, "upstream")?,
            branch: pqvcs_cli_runtime::cli_args::take_opt(matches, "branch")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BranchUntrackArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("branch").value_name("BRANCH").help("Local branch whose upstream tracking to clear (defaults to the currently active branch)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BranchUntrackArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            branch: pqvcs_cli_runtime::cli_args::take_opt(matches, "branch")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BranchDeleteArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the branch to delete"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .short('f')
                .long("force")
                .help("Allow deleting the currently active branch (detaches local HEAD)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview the branch deletion without modifying repository state"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BranchDeleteArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
