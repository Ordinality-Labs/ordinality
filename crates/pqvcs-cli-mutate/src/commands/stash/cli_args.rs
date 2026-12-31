//! Manual `clap` trait implementations for `mod`.

use super::{
    StashApplyArgs, StashArgs, StashClearArgs, StashCommand, StashDropArgs, StashListArgs,
    StashPopArgs, StashPushArgs, StashShowArgs,
};

impl clap::Args for StashArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = <StashCommand as clap::Subcommand>::augment_subcommands(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StashArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            subcommand: if matches.subcommand().is_some() {
                Some(<StashCommand as clap::FromArgMatches>::from_arg_matches_mut(matches)?)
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

impl clap::Subcommand for StashCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<StashPushArgs as clap::Args>::augment_args(
            clap::Command::new("push")
                .about("Stash uncommitted working-copy edits and reset the working copy to `@-`"),
        ));
        cmd = cmd.subcommand(<StashPopArgs as clap::Args>::augment_args(
            clap::Command::new("pop").about(
                "Apply a stashed change onto the working copy and remove it from the stash stack",
            ),
        ));
        cmd = cmd.subcommand(<StashApplyArgs as clap::Args>::augment_args(clap::Command::new("apply").about("Apply a stashed change onto the working copy without removing it from the stash stack")));
        cmd = cmd.subcommand(<StashShowArgs as clap::Args>::augment_args(
            clap::Command::new("show").about("Show the diff stored in a stash entry"),
        ));
        cmd = cmd.subcommand(<StashListArgs as clap::Args>::augment_args(
            clap::Command::new("list")
                .about("List active stashes (and any legacy shelves), newest first"),
        ));
        cmd = cmd.subcommand(<StashDropArgs as clap::Args>::augment_args(
            clap::Command::new("drop")
                .about("Remove a stashed entry from the active stash stack without applying it"),
        ));
        cmd = cmd.subcommand(<StashClearArgs as clap::Args>::augment_args(
            clap::Command::new("clear")
                .about("Drop all active signed stashes from the stash stack"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "push" | "pop" | "apply" | "show" | "list" | "drop" | "clear"
        )
    }
}

impl clap::FromArgMatches for StashCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "push" => Ok(Self::Push(
                <StashPushArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "pop" => Ok(Self::Pop(
                <StashPopArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "apply" => Ok(Self::Apply(
                <StashApplyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "show" => Ok(Self::Show(
                <StashShowArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "list" => Ok(Self::List(
                <StashListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "drop" => Ok(Self::Drop(
                <StashDropArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "clear" => Ok(Self::Clear(
                <StashClearArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for StashPushArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .long("name")
                .value_name("NAME")
                .help("Optional unique name for the stash entry"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("MESSAGE")
                .help("Optional description for the stash entry"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .help("Interactively select individual diff hunks to stash"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").long("force").help("Allow stash push during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview what stash push would change without modifying the repository or working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .help("Optional paths to stash (default: all modified paths)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StashPushArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_opt(matches, "name")?,
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for StashPopArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("stash").value_name("STASH").help("Stash index (`0`, `stash@{0}`), name, or operation ID prefix (defaults to `0`, the latest stash)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").long("force").help("Allow stash pop during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what stash pop would change without modifying the repository or working copy"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StashPopArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            stash: pqvcs_cli_runtime::cli_args::take_opt(matches, "stash")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for StashApplyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("stash").value_name("STASH").help("Stash index (`0`, `stash@{0}`), name, or operation ID prefix (defaults to `0`, the latest stash)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").long("force").help("Allow stash apply during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what stash apply would change without modifying the repository or working copy"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StashApplyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            stash: pqvcs_cli_runtime::cli_args::take_opt(matches, "stash")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for StashShowArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("stash").value_name("STASH").help("Stash index (`0`, `stash@{0}`), name, or operation ID prefix (defaults to `0`, the latest stash)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-file change kinds and line counts instead of unified hunks"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("context").short('U').long("context").value_name("N").help("Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StashShowArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            stash: pqvcs_cli_runtime::cli_args::take_opt(matches, "stash")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            context: pqvcs_cli_runtime::cli_args::take_opt(matches, "context")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for StashListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StashListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(_matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {})
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for StashDropArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("stash").value_name("STASH").help("Stash index (`0`, `stash@{0}`), name, or operation ID prefix (defaults to `0`, the latest stash)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").long("force").help("Allow stash drop during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview dropping the stash without modifying the repository"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StashDropArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            stash: pqvcs_cli_runtime::cli_args::take_opt(matches, "stash")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for StashClearArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").long("force").help("Allow stash clear during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview clearing stashes without modifying the repository"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StashClearArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
