//! Manual `clap` trait implementations for `bisect`.

use super::{
    ArgAction, BisectCommand, BisectMarkArgs, BisectResetArgs, BisectRunArgs, BisectSkipArgs,
    BisectStartArgs, BisectStatusArgs,
};

impl clap::Subcommand for BisectCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<BisectStartArgs as clap::Args>::augment_args(
            clap::Command::new("start")
                .about("Start a bisect session between known good and bad revisions"),
        ));
        cmd = cmd.subcommand(<BisectMarkArgs as clap::Args>::augment_args(
            clap::Command::new("good").about("Mark the current (or specified) revision as good"),
        ));
        cmd = cmd.subcommand(<BisectMarkArgs as clap::Args>::augment_args(
            clap::Command::new("bad").about("Mark the current (or specified) revision as bad"),
        ));
        cmd = cmd.subcommand(<BisectSkipArgs as clap::Args>::augment_args(
            clap::Command::new("skip").about("Skip the current (or specified) revision(s)"),
        ));
        cmd = cmd.subcommand(<BisectRunArgs as clap::Args>::augment_args(
            clap::Command::new("run")
                .about("Run a command automatically on candidate revisions to isolate the culprit"),
        ));
        cmd = cmd.subcommand(<BisectStatusArgs as clap::Args>::augment_args(
            clap::Command::new("status")
                .about("Show the current bisect session bounds, progress, and step history"),
        ));
        cmd = cmd.subcommand(<BisectResetArgs as clap::Args>::augment_args(
            clap::Command::new("reset")
                .about("End the bisect session and restore the original working-copy tree"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "start" | "good" | "bad" | "skip" | "run" | "status" | "reset"
        )
    }
}

impl clap::FromArgMatches for BisectCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "start" => Ok(Self::Start(
                <BisectStartArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "good" => Ok(Self::Good(
                <BisectMarkArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "bad" => Ok(Self::Bad(
                <BisectMarkArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "skip" => Ok(Self::Skip(
                <BisectSkipArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "run" => Ok(Self::Run(
                <BisectRunArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "status" => Ok(Self::Status(
                <BisectStatusArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "reset" => Ok(Self::Reset(
                <BisectResetArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BisectStartArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("bad")
                .long("bad")
                .value_name("REV")
                .help("Known-bad revision (default: `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("good")
                .long("good")
                .action(ArgAction::Append)
                .required(true)
                .value_name("REV")
                .help("Known-good revision (may be repeated)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_checkout").long("no-checkout").help("Do not materialize the first candidate into the working copy (useful before `ord bisect run --isolated`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::paths("paths").value_name("PATH").num_args(1..).last(true).help("Optional paths to restrict bisection to revisions touching them (pass after `--`)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BisectStartArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            bad: pqvcs_cli_runtime::cli_args::take_opt(matches, "bad")?,
            good: pqvcs_cli_runtime::cli_args::take_vec(matches, "good")?,
            no_checkout: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_checkout"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BisectMarkArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .value_name("REV")
                .help("Revision to mark (defaults to the current bisect candidate)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BisectMarkArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BisectSkipArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("revisions")
                .num_args(0..)
                .value_name("REV")
                .help("Revision(s) to skip (defaults to the current bisect candidate)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BisectSkipArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revisions: pqvcs_cli_runtime::cli_args::take_vec(matches, "revisions")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BisectRunArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("isolated").long("isolated").help("Materialize each candidate tree in a temporary directory without touching the active working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::os_strings("command")
                .required(true)
                .value_name("COMMAND")
                .num_args(1..)
                .trailing_var_arg(true)
                .allow_hyphen_values(true)
                .help("Command and arguments to run for each candidate (pass after `--`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BisectRunArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            isolated: pqvcs_cli_runtime::cli_args::take_flag(matches, "isolated"),
            command: pqvcs_cli_runtime::cli_args::take_vec(matches, "command")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BisectStatusArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BisectStatusArgs {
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

impl clap::Args for BisectResetArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").long("force").help("Remove an unreadable `.ord/bisect-state.json` file directly without restoring the pre-bisect working copy"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BisectResetArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
