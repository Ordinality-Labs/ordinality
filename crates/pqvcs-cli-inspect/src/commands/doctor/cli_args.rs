//! Manual `clap` trait implementations for `doctor`.

use super::DoctorArgs;

impl clap::Args for DoctorArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("strict")
                .long("strict")
                .help("Exit with status 1 if any check error or orphan item is found"),
        );
        cmd =
            cmd.arg(pqvcs_cli_runtime::cli_args::flag("fix").long("fix").help(
                "Automatically repair safe, deterministic lock and workspace metadata issues",
            ));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").requires("fix").help("Preview planned `ord doctor --fix` actions without modifying `.ord/` or `.git/`"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("yes")
                .long("yes")
                .requires("fix")
                .help("Apply `ord doctor --fix` without asking for interactive confirmation"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for DoctorArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            strict: pqvcs_cli_runtime::cli_args::take_flag(matches, "strict"),
            fix: pqvcs_cli_runtime::cli_args::take_flag(matches, "fix"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            yes: pqvcs_cli_runtime::cli_args::take_flag(matches, "yes"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
