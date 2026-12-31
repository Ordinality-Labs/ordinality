//! Manual `clap` trait implementations for `save`.

use super::{MessageArgs, SaveArgs};

impl clap::Args for SaveArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = <MessageArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("include")
                .long("include")
                .value_name("INCLUDE")
                .num_args(1..)
                .help("Add these files whatever their size"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("allow_empty")
                .long("allow-empty")
                .help("Save even when nothing changed"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_verify").long("no-verify").help("Skip pre-save hooks (allowed for human device signers only; refused in `ord agent` runs)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("amend")
                .long("amend")
                .help("Amend the previous saved change (`@-`) instead of creating a new one"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_rebase")
                .long("no-rebase")
                .requires("amend")
                .help("When amending, skip replaying descendant revisions onto the amended change"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .visible_alias("interactive")
                .short_alias('i')
                .help("Interactively select hunks to save (alias: `-i`/`--interactive`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").long("dry-run").conflicts_with("patch").help("Preview the save without writing to `.ord/`, running hooks, or opening an editor"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .help("Save only changes under these paths (default: all working-copy changes)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for SaveArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            message: <MessageArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            include: pqvcs_cli_runtime::cli_args::take_vec(matches, "include")?,
            allow_empty: pqvcs_cli_runtime::cli_args::take_flag(matches, "allow_empty"),
            no_verify: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_verify"),
            amend: pqvcs_cli_runtime::cli_args::take_flag(matches, "amend"),
            no_rebase: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_rebase"),
            verbose: Default::default(),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
