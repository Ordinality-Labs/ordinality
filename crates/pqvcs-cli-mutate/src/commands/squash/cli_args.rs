//! Manual `clap` trait implementations for `squash`.

use super::{MessageArgs, SquashArgs};

impl clap::Args for SquashArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .conflicts_with_all(["from", "into"])
                .help("Revision to squash into its parent (default `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("from")
                .long("from")
                .value_name("REV")
                .requires("into")
                .help("Source revision to squash changes from"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("into")
                .long("into")
                .value_name("DEST")
                .requires("from")
                .help("Destination revision to squash changes into"),
        );
        cmd = <MessageArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow squash during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .conflicts_with("hunks")
                .visible_alias("interactive")
                .short_alias('i')
                .help("Interactively select hunks to squash (alias: `-i`/`--interactive`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("hunks").long("hunk").action(clap::ArgAction::Append).value_name("SPEC").help("Non-interactively select hunks to squash (`<path>:<indices>`, e.g. `src/lib.rs:1,3`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("expected_tree").long("expected-tree").value_name("TREE").help("Expected source revision tree hash (or prefix); fails with refresh hint if stale"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what squash would change without modifying the repository or working copy"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::paths("paths").num_args(0..).value_name("PATH").help("Squash only changes under these paths (default: all changes in the source revision)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for SquashArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            from: pqvcs_cli_runtime::cli_args::take_opt(matches, "from")?,
            into: pqvcs_cli_runtime::cli_args::take_opt(matches, "into")?,
            message: <MessageArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
            hunks: pqvcs_cli_runtime::cli_args::take_vec(matches, "hunks")?,
            expected_tree: pqvcs_cli_runtime::cli_args::take_opt(matches, "expected_tree")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
