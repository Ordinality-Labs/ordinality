//! Manual `clap` trait implementations for `range_diff`.

use super::{DiffWhitespaceArgs, RangeDiffArgs};

impl clap::Args for RangeDiffArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .conflicts_with("specs")
                .help("Compare `<REV>` against its first predecessor in `Change.predecessors`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-revision file change stats"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_patch")
                .long("no-patch")
                .help("Omit unified inter-diff hunks for modified revisions"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("context").short('U').long("context").value_name("N").help("Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3)"));
        cmd = <DiffWhitespaceArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("specs")
                .num_args(0..)
                .value_name("SPEC")
                .help("Either `<RANGE1> <RANGE2>` or `<BASE> <REV1> <REV2>`"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RangeDiffArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            no_patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_patch"),
            context: pqvcs_cli_runtime::cli_args::take_opt(matches, "context")?,
            whitespace: <DiffWhitespaceArgs as clap::FromArgMatches>::from_arg_matches_mut(
                matches,
            )?,
            specs: pqvcs_cli_runtime::cli_args::take_vec(matches, "specs")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
