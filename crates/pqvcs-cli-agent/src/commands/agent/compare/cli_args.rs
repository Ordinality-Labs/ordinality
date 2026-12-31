//! Manual `clap` trait implementations for `compare`.

use super::AgentCompareArgs;

impl clap::Args for AgentCompareArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("runs")
                .required(true)
                .value_name("PREFIX")
                .num_args(2..)
                .help("Two or more agent runs to compare (Run_ID hex prefixes)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-file diffstat between compared runs' output trees"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .long("patch")
                .help("Show unified patch diffs between compared runs' output trees"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .long("path")
                .value_name("PATH")
                .help(
                    "Limit overlap and diff output to these file or directory paths (repeatable)",
                ),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentCompareArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            runs: pqvcs_cli_runtime::cli_args::take_vec(matches, "runs")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
