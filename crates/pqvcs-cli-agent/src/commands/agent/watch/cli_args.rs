//! Manual `clap` trait implementations for `watch`.

use super::{parse_watch_interval, AgentWatchArgs};

impl clap::Args for AgentWatchArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("runs").num_args(0..).value_name("PREFIX").help("Agent run(s) to watch (Run_ID hex prefixes; defaults to the sole active run unless `--all` is set)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("all")
                .long("all")
                .conflicts_with("runs")
                .help("Watch all active agent runs across all linked workspaces"),
        );
        cmd = cmd.arg(
            clap::Arg::new("interval")
                .value_parser(clap::builder::ValueParser::new(parse_watch_interval))
                .long("interval")
                .value_name("DURATION")
                .default_value("500ms")
                .help("Polling interval between read-only scans (for example `500ms` or `2s`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Include per-file line diffstats (`+N -M`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .long("patch")
                .help("Include unified patch diffs for changed files"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentWatchArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            runs: pqvcs_cli_runtime::cli_args::take_vec(matches, "runs")?,
            all: pqvcs_cli_runtime::cli_args::take_flag(matches, "all"),
            interval: pqvcs_cli_runtime::cli_args::take_req(matches, "interval")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
