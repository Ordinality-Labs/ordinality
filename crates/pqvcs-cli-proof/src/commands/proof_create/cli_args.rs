//! Manual `clap` trait implementations for `proof_create`.

use super::{ProofCreateArgs, ProofWarrantArgs};

impl clap::Args for ProofCreateArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("MESSAGE")
                .conflicts_with_all(["revision", "run"])
                .help("The description of the saved change"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .long("revision")
                .value_name("REV")
                .conflicts_with_all(["run", "message", "warrant"])
                .help("Export a proof bundle read-only for an already-saved revision (for example `@-`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .long("run")
                .value_name("RUN_ID")
                .conflicts_with_all(["revision", "message", "warrant"])
                .help("Export a proof bundle read-only for the saved change from an agent run ID or prefix"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("warrant")
                .long("warrant")
                .value_name("PATH")
                .conflicts_with_all(["revision", "run"])
                .help("Use an existing signed agent change warrant"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("output")
                .short('o')
                .long("output")
                .value_name("PATH")
                .help("Write the proof bundle here instead of the default digest path"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ProofCreateArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            run: pqvcs_cli_runtime::cli_args::take_opt(matches, "run")?,
            warrant: pqvcs_cli_runtime::cli_args::take_opt(matches, "warrant")?,
            output: pqvcs_cli_runtime::cli_args::take_opt(matches, "output")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ProofWarrantArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .long("run")
                .value_name("RUN_ID")
                .conflicts_with("latest")
                .help("Agent run ID or unambiguous hex prefix to authorize"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("latest")
                .long("latest")
                .conflicts_with("run")
                .help("Authorize the newest open agent run"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("output")
                .short('o')
                .long("output")
                .required(true)
                .value_name("PATH")
                .help("Write the signed `.acw` warrant to this path"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ProofWarrantArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            run: pqvcs_cli_runtime::cli_args::take_opt(matches, "run")?,
            latest: pqvcs_cli_runtime::cli_args::take_flag(matches, "latest"),
            output: pqvcs_cli_runtime::cli_args::take_req(matches, "output")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
