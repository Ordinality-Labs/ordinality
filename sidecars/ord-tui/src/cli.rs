//! Command-line arguments for the `ord-tui` binary.

use std::path::PathBuf;

use clap::builder::ValueParser;
use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, ArgMatches, Args as ClapArgs, Command, CommandFactory, FromArgMatches, Parser,
};

/// Opt-in Ratatui terminal UI for Ordinality over the `ordinality.cli.v1` JSON contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// Target Ordinality repository directory (defaults to current directory).
    pub repo: PathBuf,
    /// Path to the `ord` binary (defaults to `ORD_BIN` env var or `ord` on PATH).
    pub ord_bin: Option<PathBuf>,
    /// Repository lock timeout passed to `ord --lock-timeout`.
    pub lock_timeout: String,
    /// Optional `.ocp` proof bundle to inspect in the Proof/Waves tab.
    pub proof: Option<PathBuf>,
    /// Path to a TOML configuration file (overrides `ORD_TUI_CONFIG` and XDG default).
    pub config: Option<PathBuf>,
    /// Disable terminal mouse capture (allows immediate native terminal text selection).
    pub no_mouse: bool,
    /// Print version information and exit.
    pub version: bool,
    /// Emit minified JSON output (supported with `--version`).
    pub json: bool,
}

impl CommandFactory for Args {
    fn command() -> Command {
        <Self as ClapArgs>::augment_args(
            Command::new("ord-tui")
                .about(
                    "Opt-in Ratatui terminal UI for Ordinality over the `ordinality.cli.v1` JSON contract.",
                )
                .disable_version_flag(true),
        )
    }

    fn command_for_update() -> Command {
        Self::command()
    }
}

impl Parser for Args {}

impl ClapArgs for Args {
    fn augment_args(cmd: Command) -> Command {
        cmd.arg(
            Arg::new("repo")
                .short('C')
                .long("repo")
                .value_name("REPO")
                .default_value(".")
                .value_parser(ValueParser::path_buf())
                .help("Target Ordinality repository directory (defaults to current directory)."),
        )
        .arg(
            Arg::new("ord_bin")
                .long("ord-bin")
                .value_name("ORD_BIN")
                .value_parser(ValueParser::path_buf())
                .help("Path to the `ord` binary (defaults to `ORD_BIN` env var or `ord` on PATH)."),
        )
        .arg(
            Arg::new("lock_timeout")
                .long("lock-timeout")
                .value_name("LOCK_TIMEOUT")
                .default_value("5s")
                .help("Repository lock timeout passed to `ord --lock-timeout`."),
        )
        .arg(
            Arg::new("proof")
                .long("proof")
                .value_name("PROOF")
                .value_parser(ValueParser::path_buf())
                .help("Optional `.ocp` proof bundle to inspect in the Proof/Waves tab."),
        )
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("CONFIG")
                .value_parser(ValueParser::path_buf())
                .help(
                    "Path to a TOML configuration file (overrides `ORD_TUI_CONFIG` and XDG default).",
                ),
        )
        .arg(
            Arg::new("no_mouse")
                .long("no-mouse")
                .action(ArgAction::SetTrue)
                .help(
                    "Disable terminal mouse capture (allows immediate native terminal text selection).",
                ),
        )
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::SetTrue)
                .help("Print version information and exit."),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Emit minified JSON output (supported with `--version`)."),
        )
    }

    fn augment_args_for_update(cmd: Command) -> Command {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for Args {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        let map_err = |err: clap::parser::MatchesError| {
            clap::Error::raw(ErrorKind::ValueValidation, err.to_string())
        };
        Ok(Self {
            repo: matches
                .try_remove_one::<PathBuf>("repo")
                .map_err(map_err)?
                .ok_or_else(|| {
                    clap::Error::raw(ErrorKind::MissingRequiredArgument, "missing repo")
                })?,
            ord_bin: matches
                .try_remove_one::<PathBuf>("ord_bin")
                .map_err(map_err)?,
            lock_timeout: matches
                .try_remove_one::<String>("lock_timeout")
                .map_err(map_err)?
                .ok_or_else(|| {
                    clap::Error::raw(ErrorKind::MissingRequiredArgument, "missing lock-timeout")
                })?,
            proof: matches
                .try_remove_one::<PathBuf>("proof")
                .map_err(map_err)?,
            config: matches
                .try_remove_one::<PathBuf>("config")
                .map_err(map_err)?,
            no_mouse: matches.get_flag("no_mouse"),
            version: matches.get_flag("version"),
            json: matches.get_flag("json"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
