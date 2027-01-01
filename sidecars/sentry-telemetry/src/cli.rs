use std::ffi::OsString;

use clap::builder::ValueParser;
use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, ArgMatches, Args as ClapArgs, Command, CommandFactory, FromArgMatches, Parser,
};

use crate::config::parse_sample_rate;

const MAX_OUTPUT_TAIL_BYTES: usize = 65_536;
const MAX_OUTPUT_LOG_LINES: usize = 1_000;

fn parse_tail_bytes(value: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| "expected a positive byte count".to_owned())?;
    if parsed == 0 || parsed > MAX_OUTPUT_TAIL_BYTES {
        return Err(format!(
            "output tail must be between 1 and {MAX_OUTPUT_TAIL_BYTES} bytes"
        ));
    }
    Ok(parsed)
}

fn parse_output_log_lines(value: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| "expected a positive line count".to_owned())?;
    if parsed == 0 || parsed > MAX_OUTPUT_LOG_LINES {
        return Err(format!(
            "output log lines must be between 1 and {MAX_OUTPUT_LOG_LINES}"
        ));
    }
    Ok(parsed)
}

/// Wrap one command, forward its telemetry to Sentry, and preserve its exit status.
#[derive(Debug)]
pub struct Cli {
    /// Stable low-cardinality Sentry transaction name.
    pub command_name: Option<String>,

    /// Release attached to events, overriding SENTRY_RELEASE and ORD_RELEASE.
    pub release: Option<String>,

    /// Sentry environment, overriding SENTRY_ENVIRONMENT.
    pub environment: Option<String>,

    /// Trace sample rate from 0.0 through 1.0; defaults to SENTRY_TRACES_SAMPLE_RATE or 1.0.
    pub traces_sample_rate: Option<f32>,

    /// Include the command line after conservative secret redaction.
    pub capture_args: bool,

    /// Do not forward output lines or attach output tails to error events.
    pub no_output_capture: bool,

    /// Maximum bytes kept from each output stream tail for error reports.
    pub output_tail_bytes: usize,

    /// Maximum output lines forwarded from each stream as structured logs.
    pub max_output_log_lines: usize,

    /// Command and arguments to execute. Use -- before commands with their own flags.
    pub command: Vec<OsString>,
}

impl CommandFactory for Cli {
    fn command() -> Command {
        <Self as ClapArgs>::augment_args(
            Command::new("ord-sentry-sidecar")
                .version(env!("CARGO_PKG_VERSION"))
                .about(
                    "Wrap one command, forward its telemetry to Sentry, and preserve its exit status.",
                )
                .after_help(
                    "Example:\n  ord-sentry-sidecar -- target/release/ord status\n\nTelemetry is disabled unless SENTRY_DSN is set to an HTTPS DSN.",
                ),
        )
    }

    fn command_for_update() -> Command {
        Self::command()
    }
}

impl Parser for Cli {}

impl ClapArgs for Cli {
    fn augment_args(cmd: Command) -> Command {
        cmd.arg(
            Arg::new("command_name")
                .long("command-name")
                .value_name("NAME")
                .help("Stable low-cardinality Sentry transaction name."),
        )
        .arg(
            Arg::new("release")
                .long("release")
                .value_name("RELEASE")
                .help("Release attached to events, overriding SENTRY_RELEASE and ORD_RELEASE."),
        )
        .arg(
            Arg::new("environment")
                .long("environment")
                .value_name("ENVIRONMENT")
                .help("Sentry environment, overriding SENTRY_ENVIRONMENT."),
        )
        .arg(
            Arg::new("traces_sample_rate")
                .long("traces-sample-rate")
                .value_name("RATE")
                .value_parser(parse_sample_rate)
                .help(
                    "Trace sample rate from 0.0 through 1.0; defaults to SENTRY_TRACES_SAMPLE_RATE or 1.0.",
                ),
        )
        .arg(
            Arg::new("capture_args")
                .long("capture-args")
                .action(ArgAction::SetTrue)
                .help("Include the command line after conservative secret redaction."),
        )
        .arg(
            Arg::new("no_output_capture")
                .long("no-output-capture")
                .action(ArgAction::SetTrue)
                .help("Do not forward output lines or attach output tails to error events."),
        )
        .arg(
            Arg::new("output_tail_bytes")
                .long("output-tail-bytes")
                .value_name("OUTPUT_TAIL_BYTES")
                .default_value("4096")
                .value_parser(parse_tail_bytes)
                .help("Maximum bytes kept from each output stream tail for error reports."),
        )
        .arg(
            Arg::new("max_output_log_lines")
                .long("max-output-log-lines")
                .value_name("MAX_OUTPUT_LOG_LINES")
                .default_value("100")
                .value_parser(parse_output_log_lines)
                .help("Maximum output lines forwarded from each stream as structured logs."),
        )
        .arg(
            Arg::new("command")
                .required(true)
                .trailing_var_arg(true)
                .allow_hyphen_values(true)
                .num_args(1..)
                .value_name("COMMAND")
                .value_parser(ValueParser::os_string())
                .help(
                    "Command and arguments to execute. Use -- before commands with their own flags.",
                ),
        )
    }

    fn augment_args_for_update(cmd: Command) -> Command {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for Cli {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        let map_err = |err: clap::parser::MatchesError| {
            clap::Error::raw(ErrorKind::ValueValidation, err.to_string())
        };
        Ok(Self {
            command_name: matches
                .try_remove_one::<String>("command_name")
                .map_err(map_err)?,
            release: matches
                .try_remove_one::<String>("release")
                .map_err(map_err)?,
            environment: matches
                .try_remove_one::<String>("environment")
                .map_err(map_err)?,
            traces_sample_rate: matches
                .try_remove_one::<f32>("traces_sample_rate")
                .map_err(map_err)?,
            capture_args: matches.get_flag("capture_args"),
            no_output_capture: matches.get_flag("no_output_capture"),
            output_tail_bytes: matches
                .try_remove_one::<usize>("output_tail_bytes")
                .map_err(map_err)?
                .ok_or_else(|| {
                    clap::Error::raw(
                        ErrorKind::MissingRequiredArgument,
                        "missing output-tail-bytes",
                    )
                })?,
            max_output_log_lines: matches
                .try_remove_one::<usize>("max_output_log_lines")
                .map_err(map_err)?
                .ok_or_else(|| {
                    clap::Error::raw(
                        ErrorKind::MissingRequiredArgument,
                        "missing max-output-log-lines",
                    )
                })?,
            command: matches
                .try_remove_many::<OsString>("command")
                .map_err(map_err)?
                .map(Iterator::collect)
                .unwrap_or_default(),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
