use std::ffi::OsString;

use clap::Parser;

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
#[derive(Debug, Parser)]
#[command(
    name = "ord-sentry-sidecar",
    version,
    about,
    after_help = "Example:\n  ord-sentry-sidecar -- target/release/ord status\n\nTelemetry is disabled unless SENTRY_DSN is set to an HTTPS DSN."
)]
pub struct Cli {
    /// Stable low-cardinality Sentry transaction name.
    #[arg(long, value_name = "NAME")]
    pub command_name: Option<String>,

    /// Release attached to events, overriding SENTRY_RELEASE and ORD_RELEASE.
    #[arg(long, value_name = "RELEASE")]
    pub release: Option<String>,

    /// Sentry environment, overriding SENTRY_ENVIRONMENT.
    #[arg(long, value_name = "ENVIRONMENT")]
    pub environment: Option<String>,

    /// Trace sample rate from 0.0 through 1.0; defaults to SENTRY_TRACES_SAMPLE_RATE or 1.0.
    #[arg(long, value_name = "RATE", value_parser = parse_sample_rate)]
    pub traces_sample_rate: Option<f32>,

    /// Include the command line after conservative secret redaction.
    #[arg(long)]
    pub capture_args: bool,

    /// Do not forward output lines or attach output tails to error events.
    #[arg(long)]
    pub no_output_capture: bool,

    /// Maximum bytes kept from each output stream tail for error reports.
    #[arg(long, default_value = "4096", value_parser = parse_tail_bytes)]
    pub output_tail_bytes: usize,

    /// Maximum output lines forwarded from each stream as structured logs.
    #[arg(long, default_value = "100", value_parser = parse_output_log_lines)]
    pub max_output_log_lines: usize,

    /// Command and arguments to execute. Use -- before commands with their own flags.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true, num_args = 1.., value_name = "COMMAND")]
    pub command: Vec<OsString>,
}
