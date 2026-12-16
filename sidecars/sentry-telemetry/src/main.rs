#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use ord_sentry_sidecar::cli::Cli;

fn main() -> ExitCode {
    ord_sentry_sidecar::execute(Cli::parse())
}
