//! The `pqvcs-sign` binary: parses arguments and maps each command's result to
//! an exit status: 0 success, 1 any failed operation, 2 usage errors, which
//! `clap` reports itself (Requirement 9.9).

// No panics on input data (Requirements 1.5, 16.2). Tests may unwrap and index.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand};
use pqvcs_sign::keys::{self, KeyArgs};
use pqvcs_sign::setup_ci::{self, KeygenArgs, SetupCiArgs};
use pqvcs_sign::sign::{self, SignArgs};
use pqvcs_sign::verify::{self, InspectArgs, VerifyArgs};
use pqvcs_sign::version::{self, VersionArgs};
use pqvcs_sign::{errln, output, ToolError};

/// Signs release files and CI artifacts with post-quantum signatures, and
/// verifies them against Key_IDs a project publishes.
#[derive(Debug, Parser)]
#[command(
    name = "pqvcs-sign",
    disable_version_flag = true,
    arg_required_else_help = true
)]
struct Cli {
    /// Print the version, the build kind and the composite algorithm ID.
    #[arg(short = 'V', long)]
    version: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sign files: writes <file>.pqsig for each one.
    Sign(SignArgs),
    /// Verify a file against Key_IDs the project publishes.
    Verify(VerifyArgs),
    /// Show what a .pqsig file says, without verifying anything.
    Inspect(InspectArgs),
    /// Show the Key_ID and profile this computer would sign with.
    Key(KeyArgs),
    /// Create a CI signing key and save it as a GitHub Actions secret.
    SetupCi(SetupCiArgs),
    /// Write a new CI signing key to a new file.
    Keygen(KeygenArgs),
    /// Identify this Ordinality signing binary.
    Version(VersionArgs),
}

fn run(command: &Command) -> Result<(), ToolError> {
    match command {
        Command::Sign(a) => sign::sign(a),
        Command::Verify(a) => verify::verify(a),
        Command::Inspect(a) => verify::inspect(a),
        Command::Key(a) => keys::key(a),
        Command::SetupCi(a) => setup_ci::setup_ci(a),
        Command::Keygen(a) => setup_ci::keygen(a),
        Command::Version(a) => version::version_cmd(a),
    }
}

fn json_command(command: &Command) -> Option<&'static str> {
    match command {
        Command::Key(args) if args.json => Some("key"),
        Command::Version(args) if args.json => Some("version"),
        _ => None,
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match (&cli.command, cli.version) {
        (None, true) => version::version(),
        (Some(command), false) => run(command),
        // Both exit with status 2.
        (Some(_), true) => Cli::command()
            .error(
                ErrorKind::ArgumentConflict,
                "--version can't be combined with a command",
            )
            .exit(),
        (None, false) => Cli::command()
            .error(ErrorKind::MissingSubcommand, "a command is required")
            .exit(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // Whoever read the output stopped reading (`| head`): a clean exit.
        Err(e) if output::is_closed_stdout(&e) => ExitCode::SUCCESS,
        // Requirement 9.8: one typed reason, on standard error.
        Err(e) if matches!(cli.command, Some(Command::Verify(_))) => {
            errln!("pqvcs-sign: verification failed: {e}");
            ExitCode::FAILURE
        }
        Err(e) => {
            if let Some(command) = cli.command.as_ref().and_then(json_command) {
                errln!(
                    "{}",
                    pqvcs_cli_common::json::error_envelope(
                        command,
                        e.stable_kind(),
                        &e.to_string(),
                    )
                    .trim_end()
                );
            } else {
                errln!("pqvcs-sign: {e}");
            }
            ExitCode::FAILURE
        }
    }
}
