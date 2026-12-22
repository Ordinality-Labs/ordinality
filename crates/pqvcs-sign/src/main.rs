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
use pqvcs_sign::json;
use pqvcs_sign::keys::{self, KeyArgs};
use pqvcs_sign::output::{self, OutputMode};
use pqvcs_sign::setup_ci::{self, KeygenArgs, SetupCiArgs};
use pqvcs_sign::sign::{self, SignArgs};
use pqvcs_sign::verify::{self, InspectArgs, VerifyArgs};
use pqvcs_sign::{errln, version, ToolError};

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
    /// Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose.
    #[arg(long, global = true, conflicts_with = "quiet")]
    json: bool,
    /// Suppress standard output on success.
    #[arg(short = 'q', long, global = true, conflicts_with = "json")]
    quiet: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sign files: writes <file>.pqsig for each one.
    Sign(SignArgs),
    /// Verify files against Key_IDs the project publishes.
    Verify(VerifyArgs),
    /// Show what a .pqsig file says, without verifying anything.
    Inspect(InspectArgs),
    /// Show the Key_ID and profile this computer would sign with.
    Key(KeyArgs),
    /// Create a CI signing key and save it as a GitHub Actions secret.
    SetupCi(SetupCiArgs),
    /// Generate a new local or CI signing key and write it to a new file.
    Keygen(KeygenArgs),
}

impl Command {
    fn name(&self) -> &'static str {
        match self {
            Self::Sign(_) => "sign",
            Self::Verify(_) => "verify",
            Self::Inspect(_) => "inspect",
            Self::Key(_) => "key",
            Self::SetupCi(_) => "setup-ci",
            Self::Keygen(_) => "keygen",
        }
    }
}

fn run(command: &Command, mode: OutputMode) -> Result<(), ToolError> {
    match command {
        Command::Sign(a) => sign::sign_with_mode(a, mode),
        Command::Verify(a) => verify::verify_with_mode(a, mode),
        Command::Inspect(a) => verify::inspect_with_mode(a, mode),
        Command::Key(a) => keys::key_with_mode(a, mode),
        Command::SetupCi(a) => setup_ci::setup_ci_with_mode(a, mode),
        Command::Keygen(a) => setup_ci::keygen_with_mode(a, mode),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.json && cli.quiet {
        Cli::command()
            .error(
                ErrorKind::ArgumentConflict,
                "--json can't be combined with --quiet",
            )
            .exit();
    }
    if matches!(cli.command, Some(Command::SetupCi(ref a)) if a.print_secret)
        && (cli.json || cli.quiet)
    {
        Cli::command()
            .error(
                ErrorKind::ArgumentConflict,
                "--print-secret can't be combined with --json or --quiet",
            )
            .exit();
    }
    let mode = if cli.json {
        OutputMode::Json
    } else if cli.quiet {
        OutputMode::Quiet
    } else {
        OutputMode::Human
    };
    let (command_name, result) = match (&cli.command, cli.version) {
        (None, true) => ("version", version::version_with_mode(mode)),
        (Some(command), false) => (command.name(), run(command, mode)),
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
        Err(e) if mode.is_json() => {
            output::write_raw_err(&json::error(command_name, &e));
            ExitCode::FAILURE
        }
        // Batch verification already printed one `NOT VERIFIED <file>: <reason>`
        // line per failed input; print only the summary line without repeating
        // `NOT VERIFIED:`.
        Err(e @ ToolError::BatchVerify { .. }) => {
            errln!("{e}");
            ExitCode::FAILURE
        }
        // Requirement 9.8: one typed reason on standard error for single-file
        // verification failures; pre-verification setup errors fall through to
        // the `pqvcs-sign:` prefix.
        Err(e) if matches!(cli.command, Some(Command::Verify(_))) && !e.is_verify_setup_error() => {
            errln!("NOT VERIFIED: {e}");
            ExitCode::FAILURE
        }
        Err(e) => {
            errln!("pqvcs-sign: {e}");
            ExitCode::FAILURE
        }
    }
}
