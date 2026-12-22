//! The `ord` binary: parses arguments and maps each command's result to an
//! exit status: 0 success, 1 any failed operation, 2 usage errors, which
//! `clap` reports itself (Requirement 18.1).

// No panics on input data (Requirements 1.2, 18.2). Tests may unwrap and index.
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
#![deny(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser, Subcommand};
use pqvcs_cli::commands::agent::{self, AgentArgs, AgentCommand};
use pqvcs_cli::commands::config::{self, ConfigCommand};
use pqvcs_cli::commands::duplicate::{self, DuplicateArgs};
use pqvcs_cli::commands::file::{self, FileAnnotateArgs, FileCommand};
use pqvcs_cli::commands::git::{self, GitCommand};
use pqvcs_cli::commands::hosted::{self, HostedCommand};
use pqvcs_cli::commands::init::{self, InitArgs};
use pqvcs_cli::commands::log::{self, LogArgs};
use pqvcs_cli::commands::merge::{self, MergeArgs};
use pqvcs_cli::commands::proof_show::{self, ProofCommand};
use pqvcs_cli::commands::rebase::{self, RebaseArgs};
use pqvcs_cli::commands::resolve::{self, ResolveArgs};
use pqvcs_cli::commands::restore::{self, RestoreArgs};
use pqvcs_cli::commands::save::{self, SaveArgs};
use pqvcs_cli::commands::tag::{self, TagCommand};
use pqvcs_cli::commands::undo::{self, UndoArgs};
use pqvcs_cli::commands::verify::VerifyArgs;
use pqvcs_cli::commands::version::{self, VersionArgs};
use pqvcs_cli::commands::who::{self, WhoArgs};
use pqvcs_cli::commands::{status, undo_run, verify, RunContext};
use pqvcs_cli::prefs::{self, LayeredPreferences};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::term::{ColorChoice, Presentation, TimeChoice};
use pqvcs_cli::CliError;

/// Local-first signed, undoable version control with Git colocation,
/// coding-agent attribution, and offline proof verification.
///
/// Early developer preview: runs entirely locally with no remote server
/// or daemon. Every change is recorded as a signed operation, and
/// `ord undo` takes it back.
#[derive(Debug, Parser)]
#[command(name = "ord", arg_required_else_help = true)]
struct Cli {
    /// Run as if ord was started in <PATH> instead of the current directory.
    /// May be repeated; each path is resolved relative to the previous one.
    #[arg(
        short = 'C',
        value_name = "PATH",
        global = true,
        action = ArgAction::Append,
        conflicts_with = "repository"
    )]
    change_dir: Vec<PathBuf>,
    /// Path to the repository to operate on without changing external path resolution.
    #[arg(
        short = 'R',
        long = "repository",
        value_name = "PATH",
        global = true,
        conflicts_with = "change_dir"
    )]
    repository: Option<PathBuf>,
    /// When to emit ANSI color in human-readable output.
    #[arg(
        long = "color",
        value_enum,
        default_value_t = ColorChoice::Auto,
        value_name = "WHEN",
        global = true
    )]
    color: ColorChoice,
    /// Write output directly to standard output without spawning a pager.
    #[arg(long = "no-pager", global = true)]
    no_pager: bool,
    /// Timestamp format for human-readable output (defaults to relative on interactive terminals).
    #[arg(long = "time", value_enum, value_name = "FORMAT", global = true)]
    time: Option<TimeChoice>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a repository in the current or target directory.
    Init(InitArgs),
    /// Show what changed in the working copy.
    Status,
    /// Describe the current change and start a new one.
    Save(SaveArgs),
    /// Rebase revisions onto a new destination, preserving conflicts.
    Rebase(RebaseArgs),
    /// Merge two or more revisions into a multi-parent change.
    Merge(MergeArgs),
    /// Copy revisions with new Change_IDs, optionally onto a new destination.
    Duplicate(DuplicateArgs),
    /// Inspect and resolve working-copy conflicts.
    Resolve(ResolveArgs),
    /// Take files back from another revision.
    Restore(RestoreArgs),
    /// Take back the last step, files included.
    Undo(UndoArgs),
    /// List revisions or operations.
    Log(LogArgs),
    /// Show this computer's key, or who changed a path.
    Who(WhoArgs),
    /// Check the whole repository offline.
    Verify(VerifyArgs),
    /// Inspect or update repository configuration in `.sor/config`.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Create, warrant, verify, protect, or show proof bundles.
    #[command(subcommand)]
    Proof(ProofCommand),
    /// Identify this Ordinality binary.
    Version(VersionArgs),
    /// Run a command (a coding agent) under its own key.
    Agent(AgentArgs),
    /// Manage local-only enrollment pins, signed policies, and sync gates (no remote server).
    ///
    /// These subcommands manage local pins and policy state and never contact a remote host.
    #[command(subcommand)]
    Hosted(Box<HostedCommand>),
    /// Set up or sync a colocated Git repository.
    #[command(subcommand)]
    Git(GitCommand),
    /// Inspect files at any revision without modifying the working copy.
    #[command(subcommand)]
    File(FileCommand),
    /// Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`).
    Blame(FileAnnotateArgs),
    /// Create, list, or delete lightweight tags.
    #[command(subcommand)]
    Tag(TagCommand),
}

fn run(cli: &Cli) -> Result<(), CliError> {
    let presentation = Presentation::resolve(
        cli.color,
        cli.no_pager,
        cli.time,
        json_command(&cli.command).is_some(),
    );
    let ctx = RunContext::resolve(&cli.change_dir, cli.repository.as_deref())?
        .with_presentation(presentation);
    match &cli.command {
        Command::Init(a) => init::init(a, &ctx),
        Command::Status => status::status(&ctx),
        Command::Save(a) => save::save(a, &ctx),
        Command::Rebase(a) => rebase::rebase(a, &ctx),
        Command::Merge(a) => merge::merge(a, &ctx),
        Command::Duplicate(a) => duplicate::duplicate(a, &ctx),
        Command::Resolve(a) => resolve::resolve(a, &ctx),
        Command::Restore(a) => restore::restore(a, &ctx),
        Command::Undo(a) if a.run.is_some() => undo_run::undo_run(a, &ctx),
        Command::Undo(a) => undo::undo(a, &ctx),
        Command::Log(a) => log::log(a, &ctx),
        Command::Who(a) => who::who(a, &ctx),
        Command::Verify(a) => verify::verify(a, &ctx),
        Command::Config(command) => config::config(command, &ctx),
        Command::Proof(command) => proof_show::proof(command, &ctx),
        Command::Version(a) => version::version(a),
        Command::Agent(a) => agent::agent(a, &ctx),
        Command::Hosted(command) => hosted::hosted(command, &ctx),
        Command::Git(command) => git::git(command, &ctx),
        Command::File(command) => file::file(command, &ctx),
        Command::Blame(a) => file::annotate(a, &ctx),
        Command::Tag(command) => tag::tag(command, &ctx),
    }
}

fn json_command(command: &Command) -> Option<&'static str> {
    match command {
        Command::Version(args) if args.json => Some("version"),
        Command::Verify(args) if args.json => Some("verify"),
        Command::Config(command) => match command {
            ConfigCommand::List(args) if args.json => Some("config list"),
            ConfigCommand::Get(args) if args.json => Some("config get"),
            ConfigCommand::Set(args) if args.json => Some("config set"),
            ConfigCommand::Unset(args) if args.json => Some("config unset"),
            ConfigCommand::Path(args) if args.json => Some("config path"),
            _ => None,
        },
        Command::Proof(ProofCommand::Create(args)) if args.json => Some("proof create"),
        Command::Proof(ProofCommand::Warrant(args)) if args.json => Some("proof warrant"),
        Command::Proof(ProofCommand::Verify(args)) if args.json => Some("proof verify"),
        Command::Proof(ProofCommand::Show(args)) if args.json => Some("proof show"),
        Command::Hosted(command) => match &**command {
            HostedCommand::Preview(args) if args.json => Some("hosted preview"),
            HostedCommand::Status(args) if args.json => Some("hosted status"),
            HostedCommand::PolicyImport(args) if args.json => Some("hosted policy-import"),
            _ => None,
        },
        Command::Git(GitCommand::Mapping(args)) if args.json => Some("git mapping"),
        Command::File(command) => match command {
            FileCommand::Annotate(args) if args.json => Some("file annotate"),
            FileCommand::List(args) if args.json => Some("file list"),
            FileCommand::Search(args) if args.json => Some("file search"),
            _ => None,
        },
        Command::Blame(args) if args.json => Some("file annotate"),
        Command::Tag(TagCommand::List(args)) if args.json => Some("tag list"),
        Command::Agent(args) => match &args.subcommand {
            Some(AgentCommand::List(list_args)) if list_args.json => Some("agent list"),
            Some(AgentCommand::Show(show_args)) if show_args.json => Some("agent show"),
            _ => None,
        },
        _ => None,
    }
}

fn expand_cli_aliases(raw_args: Vec<OsString>) -> Result<Vec<OsString>, CliError> {
    let mut change_dir: Vec<PathBuf> = Vec::new();
    let mut repository: Option<PathBuf> = None;
    let mut idx: usize = 1;

    while let Some(arg) = raw_args.get(idx) {
        let Some(text) = arg.to_str() else {
            break;
        };
        if text == "--" || text == "-h" || text == "--help" || text == "-V" || text == "--version" {
            return Ok(raw_args);
        }
        if text == "-C" {
            if let Some(dir) = raw_args.get(idx.saturating_add(1)) {
                change_dir.push(PathBuf::from(dir));
                idx = idx.saturating_add(2);
                continue;
            }
            return Ok(raw_args);
        }
        if let Some(rest) = text.strip_prefix("-C") {
            if !rest.is_empty() {
                change_dir.push(PathBuf::from(rest));
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text == "-R" || text == "--repository" {
            if let Some(dir) = raw_args.get(idx.saturating_add(1)) {
                repository = Some(PathBuf::from(dir));
                idx = idx.saturating_add(2);
                continue;
            }
            return Ok(raw_args);
        }
        if let Some(rest) = text.strip_prefix("--repository=") {
            repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-R") {
            if !rest.is_empty() {
                repository = Some(PathBuf::from(rest));
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text.starts_with('-') {
            return Ok(raw_args);
        }
        // Found candidate subcommand token at `idx`.
        if prefs::is_builtin_command(text) {
            return Ok(raw_args);
        }
        let repo_dir = if !change_dir.is_empty() && repository.is_some() {
            // Let clap report the conflict between -C and -R.
            return Ok(raw_args);
        } else {
            match RunContext::resolve(&change_dir, repository.as_deref()) {
                Ok(ctx) => Repo::discover_dir(ctx.repo_dir()).ok().flatten(),
                Err(_) => None,
            }
        };
        let layered = LayeredPreferences::load(repo_dir.as_deref())?;
        let aliases = layered.command_aliases();
        let Some(expanded) = prefs::expand_command_alias(text, &aliases)? else {
            return Ok(raw_args);
        };

        let mut out = Vec::with_capacity(
            raw_args
                .len()
                .saturating_sub(1)
                .saturating_add(expanded.len()),
        );
        if let Some(head) = raw_args.get(..idx) {
            out.extend_from_slice(head);
        }
        out.extend(expanded.into_iter().map(OsString::from));
        if let Some(tail) = raw_args.get(idx.saturating_add(1)..) {
            out.extend_from_slice(tail);
        }
        return Ok(out);
    }

    Ok(raw_args)
}

pub fn main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    let expanded_args = match expand_cli_aliases(raw_args) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("ord: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cli = Cli::parse_from(expanded_args);
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if let CliError::ProofCreate { exit_code } = &e {
                return ExitCode::from(*exit_code);
            }
            if let CliError::ProofVerify { output, exit_code } = &e {
                print!("{output}");
                return ExitCode::from(*exit_code);
            }
            if matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)))
                && matches!(e, CliError::Io { .. })
            {
                eprintln!("ord: {e}");
                return ExitCode::from(74);
            }
            if let Some(command) = json_command(&cli.command) {
                eprintln!("{}", pqvcs_cli::json::error(command, &e).trim_end());
            } else {
                eprintln!("ord: {e}");
            }
            ExitCode::FAILURE
        }
    }
}
