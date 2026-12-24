//! Argument parsing and top-level command dispatch shared by the `ord` and
//! `ord-fault` binaries.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgAction, Parser, Subcommand};

use crate::commands::agent::{self, AgentArgs, AgentCommand};
use crate::commands::apply::{self, ApplyArgs};
use crate::commands::config::{self, ConfigCommand, ConfigListArgs, ConfigPathArgs};
use crate::commands::diff::{self, DiffArgs};
use crate::commands::duplicate::{self, DuplicateArgs};
use crate::commands::evolog::{self, EvologArgs};
use crate::commands::file::{self, FileAnnotateArgs, FileCommand};
use crate::commands::gc::{self, GcArgs};
use crate::commands::git::{self, GitCommand};
use crate::commands::hosted::{self, HostedCommand};
use crate::commands::init::{self, InitArgs};
use crate::commands::key::{self, KeyCommand};
use crate::commands::log::{self, LogArgs};
use crate::commands::merge::{self, MergeArgs};
use crate::commands::op::{self, OpCommand};
use crate::commands::proof_show::{self, ProofCommand};
use crate::commands::provenance::{self, ProvenanceArgs, ProvenanceFormat};
use crate::commands::rebase::{self, RebaseArgs};
use crate::commands::redo::{self, RedoArgs};
use crate::commands::rehearse::{self, RehearseCommand};
use crate::commands::resolve::{self, ResolveArgs};
use crate::commands::restore::{self, RestoreArgs};
use crate::commands::save::{self, SaveArgs};
use crate::commands::status::{self, StatusArgs};
use crate::commands::tag::{self, TagCommand};
use crate::commands::undo::{self, UndoArgs};
use crate::commands::verify::VerifyArgs;
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::{self, WhoArgs};
use crate::commands::{undo_run, verify, OutputBuffer, RunContext};
use crate::prefs::{self, LayeredPreferences};
use crate::repo::Repo;
use crate::term::{ColorChoice, Presentation, TimeChoice};
use crate::CliError;

/// Local-first signed, undoable version control with Git colocation,
/// coding-agent attribution, and offline proof verification.
///
/// Early developer preview: runs entirely locally with no remote server
/// or daemon. Every change is recorded as a signed operation, and
/// `ord undo` takes it back.
#[derive(Debug, Parser)]
#[command(name = "ord", version = version::CLAP_VERSION, arg_required_else_help = true)]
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
    Status(StatusArgs),
    /// Show line-level changes in the working copy or between revisions.
    Diff(DiffArgs),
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
    /// Apply unified diff patches to the working copy.
    Apply(ApplyArgs),
    /// Take back the last step, files included.
    Undo(UndoArgs),
    /// Redo the last undone step, files included.
    Redo(RedoArgs),
    /// List revisions or operations.
    Log(LogArgs),
    /// Show the predecessor evolution history of a change.
    Evolog(EvologArgs),
    /// Inspect signed operations and compare repository views between operations.
    #[command(subcommand)]
    Op(OpCommand),
    /// Show this computer's key, or who changed a path.
    Who(WhoArgs),
    /// Check the whole repository offline.
    Verify(VerifyArgs),
    /// Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline).
    Provenance(ProvenanceArgs),
    /// Pack loose objects into compressed packfiles and clean up stale files.
    Gc(GcArgs),
    /// Inspect or update repository configuration in `.ord/config`.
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
    /// Export, list, label, and manage local trust for signer keys.
    #[command(subcommand)]
    Key(KeyCommand),
    /// Rehearse integrating several candidates without changing anything.
    #[command(subcommand)]
    Rehearse(RehearseCommand),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastPath {
    Version { json: bool },
    Status,
    ConfigList { json: bool },
    ConfigPath { json: bool },
}

fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    match args {
        [a] if a.as_os_str() == OsStr::new("version")
            || a.as_os_str() == OsStr::new("--version")
            || a.as_os_str() == OsStr::new("-V") =>
        {
            Some(FastPath::Version { json: false })
        }
        [a, b]
            if a.as_os_str() == OsStr::new("version") && b.as_os_str() == OsStr::new("--json") =>
        {
            Some(FastPath::Version { json: true })
        }
        [a] if a.as_os_str() == OsStr::new("status") => Some(FastPath::Status),
        [a, b] if a.as_os_str() == OsStr::new("config") && b.as_os_str() == OsStr::new("list") => {
            Some(FastPath::ConfigList { json: false })
        }
        [a, b, c]
            if a.as_os_str() == OsStr::new("config")
                && b.as_os_str() == OsStr::new("list")
                && c.as_os_str() == OsStr::new("--json") =>
        {
            Some(FastPath::ConfigList { json: true })
        }
        [a, b] if a.as_os_str() == OsStr::new("config") && b.as_os_str() == OsStr::new("path") => {
            Some(FastPath::ConfigPath { json: false })
        }
        [a, b, c]
            if a.as_os_str() == OsStr::new("config")
                && b.as_os_str() == OsStr::new("path")
                && c.as_os_str() == OsStr::new("--json") =>
        {
            Some(FastPath::ConfigPath { json: true })
        }
        _ => None,
    }
}

fn run_fast_path(fast: FastPath, ctx: &RunContext) -> (Result<(), CliError>, Option<&'static str>) {
    match fast {
        FastPath::Version { json } => (
            version::version(&VersionArgs { json }, ctx),
            json.then_some("version"),
        ),
        FastPath::Status => {
            let presentation = Presentation::resolve_with_tty(
                ColorChoice::Auto,
                false,
                None,
                false,
                ctx.stdout_is_terminal(),
            );
            (
                status::status(
                    &StatusArgs::default(),
                    &ctx.clone().with_presentation(presentation),
                ),
                None,
            )
        }
        FastPath::ConfigList { json } => (
            config::config(
                &ConfigCommand::List(ConfigListArgs {
                    global: false,
                    local: false,
                    json,
                }),
                ctx,
            ),
            json.then_some("config list"),
        ),
        FastPath::ConfigPath { json } => (
            config::config(
                &ConfigCommand::Path(ConfigPathArgs {
                    global: false,
                    local: false,
                    json,
                }),
                ctx,
            ),
            json.then_some("config path"),
        ),
    }
}

fn run_with_sinks(
    cli: &Cli,
    caller_cwd: Option<&Path>,
    sinks: Option<(OutputBuffer, OutputBuffer)>,
) -> Result<(), CliError> {
    if let Command::Version(a) = &cli.command {
        if cli.change_dir.is_empty() && cli.repository.is_none() {
            let base = match caller_cwd {
                Some(cwd) => RunContext::resolve_from(cwd, &[], None)?,
                None => RunContext::current()?,
            };
            let ctx = match sinks {
                Some((stdout, stderr)) => base.with_output_buffers(stdout, stderr),
                None => base,
            };
            return version::version(a, &ctx);
        }
    }
    let resolved = match caller_cwd {
        Some(cwd) => RunContext::resolve_from(cwd, &cli.change_dir, cli.repository.as_deref())?,
        None => RunContext::resolve(&cli.change_dir, cli.repository.as_deref())?,
    };
    let ctx = match sinks {
        Some((stdout, stderr)) => resolved.with_output_buffers(stdout, stderr),
        None => resolved,
    };
    let presentation = Presentation::resolve_with_tty(
        cli.color,
        cli.no_pager,
        cli.time,
        json_command(&cli.command).is_some(),
        ctx.stdout_is_terminal(),
    );
    let ctx = ctx.with_presentation(presentation);
    match &cli.command {
        Command::Init(a) => init::init(a, &ctx),
        Command::Status(a) => status::status(a, &ctx),
        Command::Diff(a) => diff::diff(a, &ctx),
        Command::Save(a) => save::save(a, &ctx),
        Command::Rebase(a) => rebase::rebase(a, &ctx),
        Command::Merge(a) => merge::merge(a, &ctx),
        Command::Duplicate(a) => duplicate::duplicate(a, &ctx),
        Command::Resolve(a) => resolve::resolve(a, &ctx),
        Command::Restore(a) => restore::restore(a, &ctx),
        Command::Apply(a) => apply::apply(a, &ctx),
        Command::Undo(a) if a.run.is_some() => undo_run::undo_run(a, &ctx),
        Command::Undo(a) => undo::undo(a, &ctx),
        Command::Redo(a) => redo::redo(a, &ctx),
        Command::Log(a) => log::log(a, &ctx),
        Command::Evolog(a) => evolog::evolog(a, &ctx),
        Command::Op(command) => op::op(command, &ctx),
        Command::Who(a) => who::who(a, &ctx),
        Command::Verify(a) => verify::verify(a, &ctx),
        Command::Provenance(a) => provenance::provenance(a, &ctx),
        Command::Gc(a) => gc::gc(a, &ctx),
        Command::Config(command) => config::config(command, &ctx),
        Command::Proof(command) => proof_show::proof(command, &ctx),
        Command::Version(a) => version::version(a, &ctx),
        Command::Agent(a) => agent::agent(a, &ctx),
        Command::Hosted(command) => hosted::hosted(command, &ctx),
        Command::Git(command) => git::git(command, &ctx),
        Command::File(command) => file::file(command, &ctx),
        Command::Blame(a) => file::annotate(a, &ctx),
        Command::Tag(command) => tag::tag(command, &ctx),
        Command::Key(command) => key::key(command, &ctx),
        Command::Rehearse(command) => rehearse::rehearse(command, &ctx),
    }
}

fn json_command(command: &Command) -> Option<&'static str> {
    match command {
        Command::Apply(args) if args.json => Some("apply"),
        Command::Status(args) if args.json => Some("status"),
        Command::Diff(args) if args.json => Some("diff"),
        Command::Evolog(args) if args.json => Some("evolog"),
        Command::Op(command) => match command {
            OpCommand::Log(args) if args.json => Some("op log"),
            OpCommand::Show(args) if args.json => Some("op show"),
            OpCommand::Diff(args) if args.json => Some("op diff"),
            _ => None,
        },
        Command::Version(args) if args.json => Some("version"),
        Command::Verify(args) if args.json => Some("verify"),
        Command::Provenance(args) if args.format == ProvenanceFormat::Json => Some("provenance"),
        Command::Gc(args) if args.json => Some("gc"),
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
        Command::Key(KeyCommand::List(args)) if args.json => Some("key list"),
        Command::Rehearse(RehearseCommand::Inventory(args)) if args.json => {
            Some("rehearse inventory")
        }
        Command::Rehearse(RehearseCommand::Pairs(args)) if args.json => Some("rehearse pairs"),
        Command::Agent(args) => match &args.subcommand {
            Some(AgentCommand::List(list_args)) if list_args.json => Some("agent list"),
            Some(AgentCommand::Show(show_args)) if show_args.json => Some("agent show"),
            Some(AgentCommand::Diff(diff_args)) if diff_args.json => Some("agent diff"),
            Some(AgentCommand::Policy(policy_args)) if policy_args.json => Some("agent policy"),
            Some(AgentCommand::Close(close_args)) if close_args.json => Some("agent close"),
            _ => None,
        },
        _ => None,
    }
}

fn expand_cli_aliases_from(
    caller_cwd: Option<&Path>,
    raw_args: Vec<OsString>,
) -> Result<Vec<OsString>, CliError> {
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
            let resolved = match caller_cwd {
                Some(cwd) => RunContext::resolve_from(cwd, &change_dir, repository.as_deref()),
                None => RunContext::resolve(&change_dir, repository.as_deref()),
            };
            match resolved {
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

fn finish_exit_code(
    result: Result<(), CliError>,
    json_cmd: Option<&'static str>,
    is_proof_verify: bool,
    ctx: &RunContext,
) -> u8 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            if let CliError::ProofCreate { exit_code } = &e {
                return *exit_code;
            }
            if let CliError::ProofVerify { output, exit_code } = &e {
                let _ = ctx.write_stdout(output);
                return *exit_code;
            }
            if is_proof_verify && matches!(e, CliError::Io { .. }) {
                ctx.write_stderr_line(&format!("ord: {e}"));
                return 74;
            }
            if let Some(command) = json_cmd {
                ctx.write_stderr_line(crate::json::error(command, &e).trim_end());
            } else {
                ctx.write_stderr_line(&format!("ord: {e}"));
            }
            1
        }
    }
}

/// Captured result of executing the `ord` CLI in-process via [`run_in_process`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InProcessOutput {
    /// Process-equivalent exit code (0 success, 1 failure, 2 usage error, etc.).
    pub exit_code: i32,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
}

/// Parses `args` (excluding `argv[0]`) and executes the `ord` CLI in-process
/// starting from `caller_cwd`, capturing stdout and stderr without mutating
/// the process working directory or process-wide environment.
pub fn run_in_process<I, S>(caller_cwd: &Path, args: I) -> InProcessOutput
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let stdout_buf = OutputBuffer::new();
    let stderr_buf = OutputBuffer::new();
    let _stderr_guard = pqvcs_cli_core::stderr::bind(stderr_buf.shared_buffer());
    let base_ctx = match RunContext::resolve_from(caller_cwd, &[], None) {
        Ok(ctx) => ctx.with_output_buffers(stdout_buf.clone(), stderr_buf.clone()),
        Err(e) => {
            let msg = format!("ord: {e}\n");
            return InProcessOutput {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: msg.into_bytes(),
            };
        }
    };

    let mut raw_args: Vec<OsString> = vec![OsString::from("ord")];
    raw_args.extend(args.into_iter().map(|a| a.as_ref().to_os_string()));

    if let Some(rest) = raw_args.get(1..) {
        if let Some(fast) = match_fast_path(rest) {
            let (result, json_cmd) = run_fast_path(fast, &base_ctx);
            let code = finish_exit_code(result, json_cmd, false, &base_ctx);
            return InProcessOutput {
                exit_code: i32::from(code),
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
    }

    let expanded_args = match expand_cli_aliases_from(Some(caller_cwd), raw_args) {
        Ok(args) => args,
        Err(e) => {
            base_ctx.write_stderr_line(&format!("ord: {e}"));
            return InProcessOutput {
                exit_code: 1,
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
    };

    let cli = match Cli::try_parse_from(expanded_args) {
        Ok(cli) => cli,
        Err(err) => {
            let exit_code = err.exit_code();
            let rendered = err.to_string();
            if exit_code == 0 {
                let _ = base_ctx.write_stdout(&rendered);
            } else {
                base_ctx.write_stderr(&rendered);
            }
            return InProcessOutput {
                exit_code,
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
    };

    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli.command);
    let result = run_with_sinks(
        &cli,
        Some(caller_cwd),
        Some((stdout_buf.clone(), stderr_buf.clone())),
    );
    let code = finish_exit_code(result, json_cmd, is_proof_verify, &base_ctx);
    InProcessOutput {
        exit_code: i32::from(code),
        stdout: stdout_buf.take_bytes(),
        stderr: stderr_buf.take_bytes(),
    }
}

/// Parse command-line arguments and execute the requested `ord` subcommand,
/// returning the process exit code (0 success, 1 failure, 2 usage error).
pub fn run_binary() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if let Some(rest) = raw_args.get(1..) {
        if let Some(fast) = match_fast_path(rest) {
            let ctx = match RunContext::current() {
                Ok(ctx) => ctx,
                Err(e) => {
                    eprintln!("ord: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let (result, json_cmd) = run_fast_path(fast, &ctx);
            return ExitCode::from(finish_exit_code(result, json_cmd, false, &ctx));
        }
    }

    let expanded_args = match expand_cli_aliases_from(None, raw_args) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("ord: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cli = Cli::parse_from(expanded_args);
    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli.command);
    let ctx = RunContext::current();
    match ctx {
        Ok(ctx) => ExitCode::from(finish_exit_code(
            run_with_sinks(&cli, None, None),
            json_cmd,
            is_proof_verify,
            &ctx,
        )),
        Err(e) => {
            eprintln!("ord: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn fast_path_matches_exact_commands() {
        assert_eq!(
            match_fast_path(&os_args(&["version"])),
            Some(FastPath::Version { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["--version"])),
            Some(FastPath::Version { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["-V"])),
            Some(FastPath::Version { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["version", "--json"])),
            Some(FastPath::Version { json: true })
        );
        assert_eq!(
            match_fast_path(&os_args(&["status"])),
            Some(FastPath::Status)
        );
        assert_eq!(
            match_fast_path(&os_args(&["config", "list"])),
            Some(FastPath::ConfigList { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["config", "list", "--json"])),
            Some(FastPath::ConfigList { json: true })
        );
        assert_eq!(
            match_fast_path(&os_args(&["config", "path"])),
            Some(FastPath::ConfigPath { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["config", "path", "--json"])),
            Some(FastPath::ConfigPath { json: true })
        );
    }

    #[test]
    fn fast_path_falls_through_for_flags_help_and_extra_args() {
        for args in [
            &[][..],
            &["-h"],
            &["--help"],
            &["version", "--help"],
            &["version", "-h"],
            &["version", "--json", "--json"],
            &["--json", "version"],
            &["-C", ".", "version"],
            &["-C", ".", "--version"],
            &["-C", ".", "-V"],
            &["--version", "--extra"],
            &["-V", "--extra"],
            &["-R", ".", "version"],
            &["--repository", ".", "version"],
            &["status", "--help"],
            &["status", "--json"],
            &["-C", ".", "status"],
            &["-R", ".", "status"],
            &["config"],
            &["config", "--help"],
            &["config", "list", "--help"],
            &["config", "list", "--json", "--extra"],
            &["config", "path", "--help"],
            &["config", "get", "format"],
            &["save", "-m", "hi"],
        ] {
            assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn fast_path_rejects_non_utf8_trailing_arg() {
        use std::os::unix::ffi::OsStrExt;
        let bad = OsStr::from_bytes(b"\xff").to_os_string();
        assert_eq!(
            match_fast_path(&[OsString::from("version"), bad.clone()]),
            None
        );
        assert_eq!(
            match_fast_path(&[OsString::from("config"), OsString::from("list"), bad]),
            None
        );
    }

    #[test]
    fn run_in_process_captures_plain_json_and_error_output() {
        let dir = std::env::temp_dir().join(format!("ord-cli-inproc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Plain fast-path command.
        let plain = run_in_process(&dir, ["version"]);
        assert_eq!(plain.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&plain.stdout),
            format!("{}\n", version::VERSION_BANNER)
        );
        assert!(plain.stderr.is_empty());

        // JSON fast-path command.
        let json_out = run_in_process(&dir, ["version", "--json"]);
        assert_eq!(json_out.exit_code, 0);
        let json_text = String::from_utf8_lossy(&json_out.stdout);
        assert!(json_text.contains("\"command\":\"version\""));
        assert!(json_text.contains("\"ok\":true"));
        assert!(json_out.stderr.is_empty());

        // Error in JSON mode goes to stderr with JSON error envelope and exit code 1.
        let err_json = run_in_process(&dir, ["status", "--json"]);
        assert_eq!(err_json.exit_code, 1);
        assert!(err_json.stdout.is_empty());
        let err_text = String::from_utf8_lossy(&err_json.stderr);
        assert!(err_text.contains("\"command\":\"status\""));
        assert!(err_text.contains("\"ok\":false"));

        // Usage error returns exit code 2 on stderr.
        let usage = run_in_process(&dir, ["--not-a-real-flag"]);
        assert_eq!(usage.exit_code, 2);
        assert!(usage.stdout.is_empty());
        assert!(!usage.stderr.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
