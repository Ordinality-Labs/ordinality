//! Argument parsing and top-level command dispatch shared by the `ord` and
//! `ord-fault` binaries.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Args, Parser, Subcommand};

use crate::commands::agent::{self, AgentArgs, AgentCommand};
use crate::commands::apply::{self, ApplyArgs};
use crate::commands::config::{
    self, ConfigCommand, ConfigGetArgs, ConfigListArgs, ConfigPathArgs, ConfigSetArgs,
    ConfigUnsetArgs,
};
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
use crate::commands::{undo_run, verify, RunContext};
use crate::prefs::{self, LayeredPreferences};
use crate::repo::Repo;
use crate::term::{ColorChoice, Presentation, TimeChoice};
use crate::CliError;

/// Global options accepted before or after any `ord` subcommand.
#[derive(Debug, Default, PartialEq, Eq, Args)]
struct GlobalArgs {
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
}

/// Local-first signed, undoable version control with Git colocation,
/// coding-agent attribution, and offline proof verification.
///
/// Early developer preview: runs locally with no remote server or daemon,
/// contacting the network only for `ord git fetch`, `ord git push`, and
/// `ord rehearse --github`. Every change is recorded as a signed operation,
/// and `ord undo` takes it back.
#[derive(Debug, Parser)]
#[command(name = "ord", version = version::CLAP_VERSION, arg_required_else_help = true)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Parser)]
#[command(
    disable_help_flag = true,
    disable_version_flag = true,
    disable_help_subcommand = true
)]
struct LeafParser<T: Args> {
    #[command(flatten)]
    args: T,
}

#[derive(Debug, Parser)]
#[command(
    disable_help_flag = true,
    disable_version_flag = true,
    disable_help_subcommand = true
)]
struct NestedParser<S: Subcommand> {
    #[command(subcommand)]
    subcommand: S,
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
    /// Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository.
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

fn run_fast_path(fast: FastPath) -> (Result<(), CliError>, Option<&'static str>) {
    match fast {
        FastPath::Version { json } => (
            version::version(&VersionArgs { json }),
            json.then_some("version"),
        ),
        FastPath::Status => (
            RunContext::current().and_then(|ctx| {
                let presentation = Presentation::resolve(ColorChoice::Auto, false, None, false);
                status::status(&StatusArgs::default(), &ctx.with_presentation(presentation))
            }),
            None,
        ),
        FastPath::ConfigList { json } => (
            RunContext::current().and_then(|ctx| {
                config::config(
                    &ConfigCommand::List(ConfigListArgs {
                        global: false,
                        local: false,
                        json,
                    }),
                    &ctx,
                )
            }),
            json.then_some("config list"),
        ),
        FastPath::ConfigPath { json } => (
            RunContext::current().and_then(|ctx| {
                config::config(
                    &ConfigCommand::Path(ConfigPathArgs {
                        global: false,
                        local: false,
                        json,
                    }),
                    &ctx,
                )
            }),
            json.then_some("config path"),
        ),
    }
}

fn run(cli: &Cli) -> Result<(), CliError> {
    if let Command::Version(a) = &cli.command {
        if cli.global.change_dir.is_empty() && cli.global.repository.is_none() {
            return version::version(a);
        }
    }
    let presentation = Presentation::resolve(
        cli.global.color,
        cli.global.no_pager,
        cli.global.time,
        json_command(&cli.command).is_some(),
    );
    let ctx = RunContext::resolve(&cli.global.change_dir, cli.global.repository.as_deref())?
        .with_presentation(presentation);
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
        Command::Version(a) => version::version(a),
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
        if text == "--no-pager" {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" || text == "--time" {
            if raw_args.get(idx.saturating_add(1)).is_some() {
                idx = idx.saturating_add(2);
                continue;
            }
            return Ok(raw_args);
        }
        if text.starts_with("--color=") || text.starts_with("--time=") {
            idx = idx.saturating_add(1);
            continue;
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

fn finish_exit(
    result: Result<(), CliError>,
    json_cmd: Option<&'static str>,
    is_proof_verify: bool,
) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if let CliError::ProofCreate { exit_code } = &e {
                return ExitCode::from(*exit_code);
            }
            if let CliError::ProofVerify { output, exit_code } = &e {
                print!("{output}");
                return ExitCode::from(*exit_code);
            }
            if is_proof_verify && matches!(e, CliError::Io { .. }) {
                eprintln!("ord: {e}");
                return ExitCode::from(74);
            }
            if let Some(command) = json_cmd {
                eprintln!("{}", crate::json::error(command, &e).trim_end());
            } else {
                eprintln!("ord: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct LeadingDispatch<'a> {
    global: GlobalArgs,
    cmd_idx: usize,
    cmd_name: &'a str,
}

fn parse_color_choice(val: &str) -> Option<ColorChoice> {
    match val {
        "auto" => Some(ColorChoice::Auto),
        "always" => Some(ColorChoice::Always),
        "never" => Some(ColorChoice::Never),
        _ => None,
    }
}

fn parse_time_choice(val: &str) -> Option<TimeChoice> {
    match val {
        "relative" => Some(TimeChoice::Relative),
        "utc" => Some(TimeChoice::Utc),
        _ => None,
    }
}

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.to_str().is_some_and(|s| s.starts_with('-'))
}

fn scan_leading_args(args: &[OsString]) -> Option<LeadingDispatch<'_>> {
    let mut change_dir: Vec<PathBuf> = Vec::new();
    let mut repository: Option<PathBuf> = None;
    let mut color: Option<ColorChoice> = None;
    let mut no_pager = false;
    let mut time: Option<TimeChoice> = None;
    let mut idx: usize = 1;

    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if text == "--" || text == "-h" || text == "--help" || text == "-V" || text == "--version" {
            return None;
        }
        if text == "-C" {
            let dir = args.get(idx.saturating_add(1))?;
            if is_hyphen_prefixed(dir) {
                return None;
            }
            change_dir.push(PathBuf::from(dir));
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-C") {
            if !rest.is_empty() {
                if rest.starts_with('-') {
                    return None;
                }
                change_dir.push(PathBuf::from(rest));
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text == "-R" || text == "--repository" {
            if repository.is_some() {
                return None;
            }
            let dir = args.get(idx.saturating_add(1))?;
            if is_hyphen_prefixed(dir) {
                return None;
            }
            repository = Some(PathBuf::from(dir));
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("--repository=") {
            if repository.is_some() {
                return None;
            }
            repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-R") {
            if !rest.is_empty() {
                if repository.is_some() || rest.starts_with('-') {
                    return None;
                }
                repository = Some(PathBuf::from(rest));
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text == "--no-pager" {
            if no_pager {
                return None;
            }
            no_pager = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            if color.is_some() {
                return None;
            }
            let val = args.get(idx.saturating_add(1))?.to_str()?;
            color = Some(parse_color_choice(val)?);
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(val) = text.strip_prefix("--color=") {
            if color.is_some() {
                return None;
            }
            color = Some(parse_color_choice(val)?);
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--time" {
            if time.is_some() {
                return None;
            }
            let val = args.get(idx.saturating_add(1))?.to_str()?;
            time = Some(parse_time_choice(val)?);
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(val) = text.strip_prefix("--time=") {
            if time.is_some() {
                return None;
            }
            time = Some(parse_time_choice(val)?);
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        if (!change_dir.is_empty() && repository.is_some()) || text == "help" {
            return None;
        }
        return Some(LeadingDispatch {
            global: GlobalArgs {
                change_dir,
                repository,
                color: color.unwrap_or(ColorChoice::Auto),
                no_pager,
                time,
            },
            cmd_idx: idx,
            cmd_name: text,
        });
    }

    None
}

fn tail_contains_global_or_help_flag(tail: &[OsString]) -> bool {
    for arg in tail {
        let Some(text) = arg.to_str() else {
            return true;
        };
        if text == "--" {
            break;
        }
        if text == "-h"
            || text == "--help"
            || text == "-C"
            || text.starts_with("-C")
            || text == "-R"
            || text.starts_with("-R")
            || text == "--repository"
            || text.starts_with("--repository=")
            || text == "--color"
            || text.starts_with("--color=")
            || text == "--no-pager"
            || text == "--time"
            || text.starts_with("--time=")
        {
            return true;
        }
    }
    false
}

fn parse_leaf_args<T: Args>(bin: &OsStr, tail: &[OsString]) -> Option<T> {
    LeafParser::<T>::try_parse_from(
        std::iter::once(bin).chain(tail.iter().map(OsString::as_os_str)),
    )
    .ok()
    .map(|parsed| parsed.args)
}

fn parse_nested_command<S: Subcommand>(bin: &OsStr, tail: &[OsString]) -> Option<S> {
    NestedParser::<S>::try_parse_from(
        std::iter::once(bin).chain(tail.iter().map(OsString::as_os_str)),
    )
    .ok()
    .map(|parsed| parsed.subcommand)
}

fn parse_config_command(bin: &OsStr, tail: &[OsString]) -> Option<ConfigCommand> {
    let sub = tail.first()?.to_str()?;
    let rest = tail.get(1..)?;
    match sub {
        "list" => parse_leaf_args::<ConfigListArgs>(bin, rest).map(ConfigCommand::List),
        "get" => parse_leaf_args::<ConfigGetArgs>(bin, rest).map(ConfigCommand::Get),
        "set" => parse_leaf_args::<ConfigSetArgs>(bin, rest).map(ConfigCommand::Set),
        "unset" => parse_leaf_args::<ConfigUnsetArgs>(bin, rest).map(ConfigCommand::Unset),
        "path" => parse_leaf_args::<ConfigPathArgs>(bin, rest).map(ConfigCommand::Path),
        _ => None,
    }
}

fn parse_subcommand(cmd_name: &str, bin: &OsStr, tail: &[OsString]) -> Option<Command> {
    match cmd_name {
        "init" => parse_leaf_args::<InitArgs>(bin, tail).map(Command::Init),
        "status" => parse_leaf_args::<StatusArgs>(bin, tail).map(Command::Status),
        "diff" => parse_leaf_args::<DiffArgs>(bin, tail).map(Command::Diff),
        "save" => parse_leaf_args::<SaveArgs>(bin, tail).map(Command::Save),
        "rebase" => parse_leaf_args::<RebaseArgs>(bin, tail).map(Command::Rebase),
        "merge" => parse_leaf_args::<MergeArgs>(bin, tail).map(Command::Merge),
        "duplicate" => parse_leaf_args::<DuplicateArgs>(bin, tail).map(Command::Duplicate),
        "resolve" => parse_leaf_args::<ResolveArgs>(bin, tail).map(Command::Resolve),
        "restore" => parse_leaf_args::<RestoreArgs>(bin, tail).map(Command::Restore),
        "apply" => parse_leaf_args::<ApplyArgs>(bin, tail).map(Command::Apply),
        "undo" => parse_leaf_args::<UndoArgs>(bin, tail).map(Command::Undo),
        "redo" => parse_leaf_args::<RedoArgs>(bin, tail).map(Command::Redo),
        "log" => parse_leaf_args::<LogArgs>(bin, tail).map(Command::Log),
        "evolog" => parse_leaf_args::<EvologArgs>(bin, tail).map(Command::Evolog),
        "op" => parse_nested_command::<OpCommand>(bin, tail).map(Command::Op),
        "who" => parse_leaf_args::<WhoArgs>(bin, tail).map(Command::Who),
        "verify" => parse_leaf_args::<VerifyArgs>(bin, tail).map(Command::Verify),
        "provenance" => parse_leaf_args::<ProvenanceArgs>(bin, tail).map(Command::Provenance),
        "gc" => parse_leaf_args::<GcArgs>(bin, tail).map(Command::Gc),
        "config" => parse_config_command(bin, tail).map(Command::Config),
        "proof" => parse_nested_command::<ProofCommand>(bin, tail).map(Command::Proof),
        "version" => parse_leaf_args::<VersionArgs>(bin, tail).map(Command::Version),
        "agent" => parse_leaf_args::<AgentArgs>(bin, tail).map(Command::Agent),
        "hosted" => parse_nested_command::<HostedCommand>(bin, tail)
            .map(|cmd| Command::Hosted(Box::new(cmd))),
        "git" => parse_nested_command::<GitCommand>(bin, tail).map(Command::Git),
        "file" => parse_nested_command::<FileCommand>(bin, tail).map(Command::File),
        "blame" => parse_leaf_args::<FileAnnotateArgs>(bin, tail).map(Command::Blame),
        "tag" => parse_nested_command::<TagCommand>(bin, tail).map(Command::Tag),
        "key" => parse_nested_command::<KeyCommand>(bin, tail).map(Command::Key),
        "rehearse" => parse_nested_command::<RehearseCommand>(bin, tail).map(Command::Rehearse),
        _ => None,
    }
}

fn try_parse_lazy(args: &[OsString]) -> Option<Cli> {
    let bin = args.first()?.as_os_str();
    let leading = scan_leading_args(args)?;
    let tail = args.get(leading.cmd_idx.saturating_add(1)..)?;
    if tail_contains_global_or_help_flag(tail) {
        return None;
    }
    let command = parse_subcommand(leading.cmd_name, bin, tail)?;
    Some(Cli {
        global: leading.global,
        command,
    })
}

/// Parse command-line arguments and execute the requested `ord` subcommand,
/// returning the process exit code (0 success, 1 failure, 2 usage error).
pub fn run_binary() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if let Some(rest) = raw_args.get(1..) {
        if let Some(fast) = match_fast_path(rest) {
            let (result, json_cmd) = run_fast_path(fast);
            return finish_exit(result, json_cmd, false);
        }
    }

    let expanded_args = match expand_cli_aliases(raw_args) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("ord: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cli = try_parse_lazy(&expanded_args).unwrap_or_else(|| Cli::parse_from(expanded_args));
    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli.command);
    finish_exit(run(&cli), json_cmd, is_proof_verify)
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
    fn lazy_dispatch_parses_global_flags_and_selected_subcommand() {
        let parsed = try_parse_lazy(&os_args(&["ord", "config", "get", "format", "--json"]))
            .expect("config get --json should use lazy parser");
        assert_eq!(parsed.global, GlobalArgs::default());
        match parsed.command {
            Command::Config(ConfigCommand::Get(args)) => {
                assert_eq!(args.key, "format");
                assert!(args.json);
                assert!(!args.global);
                assert!(!args.local);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let parsed = try_parse_lazy(&os_args(&["ord", "-C", ".", "version", "--json"]))
            .expect("-C . version --json should use lazy parser");
        assert_eq!(parsed.global.change_dir, vec![PathBuf::from(".")]);
        assert!(parsed.global.repository.is_none());
        match parsed.command {
            Command::Version(args) => assert!(args.json),
            other => panic!("unexpected command: {other:?}"),
        }

        let parsed = try_parse_lazy(&os_args(&[
            "ord",
            "-C",
            "a",
            "-Cb",
            "--no-pager",
            "--color=never",
            "--time",
            "utc",
            "status",
            "--json",
        ]))
        .expect("flagged status --json should use lazy parser");
        assert_eq!(
            parsed.global,
            GlobalArgs {
                change_dir: vec![PathBuf::from("a"), PathBuf::from("b")],
                repository: None,
                color: ColorChoice::Never,
                no_pager: true,
                time: Some(TimeChoice::Utc),
            }
        );
        match parsed.command {
            Command::Status(args) => assert!(args.json),
            other => panic!("unexpected command: {other:?}"),
        }

        let parsed = try_parse_lazy(&os_args(&[
            "ord",
            "--repository=repo",
            "--color",
            "always",
            "--time=relative",
            "tag",
            "list",
            "--json",
        ]))
        .expect("flagged tag list --json should use lazy parser");
        assert_eq!(
            parsed.global,
            GlobalArgs {
                change_dir: Vec::new(),
                repository: Some(PathBuf::from("repo")),
                color: ColorChoice::Always,
                no_pager: false,
                time: Some(TimeChoice::Relative),
            }
        );
        match parsed.command {
            Command::Tag(TagCommand::List(args)) => assert!(args.json),
            other => panic!("unexpected command: {other:?}"),
        }

        // `--help` / `-h` after `--` belongs to the wrapped command, not ord.
        let parsed = try_parse_lazy(&os_args(&[
            "ord",
            "agent",
            "--",
            "echo",
            "-h",
            "--no-pager",
        ]))
        .expect("agent command after -- should use lazy parser");
        match parsed.command {
            Command::Agent(args) => {
                assert!(args.subcommand.is_none());
                assert_eq!(args.command, os_args(&["echo", "-h", "--no-pager"]));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn lazy_dispatch_falls_back_for_help_conflicts_trailing_globals_and_errors() {
        for args in [
            &["ord"][..],
            &["ord", "-h"],
            &["ord", "--help"],
            &["ord", "help"],
            &["ord", "help", "status"],
            &["ord", "-V"],
            &["ord", "--version"],
            &["ord", "-C", ".", "--version"],
            &["ord", "status", "--help"],
            &["ord", "status", "-h"],
            &["ord", "config", "--help"],
            &["ord", "config", "get", "--help"],
            &["ord", "config", "help", "get"],
            &["ord", "-C", ".", "-R", ".", "status"],
            &["ord", "-C", ".", "--repository=.", "status"],
            &["ord", "-R", "a", "-R", "b", "status"],
            &["ord", "--no-pager", "--no-pager", "status"],
            &["ord", "--color", "auto", "--color", "never", "status"],
            &["ord", "--color", "invalid", "status"],
            &["ord", "--time", "invalid", "status"],
            &["ord", "-C", "-R", "status"],
            &["ord", "--unknown-flag", "status"],
            &["ord", "no-such-command"],
            &["ord", "status", "--no-such-flag"],
            &["ord", "status", "-V"],
            &["ord", "status", "--no-pager"],
            &["ord", "status", "-C", "."],
            &["ord", "config", "set", "core.editor", "--no-pager"],
            &["ord", "config", "get"],
            &["ord", "agent", "--name", "bot"],
        ] {
            assert!(
                try_parse_lazy(&os_args(args)).is_none(),
                "expected fallback to Cli::parse_from for {args:?}"
            );
        }
    }
}
