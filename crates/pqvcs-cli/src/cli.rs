//! Argument parsing and top-level command dispatch shared by the `ord` and
//! `ord-fault` binaries.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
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
use crate::commands::{undo_run, verify, RunContext};
use crate::prefs::{self, LayeredPreferences};
use crate::repo::Repo;
use crate::term::{ColorChoice, Presentation, TimeChoice};
use crate::CliError;

const CLI_AFTER_HELP: &str = "\
Additional help topics:
  ord help revsets     Complete revset syntax, operators, and all 17 functions
  ord help templates   Complete log template placeholders, escapes, and styling rules";

const REVSETS_HELP: &str = "\
Ordinality Revset Syntax Guide

SYMBOLS
  @                     Working-copy revision in the current view
  <branch>              Local branch name (exact match takes priority over operators/aliases)
  tag:<name>            Explicit tag lookup
  remote:<name>         Explicit remote-tracking branch (also refs/remotes/<name>)
  <change_id>           Change_ID prefix (letters k-z, at least 4 characters)
  <revision>            Revision hex digest prefix (at least 6 hex digits, optional <hash>: prefix)
  run:<prefix>          After-run working-copy revision of an agent run
  run:<prefix>:before   Pre-run working-copy revision of an agent run
  <alias>               Revset alias defined under revset-alias.<name>

PARENT OFFSETS
  rev-                  First parent (repeatable: @--, main-)
  rev~N                 Walk N first-parents (N >= 1, e.g. @~2, main~3)
  rev^ / rev^N          1-indexed parent selector (N >= 1, e.g. @^2 for second merge parent)

OPERATORS (highest to lowest precedence)
  (expr)                Grouping
  A..B                  Revisions reachable from B that are not ancestors of A
  ..B                   Ancestors of B (inclusive)
  A..                   Revisions reachable from any head that are not ancestors of A
  A & B                 Set intersection
  A ~ B                 Set difference (in A and not in B)
  A | B                 Set union

FUNCTIONS (17 built-in)
  all()                 All revisions reachable from @, branches, tags, and remotes
  heads([x])            Heads of x (or of all() when omitted)
  ancestors(x)          x and all of its ancestors
  descendants(x)        x and all of its descendants
  children(x)           Direct children of revisions in x
  parents(x)            Direct parents of revisions in x
  conflicts()           Revisions whose tree contains conflict entries
  files(path)           Revisions that changed repository-relative path
  diff_contains(p[,f])  Revisions whose diff matches regex p (optionally restricted to path f)
  empty()               Revisions with no tree changes relative to their first parent
  merges()              Revisions with two or more parents
  description(text)     Revisions whose description contains text (case-insensitive)
  author(text)          Revisions whose signer or Git author contains text (case-insensitive)
  agent([text])         Revisions created by an agent run (optionally matching workload/run text)
  mine()                Revisions signed by this computer's local device key
  after(date)           Revisions at or after date (YYYY-MM-DD, RFC 3339 UTC, 7d, 2h, today, yesterday, now)
  before(date)          Revisions at or before date

EXAMPLES
  ord log -r 'main..@'
  ord log -r 'ancestors(@) & author(alice)'
  ord log -r 'heads() | conflicts()'
  ord log -r 'after(7d) & files(crates/pqvcs-cli/src/revset.rs)'
";

const TEMPLATES_HELP: &str = "\
Ordinality Log Template Syntax Guide

USAGE
  ord log -T '<TEMPLATE>'
  ord config set log.template '<TEMPLATE>'

PLACEHOLDERS (14 canonical + 4 shorthands)
  {change_id}           Full 32-character Change_ID (shortest-unique prefix highlighted)
  {change_id_short}     Short 8-character Change_ID prefix (shorthand: {change})
  {revision}            Full hex Revision digest (shorthand: {commit_id})
  {revision_short}      Short 12-character Revision hex prefix (shorthand: {rev})
  {time}                Timestamp (relative age on TTY or --time=relative; UTC otherwise)
  {signer}              Signer label (you / agent / other device)
  {description}         Escaped revision description (shorthand: {desc})
  {branches}            Comma-separated escaped local branch names
  {tags}                Comma-separated escaped tag names
  {git}                 Mapped 12-character Git commit hex, if colocated
  {git_author}          Escaped observed Git author, if any
  {git_committer}       Escaped observed Git committer, if any
  {op_tag}              Operation tag (rescue / run closed), if any
  {working_copy}        '@' for the working-copy revision, empty otherwise

ESCAPES
  {{ / }}               Literal '{' or '}'
  \\n, \\t, \\\\          Newline, tab, or literal backslash
  \\{, \\}              Literal '{' or '}'

STYLING & COLOR
  Custom templates follow the same presentation rules as default 'ord log':
  - Shortest-unique Change_ID and Revision prefixes are highlighted on TTYs
  - Branches, tags, timestamps, signers, git hashes, op tags, and '@' use semantic ANSI colors
  - Pipes, NO_COLOR, TERM=dumb, and --color=never emit zero ANSI escape bytes
  - All untrusted repository bytes are escaped before rendering

EXAMPLES
  ord log -T '{working_copy} {change_id_short} {time} {branches} {description}'
  ord log --no-graph -T '{change} {rev} {signer} {desc}'
";

/// Local-first signed, undoable version control with Git colocation,
/// coding-agent attribution, and offline proof verification.
///
/// Early developer preview: runs locally with no remote server or daemon,
/// contacting the network only for `ord git fetch`, `ord git push`, and
/// `ord rehearse --github`. Every change is recorded as a signed operation,
/// and `ord undo` takes it back.
#[derive(Debug, Parser)]
#[command(
    name = "ord",
    version = version::CLAP_VERSION,
    arg_required_else_help = true,
    after_help = CLI_AFTER_HELP
)]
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
        if cli.change_dir.is_empty() && cli.repository.is_none() {
            return version::version(a);
        }
    }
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

/// Returns the built-in topic text when `args` (excluding argv[0]) invoke
/// `ord help revsets` or `ord help templates`.
fn help_topic_text(args: &[OsString]) -> Option<&'static str> {
    let [cmd, topic] = args else {
        return None;
    };
    if cmd.as_os_str() != OsStr::new("help") {
        return None;
    }
    match topic.to_str()? {
        "revsets" => Some(REVSETS_HELP),
        "templates" => Some(TEMPLATES_HELP),
        _ => None,
    }
}

/// Parse command-line arguments and execute the requested `ord` subcommand,
/// returning the process exit code (0 success, 1 failure, 2 usage error).
pub fn run_binary() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if let Some(rest) = raw_args.get(1..) {
        if let Some(topic_text) = help_topic_text(rest) {
            print!("{topic_text}");
            return ExitCode::SUCCESS;
        }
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
    let cli = Cli::parse_from(expanded_args);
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
    fn help_topics_cover_all_revset_functions_and_template_placeholders() {
        let revsets = help_topic_text(&os_args(&["help", "revsets"])).unwrap();
        for func in crate::revset::REVSET_FUNCTIONS {
            assert!(
                revsets.contains(&format!("{func}(")),
                "ord help revsets missing {func}(...)"
            );
        }
        for op in ["A..B", "..B", "A..", "A & B", "A ~ B", "A | B"] {
            assert!(revsets.contains(op), "ord help revsets missing {op}");
        }

        let templates = help_topic_text(&os_args(&["help", "templates"])).unwrap();
        for name in crate::prefs::ALL_LOG_PLACEHOLDER_NAMES {
            assert!(
                templates.contains(&format!("{{{name}}}")),
                "ord help templates missing {{{name}}}"
            );
        }

        assert_eq!(help_topic_text(&os_args(&["help"])), None);
        assert_eq!(help_topic_text(&os_args(&["help", "log"])), None);
        assert_eq!(help_topic_text(&os_args(&["help", "unknown"])), None);
    }
}
