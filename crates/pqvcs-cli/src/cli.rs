//! Argument parsing and top-level command dispatch shared by the `ord` and
//! `ord-fault` binaries.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::{ArgAction, Args, Command as ClapCommand, CommandFactory, Parser, Subcommand};

mod color;
mod dispatch;
#[cfg(test)]
mod tests;

use crate::commands::abandon::{self, AbandonArgs};
use crate::commands::agent::{self, AgentArgs, AgentCommand};
use crate::commands::apply::{self, ApplyArgs};
use crate::commands::branch::{self, BranchArgs, BranchCommand};
use crate::commands::bugreport::{self, BugreportArgs};
use crate::commands::completions::{self, CompletionsArgs};
use crate::commands::config::{self, ConfigCommand, ConfigListArgs, ConfigPathArgs};
use crate::commands::describe::{self, DescribeArgs};
use crate::commands::diff::{self, DiffArgs};
use crate::commands::doctor::{self, DoctorArgs};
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
use crate::commands::provenance::{self, ProvenanceArgs};
use crate::commands::range_diff::{self, RangeDiffArgs};
use crate::commands::rebase::{self, RebaseArgs};
use crate::commands::redo::{self, RedoArgs};
use crate::commands::rehearse::{self, RehearseCommand};
use crate::commands::resolve::{self, ResolveArgs};
use crate::commands::restore::{self, RestoreArgs};
use crate::commands::save::{self, SaveArgs};
use crate::commands::shelve::{self, ShelveCommand};
use crate::commands::show::{self, ShowArgs};
use crate::commands::split::{self, SplitArgs};
use crate::commands::squash::{self, SquashArgs};
use crate::commands::stash::{self, StashArgs, StashCommand};
use crate::commands::status::{self, StatusArgs};
use crate::commands::switch::{self, SwitchArgs};
use crate::commands::tag::{self, TagCommand};
use crate::commands::undo::{self, UndoArgs};
use crate::commands::verify::VerifyArgs;
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::{self, WhoArgs};
use crate::commands::workspace::{self, WorkspaceCommand};
use crate::commands::{undo_revision, undo_run, verify, RunContext};
use crate::prefs::{self, LayeredPreferences};
use crate::repo::Repo;
use crate::term::{ColorChoice, Presentation, TimeChoice, Verbosity};
use crate::CliError;
use pqvcs_cli_core::helpers;

const CLI_AFTER_HELP: &str = "\
Additional help topics:
  ord help revsets     Complete revset syntax, operators, and all 17 functions
  ord help templates   Complete log template placeholders, escapes, and styling rules

Experimental preview commands (hidden from the default list):
  Run `ord hosted --help` (local-only offline pins/policies; no remote server) or `ord rehearse --help` (unstable candidate rehearsal preview) to opt in.";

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

/// Global options accepted before or after any `ord` subcommand.
#[derive(Debug, Default, PartialEq, Eq, Args)]
struct GlobalArgs {
    /// Run as if ord was started in <PATH> instead of the current directory.
    /// May be repeated; each path is resolved relative to the previous one.
    #[arg(
        short = 'C',
        value_name = "PATH",
        global = true,
        help_heading = "Global Options",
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
        help_heading = "Global Options",
        conflicts_with = "change_dir"
    )]
    repository: Option<PathBuf>,
    /// When to emit ANSI color in human-readable output.
    #[arg(
        long = "color",
        value_enum,
        default_value_t = ColorChoice::Auto,
        value_name = "WHEN",
        global = true,
        help_heading = "Global Options"
    )]
    color: ColorChoice,
    /// Write output directly to standard output without spawning a pager.
    #[arg(long = "no-pager", global = true, help_heading = "Global Options")]
    no_pager: bool,
    /// Timestamp format for human-readable output (defaults to relative on interactive terminals).
    #[arg(
        long = "time",
        value_enum,
        value_name = "FORMAT",
        global = true,
        help_heading = "Global Options"
    )]
    time: Option<TimeChoice>,
    /// Maximum time to wait for the repository lock (e.g. 500ms, 10s, 2m, or milliseconds).
    #[arg(
        long = "lock-timeout",
        value_name = "DURATION",
        value_parser = parse_lock_timeout,
        global = true
    )]
    lock_timeout: Option<Duration>,
    /// Suppress human-readable output on success and non-error warnings.
    #[arg(short = 'q', long = "quiet", global = true, conflicts_with = "verbose")]
    quiet: bool,
    /// Emit additional diagnostic context on standard error.
    #[arg(short = 'v', long = "verbose", global = true, conflicts_with = "quiet")]
    verbose: bool,
}

fn parse_lock_timeout(raw: &str) -> Result<Duration, String> {
    if raw.is_empty() {
        return Err("lock timeout cannot be empty".to_owned());
    }
    if let Some(ms_str) = raw.strip_suffix("ms") {
        let ms = parse_unsigned_digits(ms_str, raw)?;
        return Ok(Duration::from_millis(ms));
    }
    if let Some(sec_str) = raw.strip_suffix('s') {
        let secs = parse_unsigned_digits(sec_str, raw)?;
        return Ok(Duration::from_secs(secs));
    }
    if let Some(min_str) = raw.strip_suffix('m') {
        let mins = parse_unsigned_digits(min_str, raw)?;
        let secs = mins
            .checked_mul(60)
            .ok_or_else(|| format!("lock timeout '{raw}' is too large"))?;
        return Ok(Duration::from_secs(secs));
    }
    let ms = parse_unsigned_digits(raw, raw)?;
    Ok(Duration::from_millis(ms))
}

fn parse_unsigned_digits(digits: &str, raw: &str) -> Result<u64, String> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid lock timeout '{raw}': expected milliseconds or a duration like 500ms, 10s, or 2m"
        ));
    }
    digits
        .parse::<u64>()
        .map_err(|_| format!("lock timeout '{raw}' is too large"))
}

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
    #[command(flatten)]
    global: GlobalArgs,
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
    /// Show revision metadata, signer provenance, and diff output.
    Show(ShowArgs),
    /// Compare two revision ranges or a revision against its predecessor using Change_IDs.
    #[command(name = "range-diff")]
    RangeDiff(RangeDiffArgs),
    /// Describe the current change and start a new one.
    Save(SaveArgs),
    /// List, create, move, or delete named branches.
    #[command(visible_alias = "bookmark")]
    Branch(BranchArgs),
    /// Switch the working copy onto a branch or revision.
    #[command(visible_alias = "checkout")]
    Switch(SwitchArgs),
    /// Stash, list, pop, or drop uncommitted working-copy edits.
    Stash(StashArgs),
    /// Update the description of a revision.
    Describe(DescribeArgs),
    /// Fold changes from one revision into another.
    Squash(SquashArgs),
    /// Partition a revision into two sequential revisions by path.
    Split(SplitArgs),
    /// Remove revisions from the active history and reparent their children.
    Abandon(AbandonArgs),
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
    /// Park and reapply uncommitted working-copy edits as named local shelves.
    #[command(subcommand)]
    Shelve(ShelveCommand),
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
    /// Check local environment, repository health, stranded work, and stale locks (read-only).
    Doctor(DoctorArgs),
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
    #[command(subcommand, hide = true)]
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
    #[command(subcommand, hide = true)]
    Rehearse(RehearseCommand),
    /// Add, list, forget, or update linked workspaces sharing this repository.
    #[command(subcommand)]
    Workspace(WorkspaceCommand),
    /// Generate shell completion scripts for bash, zsh, fish, or powershell.
    Completions(CompletionsArgs),
    /// Generate a sanitized diagnostic bundle for bug reports (read-only).
    Bugreport(BugreportArgs),
}

/// Builds the full top-level `clap::Command` definition for `ord`.
pub(crate) fn build_cli_command() -> ClapCommand {
    Cli::command()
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

fn run_fast_path(fast: FastPath) -> (Result<(), CliError>, Option<&'static str>, bool) {
    let is_json = matches!(
        fast,
        FastPath::Version { json: true }
            | FastPath::ConfigList { json: true }
            | FastPath::ConfigPath { json: true }
    );
    let presentation =
        Presentation::resolve(ColorChoice::Auto, false, None, is_json, Verbosity::Normal);
    let _stderr_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
    let (result, json_cmd) = match fast {
        FastPath::Version { json } => (
            version::version(&VersionArgs { json }),
            json.then_some("version"),
        ),
        FastPath::Status => (
            RunContext::current().and_then(|ctx| {
                status::status(
                    &StatusArgs::default(),
                    &ctx.with_presentation(presentation)
                        .with_command_label("status"),
                )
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
                    &ctx.with_presentation(presentation)
                        .with_command_label("config list"),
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
                    &ctx.with_presentation(presentation)
                        .with_command_label("config path"),
                )
            }),
            json.then_some("config path"),
        ),
    };
    (result, json_cmd, presentation.stderr_color)
}

fn run(cli: &Cli, presentation: Presentation) -> Result<(), CliError> {
    if let Command::Version(a) = &cli.command {
        let presentation = Presentation {
            verbosity: Verbosity::from_flags(cli.global.quiet && !a.json, cli.global.verbose),
            ..Presentation::plain()
        };
        if !cli.global.change_dir.is_empty() || cli.global.repository.is_some() {
            let ctx =
                RunContext::resolve(&cli.global.change_dir, cli.global.repository.as_deref())?;
            presentation.verbose(&format!(
                "working directory: {}",
                crate::display::escape(ctx.repo_dir().as_os_str().as_encoded_bytes())
            ));
        } else {
            presentation.verbose("running command: version");
        }
        return version::version_with_quiet(a, cli.global.quiet && !a.json);
    }
    let ctx = RunContext::resolve(&cli.global.change_dir, cli.global.repository.as_deref())?
        .with_presentation(presentation)
        .with_lock_timeout(cli.global.lock_timeout)
        .with_command_label(command_label(&cli.command));
    presentation.verbose(&format!(
        "working directory: {}",
        crate::display::escape(ctx.repo_dir().as_os_str().as_encoded_bytes())
    ));
    match &cli.command {
        Command::Init(a) => init::init(a, &ctx),
        Command::Status(a) => status::status(a, &ctx),
        Command::Diff(a) => diff::diff(a, &ctx),
        Command::Show(a) => show::show(a, &ctx),
        Command::RangeDiff(a) => range_diff::range_diff(a, &ctx),
        Command::Save(a) => save::save(a, &ctx),
        Command::Branch(a) => branch::branch(a, &ctx),
        Command::Switch(a) => switch::switch(a, &ctx),
        Command::Stash(a) => stash::stash(a, &ctx),
        Command::Describe(a) => describe::describe(a, &ctx),
        Command::Squash(a) => squash::squash(a, &ctx),
        Command::Split(a) => split::split(a, &ctx),
        Command::Abandon(a) => abandon::abandon(a, &ctx),
        Command::Rebase(a) => rebase::rebase(a, &ctx),
        Command::Merge(a) => merge::merge(a, &ctx),
        Command::Duplicate(a) => duplicate::duplicate(a, &ctx),
        Command::Resolve(a) => resolve::resolve(a, &ctx),
        Command::Restore(a) => restore::restore(a, &ctx),
        Command::Shelve(command) => shelve::shelve(command, &ctx),
        Command::Apply(a) => apply::apply(a, &ctx),
        Command::Undo(a) if a.run.is_some() => undo_run::undo_run(a, &ctx),
        Command::Undo(a) if a.revision.is_some() => undo_revision::undo_revision(a, &ctx),
        Command::Undo(a) => undo::undo(a, &ctx),
        Command::Redo(a) => redo::redo(a, &ctx),
        Command::Log(a) => log::log(a, &ctx),
        Command::Evolog(a) => evolog::evolog(a, &ctx),
        Command::Op(command) => op::op(command, &ctx),
        Command::Who(a) => who::who(a, &ctx),
        Command::Verify(a) => verify::verify(a, &ctx),
        Command::Provenance(a) => provenance::provenance(a, &ctx),
        Command::Gc(a) => gc::gc(a, &ctx),
        Command::Doctor(a) => doctor::doctor(a, &ctx),
        Command::Config(command) => config::config(command, &ctx),
        Command::Proof(command) => proof_show::proof(command, &ctx),
        Command::Version(a) => version::version_with_quiet(a, cli.global.quiet && !a.json),
        Command::Agent(a) => agent::agent(a, &ctx),
        Command::Hosted(command) => hosted::hosted(command, &ctx),
        Command::Git(command) => git::git(command, &ctx),
        Command::File(command) => file::file(command, &ctx),
        Command::Blame(a) => file::annotate(a, &ctx),
        Command::Tag(command) => tag::tag(command, &ctx),
        Command::Key(command) => key::key(command, &ctx),
        Command::Rehearse(command) => rehearse::rehearse(command, &ctx),
        Command::Workspace(command) => workspace::workspace(command, &ctx),
        Command::Completions(a) => completions::completions(a, &ctx),
        Command::Bugreport(a) => bugreport::bugreport(a, &ctx),
    }
}

fn command_label(command: &Command) -> &'static str {
    match command {
        Command::Init(_) => "init",
        Command::Status(_) => "status",
        Command::Diff(_) => "diff",
        Command::Show(_) => "show",
        Command::RangeDiff(_) => "range-diff",
        Command::Save(_) => "save",
        Command::Describe(_) => "describe",
        Command::Squash(_) => "squash",
        Command::Split(_) => "split",
        Command::Abandon(_) => "abandon",
        Command::Rebase(_) => "rebase",
        Command::Merge(_) => "merge",
        Command::Duplicate(_) => "duplicate",
        Command::Resolve(_) => "resolve",
        Command::Restore(_) => "restore",
        Command::Apply(_) => "apply",
        Command::Undo(_) => "undo",
        Command::Redo(_) => "redo",
        Command::Log(_) => "log",
        Command::Evolog(_) => "evolog",
        Command::Op(_) => "op",
        Command::Who(_) => "who",
        Command::Verify(_) => "verify",
        Command::Provenance(_) => "provenance",
        Command::Gc(_) => "gc",
        Command::Config(_) => "config",
        Command::Proof(_) => "proof",
        Command::Version(_) => "version",
        Command::Agent(_) => "agent",
        Command::Hosted(_) => "hosted",
        Command::Git(_) => "git",
        Command::File(_) => "file",
        Command::Blame(_) => "blame",
        Command::Branch(_) => "branch",
        Command::Switch(_) => "switch",
        Command::Stash(_) => "stash",
        Command::Tag(_) => "tag",
        Command::Key(_) => "key",
        Command::Rehearse(_) => "rehearse",
        Command::Workspace(_) => "workspace",
        Command::Shelve(_) => "shelve",
        Command::Doctor(_) => "doctor",
        Command::Completions(_) => "completions",
        Command::Bugreport(_) => "bugreport",
    }
}

fn json_command(command: &Command) -> Option<&'static str> {
    match command {
        Command::Init(args) if args.json => Some("init"),
        Command::Save(args) if args.json => Some("save"),
        Command::Rebase(args) if args.json => Some("rebase"),
        Command::Merge(args) if args.json => Some("merge"),
        Command::Duplicate(args) if args.json => Some("duplicate"),
        Command::Restore(args) if args.json => Some("restore"),
        Command::Resolve(args) if args.json => Some("resolve"),
        Command::Undo(args) if args.json => Some("undo"),
        Command::Redo(args) if args.json => Some("redo"),
        Command::Log(args) if args.json => Some("log"),
        Command::Who(args) if args.json => Some("who"),
        Command::Apply(args) if args.json => Some("apply"),
        Command::Bugreport(args) if args.json => Some("bugreport"),
        Command::Status(args) if args.json => Some("status"),
        Command::Diff(args) if args.json => Some("diff"),
        Command::Show(args) if args.json => Some("show"),
        Command::RangeDiff(args) if args.json => Some("range-diff"),
        Command::Evolog(args) if args.json => Some("evolog"),
        Command::Op(command) => match command {
            OpCommand::Log(args) if args.json => Some("op log"),
            OpCommand::Show(args) if args.json => Some("op show"),
            OpCommand::Diff(args) if args.json => Some("op diff"),
            _ => None,
        },
        Command::Version(args) if args.json => Some("version"),
        Command::Verify(args) if args.json => Some("verify"),
        Command::Provenance(args) if args.is_json() => Some("provenance"),
        Command::Gc(args) if args.json => Some("gc"),
        Command::Doctor(args) if args.json => Some("doctor"),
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
        Command::Git(command) => match command {
            GitCommand::Colocate(args) if args.json => Some("git colocate"),
            GitCommand::Sync(args) if args.json => Some("git sync"),
            GitCommand::Fetch(args) if args.json => Some("git fetch"),
            GitCommand::Push(args) if args.json => Some("git push"),
            GitCommand::Mapping(args) if args.json => Some("git mapping"),
            _ => None,
        },
        Command::File(command) => match command {
            FileCommand::Annotate(args) if args.json => Some("file annotate"),
            FileCommand::List(args) if args.json => Some("file list"),
            FileCommand::Search(args) if args.json => Some("file search"),
            _ => None,
        },
        Command::Blame(args) if args.json => Some("file annotate"),
        Command::Branch(args) => match &args.subcommand {
            Some(BranchCommand::List(list_args)) if list_args.json => Some("branch list"),
            Some(BranchCommand::Create(create_args)) if create_args.json => Some("branch create"),
            Some(BranchCommand::Set(set_args)) if set_args.json => Some("branch set"),
            Some(BranchCommand::Delete(del_args)) if del_args.json => Some("branch delete"),
            _ => None,
        },
        Command::Switch(args) if args.json => Some("switch"),
        Command::Stash(args) => match &args.subcommand {
            Some(StashCommand::List(list_args)) if list_args.json => Some("stash list"),
            _ => None,
        },
        Command::Tag(TagCommand::List(args)) if args.json => Some("tag list"),
        Command::Shelve(command) => match command {
            ShelveCommand::Push(args) if args.json => Some("shelve push"),
            ShelveCommand::List(args) if args.json => Some("shelve list"),
            ShelveCommand::Show(args) if args.json => Some("shelve show"),
            ShelveCommand::Apply(args) if args.json => Some("shelve apply"),
            ShelveCommand::Pop(args) if args.json => Some("shelve pop"),
            ShelveCommand::Drop(args) if args.json => Some("shelve drop"),
            _ => None,
        },
        Command::Key(KeyCommand::List(args)) if args.json => Some("key list"),
        Command::Rehearse(RehearseCommand::Inventory(args)) if args.json => {
            Some("rehearse inventory")
        }
        Command::Rehearse(RehearseCommand::Pairs(args)) if args.json => Some("rehearse pairs"),
        Command::Rehearse(RehearseCommand::Plan(args)) if args.json => Some("rehearse plan"),
        Command::Rehearse(RehearseCommand::Package(args)) if args.json => Some("rehearse package"),
        Command::Rehearse(RehearseCommand::Pr(args)) if args.json => Some("rehearse pr"),
        Command::Workspace(command) => match command {
            WorkspaceCommand::Add(args) if args.json => Some("workspace add"),
            WorkspaceCommand::List(args) if args.json => Some("workspace list"),
            WorkspaceCommand::Forget(args) if args.json => Some("workspace forget"),
            WorkspaceCommand::UpdateStale(args) if args.json => Some("workspace update-stale"),
            _ => None,
        },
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

#[derive(Debug, PartialEq, Eq)]
struct AliasScan {
    candidate_idx: usize,
    change_dir: Vec<PathBuf>,
    repository: Option<PathBuf>,
}

fn scan_leading_for_alias(raw_args: &[OsString]) -> Option<AliasScan> {
    let mut change_dir: Vec<PathBuf> = Vec::new();
    let mut repository: Option<PathBuf> = None;
    let mut idx: usize = 1;

    while let Some(arg) = raw_args.get(idx) {
        let text = arg.to_str()?;
        if text == "--" || text == "-h" || text == "--help" || text == "-V" || text == "--version" {
            return None;
        }
        if text == "-C" {
            if let Some(dir) = raw_args.get(idx.saturating_add(1)) {
                change_dir.push(PathBuf::from(dir));
                idx = idx.saturating_add(2);
                continue;
            }
            return None;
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
            return None;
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
        if matches!(text, "--no-pager" | "-q" | "--quiet" | "-v" | "--verbose") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" || text == "--time" || text == "--lock-timeout" {
            if let Some(next) = raw_args.get(idx.saturating_add(1)) {
                if !next.as_encoded_bytes().starts_with(b"-") {
                    idx = idx.saturating_add(2);
                    continue;
                }
            }
            return None;
        }
        if text.starts_with("--color=")
            || text.starts_with("--time=")
            || text.starts_with("--lock-timeout=")
        {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        return Some(AliasScan {
            candidate_idx: idx,
            change_dir,
            repository,
        });
    }

    None
}

fn expand_cli_aliases(raw_args: Vec<OsString>) -> Result<Vec<OsString>, CliError> {
    let Some(scan) = scan_leading_for_alias(&raw_args) else {
        return Ok(raw_args);
    };
    let idx = scan.candidate_idx;
    let Some(text) = raw_args.get(idx).and_then(|arg| arg.to_str()) else {
        return Ok(raw_args);
    };
    // Found candidate subcommand token at `idx`.
    if prefs::is_builtin_command(text) {
        return Ok(raw_args);
    }
    let repo_dir = if !scan.change_dir.is_empty() && scan.repository.is_some() {
        // Let clap report the conflict between -C and -R.
        return Ok(raw_args);
    } else {
        match RunContext::resolve(&scan.change_dir, scan.repository.as_deref()) {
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
    Ok(out)
}

fn write_cli_error(e: &CliError) {
    let rendered = e.diagnostic().render_terminal();
    helpers::write_error(rendered.strip_prefix("ord: ").unwrap_or(&rendered));
}

fn finish_exit(
    result: Result<(), CliError>,
    json_cmd: Option<&'static str>,
    is_proof_verify: bool,
    stderr_color: bool,
) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if let CliError::ProofCreate { exit_code } = &e {
                return ExitCode::from(*exit_code);
            }
            if let CliError::ProofVerify { output, exit_code } = &e {
                let _ = crate::term::print_direct(output);
                return ExitCode::from(*exit_code);
            }
            if let CliError::RehearseExit { exit_code } = &e {
                return ExitCode::from(*exit_code);
            }
            let _stderr_guard = helpers::set_stderr_color_guard(stderr_color);
            if is_proof_verify && matches!(e, CliError::Io { .. }) {
                write_cli_error(&e);
                return ExitCode::from(74);
            }
            if let Some(command) = json_cmd {
                eprintln!("{}", crate::json::error(command, &e).trim_end());
            } else {
                write_cli_error(&e);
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
            let _ = std::io::Write::write_all(&mut std::io::stdout(), topic_text.as_bytes());
            return ExitCode::SUCCESS;
        }
        if let Some(fast) = match_fast_path(rest) {
            let (result, json_cmd, stderr_color) = run_fast_path(fast);
            return finish_exit(result, json_cmd, false, stderr_color);
        }
    }

    let (early_color, early_json) = color::scan_color_and_json(&raw_args);
    let expanded_args = match expand_cli_aliases(raw_args) {
        Ok(args) => args,
        Err(e) => {
            let stderr_color = Presentation::resolve_stderr_color(early_color, early_json);
            let _stderr_guard = helpers::set_stderr_color_guard(stderr_color);
            write_cli_error(&e);
            return ExitCode::FAILURE;
        }
    };
    let cli = match dispatch::parse_cli_from(&expanded_args) {
        Ok(cli) => cli,
        Err(err) => {
            if dispatch::targets_proof_verify(&expanded_args)
                && !matches!(
                    err.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                )
            {
                let _ = err.print();
                return ExitCode::from(64);
            }
            err.exit();
        }
    };
    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli.command);
    if cli.global.quiet && json_cmd.is_some() {
        let mut cmd = Cli::command();
        cmd.error(
            ErrorKind::ArgumentConflict,
            "--json can't be combined with --quiet",
        )
        .exit();
    }
    let verbosity =
        Verbosity::from_flags(cli.global.quiet && json_cmd.is_none(), cli.global.verbose);
    let presentation = Presentation::resolve(
        cli.global.color,
        cli.global.no_pager,
        cli.global.time,
        json_cmd.is_some(),
        verbosity,
    );
    let _stderr_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
    finish_exit(
        run(&cli, presentation),
        json_cmd,
        is_proof_verify,
        presentation.stderr_color,
    )
}
