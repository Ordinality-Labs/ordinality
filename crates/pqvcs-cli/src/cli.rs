//! Argument parsing and top-level command dispatch shared by the `ord` and
//! `ord-fault` binaries.

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{ArgAction, Args, Command as ClapCommand};

mod alias;
#[cfg(test)]
mod alias_tests;
mod binary;
mod color;
#[cfg(test)]
mod color_tests;
mod command_name;
mod complete;
#[cfg(test)]
mod complete_tests;
mod dispatch;
mod fast_path;
#[cfg(test)]
mod fast_path_tests;
mod help;
mod in_process;
mod metadata;
#[cfg(test)]
mod shallow_help_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod version_tests;

pub use binary::run_binary;
use in_process::finish_exit_code;
pub use in_process::{run_in_process, InProcessOutput};

use alias::expand_cli_aliases_from;
#[cfg(test)]
use alias::scan_leading_for_alias;
use command_name::command_name;
use fast_path::{execute_fast_path_binary, match_fast_path, run_fast_path, FastPath};
use metadata::{command_label, supports_json};

use crate::commands::abandon::{self, AbandonArgs};
use crate::commands::absorb::{self, AbsorbArgs};
use crate::commands::agent::{self, AgentArgs};
use crate::commands::apply::{self, ApplyArgs};
use crate::commands::bisect::{self, BisectCommand};
use crate::commands::branch::{self, BranchArgs};
use crate::commands::bugreport::{self, BugreportArgs};
use crate::commands::completions::{self, CompletionsArgs};
use crate::commands::config::{self, ConfigCommand};
use crate::commands::describe::{self, DescribeArgs};
use crate::commands::diff::{self, DiffArgs};
use crate::commands::doctor::{self, DoctorArgs};
use crate::commands::duplicate::{self, DuplicateArgs};
use crate::commands::evolog::{self, EvologArgs};
use crate::commands::file::{self, FileAnnotateArgs, FileCommand};
use crate::commands::gc::{self, GcArgs};
use crate::commands::git::{self, CloneArgs, GitCommand, PullArgs};
use crate::commands::hosted::{self, HostedCommand};
use crate::commands::init::{self, InitArgs};
use crate::commands::key::{self, KeyCommand};
use crate::commands::log::{self, LogArgs};
use crate::commands::merge::{self, MergeArgs};
use crate::commands::op::{self, OpCommand};
use crate::commands::pr::{self, PrCommand};
use crate::commands::pr_check;
use crate::commands::proof_show::{self, ProofCommand};
use crate::commands::provenance::{self, ProvenanceArgs, ProvenanceFormat};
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
use crate::commands::stash::{self, StashArgs};
use crate::commands::status::{self, StatusArgs};
use crate::commands::switch::{self, SwitchArgs};
use crate::commands::tag::{self, TagCommand};
use crate::commands::undo::{self, UndoArgs};
use crate::commands::verify::VerifyArgs;
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::{self, WhoArgs};
use crate::commands::workspace::{self, WorkspaceCommand};
use crate::commands::{cherry_pick, CherryPickArgs};
use crate::commands::{undo_revision, undo_run, verify, OutputBuffer, RunContext};
use crate::prefs::LayeredPreferences;
use crate::repo::Repo;
use crate::term::{ColorChoice, Presentation, TimeChoice, Verbosity};
use crate::CliError;
use pqvcs_cli_mutate::commands::sparse::{self, SparseCommand};
use pqvcs_cli_runtime::term::UiPreferences;

use self::help::help_topic_text;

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
        value_name = "WHEN",
        global = true,
        help_heading = "Global Options"
    )]
    color: Option<ColorChoice>,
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
    /// Write one minified JSON envelope (`ordinality.cli.v1`) instead of human prose.
    #[arg(long = "json", global = true, help_heading = "Global Options")]
    json: bool,
    /// Disable interactive prompts and editor launches; fail fast or use non-interactive defaults.
    #[arg(
        long = "non-interactive",
        global = true,
        help_heading = "Global Options"
    )]
    non_interactive: bool,
    /// Maximum time to wait for the repository lock (e.g. 500ms, 10s, 2m, or milliseconds).
    #[arg(
        long = "lock-timeout",
        value_name = "DURATION",
        value_parser = parse_lock_timeout,
        global = true
    )]
    lock_timeout: Option<Duration>,
    /// Suppress human-readable output on success and non-error warnings.
    #[arg(
        short = 'q',
        long = "quiet",
        global = true,
        conflicts_with = "verbose",
        help_heading = "Global Options"
    )]
    quiet: bool,
    /// Emit additional diagnostic context on standard error.
    #[arg(
        short = 'v',
        long = "verbose",
        global = true,
        conflicts_with = "quiet",
        help_heading = "Global Options"
    )]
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

#[derive(Debug)]
struct Cli {
    global: GlobalArgs,
    command: Command,
}

impl Cli {
    fn command() -> ClapCommand {
        dispatch::build_full_command()
    }

    #[cfg(test)]
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        dispatch::extract_full_cli(matches)
    }
}

#[derive(Debug)]
enum Command {
    Init(InitArgs),
    Clone(CloneArgs),
    Pull(PullArgs),
    Status(StatusArgs),
    Diff(DiffArgs),
    Show(ShowArgs),
    RangeDiff(RangeDiffArgs),
    Save(SaveArgs),
    Branch(BranchArgs),
    Switch(SwitchArgs),
    Stash(StashArgs),
    Describe(DescribeArgs),
    Squash(SquashArgs),
    Absorb(AbsorbArgs),
    Split(SplitArgs),
    Abandon(AbandonArgs),
    Rebase(RebaseArgs),
    Merge(MergeArgs),
    Duplicate(DuplicateArgs),
    CherryPick(CherryPickArgs),
    Resolve(ResolveArgs),
    Restore(RestoreArgs),
    Shelve(ShelveCommand),
    Apply(ApplyArgs),
    Undo(UndoArgs),
    Redo(RedoArgs),
    Log(LogArgs),
    Evolog(EvologArgs),
    Op(OpCommand),
    Who(WhoArgs),
    Verify(VerifyArgs),
    Provenance(ProvenanceArgs),
    Gc(GcArgs),
    Doctor(DoctorArgs),
    Config(ConfigCommand),
    Proof(ProofCommand),
    Version(VersionArgs),
    Agent(AgentArgs),
    Hosted(Box<HostedCommand>),
    Git(GitCommand),
    Sparse(SparseCommand),
    Pr(PrCommand),
    File(FileCommand),
    Blame(FileAnnotateArgs),
    Tag(TagCommand),
    Key(KeyCommand),
    Rehearse(RehearseCommand),
    Bisect(BisectCommand),
    Workspace(WorkspaceCommand),
    Completions(CompletionsArgs),
    Bugreport(BugreportArgs),
}

/// Builds the full top-level `clap::Command` definition for `ord`.
pub(crate) fn build_cli_command() -> ClapCommand {
    complete::attach_completers(help::with_categorized_help(Cli::command()))
}

fn is_json_mode(cli: &Cli) -> bool {
    cli.global.json
        || matches!(
            &cli.command,
            Command::Provenance(args) if args.format == ProvenanceFormat::Json
        )
}

fn load_ui_preferences(
    caller_cwd: Option<&Path>,
    change_dir: &[PathBuf],
    repository: Option<&Path>,
) -> UiPreferences {
    if !change_dir.is_empty() && repository.is_some() {
        return UiPreferences::default();
    }
    let resolved = match caller_cwd {
        Some(cwd) => RunContext::resolve_from(cwd, change_dir, repository),
        None => RunContext::resolve(change_dir, repository),
    };
    let repo_dir = match resolved {
        Ok(ctx) => Repo::discover_dir(ctx.repo_dir()).ok().flatten(),
        Err(_) => None,
    };
    match LayeredPreferences::load(repo_dir.as_deref()) {
        Ok(layered) => UiPreferences::from_layered(&layered),
        Err(_) => UiPreferences::default(),
    }
}

fn run_with_sinks(
    cli: &Cli,
    caller_cwd: Option<&Path>,
    sinks: Option<(OutputBuffer, OutputBuffer)>,
    presentation: Presentation,
    pager_cmd: Option<String>,
) -> Result<(), CliError> {
    let is_json = is_json_mode(cli);
    if is_json && !supports_json(&cli.command) {
        return Err(CliError::JsonUnsupported {
            command: command_name(&cli.command),
        });
    }
    let verbosity = Verbosity::from_flags(cli.global.quiet && !is_json, cli.global.verbose);
    if let Command::Version(a) = &cli.command {
        let presentation = Presentation {
            verbosity,
            ..if is_json {
                Presentation::json()
            } else {
                Presentation::plain()
            }
        };
        let base = if !cli.global.change_dir.is_empty() || cli.global.repository.is_some() {
            let resolved = match caller_cwd {
                Some(cwd) => RunContext::resolve_from(
                    cwd,
                    &cli.global.change_dir,
                    cli.global.repository.as_deref(),
                )?,
                None => {
                    RunContext::resolve(&cli.global.change_dir, cli.global.repository.as_deref())?
                }
            };
            presentation.verbose(&format!(
                "working directory: {}",
                crate::display::escape(resolved.repo_dir().as_os_str().as_encoded_bytes())
            ));
            resolved
        } else {
            presentation.verbose("running command: version");
            match caller_cwd {
                Some(cwd) => RunContext::resolve_from(cwd, &[], None)?,
                None => RunContext::current()?,
            }
        };
        let ctx = match sinks {
            Some((stdout, stderr)) => base.with_output_buffers(stdout, stderr),
            None => base,
        }
        .with_presentation(presentation)
        .with_non_interactive(cli.global.non_interactive);
        return version::version(a, &ctx);
    }
    let resolved = match caller_cwd {
        Some(cwd) => RunContext::resolve_from(
            cwd,
            &cli.global.change_dir,
            cli.global.repository.as_deref(),
        )?,
        None => RunContext::resolve(&cli.global.change_dir, cli.global.repository.as_deref())?,
    };
    let ctx = match sinks {
        Some((stdout, stderr)) => resolved.with_output_buffers(stdout, stderr),
        None => resolved,
    }
    .with_presentation(presentation)
    .with_non_interactive(cli.global.non_interactive)
    .with_pager_cmd(pager_cmd)
    .with_lock_timeout(cli.global.lock_timeout)
    .with_command_label(command_label(&cli.command));
    presentation.verbose(&format!(
        "working directory: {}",
        crate::display::escape(ctx.repo_dir().as_os_str().as_encoded_bytes())
    ));
    match &cli.command {
        Command::Init(a) => init::init(a, &ctx),
        Command::Clone(a) => git::clone_top(a, &ctx),
        Command::Pull(a) => git::pull_top(a, &ctx),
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
        Command::Absorb(a) => absorb::absorb(a, &ctx),
        Command::Split(a) => split::split(a, &ctx),
        Command::Abandon(a) => abandon::abandon(a, &ctx),
        Command::Rebase(a) => rebase::rebase(a, &ctx),
        Command::Merge(a) => merge::merge(a, &ctx),
        Command::Duplicate(a) => duplicate::duplicate(a, &ctx),
        Command::CherryPick(a) => cherry_pick::cherry_pick(a, &ctx),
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
        Command::Version(a) => version::version(a, &ctx),
        Command::Agent(a) => agent::agent(a, &ctx),
        Command::Hosted(command) => hosted::hosted(command, &ctx),
        Command::Git(command) => git::git(command, &ctx),
        Command::Sparse(command) => sparse::sparse(command, &ctx),
        Command::Pr(command) => match command {
            PrCommand::Check(args) => pr_check::pr_check(args, &ctx),
            PrCommand::Create(args) if args.check => {
                pr_check::preflight_for_create(args, &ctx)?;
                pr::pr(command, &ctx)
            }
            _ => pr::pr(command, &ctx),
        },
        Command::File(command) => file::file(command, &ctx),
        Command::Blame(a) => file::annotate(a, &ctx),
        Command::Tag(command) => tag::tag(command, &ctx),
        Command::Key(command) => key::key(command, &ctx),
        Command::Rehearse(command) => rehearse::rehearse(command, &ctx),
        Command::Bisect(command) => bisect::bisect(command, &ctx),
        Command::Workspace(command) => workspace::workspace(command, &ctx),
        Command::Completions(a) => completions::completions(a, &ctx),
        Command::Bugreport(a) => bugreport::bugreport(a, &ctx),
    }
}

fn json_command(cli: &Cli) -> Option<&'static str> {
    is_json_mode(cli).then(|| command_name(&cli.command))
}
