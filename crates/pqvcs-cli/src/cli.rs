//! Argument parsing and top-level command dispatch shared by the `ord` and
//! `ord-fault` binaries.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Command as ClapCommand, CommandFactory};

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
mod complete_alias_revset_tests;
#[cfg(test)]
mod complete_coverage_tests;
#[cfg(test)]
mod complete_resolve_fix_pr_tests;
#[cfg(test)]
mod complete_tests;
mod dispatch;
mod early_error;
#[cfg(test)]
mod early_error_tests;
mod fast_path;
#[cfg(test)]
mod fast_path_read_tests;
#[cfg(test)]
mod fast_path_tests;
mod help;
#[cfg(test)]
mod help_topic_tests;
#[cfg(test)]
mod hint_guard_source_tests;
#[cfg(test)]
mod hint_guard_tests;
mod in_process;
mod metadata;
#[cfg(test)]
mod shallow_help_tests;
mod startup;
#[cfg(test)]
mod startup_cache_tests;
#[cfg(test)]
mod startup_scope_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod version_tests;

pub use binary::run_binary;
use in_process::finish_exit_code;
#[cfg(any(test, debug_assertions))]
pub use in_process::run_in_process_with_buffers;
pub use in_process::{run_in_process, run_in_process_with_stdin, InProcessOutput};

use alias::expand_cli_aliases_with_state;
#[cfg(test)]
use alias::{expand_cli_aliases_from, scan_leading_for_alias};
use command_name::command_name;
use dispatch::parse_lock_timeout;
use fast_path::{execute_fast_path_binary, match_fast_path, run_fast_path, FastPath};
use metadata::{command_label, supports_json};
use startup::{cli_flags_decide_ui_prefs, StartupPrefsMode, StartupState, StartupUiContext};
#[cfg(test)]
use startup::{reset_startup_ui_prefs_loads, startup_ui_prefs_loads};

use crate::commands::abandon::{self, AbandonArgs};
use crate::commands::absorb::{self, AbsorbArgs};
use crate::commands::agent::{self, AgentArgs};
use crate::commands::apply::{self, ApplyArgs};
use crate::commands::archive::{self, ArchiveArgs};
use crate::commands::bisect::{self, BisectCommand};
use crate::commands::branch::{self, BranchArgs};
use crate::commands::bugreport::{self, BugreportArgs};
use crate::commands::bundle::{self, BundleCommand};
use crate::commands::clean::{self, CleanArgs};
use crate::commands::completions::{self, CompletionsArgs};
use crate::commands::config::{self, ConfigCommand};
use crate::commands::context;
use crate::commands::describe::{self, DescribeArgs};
use crate::commands::diff::{self, DiffArgs};
use crate::commands::doctor::{self, DoctorArgs};
use crate::commands::duplicate::{self, DuplicateArgs};
use crate::commands::edit::{self, EditArgs};
use crate::commands::evolog::{self, EvologArgs};
use crate::commands::file::{self, FileAnnotateArgs, FileCommand};
use crate::commands::fix::{self, FixArgs};
use crate::commands::gc::{self, GcArgs};
use crate::commands::git::{self, CloneArgs, FetchArgs, GitCommand, PullArgs, PushArgs};
use crate::commands::hosted::{self, HostedCommand};
use crate::commands::init::{self, InitArgs};
use crate::commands::key::{self, KeyCommand};
use crate::commands::log::{self, LogArgs};
use crate::commands::merge::{self, MergeArgs};
use crate::commands::merge_rehearsal;
use crate::commands::op::{self, OpCommand};
use crate::commands::pr::{self, PrCommand};
use crate::commands::pr_check;
use crate::commands::pr_provenance;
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
use crate::commands::step::{self, StepArgs};
use crate::commands::switch::{self, SwitchArgs};
use crate::commands::tag::{self, TagCommand};
use crate::commands::undo::{self, UndoArgs};
use crate::commands::verify::VerifyArgs;
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::{self, WhoArgs};
use crate::commands::workspace::{self, WorkspaceCommand};
use crate::commands::{cherry_pick, revert, CherryPickArgs, RevertArgs};
use crate::commands::{undo_revision, undo_run, verify, OutputBuffer, RunContext};
use crate::term::{ColorChoice, Presentation, TimeChoice, Verbosity};
use crate::CliError;
use pqvcs_cli_inspect::commands::context::ContextArgs;
use pqvcs_cli_mutate::commands::sparse::{self, SparseCommand};

#[cfg(test)]
use self::help::help_topic_text;
use self::help::{CLI_ABOUT, CLI_AFTER_HELP, CLI_LONG_ABOUT, HOSTED_ABOUT, HOSTED_LONG_ABOUT};

/// Global options accepted before or after any `ord` subcommand.
#[derive(Debug, Default, PartialEq, Eq)]
struct GlobalArgs {
    /// Run as if ord was started in <PATH> instead of the current directory.
    /// May be repeated; each path is resolved relative to the previous one.
    change_dir: Vec<PathBuf>,
    /// Path to the repository to operate on without changing external path resolution.
    repository: Option<PathBuf>,
    /// When to emit ANSI color in human-readable output.
    color: Option<ColorChoice>,
    /// Write output directly to standard output without spawning a pager.
    no_pager: bool,
    /// Timestamp format for human-readable output (defaults to relative on interactive terminals).
    time: Option<TimeChoice>,
    /// Write one minified JSON envelope (`ordinality.cli.v1`) instead of human prose.
    json: bool,
    /// Disable interactive prompts and editor launches; fail fast or use non-interactive defaults.
    non_interactive: bool,
    /// Maximum time to wait for the repository lock (e.g. 500ms, 10s, 2m, or milliseconds).
    lock_timeout: Option<Duration>,
    /// Suppress human-readable output on success and non-error warnings.
    quiet: bool,
    /// Emit additional diagnostic context on standard error.
    verbose: bool,
}

#[derive(Debug)]
struct Cli {
    global: GlobalArgs,
    command: Command,
}

#[derive(Debug)]
enum Command {
    /// Create a repository in the current or target directory.
    Init(InitArgs),
    /// Clone a Git repository and initialize Ordinality colocation in one step.
    Clone(CloneArgs),
    /// Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality.
    Fetch(FetchArgs),
    /// Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged).
    Pull(PullArgs),
    /// Export local changes, push to a Git remote, and sync updated remote-tracking refs.
    Push(PushArgs),
    /// Show what changed in the working copy.
    Status(StatusArgs),
    /// Show a read-only, budget-capped repository orientation packet.
    Context(ContextArgs),
    /// Show line-level changes in the working copy or between revisions.
    Diff(DiffArgs),
    /// Show revision metadata, signer provenance, and diff output.
    Show(ShowArgs),
    /// Compare two revision ranges or a revision against its predecessor using Change_IDs.
    RangeDiff(RangeDiffArgs),
    /// Describe the current change and start a new one.
    Save(SaveArgs),
    /// List, create, move, or delete named branches.
    Branch(BranchArgs),
    /// Switch the working copy onto a branch or revision.
    Switch(SwitchArgs),
    /// Position the working copy directly on a revision for in-place editing.
    Edit(EditArgs),
    /// Step the working-copy parent forward to a child revision.
    Next(StepArgs),
    /// Step the working-copy parent backward to a parent revision.
    Prev(StepArgs),
    /// Stash, list, pop, or drop uncommitted working-copy edits.
    Stash(StashArgs),
    /// Update the description of a revision.
    Describe(DescribeArgs),
    /// Fold changes from one revision into another.
    Squash(SquashArgs),
    /// Conservatively fold unambiguous hunks into their originating ancestor revisions.
    Absorb(AbsorbArgs),
    /// Format matching files across mutable revisions in one signed operation.
    Fix(FixArgs),
    /// Partition a revision into two sequential revisions by path or hunk.
    Split(SplitArgs),
    /// Remove revisions from the active history and reparent their children.
    Abandon(AbandonArgs),
    /// Rebase revisions onto a new destination, preserving conflicts.
    Rebase(RebaseArgs),
    /// Merge two or more revisions into a multi-parent change.
    Merge(MergeArgs),
    /// Copy revisions with new Change_IDs, optionally onto a new destination.
    Duplicate(DuplicateArgs),
    /// Replay revisions linearly onto the active branch or working copy.
    CherryPick(CherryPickArgs),
    /// Create inverse commits that undo the changes of one or more revisions.
    Revert(RevertArgs),
    /// Inspect and resolve working-copy conflicts.
    Resolve(ResolveArgs),
    /// Take files back from another revision.
    Restore(RestoreArgs),
    /// Preview or remove ignored and oversized untracked artifacts from the working copy.
    Clean(CleanArgs),
    /// Park and reapply uncommitted working-copy edits as named local shelves.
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
    Op(OpCommand),
    /// Show this computer's key, or who changed a path.
    Who(WhoArgs),
    /// Check the whole repository offline.
    Verify(VerifyArgs),
    /// Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline).
    Provenance(ProvenanceArgs),
    /// Pack loose objects into compressed packfiles and clean up stale files.
    Gc(GcArgs),
    /// Check local environment, repository health, stranded work, and stale locks (read-only by default; supports --fix).
    Doctor(DoctorArgs),
    /// Inspect or update repository configuration in `.ord/config`.
    Config(ConfigCommand),
    /// Create, warrant, verify, protect, or show proof bundles.
    Proof(ProofCommand),
    /// Create, verify, or import signed offline history bundles.
    Bundle(BundleCommand),
    /// Identify this Ordinality binary.
    Version(VersionArgs),
    /// Run a command (a coding agent) under its own key.
    Agent(Box<AgentArgs>),
    Hosted(Box<HostedCommand>),
    /// Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository.
    Git(GitCommand),
    /// Manage Git sparse-checkout patterns in a colocated repository.
    Sparse(SparseCommand),
    /// Check readiness and manage pull/merge requests across GitHub, GitLab, Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, and Bitbucket Data Center (gh, glab, tea, az).
    Pr(PrCommand),
    /// Inspect files at any revision without modifying the working copy.
    File(FileCommand),
    /// Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`).
    Blame(FileAnnotateArgs),
    /// Export a reproducible `.tar`, `.tar.gz`, or `.zip` source archive from a revision (read-only).
    Archive(ArchiveArgs),
    /// Create, list, inspect, verify, or delete lightweight, annotated, and signed tags.
    Tag(TagCommand),
    /// Export, list, label, and manage local trust for signer keys.
    Key(KeyCommand),
    /// Rehearse integrating several candidates without changing anything.
    Rehearse(RehearseCommand),
    /// Binary-search revision history to isolate a regression without recording operations.
    Bisect(BisectCommand),
    /// Add, list, forget, or update linked workspaces sharing this repository.
    Workspace(WorkspaceCommand),
    /// Generate shell completion scripts for bash, zsh, fish, or powershell.
    Completions(CompletionsArgs),
    /// Generate a sanitized diagnostic bundle for bug reports (read-only).
    Bugreport(BugreportArgs),
}

/// Builds the full top-level `clap::Command` definition for `ord`.
pub(crate) fn build_cli_command() -> ClapCommand {
    complete::attach_completers(help::with_categorized_help(Cli::command()))
}

/// Builds the full top-level `clap::Command` definition for dynamic completion
/// fallback without constructing categorized help strings.
fn build_cli_command_for_completion() -> ClapCommand {
    complete::attach_completers(Cli::command())
}

/// Builds the full top-level `clap::Command` definition for `ord help --all`.
#[cfg(test)]
pub(crate) fn build_all_cli_command() -> ClapCommand {
    complete::attach_completers(help::with_all_categorized_help(Cli::command()))
}

fn is_json_mode(cli: &Cli) -> bool {
    cli.global.json
        || matches!(
            &cli.command,
            Command::Provenance(args) if args.format == ProvenanceFormat::Json
        )
}

fn startup_prefs_mode(command: &Command) -> StartupPrefsMode {
    match command {
        Command::Version(_)
        | Command::Completions(_)
        | Command::File(FileCommand::Show(_))
        | Command::Config(
            ConfigCommand::Get(_)
            | ConfigCommand::Set(_)
            | ConfigCommand::Unset(_)
            | ConfigCommand::Path(_),
        ) => StartupPrefsMode::None,
        Command::Init(_) | Command::Clone(_) => StartupPrefsMode::GlobalOnly,
        Command::Config(ConfigCommand::List(args))
            if args.global || args.when_path.is_some() || args.when_remote.is_some() =>
        {
            StartupPrefsMode::GlobalOnly
        }
        _ => StartupPrefsMode::Repository,
    }
}

fn is_directory_free_global_config(cli: &Cli) -> bool {
    if !cli.global.change_dir.is_empty() || cli.global.repository.is_some() {
        return false;
    }
    match &cli.command {
        Command::Config(ConfigCommand::List(a)) => {
            a.global || a.when_path.is_some() || a.when_remote.is_some()
        }
        Command::Config(ConfigCommand::Path(a)) => a.global,
        Command::Config(ConfigCommand::Get(a)) => {
            a.global || a.when_path.is_some() || a.when_remote.is_some()
        }
        _ => false,
    }
}

#[cfg(test)]
fn load_ui_preferences(
    caller_cwd: Option<&Path>,
    change_dir: &[PathBuf],
    repository: Option<&Path>,
) -> StartupUiContext {
    let mut state = StartupState::new(caller_cwd);
    state.load_ui_preferences(change_dir, repository, StartupPrefsMode::Repository)
}

fn run_with_sinks(
    cli: &Cli,
    caller_cwd: Option<&Path>,
    sinks: Option<(OutputBuffer, OutputBuffer)>,
    stdin: Option<Vec<u8>>,
    presentation: Presentation,
    pager_cmd: Option<String>,
    preloaded_ctx: Option<RunContext>,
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
            let resolved = match preloaded_ctx {
                Some(ctx) => ctx,
                None => match caller_cwd {
                    Some(cwd) => RunContext::resolve_from(
                        cwd,
                        &cli.global.change_dir,
                        cli.global.repository.as_deref(),
                    )?,
                    None => RunContext::resolve(
                        &cli.global.change_dir,
                        cli.global.repository.as_deref(),
                    )?,
                },
            };
            presentation.verbose(&format!(
                "working directory: {}",
                crate::display::escape(resolved.repo_dir().as_os_str().as_encoded_bytes())
            ));
            resolved
        } else {
            presentation.verbose("running command: version");
            match preloaded_ctx {
                Some(ctx) => ctx,
                None => match caller_cwd {
                    Some(cwd) => RunContext::resolve_from(cwd, &[], None)?,
                    None => RunContext::without_directory(presentation),
                },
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
    if let Command::Completions(a) = &cli.command
        && cli.global.change_dir.is_empty()
        && cli.global.repository.is_none()
        && preloaded_ctx.is_none()
        && caller_cwd.is_none()
    {
        let base = RunContext::without_directory(presentation);
        let ctx = match sinks {
            Some((stdout, stderr)) => base.with_output_buffers(stdout, stderr),
            None => base,
        }
        .with_presentation(presentation)
        .with_non_interactive(cli.global.non_interactive)
        .with_command_label(command_label(&cli.command));
        return completions::completions(a, &ctx);
    }
    let directory_free_global_config = is_directory_free_global_config(cli);
    let resolved = match preloaded_ctx {
        Some(ctx) => ctx,
        None if directory_free_global_config && caller_cwd.is_none() => {
            RunContext::without_directory(presentation)
        }
        None => match caller_cwd {
            Some(cwd) => RunContext::resolve_from(
                cwd,
                &cli.global.change_dir,
                cli.global.repository.as_deref(),
            )?,
            None => RunContext::resolve(&cli.global.change_dir, cli.global.repository.as_deref())?,
        },
    };
    let ctx = match sinks {
        Some((stdout, stderr)) => resolved.with_output_buffers(stdout, stderr),
        None => resolved,
    };
    let ctx = match stdin {
        Some(bytes) => ctx.with_stdin_bytes(bytes),
        None => ctx,
    }
    .with_presentation(presentation)
    .with_non_interactive(cli.global.non_interactive)
    .with_pager_cmd(pager_cmd)
    .with_lock_timeout(cli.global.lock_timeout)
    .with_command_label(command_label(&cli.command));
    if directory_free_global_config {
        presentation.verbose("running command: config");
    } else {
        presentation.verbose(&format!(
            "working directory: {}",
            crate::display::escape(ctx.repo_dir().as_os_str().as_encoded_bytes())
        ));
    }
    match &cli.command {
        Command::Init(a) => init::init(a, &ctx),
        Command::Clone(a) => git::clone_top(a, &ctx),
        Command::Fetch(a) => git::fetch_top(a, &ctx),
        Command::Pull(a) => git::pull_top(a, &ctx),
        Command::Push(a) => git::push_top(a, &ctx),
        Command::Status(a) => status::status(a, &ctx),
        Command::Context(a) => context::context(a, &ctx),
        Command::Diff(a) => diff::diff(a, &ctx),
        Command::Show(a) => show::show(a, &ctx),
        Command::RangeDiff(a) => range_diff::range_diff(a, &ctx),
        Command::Save(a) => save::save(a, &ctx),
        Command::Branch(a) => branch::branch(a, &ctx),
        Command::Switch(a) => switch::switch(a, &ctx),
        Command::Edit(a) => edit::edit(a, &ctx),
        Command::Next(a) => step::next(a, &ctx),
        Command::Prev(a) => step::prev(a, &ctx),
        Command::Stash(a) => stash::stash(a, &ctx),
        Command::Describe(a) => describe::describe(a, &ctx),
        Command::Squash(a) => squash::squash(a, &ctx),
        Command::Absorb(a) => absorb::absorb(a, &ctx),
        Command::Fix(a) => fix::fix(a, &ctx),
        Command::Split(a) => split::split(a, &ctx),
        Command::Abandon(a) => abandon::abandon(a, &ctx),
        Command::Rebase(a) => rebase::rebase(a, &ctx),
        Command::Merge(a) if a.from_rehearsal.is_some() => {
            merge_rehearsal::merge_from_rehearsal(a, &ctx)
        }
        Command::Merge(a) => merge::merge(a, &ctx),
        Command::Duplicate(a) => duplicate::duplicate(a, &ctx),
        Command::CherryPick(a) => cherry_pick::cherry_pick(a, &ctx),
        Command::Revert(a) => revert::revert(a, &ctx),
        Command::Resolve(a) => resolve::resolve(a, &ctx),
        Command::Restore(a) => restore::restore(a, &ctx),
        Command::Clean(a) => clean::clean(a, &ctx),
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
        Command::Bundle(command) => bundle::bundle(command, &ctx),
        Command::Version(a) => version::version(a, &ctx),
        Command::Agent(a) if ctx.has_output_buffers() && a.subcommand.is_none() => {
            let status = agent::run_agent_in_process(a, &ctx)?;
            if status == 0 {
                Ok(())
            } else {
                Err(CliError::AgentExit {
                    exit_code: u8::try_from(status).unwrap_or(1),
                })
            }
        }
        Command::Agent(a) => agent::agent(a, &ctx),
        Command::Hosted(command) => hosted::hosted(command, &ctx),
        Command::Git(command) => git::git(command, &ctx),
        Command::Sparse(command) => sparse::sparse(command, &ctx),
        Command::Pr(command) => match command {
            PrCommand::Check(args) => pr_check::pr_check(args, &ctx),
            PrCommand::Create(args) => {
                let preflight_reports = if args.check {
                    pr_check::preflight_for_create(args, &ctx)?
                } else {
                    BTreeMap::new()
                };
                pr_provenance::run_create(args, &ctx, preflight_reports)
            }
            PrCommand::Sync(args) => pr_provenance::run_sync(args, &ctx),
            _ => pr::pr(command, &ctx),
        },
        Command::File(command) => file::file(command, &ctx),
        Command::Blame(a) => file::annotate(a, &ctx),
        Command::Archive(a) => archive::run(a, &ctx),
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

mod cli_args;
