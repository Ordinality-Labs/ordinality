//! Deprecated `ord shelve {push, list, show, apply, pop, drop}` alias.
//!
//! Routes all subcommands to `ord stash` after emitting a deprecation notice
//! to stderr. Legacy `.ord/shelves/<name>.json` manifests remain readable,
//! inspectable, applicable, poppable, droppable, and GC-protected through
//! `ord stash` and `ord gc`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::file_diff::DEFAULT_CONTEXT_LINES;
use super::stash::{
    stash, StashApplyArgs, StashArgs, StashCommand, StashDropArgs, StashListArgs, StashPopArgs,
    StashPushArgs, StashShowArgs,
};
use super::RunContext;
use crate::error::CliError;

pub use super::shelve_store::collect_gc_roots;

const DEPRECATION_NOTICE: &str =
    "note: 'ord shelve' is deprecated and will be removed in a future release; use 'ord stash' instead\n";

/// Subcommands of `ord shelve` (deprecated alias for `ord stash`).
#[derive(Debug, Subcommand)]
pub enum ShelveCommand {
    /// Snapshot uncommitted edits into a named stash and restore the working copy to `@-`.
    Push(ShelvePushArgs),
    /// List active stashes (and any legacy `.ord/shelves/` entries).
    List(ShelveListArgs),
    /// Show the diff stored in a stash.
    Show(ShelveShowArgs),
    /// Reapply a stash onto the working copy using 3-way merge (keeping the stash).
    Apply(ShelveApplyArgs),
    /// Reapply a stash using 3-way merge and drop it if the merge is conflict-free.
    Pop(ShelvePopArgs),
    /// Remove a stash entry without applying it.
    Drop(ShelveDropArgs),
}

/// Arguments of `ord shelve push`.
#[derive(Debug, Args)]
pub struct ShelvePushArgs {
    /// Name for the new stash entry.
    pub(crate) name: String,
    /// Optional human-readable description for the stash.
    #[arg(short = 'm', long = "message", value_name = "TEXT")]
    pub(crate) message: Option<String>,
    /// Allow shelving during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Preview what would be stashed without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
    /// Optional paths to stash (default: all modified paths).
    #[arg(value_name = "PATH")]
    pub(crate) paths: Vec<PathBuf>,
}

/// Arguments of `ord shelve list`.
#[derive(Debug, Args)]
pub struct ShelveListArgs {}

/// Arguments of `ord shelve show`.
#[derive(Debug, Args)]
pub struct ShelveShowArgs {
    /// Name or selector of the stash to inspect.
    pub(crate) name: String,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub(crate) stat: bool,
    /// Number of unchanged context lines around each unified diff hunk.
    #[arg(
        short = 'U',
        long = "context",
        value_name = "N",
        default_value_t = DEFAULT_CONTEXT_LINES
    )]
    pub(crate) context: usize,
}

/// Arguments of `ord shelve apply`.
#[derive(Debug, Args)]
pub struct ShelveApplyArgs {
    /// Name or selector of the stash to apply.
    pub(crate) name: String,
    /// Allow applying during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Preview the 3-way merge without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
}

/// Arguments of `ord shelve pop`.
#[derive(Debug, Args)]
pub struct ShelvePopArgs {
    /// Name or selector of the stash to pop.
    pub(crate) name: String,
    /// Allow popping during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Preview the 3-way merge without modifying the repository, working copy, or stash.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
}

/// Arguments of `ord shelve drop`.
#[derive(Debug, Args)]
pub struct ShelveDropArgs {
    /// Name or selector of the stash to drop.
    pub(crate) name: String,
    /// Allow dropping during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Preview dropping the stash without modifying the repository.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
}

/// Dispatches a deprecated `ord shelve` invocation to `ord stash`.
pub fn shelve(command: &ShelveCommand, ctx: &RunContext) -> Result<(), CliError> {
    ctx.write_stderr(DEPRECATION_NOTICE);
    let subcommand = match command {
        ShelveCommand::Push(args) => StashCommand::Push(StashPushArgs {
            message: args.message.clone(),
            name: Some(args.name.clone()),
            force: args.force,
            dry_run: args.dry_run,
            paths: args.paths.clone(),
        }),
        ShelveCommand::List(_) => StashCommand::List(StashListArgs {}),
        ShelveCommand::Show(args) => StashCommand::Show(StashShowArgs {
            stash: Some(args.name.clone()),
            stat: args.stat,
            context: args.context,
        }),
        ShelveCommand::Apply(args) => StashCommand::Apply(StashApplyArgs {
            stash: Some(args.name.clone()),
            force: args.force,
            dry_run: args.dry_run,
        }),
        ShelveCommand::Pop(args) => StashCommand::Pop(StashPopArgs {
            stash: Some(args.name.clone()),
            force: args.force,
            dry_run: args.dry_run,
        }),
        ShelveCommand::Drop(args) => StashCommand::Drop(StashDropArgs {
            stash: Some(args.name.clone()),
            force: args.force,
            dry_run: args.dry_run,
        }),
    };
    stash(
        &StashArgs {
            subcommand: Some(subcommand),
        },
        ctx,
    )
}
