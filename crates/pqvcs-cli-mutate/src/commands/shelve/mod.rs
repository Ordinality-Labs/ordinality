//! `ord shelve {push, list, show, apply, pop, drop}`: compatibility alias over
//! the unified signed `ord stash` store, with non-destructive read, show,
//! apply, pop, and drop support for legacy `.ord/shelves/<name>.json` files.

#[cfg(any(test, debug_assertions))]
use std::io::BufRead;
use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::stash::{
    self, StashArgs, StashCommand, StashDropArgs, StashListArgs, StashPushArgs, StashShowArgs,
};
use super::RunContext;
use crate::error::CliError;

pub use super::shelve_store::collect_gc_roots;

/// Subcommands of `ord shelve` (compatibility alias for `ord stash`).
#[derive(Debug, Subcommand)]
pub enum ShelveCommand {
    /// Snapshot uncommitted edits into a named signed stash and restore the working copy to `@-`.
    Push(ShelvePushArgs),
    /// List active signed stashes and any legacy local shelves.
    List(ShelveListArgs),
    /// Show the diff stored in a named stash or legacy shelf.
    Show(ShelveShowArgs),
    /// Reapply a named stash or legacy shelf onto the working copy using 3-way merge (keeping it).
    Apply(ShelveApplyArgs),
    /// Reapply a named stash or legacy shelf using 3-way merge and drop it.
    Pop(ShelvePopArgs),
    /// Drop a named stash or legacy shelf.
    Drop(ShelveDropArgs),
}

/// Arguments of `ord shelve push`.
#[derive(Debug, Args)]
pub struct ShelvePushArgs {
    /// Name for the new stash entry.
    pub name: String,
    /// Optional human-readable description for the stash.
    #[arg(short = 'm', long = "message", value_name = "TEXT")]
    pub message: Option<String>,
    /// Allow shelving during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Interactively select hunks to shelve (alias: `-i`/`--interactive`).
    #[arg(
        short = 'p',
        long = "patch",
        short_alias = 'i',
        visible_alias = "interactive"
    )]
    pub patch: bool,
    /// Preview what would be shelved without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Optional paths to shelve (default: all modified paths).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord shelve list`.
#[derive(Debug, Args)]
pub struct ShelveListArgs {}

/// Arguments of `ord shelve show`.
#[derive(Debug, Args)]
pub struct ShelveShowArgs {
    /// Name of the stash or legacy shelf to inspect.
    pub(crate) name: String,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub(crate) stat: bool,
    /// Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3).
    #[arg(short = 'U', long = "context", value_name = "N")]
    pub(crate) context: Option<usize>,
}

/// Arguments of `ord shelve apply`.
#[derive(Debug, Args)]
pub struct ShelveApplyArgs {
    /// Name of the stash or legacy shelf to apply.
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
    /// Name of the stash or legacy shelf to pop.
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
    /// Name of the stash or legacy shelf to delete.
    pub(crate) name: String,
    /// Allow dropping during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Preview dropping the stash without modifying the repository.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
}

/// Dispatches an `ord shelve` subcommand onto the unified signed `ord stash` backend.
pub fn shelve(command: &ShelveCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        ShelveCommand::Push(args) => stash::stash(
            &StashArgs {
                subcommand: Some(StashCommand::Push(StashPushArgs {
                    name: Some(args.name.clone()),
                    message: args.message.clone(),
                    patch: args.patch,
                    force: args.force,
                    dry_run: args.dry_run,
                    paths: args.paths.clone(),
                })),
            },
            ctx,
        ),
        ShelveCommand::List(_) => stash::stash(
            &StashArgs {
                subcommand: Some(StashCommand::List(StashListArgs {})),
            },
            ctx,
        ),
        ShelveCommand::Show(args) => stash::show(
            &StashShowArgs {
                stash: Some(args.name.clone()),
                stat: args.stat,
                context: args.context,
            },
            ctx,
        ),
        ShelveCommand::Apply(args) => {
            stash::apply_or_pop(Some(&args.name), args.force, args.dry_run, false, ctx)
        }
        ShelveCommand::Pop(args) => {
            stash::apply_or_pop(Some(&args.name), args.force, args.dry_run, true, ctx)
        }
        ShelveCommand::Drop(args) => stash::drop_stash(
            &StashDropArgs {
                stash: Some(args.name.clone()),
                force: args.force,
                dry_run: args.dry_run,
            },
            ctx,
        ),
    }
}

/// Test-only entrypoint allowing integration tests to drive interactive
/// `ord shelve push -p` deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn shelve_push_with_terminal_and_input_for_test<R: BufRead>(
    args: &ShelvePushArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    let stash_args = StashPushArgs {
        name: Some(args.name.clone()),
        message: args.message.clone(),
        patch: args.patch,
        force: args.force,
        dry_run: args.dry_run,
        paths: args.paths.clone(),
    };
    stash::stash_push_with_terminal_and_input_for_test(&stash_args, ctx, is_terminal, input)
}
