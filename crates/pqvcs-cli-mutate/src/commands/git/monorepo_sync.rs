//! Monorepo sync helpers: opt-in LFS/submodule auto-sync after `ord switch` /
//! `ord pull`, and batched in-cone `GitPromisorRef` hydration for checkout.

use std::ffi::OsStr;

use clap::{Args, Subcommand};
use pqvcs_cli_git::git::config::{find_and_read, find_and_read_read_only, FoundGitConfig};
use pqvcs_cli_git::git::promisor::{
    collect_promisor_entries_in_tree, hydrate_promisor_entries, rewrite_tree_with_replacements,
};
use pqvcs_cli_git::git::sparse_match::SparseCheckoutMatcher;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{find_checked_git, open_write, run_git_interactive};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::git::GitUnavailablePolicy;
use crate::repo::{LockMode, Repo};

pub(super) fn validate_filter_spec(spec: &str) -> Result<(), CliError> {
    if spec.is_empty()
        || spec.starts_with('-')
        || spec.bytes().any(|b| b.is_ascii_whitespace() || b == 0)
    {
        return Err(KernelError::InvalidParams(
            "filter spec must be non-empty, not start with '-', and contain no whitespace",
        )
        .into());
    }
    Ok(())
}

/// Arguments of `ord git lfs`.
#[derive(Debug, Args)]
pub struct LfsArgs {
    /// Git LFS subcommand to run.
    #[command(subcommand)]
    pub command: LfsCommand,
}

/// Subcommands of `ord git lfs`.
#[derive(Debug, Subcommand)]
pub enum LfsCommand {
    /// Download and check out Git LFS objects, then sync Ordinality.
    Pull(GitPassthroughArgs),
    /// Download Git LFS objects without modifying the working tree.
    Fetch(GitPassthroughArgs),
    /// Upload Git LFS objects to a Git remote.
    Push(GitPassthroughArgs),
    /// Populate working-tree files from local Git LFS storage, then sync Ordinality.
    Checkout(GitPassthroughArgs),
    /// Show Git LFS status for the working tree.
    Status(GitPassthroughArgs),
    /// Track path patterns with Git LFS in `.gitattributes`, then sync Ordinality.
    Track(GitPassthroughArgs),
    /// Stop tracking path patterns with Git LFS in `.gitattributes`, then sync Ordinality.
    Untrack(GitPassthroughArgs),
    /// List Git LFS-tracked files in the working tree.
    #[command(name = "ls-files")]
    LsFiles(GitPassthroughArgs),
    /// Migrate repository files or history to/from Git LFS, then sync Ordinality.
    Migrate(GitPassthroughArgs),
    /// Prune old and unreferenced local Git LFS object files.
    Prune(GitPassthroughArgs),
}

/// Arguments of `ord git submodule`.
#[derive(Debug, Args)]
pub struct SubmoduleArgs {
    /// Git submodule subcommand to run.
    #[command(subcommand)]
    pub command: SubmoduleCommand,
}

/// Subcommands of `ord git submodule`.
#[derive(Debug, Subcommand)]
pub enum SubmoduleCommand {
    /// Initialize recorded submodules, then sync Ordinality.
    Init(GitPassthroughArgs),
    /// Update registered submodules to match recorded commits, then sync Ordinality.
    Update(GitPassthroughArgs),
    /// Synchronize submodules' remote URL configuration, then sync Ordinality.
    Sync(GitPassthroughArgs),
    /// Show the status of submodules.
    Status(GitPassthroughArgs),
    /// Add a new Git submodule, then sync Ordinality.
    Add(GitPassthroughArgs),
    /// Unregister submodules from the working tree, then sync Ordinality.
    Deinit(GitPassthroughArgs),
    /// Evaluate an arbitrary shell command in each checked-out submodule, then sync Ordinality.
    Foreach(GitPassthroughArgs),
    /// Update the recorded URL of a submodule, then sync Ordinality.
    #[command(name = "set-url")]
    SetUrl(GitPassthroughArgs),
}

/// Trailing arguments forwarded directly to a delegated Git subcommand.
#[derive(Debug, Args)]
pub struct GitPassthroughArgs {
    /// Additional arguments forwarded directly to Git.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

/// Runs opt-in `git lfs pull` and/or `git submodule update --init --recursive`
/// after `ord switch` or `ord pull` when enabled via `git.auto_sync_lfs` or
/// `git.auto_sync_submodules` (both default to `false`).
///
/// Must be called after releasing the repository write lock.
pub(crate) fn maybe_auto_sync_for_ctx(ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Ok(());
    }
    let repo_dir = repo.dir().to_path_buf();
    let prefs = ctx.layered_preferences(Some(&repo_dir))?;
    let sync_lfs = prefs.git_auto_sync_lfs();
    let sync_submodules = prefs.git_auto_sync_submodules();
    if !sync_lfs && !sync_submodules {
        return Ok(());
    }
    let git = find_checked_git(&repo, "git")?;
    drop(repo);

    if sync_lfs {
        let args = [OsStr::new("lfs"), OsStr::new("pull")];
        if ctx.is_json() {
            let _ = git.run(&args, b"")?;
        } else {
            run_git_interactive(ctx, &git, &args, false)?;
        }
    }
    if sync_submodules {
        let args = [
            OsStr::new("submodule"),
            OsStr::new("update"),
            OsStr::new("--init"),
            OsStr::new("--recursive"),
        ];
        if ctx.is_json() {
            let _ = git.run(&args, b"")?;
        } else {
            run_git_interactive(ctx, &git, &args, false)?;
        }
    }

    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, _import_summary, mut bridge) = super::super::prepare_sync(
        &repo,
        &mut idx,
        &signer,
        &signer,
        GitUnavailablePolicy::Fail,
    )?;
    if !ctx.is_json() {
        super::super::save::print_snapshot_warnings(ctx, &report);
    }
    let _export_summary = super::super::finish_sync_with_context(
        &repo,
        &mut idx,
        &signer,
        Some(&mut bridge),
        GitUnavailablePolicy::Fail,
    )?;
    Ok(())
}

/// Runs post-lock auto-sync and then emits deferred stdout, wrapping any
/// failure in [`CliError::RecordedThenFailed`] for `op`.
pub(crate) fn auto_sync_and_write_stdout(
    ctx: &RunContext,
    op: &ObjectId,
    output: &str,
) -> Result<(), CliError> {
    let op_id = super::super::save::id_prefix(op);
    maybe_auto_sync_for_ctx(ctx).map_err(|source| CliError::RecordedThenFailed {
        op: op_id.clone(),
        source: Box::new(source),
    })?;
    super::super::save::write_stdout(ctx, output).map_err(|source| CliError::RecordedThenFailed {
        op: op_id,
        source: Box::new(source),
    })
}

/// Executes `ord pull` / `ord git pull`, deferring stdout emission until
/// opt-in auto-sync and Ordinality re-sync complete (skipped on dry runs and
/// `up_to_date` pulls).
pub(super) fn run_pull(
    args: &super::PullArgs,
    ctx: &RunContext,
    json_cmd: &str,
) -> Result<(), CliError> {
    let outcome = super::clone_pull::pull(args, ctx, json_cmd)?;
    if !args.dry_run
        && outcome.changed
        && let Err(source) = maybe_auto_sync_for_ctx(ctx)
    {
        return Err(match outcome.recorded_op {
            Some(op) => CliError::RecordedThenFailed {
                op,
                source: Box::new(source),
            },
            None => source,
        });
    }
    if let Some(output) = outcome.output
        && let Err(source) = super::super::save::write_stdout(ctx, &output)
    {
        return Err(match outcome.recorded_op {
            Some(op) => CliError::RecordedThenFailed {
                op,
                source: Box::new(source),
            },
            None => source,
        });
    }
    Ok(())
}

/// Batch-hydrates any in-cone [`GitPromisorRef`] entries in `tree_id` into
/// `store` before working-copy checkout, leaving out-of-cone sparse paths
/// deferred. Fails fast offline with remote name and missing object count.
pub(crate) fn hydrate_in_cone_promisor_tree(
    repo: &Repo,
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<ObjectId, CliError> {
    if !crate::git::colocate::is_colocated(repo) {
        return Ok(tree_id.clone());
    }
    let (git, cfg) = if repo.lock_mode() == LockMode::Read {
        match find_and_read_read_only(repo)? {
            FoundGitConfig::Ready(git, cfg) => (git, cfg),
            FoundGitConfig::Unavailable(_) => return Ok(tree_id.clone()),
        }
    } else {
        match find_and_read(repo)? {
            FoundGitConfig::Ready(git, cfg) => (git, cfg),
            FoundGitConfig::Unavailable(_) => return Ok(tree_id.clone()),
        }
    };
    if !cfg.is_partial_clone() {
        return Ok(tree_id.clone());
    }
    let matcher = SparseCheckoutMatcher::load(&git, &cfg)?;
    let entries =
        collect_promisor_entries_in_tree(store, tree_id, |path| matcher.matches(path), |_| true)?;
    if entries.is_empty() {
        return Ok(tree_id.clone());
    }
    let replacements = hydrate_promisor_entries(repo, store, &git, &cfg, Some(tree_id), &entries)?;
    rewrite_tree_with_replacements(store, tree_id, &replacements)
}

pub(crate) fn trees_eq(
    repo: &Repo,
    store: &dyn ObjectStore,
    old: &ObjectId,
    new: &ObjectId,
) -> Result<bool, CliError> {
    pqvcs_cli_git::git::promisor::trees_promisor_equivalent(repo, store, old, new)
}

pub(crate) fn wc_trees_eq(repo: &Repo, old: &ObjectId, new: &ObjectId) -> Result<bool, CliError> {
    trees_eq(repo, repo.store(), old, new)
}
