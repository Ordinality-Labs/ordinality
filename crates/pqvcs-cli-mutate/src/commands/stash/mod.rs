//! `ord stash {push, pop, apply, show, list, drop, clear}`: store stashed
//! working-copy trees as signed `Change` objects tracked in the signed
//! operation log so `ord undo` and `ord verify` cover stashes, while retaining
//! non-destructive read/apply/pop/drop compatibility with legacy
//! `.ord/shelves/<name>.json` manifests.

use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::dry_run::{compute_wc_diff, render_dry_run_preview, run_dry_run, write_wc_diff_fields};
use super::file_diff::hunk_select::{
    build_candidates, materialize_remaining_tree, materialize_selected_tree, prompt_select_hunks,
    HunkSelection,
};
use super::integrate::{after_snapshot, load_change};
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::restore::{apply_restore_paths, resolve_restore_path};
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::shelve_store::{delete_shelf, validate_shelf_name};
use super::stash_ops::{
    clear_stashes, encode_stash_description, list_stashes, resolve_unified_stash,
    stash_name_exists, ResolvedStash,
};
pub(crate) use super::stash_ops::{drop_stash, show};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Top-level arguments of `ord stash`.
#[derive(Debug, Args)]
pub struct StashArgs {
    /// Stash subcommand (defaults to `list` when omitted).
    #[command(subcommand)]
    pub subcommand: Option<StashCommand>,
}

/// Subcommands of `ord stash`.
#[derive(Debug, Subcommand)]
pub enum StashCommand {
    /// Stash uncommitted working-copy edits and reset the working copy to `@-`.
    Push(StashPushArgs),
    /// Apply a stashed change onto the working copy and remove it from the stash stack.
    Pop(StashPopArgs),
    /// Apply a stashed change onto the working copy without removing it from the stash stack.
    Apply(StashApplyArgs),
    /// Show the diff stored in a stash entry.
    Show(StashShowArgs),
    /// List active stashes (and any legacy shelves), newest first.
    List(StashListArgs),
    /// Remove a stashed entry from the active stash stack without applying it.
    Drop(StashDropArgs),
    /// Drop all active signed stashes from the stash stack.
    Clear(StashClearArgs),
}

/// Arguments of `ord stash push`.
#[derive(Debug, Args)]
pub struct StashPushArgs {
    /// Optional unique name for the stash entry.
    #[arg(long = "name", value_name = "NAME")]
    pub name: Option<String>,
    /// Optional description for the stash entry.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Interactively select individual diff hunks to stash.
    #[arg(short = 'p', long = "patch")]
    pub patch: bool,
    /// Allow stash push during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Preview what stash push would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Optional paths to stash (default: all modified paths).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord stash pop`.
#[derive(Debug, Args)]
pub struct StashPopArgs {
    /// Stash index (`0`, `stash@{0}`), name, or operation ID prefix (defaults to `0`, the latest stash).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
    /// Allow stash pop during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what stash pop would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Arguments of `ord stash apply`.
#[derive(Debug, Args)]
pub struct StashApplyArgs {
    /// Stash index (`0`, `stash@{0}`), name, or operation ID prefix (defaults to `0`, the latest stash).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
    /// Allow stash apply during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what stash apply would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Arguments of `ord stash show`.
#[derive(Debug, Args)]
pub struct StashShowArgs {
    /// Stash index (`0`, `stash@{0}`), name, or operation ID prefix (defaults to `0`, the latest stash).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub stat: bool,
    /// Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3).
    #[arg(short = 'U', long = "context", value_name = "N")]
    pub context: Option<usize>,
}

/// Arguments of `ord stash list`.
#[derive(Debug, Args)]
pub struct StashListArgs {}

/// Arguments of `ord stash drop`.
#[derive(Debug, Args)]
pub struct StashDropArgs {
    /// Stash index (`0`, `stash@{0}`), name, or operation ID prefix (defaults to `0`, the latest stash).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
    /// Allow stash drop during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Preview dropping the stash without modifying the repository.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Arguments of `ord stash clear`.
#[derive(Debug, Args)]
pub struct StashClearArgs {
    /// Allow stash clear during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Preview clearing stashes without modifying the repository.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// One active stash entry reconstructed from the signed operation log.
#[derive(Debug, Clone)]
pub(crate) struct ActiveStash {
    /// The `op_type::STASH_PUSH` operation ID that created this stash.
    pub op_id: ObjectId,
    /// The stashed `Change` object ID (`outputs[0]` of the `STASH_PUSH` op).
    pub revision: ObjectId,
}

/// Dispatches an `ord stash` invocation.
pub fn stash(args: &StashArgs, ctx: &RunContext) -> Result<(), CliError> {
    match &args.subcommand {
        None => list_stashes(&StashListArgs {}, ctx),
        Some(StashCommand::Push(a)) => push(a, ctx),
        Some(StashCommand::Pop(a)) => {
            apply_or_pop(a.stash.as_deref(), a.force, a.dry_run, true, ctx)
        }
        Some(StashCommand::Apply(a)) => {
            apply_or_pop(a.stash.as_deref(), a.force, a.dry_run, false, ctx)
        }
        Some(StashCommand::Show(a)) => show(a, ctx),
        Some(StashCommand::List(a)) => list_stashes(a, ctx),
        Some(StashCommand::Drop(a)) => drop_stash(a, ctx),
        Some(StashCommand::Clear(a)) => clear_stashes(a, ctx),
    }
}

/// Test-only entrypoint allowing integration tests to drive interactive
/// `ord stash push -p` deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn stash_push_with_terminal_and_input_for_test<R: BufRead>(
    args: &StashPushArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    push_with_terminal_and_input(args, ctx, is_terminal, input)
}

/// Replays active stashes from the signed operation log, returned newest-first
/// (index 0 = most recently pushed active stash).
pub(crate) fn active_stashes(idx: &OpIndex) -> Vec<ActiveStash> {
    let mut stack: Vec<ActiveStash> = Vec::new();
    for op in idx.ops() {
        if op.undone {
            continue;
        }
        match op.op_type {
            op_type::STASH_PUSH => {
                if let Some(stashed_rev) = op.created.first() {
                    stack.push(ActiveStash {
                        op_id: op.op_id.clone(),
                        revision: stashed_rev.clone(),
                    });
                }
            }
            op_type::STASH_POP | op_type::STASH_DROP => {
                if let Some(target_op) = &op.second_input {
                    stack.retain(|entry| &entry.op_id != target_op);
                }
            }
            _ => {}
        }
    }
    stack.reverse();
    stack
}

fn push(args: &StashPushArgs, ctx: &RunContext) -> Result<(), CliError> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    push_with_terminal_and_input(args, ctx, stdin.is_terminal(), &mut input)
}

fn push_with_terminal_and_input(
    args: &StashPushArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    if let Some(name) = args.name.as_deref() {
        validate_shelf_name(name)?;
    }
    if args.patch && (ctx.is_json() || !is_terminal) {
        return Err(CliError::Editor(
            "ord stash push -p/--patch requires an interactive terminal".to_owned(),
        ));
    }

    let interactive: Option<(HunkSelection, ObjectId)> = if args.patch {
        let (candidates, expected_wc_tree) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            refuse_git_in_progress(&repo, args.force)?;
            let idx = super::open_index_read_only(&repo)?;
            if let Some(name) = args.name.as_deref()
                && stash_name_exists(&repo, repo.store(), &idx, name)?
            {
                return Err(CliError::Stash(format!(
                    "stash '{}' already exists; drop it first or choose a different name",
                    escape(name.as_bytes())
                )));
            }
            let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let simulated_view = if idx.current_view().is_some() {
                let scan = crate::wc::scan::scan_revision_with_store(&repo, &idx, &[], &overlay)?;
                scan.changed.map(|(view, _)| view)
            } else {
                None
            };
            let view = match simulated_view {
                Some(v) => v,
                None => {
                    let view_id = idx
                        .current_view()
                        .cloned()
                        .ok_or(KernelError::InvalidParams(
                            "stash requires the init operation first",
                        ))?;
                    load_view(&overlay, &view_id)?
                }
            };
            let current = load_change(&overlay, repo.workspace_working_copy(&view)?)?;
            let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
            let parent_tree = match current.parents.first() {
                Some(parent) => load_change(&overlay, parent)?.tree,
                None => empty_tree,
            };
            let candidates = build_candidates(
                &overlay,
                &parent_tree,
                &current.tree,
                &paths,
                repo.config().case_insensitive,
            )?;
            if candidates.is_empty() {
                return Err(CliError::Stash("no local changes to stash".to_owned()));
            }
            (candidates, current.tree)
        };
        // `repo` and its read lock are dropped before interactive hunk prompting.
        let mut out_writer = ctx.stdout_writer();
        let selection = prompt_select_hunks(
            &candidates,
            "Stash",
            input,
            &mut out_writer,
            ctx.presentation().style(),
        )?;
        if !selection.has_accepted() {
            return Err(CliError::Stash("no hunks selected to stash".to_owned()));
        }
        Some((selection, expected_wc_tree))
    } else {
        None
    };

    if args.dry_run {
        return push_dry_run(args, ctx);
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    if let Some(name) = args.name.as_deref()
        && stash_name_exists(&repo, repo.store(), &idx, name)?
    {
        return Err(CliError::Stash(format!(
            "stash '{}' already exists; drop it first or choose a different name",
            escape(name.as_bytes())
        )));
    }

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    if !ctx.is_json() {
        print_snapshot_warnings(ctx, &report);
    }
    let snapshot_op = report.op.clone();

    let (view, current, stashed_tree, new_wc_tree) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let active_wc = repo.workspace_working_copy(&view)?;
        let current = load_change(repo.store(), active_wc)?;
        let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
        let parent_tree = match current.parents.first() {
            Some(parent) => load_change(repo.store(), parent)?.tree,
            None => empty_tree,
        };

        let (stashed_tree, new_wc_tree) = if let Some((selection, expected_wc_tree)) = interactive {
            if current.tree != expected_wc_tree {
                return Err(CliError::Integrate(
                    "working copy changed during interactive hunk selection; please retry"
                        .to_owned(),
                ));
            }
            let stashed_tree = materialize_selected_tree(
                repo.store(),
                repo.config().hash,
                &parent_tree,
                &selection,
            )?;
            let new_wc_tree = materialize_remaining_tree(
                repo.store(),
                repo.config().hash,
                &current.tree,
                &selection,
            )?;
            (stashed_tree, new_wc_tree)
        } else {
            plan_push_trees(&repo, repo.store(), &current, &parent_tree, &paths)?
        };

        Ok((view, current, stashed_tree, new_wc_tree))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let now = SystemClock.now();
    let description = encode_stash_description(args.name.as_deref(), args.message.as_deref())
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let stashed_change = Change {
        id: ChangeId::random()?,
        parents: current.parents.clone(),
        predecessors: Vec::new(),
        tree: stashed_tree,
        description,
        time: now,
    };
    let active_wc = repo
        .workspace_working_copy(&view)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
        .clone();
    let new_wc_change = Change {
        id: ChangeId::random()?,
        parents: current.parents.clone(),
        predecessors: vec![active_wc],
        tree: new_wc_tree.clone(),
        description: Vec::new(),
        time: now,
    };

    let (stashed_rev, new_wc_rev, next_view) = repo
        .with_store_batch(|batch| {
            let stashed_rev = batch.put(&stashed_change.encode()?)?;
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = View::new_with_workspaces(
                view.working_copy.clone(),
                view.branches().to_vec(),
                view.tags().to_vec(),
                view.workspaces().to_vec(),
            )?
            .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
            Ok((stashed_rev, new_wc_rev, next_view))
        })
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    checkout::begin(&repo, &current.tree, &new_wc_tree)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::STASH_PUSH,
        &next_view,
        &[stashed_rev.clone(), new_wc_rev.clone()],
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    checkout::checkout(&repo, &mut idx, &signer, &current.tree, &new_wc_tree).map_err(
        |source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        },
    )?;

    if ctx.is_json() {
        let message_text = escape(args.message.as_deref().unwrap_or("").as_bytes());
        let name_text = args.name.as_deref().map(|n| escape(n.as_bytes()));
        let out = json::success_stream("stash push", 384, |w| {
            w.object(|obj| {
                obj.field_str("op_id", &op.render());
                obj.field_str("revision", &stashed_rev.render());
                obj.field_str("change_id", &stashed_change.id.render());
                obj.field_str("working_copy", &new_wc_rev.render());
                obj.field_bool("dry_run", false);
                if let Some(name) = name_text.as_deref() {
                    obj.field_str("name", name);
                }
                obj.field_str("message", &message_text);
                obj.field_u64("time", stashed_change.time);
            });
        });
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let style = ctx.presentation().style();
    let change_id = stashed_change.id.render();
    let change_short = prefix(&change_id, CHANGE_PREFIX);
    let rev_short = hex_prefix(stashed_rev.digest(), HEX_PREFIX);
    let mut out = format!(
        "stashed {} {}",
        style.change_id_unique(change_short),
        style.revision_id_unique(&rev_short),
    );
    if let Some(name) = args.name.as_deref() {
        out.push_str(" [");
        out.push_str(&style.branch_badge(&escape(name.as_bytes())));
        out.push(']');
    }
    if let Some(msg) = args.message.as_deref()
        && !msg.is_empty()
    {
        out.push_str(": ");
        out.push_str(&escape(msg.as_bytes()));
    }
    out.push('\n');

    ctx.print_human(&out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn plan_push_trees(
    repo: &Repo,
    store: &dyn ObjectStore,
    current: &Change,
    parent_tree: &ObjectId,
    paths: &[Vec<u8>],
) -> Result<(ObjectId, ObjectId), CliError> {
    if paths.is_empty() {
        if current.tree == *parent_tree {
            return Err(CliError::Stash("no local changes to stash".to_owned()));
        }
        return Ok((current.tree.clone(), parent_tree.clone()));
    }

    let mut cache = TreeCache::new(store);
    let folding = repo.config().name_folding();
    let mut resolved_paths = Vec::with_capacity(paths.len());
    for path in paths {
        resolved_paths.push(resolve_restore_path(
            &mut cache,
            &current.tree,
            parent_tree,
            path,
            folding,
        )?);
    }

    let stashed_tree =
        apply_restore_paths(&mut cache, parent_tree, &current.tree, &resolved_paths)?;
    if stashed_tree == *parent_tree {
        return Err(CliError::Stash("no local changes to stash".to_owned()));
    }
    let new_wc_tree = apply_restore_paths(&mut cache, &current.tree, parent_tree, &resolved_paths)?;
    Ok((stashed_tree, new_wc_tree))
}

fn push_dry_run(args: &StashPushArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord stash push", |state| {
        if let Some(name) = args.name.as_deref()
            && stash_name_exists(state.repo, state.overlay, state.idx, name)?
        {
            return Err(CliError::Stash(format!(
                "stash '{}' already exists; drop it first or choose a different name",
                escape(name.as_bytes())
            )));
        }
        let paths = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let view = state.effective_view()?;
        let current = load_change(state.overlay, state.repo.workspace_working_copy(&view)?)?;
        let empty_tree = ObjectId::of_encoded(state.repo.config().hash, &Tree::empty().encode()?);
        let parent_tree = match current.parents.first() {
            Some(parent) => load_change(state.overlay, parent)?.tree,
            None => empty_tree,
        };
        let (_stashed_tree, new_wc_tree) =
            plan_push_trees(state.repo, state.overlay, &current, &parent_tree, &paths)?;
        if ctx.is_json() {
            let mut fields = vec![("dry_run", Json::Bool(true))];
            if let Some(name) = args.name.as_deref() {
                fields.push(("name", Json::text(escape(name.as_bytes()))));
            }
            if let Some(msg) = args.message.as_deref() {
                fields.push(("message", Json::text(escape(msg.as_bytes()))));
            }
            let body = json::success("stash push", Json::Object(fields));
            return write_stdout(ctx, &body);
        }
        let header = match args.name.as_deref() {
            Some(name) => format!(
                "would stash '{}' and restore working copy",
                escape(name.as_bytes())
            ),
            None => "would stash working-copy changes and restore working copy".to_owned(),
        };
        let preview = render_dry_run_preview(
            state.overlay,
            &header,
            &current.tree,
            &new_wc_tree,
            ctx.presentation().style(),
        )?;
        write_stdout(ctx, &preview)
    })
}

struct ApplyPlan {
    resolved: ResolvedStash,
    current_wc: Change,
    merged_tree: ObjectId,
    conflicts: Vec<Vec<u8>>,
}

fn plan_apply(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    selector: Option<&str>,
) -> Result<ApplyPlan, CliError> {
    let resolved = resolve_unified_stash(repo, store, idx, selector)?;
    let current_wc = load_change(store, repo.workspace_working_copy(view)?)?;
    let base_tree = resolved.base_tree();
    let stash_tree = resolved.stash_tree();

    let (merged_tree, conflicts) = if current_wc.tree == *base_tree {
        (stash_tree.clone(), Vec::new())
    } else {
        let mut cache = TreeCache::new(store);
        let merged = tree_merge::merge_trees_with_cache(
            &mut cache,
            repo.config().hash,
            base_tree,
            &current_wc.tree,
            stash_tree,
            ConflictOrigin::Rebase,
        )?;
        (merged.tree, merged.conflicts)
    };

    Ok(ApplyPlan {
        resolved,
        current_wc,
        merged_tree,
        conflicts,
    })
}

pub(crate) fn apply_or_pop(
    selector: Option<&str>,
    force: bool,
    dry_run: bool,
    drop_after: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if dry_run {
        return apply_or_pop_dry_run(selector, force, drop_after, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    if !ctx.is_json() {
        print_snapshot_warnings(ctx, &report);
    }
    let snapshot_op = report.op.clone();

    let (view, plan) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let plan =
            repo.with_store_batch(|batch| plan_apply(&repo, batch, &idx, &view, selector))?;
        Ok((view, plan))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let active_wc = repo
        .workspace_working_copy(&view)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
        .clone();
    let new_wc_change = Change {
        id: plan.current_wc.id,
        parents: plan.current_wc.parents.clone(),
        predecessors: vec![active_wc],
        tree: plan.merged_tree.clone(),
        description: plan.current_wc.description.clone(),
        time: SystemClock.now(),
    };
    let (new_wc_rev, next_view) = repo
        .with_store_batch(|batch| {
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = View::new_with_workspaces(
                view.working_copy.clone(),
                view.branches().to_vec(),
                view.tags().to_vec(),
                view.workspaces().to_vec(),
            )?
            .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
            Ok((new_wc_rev, next_view))
        })
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let needs_checkout = plan.current_wc.tree != plan.merged_tree;
    if needs_checkout {
        checkout::begin(&repo, &plan.current_wc.tree, &plan.merged_tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let should_drop = drop_after && plan.conflicts.is_empty();
    let (op_kind, second_input) = match (&plan.resolved, should_drop) {
        (ResolvedStash::Signed { entry, .. }, true) => (op_type::STASH_POP, Some(&entry.op_id)),
        _ => (op_type::RESTORE, None),
    };
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_kind,
        &next_view,
        std::slice::from_ref(&new_wc_rev),
        second_input,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        checkout::checkout(
            &repo,
            &mut idx,
            &signer,
            &plan.current_wc.tree,
            &plan.merged_tree,
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
    }

    if let ResolvedStash::Legacy(manifest) = &plan.resolved
        && drop_after
        && plan.conflicts.is_empty()
    {
        delete_shelf(&repo, &manifest.name)?;
    }

    if ctx.is_json() {
        let cmd = if drop_after {
            "stash pop"
        } else {
            "stash apply"
        };
        let label = plan.resolved.display_label();
        let out = json::success_stream(cmd, 384, |w| {
            w.object(|obj| {
                obj.field_str("label", &label);
                obj.field_bool("dry_run", false);
                obj.field_bool("dropped", should_drop);
                obj.field_str("op_id", &op.render());
                match &plan.resolved {
                    ResolvedStash::Signed {
                        index,
                        entry,
                        name,
                        message,
                        change,
                        ..
                    } => {
                        let stash_name = name
                            .as_deref()
                            .map(|n| escape(n.as_bytes()))
                            .unwrap_or_else(|| format!("stash@{{{index}}}"));
                        obj.field_u64("index", *index as u64);
                        obj.field_str("name", &stash_name);
                        obj.field_str("stash_op_id", &entry.op_id.render());
                        obj.field_str("revision", &entry.revision.render());
                        obj.field_str("change_id", &change.id.render());
                        obj.field_str("working_copy", &new_wc_rev.render());
                        obj.field_str("message", &escape(message.as_bytes()));
                    }
                    ResolvedStash::Legacy(manifest) => {
                        obj.field_str("name", &escape(manifest.name.as_bytes()));
                        obj.field_str("working_copy", &new_wc_rev.render());
                        obj.field_str(
                            "message",
                            &escape(manifest.message.as_deref().unwrap_or("").as_bytes()),
                        );
                    }
                }
                obj.field_array("conflicts", |arr| {
                    for p in &plan.conflicts {
                        arr.str(&escape(p));
                    }
                });
            });
        });
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let verb = if should_drop { "popped" } else { "applied" };
    let mut out = match &plan.resolved {
        ResolvedStash::Signed {
            index,
            entry,
            name,
            message,
            change,
            ..
        } => {
            let mut s = format!(
                "{verb} stash@{{{index}}} ({} {})",
                prefix(&change.id.render(), CHANGE_PREFIX),
                hex_prefix(entry.revision.digest(), HEX_PREFIX),
            );
            if let Some(n) = name {
                s.push_str(" [");
                s.push_str(&escape(n.as_bytes()));
                s.push(']');
            }
            if !message.is_empty() {
                s.push_str(": ");
                s.push_str(&escape(message.as_bytes()));
            }
            s
        }
        ResolvedStash::Legacy(m) => {
            let mut s = format!("{verb} shelf {}", escape(m.name.as_bytes()));
            if let Some(msg) = &m.message
                && !msg.is_empty()
            {
                s.push_str(": ");
                s.push_str(&escape(msg.as_bytes()));
            }
            s
        }
    };
    out.push('\n');
    if !plan.conflicts.is_empty() {
        let _ = writeln!(
            out,
            "{} conflicted {}; run 'ord resolve --list' to inspect",
            plan.conflicts.len(),
            if plan.conflicts.len() == 1 {
                "path"
            } else {
                "paths"
            },
        );
        if drop_after {
            let _ = writeln!(
                out,
                "kept {} due to conflicts",
                plan.resolved.display_label()
            );
        }
    }

    ctx.print_human(&out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn apply_or_pop_dry_run(
    selector: Option<&str>,
    force: bool,
    drop_after: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let cmd_label = if drop_after {
        "ord stash pop"
    } else {
        "ord stash apply"
    };
    let verb = if drop_after { "pop" } else { "apply" };
    run_dry_run(ctx, force, cmd_label, |state| {
        let view = state.effective_view()?;
        let plan = plan_apply(state.repo, state.overlay, state.idx, &view, selector)?;
        if ctx.is_json() {
            let cmd = if drop_after {
                "stash pop"
            } else {
                "stash apply"
            };
            let label = plan.resolved.display_label();
            let wc_diff = compute_wc_diff(state.overlay, &plan.current_wc.tree, &plan.merged_tree)?;
            let active_wc = state.repo.workspace_working_copy(&view)?;
            let out = json::success_stream(cmd, 384, |w| {
                w.object(|obj| {
                    obj.field_str("label", &label);
                    obj.field_bool("dry_run", true);
                    obj.field_opt_str("op_id", None);
                    obj.field_bool("would_drop", drop_after && plan.conflicts.is_empty());
                    match &plan.resolved {
                        ResolvedStash::Signed {
                            index,
                            entry,
                            name,
                            message,
                            change,
                            ..
                        } => {
                            let stash_name = name
                                .as_deref()
                                .map(|n| escape(n.as_bytes()))
                                .unwrap_or_else(|| format!("stash@{{{index}}}"));
                            obj.field_u64("index", *index as u64);
                            obj.field_str("name", &stash_name);
                            obj.field_str("stash_op_id", &entry.op_id.render());
                            obj.field_str("revision", &entry.revision.render());
                            obj.field_str("change_id", &change.id.render());
                            obj.field_str("working_copy", &active_wc.render());
                            obj.field_str("message", &escape(message.as_bytes()));
                        }
                        ResolvedStash::Legacy(manifest) => {
                            obj.field_str("name", &escape(manifest.name.as_bytes()));
                            obj.field_str("working_copy", &active_wc.render());
                            obj.field_str(
                                "message",
                                &escape(manifest.message.as_deref().unwrap_or("").as_bytes()),
                            );
                        }
                    }
                    obj.field_array("conflicts", |arr| {
                        for p in &plan.conflicts {
                            arr.str(&escape(p));
                        }
                    });
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }
        let mut header = format!("would {verb} {}", plan.resolved.display_label());
        if !plan.resolved.message().is_empty() {
            header.push_str(": ");
            header.push_str(&escape(plan.resolved.message().as_bytes()));
        }
        let mut out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current_wc.tree,
            &plan.merged_tree,
            ctx.presentation().style(),
        )?;
        if !plan.conflicts.is_empty() {
            let _ = writeln!(
                out,
                "would create {} {}",
                plan.conflicts.len(),
                if plan.conflicts.len() == 1 {
                    "conflict"
                } else {
                    "conflicts"
                },
            );
        }
        write_stdout(ctx, &out)
    })
}
