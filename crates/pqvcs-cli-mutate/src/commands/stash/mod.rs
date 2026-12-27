//! `ord stash {push, pop, list, show, drop}`: store stashed working-copy trees as
//! signed `Change` objects tracked in the signed operation log so `ord undo`
//! and `ord verify` cover stashes.

mod render;

use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::diff::{
    compute_tree_diffs, render_patches_styled_with_options, render_stat_entries_styled,
    render_stat_summary_styled, write_diff_files, write_diff_summary, DiffDetail, DiffOptions,
    PatchRenderMode,
};
use super::dry_run::{render_dry_run_preview, run_dry_run};
use super::file_diff::hunk_select::{materialize_remaining_tree, materialize_selected_tree};
use super::file_diff::wc_patch::{
    select_working_copy_hunks, validate_patch_mode, WorkingCopyPatchSpec,
};
use super::file_diff::DEFAULT_CONTEXT_LINES;
use super::integrate::{after_snapshot, load_change};
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::restore::{apply_restore_paths, resolve_restore_path};
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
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

use self::render::{
    render_stash_drop, render_stash_list, render_stash_pop, render_stash_pop_dry_run_conflicts,
    render_stash_push, render_stash_show_header, StashListRow, StashShowHeader,
};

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
    /// List active stashes, newest first.
    List(StashListArgs),
    /// Show metadata and diff stored in an active stash without mutating the repository.
    Show(StashShowArgs),
    /// Remove a stashed entry from the active stash stack without applying it.
    Drop(StashDropArgs),
}

/// Arguments of `ord stash push`.
#[derive(Debug, Args)]
pub struct StashPushArgs {
    /// Optional description for the stash entry.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Allow stash push during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Interactively select hunks to stash (alias: `-i`/`--interactive`).
    #[arg(
        short = 'p',
        long = "patch",
        short_alias = 'i',
        visible_alias = "interactive"
    )]
    pub patch: bool,
    /// Optional paths to stash (default: all modified paths).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord stash pop`.
#[derive(Debug, Args)]
pub struct StashPopArgs {
    /// Stash index (`0`, `stash@{0}`) or operation ID prefix (defaults to `0`, the latest stash).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
    /// Allow stash pop during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what stash pop would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Arguments of `ord stash list`.
#[derive(Debug, Args)]
pub struct StashListArgs {}

/// Arguments of `ord stash show`.
#[derive(Debug, Args)]
pub struct StashShowArgs {
    /// Stash index (`0`, `stash@{0}`) or operation ID prefix (defaults to `0`, the latest stash).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub stat: bool,
    /// Number of unchanged context lines around each unified diff hunk.
    #[arg(
        short = 'U',
        long = "context",
        value_name = "N",
        default_value_t = DEFAULT_CONTEXT_LINES
    )]
    pub context: usize,
}

/// Arguments of `ord stash drop`.
#[derive(Debug, Args)]
pub struct StashDropArgs {
    /// Stash index (`0`, `stash@{0}`) or operation ID prefix (defaults to `0`, the latest stash).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
}

/// One active stash entry reconstructed from the signed operation log.
#[derive(Debug, Clone)]
pub(crate) struct ActiveStash {
    /// The `op_type::STASH_PUSH` operation ID that created this stash.
    pub op_id: ObjectId,
    /// The stashed `Change` object ID (`outputs[1]` of the `STASH_PUSH` op).
    pub revision: ObjectId,
}

/// Dispatches an `ord stash` invocation.
pub fn stash(args: &StashArgs, ctx: &RunContext) -> Result<(), CliError> {
    match &args.subcommand {
        None => list(&StashListArgs {}, ctx),
        Some(StashCommand::Push(a)) => push(a, ctx),
        Some(StashCommand::Pop(a)) => pop(a, ctx),
        Some(StashCommand::List(a)) => list(a, ctx),
        Some(StashCommand::Show(a)) => show(a, ctx),
        Some(StashCommand::Drop(a)) => drop_stash(a, ctx),
    }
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

fn resolve_stash<'a>(
    stashes: &'a [ActiveStash],
    selector: Option<&str>,
) -> Result<(usize, &'a ActiveStash), CliError> {
    if stashes.is_empty() {
        return Err(CliError::Stash("no stash entries found".to_owned()));
    }
    let Some(raw) = selector else {
        let entry = stashes
            .first()
            .ok_or_else(|| CliError::Stash("no stash entries found".to_owned()))?;
        return Ok((0, entry));
    };
    let index_str = raw
        .strip_prefix("stash@{")
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw);
    if let Ok(index) = index_str.parse::<usize>() {
        let entry = stashes
            .get(index)
            .ok_or_else(|| CliError::Stash(format!("stash@{{{index}}} does not exist")))?;
        return Ok((index, entry));
    }
    // Fall back to Op_ID hex prefix match.
    let needle = raw.trim().to_ascii_lowercase();
    let matches: Vec<(usize, &ActiveStash)> = stashes
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            let full = entry.op_id.render();
            let digest = hex::encode(entry.op_id.digest());
            full.starts_with(&needle) || digest.starts_with(&needle)
        })
        .collect();
    match matches.as_slice() {
        [(idx, entry)] => Ok((*idx, *entry)),
        [] => Err(CliError::Stash(format!(
            "unknown stash '{}'",
            escape(raw.as_bytes())
        ))),
        _ => Err(CliError::Stash(format!(
            "ambiguous stash selector '{}'",
            escape(raw.as_bytes())
        ))),
    }
}

/// Test-only entrypoint allowing integration tests to drive interactive
/// `ord stash push -p` deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn stash_push_with_terminal_and_input_for_test<R: BufRead>(
    args: &StashPushArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    push_with_terminal_and_input(args, ctx, Some(key_store), is_terminal, input)
}

fn push(args: &StashPushArgs, ctx: &RunContext) -> Result<(), CliError> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    push_with_terminal_and_input(args, ctx, None, stdin.is_terminal(), &mut input)
}

fn push_with_terminal_and_input(
    args: &StashPushArgs,
    ctx: &RunContext,
    test_key_store: Option<&KeyStore>,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    let interactive = if args.patch {
        validate_patch_mode("ord stash push", ctx, is_terminal)?;
        Some(select_working_copy_hunks(
            ctx,
            args.force,
            "stash requires the init operation first",
            input,
            |repo, store, _idx, _view, current| {
                let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
                let parent_tree = match current.parents.first() {
                    Some(parent) => load_change(store, parent)?.tree,
                    None => empty_tree,
                };
                let include_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
                Ok(WorkingCopyPatchSpec {
                    diff_base_tree: parent_tree.clone(),
                    diff_target_tree: current.tree.clone(),
                    expected_base_tree: parent_tree,
                    include_paths,
                    verb: "Stash",
                })
            },
            || CliError::Stash("no local changes to stash".to_owned()),
            || CliError::Stash("no hunks selected to stash".to_owned()),
        )?)
    } else {
        None
    };

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    if let Some(patch) = interactive.as_ref() {
        patch.verify_oplog_unchanged(&idx)?;
    }
    let owned_key_store;
    let key_store = match test_key_store {
        Some(ks) => ks,
        None => {
            owned_key_store = ctx.key_store()?;
            &owned_key_store
        }
    };
    let signer =
        LazySigner::new(&repo, key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, current, parent_tree) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let current = load_change(repo.store(), &view.working_copy)?;
        let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
        let parent_tree = match current.parents.first() {
            Some(parent) => load_change(repo.store(), parent)?.tree,
            None => empty_tree,
        };
        if let Some(patch) = interactive.as_ref() {
            patch.verify_trees_unchanged(&current.tree, &parent_tree)?;
        } else if current.tree == parent_tree {
            return Err(CliError::Stash("no local changes to stash".to_owned()));
        }
        Ok((view, current, parent_tree))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let now = SystemClock.now();
    let description = args.message.as_deref().unwrap_or("").as_bytes().to_vec();

    let (stashed_change, stashed_rev, new_wc_rev, remaining_wc_tree, next_view) = repo
        .with_store_batch(|batch| {
            let (stashed_tree, remaining_wc_tree) = if let Some(patch) = interactive.as_ref() {
                let stashed_tree = materialize_selected_tree(
                    batch,
                    repo.config().hash,
                    &parent_tree,
                    &patch.selection,
                )?;
                if stashed_tree == parent_tree {
                    return Err(CliError::Stash("no local changes to stash".to_owned()));
                }
                let remaining_wc_tree = materialize_remaining_tree(
                    batch,
                    repo.config().hash,
                    &current.tree,
                    &patch.selection,
                )?;
                (stashed_tree, remaining_wc_tree)
            } else if !paths.is_empty() {
                let mut cache = TreeCache::new(batch);
                let folding = repo.config().name_folding();
                let mut resolved_paths = Vec::with_capacity(paths.len());
                for path in &paths {
                    resolved_paths.push(resolve_restore_path(
                        &mut cache,
                        &current.tree,
                        &parent_tree,
                        path,
                        folding,
                    )?);
                }
                let stashed_tree =
                    apply_restore_paths(&mut cache, &parent_tree, &current.tree, &resolved_paths)?;
                if stashed_tree == parent_tree {
                    return Err(CliError::Stash("no local changes to stash".to_owned()));
                }
                let remaining_wc_tree =
                    apply_restore_paths(&mut cache, &current.tree, &parent_tree, &resolved_paths)?;
                (stashed_tree, remaining_wc_tree)
            } else {
                (current.tree.clone(), parent_tree.clone())
            };

            let stashed_change = Change {
                id: ChangeId::random()?,
                parents: current.parents.clone(),
                predecessors: Vec::new(),
                tree: stashed_tree,
                description: description.clone(),
                time: now,
            };
            let new_wc_change = Change {
                id: ChangeId::random()?,
                parents: current.parents.clone(),
                predecessors: vec![view.working_copy.clone()],
                tree: remaining_wc_tree.clone(),
                description: Vec::new(),
                time: now,
            };
            let stashed_rev = batch.put(&stashed_change.encode()?)?;
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = View::new_with_workspaces(
                view.working_copy.clone(),
                view.branches().to_vec(),
                view.tags().to_vec(),
                view.workspaces().to_vec(),
            )?
            .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
            Ok((
                stashed_change,
                stashed_rev,
                new_wc_rev,
                remaining_wc_tree,
                next_view,
            ))
        })
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    checkout::begin(&repo, &current.tree, &remaining_wc_tree)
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
        &[stashed_rev.clone(), new_wc_rev],
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let (_, wc_state) = checkout::checkout_with_state(
        &repo,
        &mut idx,
        &signer,
        &current.tree,
        &remaining_wc_tree,
        bridge.take_wc_state(),
    )
    .map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })?;
    bridge.set_wc_state(wc_state);

    let out = render_stash_push(
        prefix(&stashed_change.id.render(), CHANGE_PREFIX),
        &hex_prefix(stashed_rev.digest(), HEX_PREFIX),
        &description,
        ctx.presentation().style(),
    );

    ctx.print_human(&out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

struct PopPlan {
    index: usize,
    entry: ActiveStash,
    stashed_change: Change,
    current_wc: Change,
    merged_tree: ObjectId,
    conflicts: Vec<Vec<u8>>,
}

fn plan_pop(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    selector: Option<&str>,
) -> Result<PopPlan, CliError> {
    let stashes = active_stashes(idx);
    let (index, entry) = resolve_stash(&stashes, selector)?;
    let entry = entry.clone();
    let stashed_change = load_change(store, &entry.revision)?;
    let current_wc = load_change(store, &view.working_copy)?;
    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let base_tree = match stashed_change.parents.first() {
        Some(parent) => load_change(store, parent)?.tree,
        None => empty_tree,
    };

    let (merged_tree, conflicts) = if current_wc.tree == base_tree {
        (stashed_change.tree.clone(), Vec::new())
    } else {
        let mut cache = TreeCache::new(store);
        let merged = tree_merge::merge_trees_with_cache(
            &mut cache,
            repo.config().hash,
            &base_tree,
            &current_wc.tree,
            &stashed_change.tree,
            ConflictOrigin::Rebase,
        )?;
        (merged.tree, merged.conflicts)
    };

    Ok(PopPlan {
        index,
        entry,
        stashed_change,
        current_wc,
        merged_tree,
        conflicts,
    })
}

fn pop(args: &StashPopArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return pop_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, plan) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let plan = repo
            .with_store_batch(|batch| plan_pop(&repo, batch, &idx, &view, args.stash.as_deref()))?;
        Ok((view, plan))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let new_wc_change = Change {
        id: plan.current_wc.id,
        parents: plan.current_wc.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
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
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::STASH_POP,
        &next_view,
        std::slice::from_ref(&new_wc_rev),
        Some(&plan.entry.op_id),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        let (_, wc_state) = checkout::checkout_with_state(
            &repo,
            &mut idx,
            &signer,
            &plan.current_wc.tree,
            &plan.merged_tree,
            bridge.take_wc_state(),
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
        bridge.set_wc_state(wc_state);
    }

    let out = render_stash_pop(
        plan.index,
        prefix(&plan.stashed_change.id.render(), CHANGE_PREFIX),
        &hex_prefix(plan.entry.revision.digest(), HEX_PREFIX),
        &plan.stashed_change.description,
        plan.conflicts.len(),
        ctx.presentation().style(),
    );

    ctx.print_human(&out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn pop_dry_run(args: &StashPopArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord stash pop", |state| {
        let view = state.effective_view()?;
        let plan = plan_pop(
            state.repo,
            state.overlay,
            state.idx,
            &view,
            args.stash.as_deref(),
        )?;
        let mut header = format!(
            "would pop stash@{{{}}} ({} {})",
            plan.index,
            prefix(&plan.stashed_change.id.render(), CHANGE_PREFIX),
            hex_prefix(plan.entry.revision.digest(), HEX_PREFIX),
        );
        if !plan.stashed_change.description.is_empty() {
            header.push_str(": ");
            header.push_str(&escape(&plan.stashed_change.description));
        }
        let style = ctx.presentation().style();
        let mut out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current_wc.tree,
            &plan.merged_tree,
            style,
        )?;
        out.push_str(&render_stash_pop_dry_run_conflicts(
            plan.conflicts.len(),
            style,
        ));
        ctx.print_human(&out)
    })
}

fn list(_args: &StashListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let stashes = active_stashes(&idx);

    if ctx.is_json() {
        let mut items = Vec::with_capacity(stashes.len());
        for (i, entry) in stashes.iter().enumerate() {
            let change = load_change(repo.store(), &entry.revision)?;
            items.push(Json::Object(vec![
                ("index", Json::Number(i as u64)),
                ("name", Json::text(format!("stash@{{{i}}}"))),
                ("op_id", Json::text(entry.op_id.render())),
                ("revision", Json::text(entry.revision.render())),
                ("change_id", Json::text(change.id.render())),
                ("message", Json::text(escape(&change.description))),
                ("time", Json::Number(change.time)),
            ]));
        }
        let body = json::success(
            "stash list",
            Json::Object(vec![("stashes", Json::Array(items))]),
        );
        return write_stdout(ctx, &body);
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let mut cache = TreeCache::new(repo.store());
    let mut rows = Vec::with_capacity(stashes.len());
    for (i, entry) in stashes.iter().enumerate() {
        let change = load_change(repo.store(), &entry.revision)?;
        let parent_tree = match change.parents.first() {
            Some(parent) => load_change(repo.store(), parent)?.tree,
            None => empty_tree.clone(),
        };
        let file_count = cache.diff_trees(&parent_tree, &change.tree)?.len();
        rows.push(StashListRow {
            index: i,
            change_id_full: change.id.render(),
            rev_hex_full: hex::encode(entry.revision.digest()),
            time_ms: change.time,
            file_count,
            description: change.description,
        });
    }
    let out = render_stash_list(&rows, style, presentation.time, now_ms);
    ctx.print_paged(&out)
}

fn show(args: &StashShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let stashes = active_stashes(&idx);
    let (index, entry) = resolve_stash(&stashes, args.stash.as_deref())?;
    let stashed_change = load_change(repo.store(), &entry.revision)?;
    let parent_tree = match stashed_change.parents.first() {
        Some(parent) => Some(load_change(repo.store(), parent)?.tree),
        None => None,
    };

    let include_patch = !args.stat;
    let options = DiffOptions {
        context: args.context,
        detail: if include_patch {
            DiffDetail::FullPatch
        } else {
            DiffDetail::StatsOnly
        },
        word_diff: false,
        find_renames: None,
        find_copies: None,
    };
    let diffs = compute_tree_diffs(
        repo.store(),
        parent_tree.as_ref(),
        &stashed_change.tree,
        &[],
        repo.config().case_insensitive,
        options,
    )?;

    let change_id_full = stashed_change.id.render();
    let rev_full = entry.revision.render();
    let op_id_full = entry.op_id.render();
    let stash_name = format!("stash@{{{index}}}");

    if ctx.is_json() {
        let message_escaped = escape(&stashed_change.description);
        return json::print_success_stream(ctx, "stash show", |w| {
            w.object(|obj| {
                obj.field_u64("index", index as u64);
                obj.field_str("name", &stash_name);
                obj.field_str("op_id", &op_id_full);
                obj.field_str("revision", &rev_full);
                obj.field_str("change_id", &change_id_full);
                obj.field_str("message", &message_escaped);
                obj.field_u64("time", stashed_change.time);
                obj.field_array("files", |arr| write_diff_files(arr, &diffs, include_patch));
                obj.field_object("summary", |summary| write_diff_summary(summary, &diffs));
            });
        });
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let rev_hex_full = hex::encode(entry.revision.digest());
    let header = StashShowHeader {
        index,
        change_id_full: &change_id_full,
        rev_hex_full: &rev_hex_full,
        rev_full: &rev_full,
        time_ms: stashed_change.time,
        description: &stashed_change.description,
    };
    let mut out = String::new();
    render_stash_show_header(&mut out, &header, style, presentation.time, now_ms);

    if args.stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "{}", style.dim("no changes"));
        } else {
            render_stat_entries_styled(&mut out, &diffs, "", style);
            render_stat_summary_styled(&mut out, &diffs, style);
        }
    } else {
        render_patches_styled_with_options(
            &mut out,
            &diffs,
            style,
            false,
            PatchRenderMode::from_context(ctx),
        );
    }

    ctx.print_paged(&out)
}

fn drop_stash(args: &StashDropArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, index, entry) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let stashes = active_stashes(&idx);
        let (index, entry) = resolve_stash(&stashes, args.stash.as_deref())?;
        Ok((view, index, entry.clone()))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::STASH_DROP,
        &view,
        &[],
        Some(&entry.op_id),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let text = render_stash_drop(
        index,
        &hex_prefix(entry.revision.digest(), HEX_PREFIX),
        ctx.presentation().style(),
    );
    ctx.print_human(&text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}
