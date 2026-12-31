//! Interactive rebase (`ord rebase -i`, `--exec`, `--continue`, `--abort`)
//! with lock-free `$EDITOR` / subprocess execution and signed operation-log
//! recording so `ord undo` and `ord verify` work cleanly.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

mod output;
use output::{collect_live_conflicts, format_finished_rebase_json};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::editor::{prompt_message_with, resolve_scripted_or_interactive_editor_for_repo};
use super::integrate::{after_snapshot, load_change, load_current_view, parents_tree, rev_prefix};
use super::rebase::{
    format_auto_resolved_summary, format_rebase_summary, replay_revision_with_cache, RebaseArgs,
    REBASE_JSON_SCHEMA,
};
use super::rebase_state::{
    load_state, refuse_rebase_in_progress, remove_state, remove_state_force, save_state,
    RebaseState, TodoStep,
};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::PendingOp;
use crate::repo::LockMode;
use crate::wc::checkout;
use crate::wc::tree::{CachedTrees, TreeCache};
use crate::wc::tree_merge;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

const REBASE_INTERACTIVE_HINT: &str = "run 'ord rebase' without '-i'/'--interactive', or re-run in an interactive terminal without '--non-interactive'";

/// Entry point for `ord rebase --continue` and `ord rebase --abort`.
pub(crate) fn run_continue_or_abort(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.abort {
        return abort_rebase(args, ctx);
    }
    continue_rebase(args, ctx)
}

/// Starts stateful execution (`.ord/rebase-state`) for a validated todo plan
/// containing at least one `edit` or `exec` step.
pub(crate) fn start_stateful_plan(
    target_base: Option<ObjectId>,
    trailing_wc: Option<ObjectId>,
    simulated_wc: Option<(ObjectId, ObjectId)>,
    steps: Vec<TodoStep>,
    force: bool,
    no_reuse_resolutions: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let state = {
        let repo = ctx.open_repo(LockMode::Write)?;
        refuse_rebase_in_progress(&repo)?;
        super::bisect::refuse_bisect_in_progress(&repo)?;
        refuse_git_in_progress(&repo, force)?;
        let mut idx = super::open_index_write(&repo)?;
        let key_store = crate::keys::device_key_store()?;
        let signer =
            LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
        let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
        print_snapshot_warnings(ctx, &report);
        let snapshot_op = report.op.clone();

        let view_id = idx.current_view().cloned().ok_or_else(|| {
            after_snapshot(
                snapshot_op.as_ref(),
                CliError::Integrate("rebase requires the init operation first".to_owned()),
            )
        })?;
        let view = load_view(repo.store(), &view_id)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        let active_wc = repo.workspace_working_copy(&view)?.clone();

        let remap_id = |id: &ObjectId| -> Result<ObjectId, CliError> {
            if let Some((sim_id, sim_tree)) = &simulated_wc
                && id == sim_id
            {
                let real_wc = load_change(repo.store(), &active_wc)?;
                if real_wc.tree != *sim_tree {
                    return Err(CliError::Integrate(
                        "working copy changed while the interactive rebase editor was open; please retry"
                            .to_owned(),
                    ));
                }
                return Ok(active_wc.clone());
            }
            Ok(id.clone())
        };

        let dest_id = target_base
            .as_ref()
            .map(&remap_id)
            .transpose()?
            .ok_or_else(|| {
                after_snapshot(
                    snapshot_op.as_ref(),
                    CliError::Integrate(
                        "interactive rebase with edit/exec requires a base revision".to_owned(),
                    ),
                )
            })?;
        let trailing_empty_wc = trailing_wc.as_ref().map(&remap_id).transpose()?;
        let remapped_steps: Vec<TodoStep> = steps
            .into_iter()
            .map(|step| match step {
                TodoStep::Pick(id) => Ok(TodoStep::Pick(remap_id(&id)?)),
                TodoStep::Reword(id) => Ok(TodoStep::Reword(remap_id(&id)?)),
                TodoStep::Squash(id) => Ok(TodoStep::Squash(remap_id(&id)?)),
                TodoStep::Fixup(id) => Ok(TodoStep::Fixup(remap_id(&id)?)),
                TodoStep::Drop(id) => Ok(TodoStep::Drop(remap_id(&id)?)),
                TodoStep::Edit(id) => Ok(TodoStep::Edit(remap_id(&id)?)),
                TodoStep::Exec(cmd) => Ok(TodoStep::Exec(cmd)),
            })
            .collect::<Result<Vec<_>, CliError>>()
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;

        RebaseState {
            original_view_id: view_id,
            current_head: dest_id,
            had_commit_step: false,
            trailing_empty_wc,
            rewritten: HashMap::new(),
            created: Vec::new(),
            remaining: remapped_steps.into(),
            no_reuse_resolutions,
        }
    };
    // Write lock is released before running any `$EDITOR` or `--exec` subprocess.
    execute_todo_state(state, force, ctx, None)
}

fn continue_rebase(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    let state = {
        let repo = ctx.open_repo(LockMode::Write)?;
        refuse_git_in_progress(&repo, args.force)?;
        let mut state = load_state(&repo)?;
        if args.no_reuse_resolutions {
            state.no_reuse_resolutions = true;
        }
        let mut idx = super::open_index_write(&repo)?;
        let key_store = crate::keys::device_key_store()?;
        let signer =
            LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
        let (report, _bridge) =
            super::prepare_allowing_rebase(&repo, &mut idx, &signer, &signer, &[])?;
        print_snapshot_warnings(ctx, &report);
        let snapshot_op = report.op.clone();

        // Refuse to continue if unresolved conflicts remain in the working copy.
        let view = load_current_view(repo.store(), &idx)?;
        let active_wc = repo.workspace_working_copy(&view)?;
        let wc_change = load_change(repo.store(), active_wc)?;
        let mut cache = TreeCache::new(repo.store());
        if cache.has_conflict(&wc_change.tree)? {
            return Err(after_snapshot(
                snapshot_op.as_ref(),
                CliError::Integrate(
                    "cannot continue rebase while working copy has unresolved conflicts; resolve conflicts with 'ord resolve' and re-run 'ord rebase --continue', or run 'ord rebase --abort'"
                        .to_owned(),
                ),
            ));
        }

        // If the user modified files or updated the commit description while
        // paused (e.g. during `edit` or after a failed `exec` / conflict), fold
        // both the working-copy tree and description into `state.current_head`.
        let head_change = load_change(repo.store(), &state.current_head)?;
        if wc_change.tree != head_change.tree || wc_change.description != head_change.description {
            let amended = Change {
                id: head_change.id,
                parents: head_change.parents.clone(),
                predecessors: vec![state.current_head.clone()],
                tree: wc_change.tree,
                description: wc_change.description,
                time: SystemClock.now(),
            };
            let amended_id = repo.store().put(&amended.encode()?)?;
            let old_head = state.current_head.clone();
            state.current_head = amended_id.clone();
            for mapped in state.rewritten.values_mut() {
                if *mapped == old_head {
                    *mapped = amended_id.clone();
                }
            }
            state.created.push(amended_id);
        }
        state
    };
    execute_todo_state(state, args.force, ctx, None)
}

fn abort_rebase(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let state = match load_state(&repo) {
        Ok(state) => state,
        Err(CliError::CorruptLocalMetadata { .. }) if args.force => {
            remove_state_force(&repo)?;
            let warning = "removed unreadable .ord/rebase-state; your working copy was left unchanged — run 'ord status' to inspect working-copy files or 'ord undo' to review history";
            if ctx.is_json() {
                let out = json::success_stream("rebase", 256, |w| {
                    w.object(|obj| {
                        obj.field_str("schema", REBASE_JSON_SCHEMA);
                        obj.field_bool("aborted", true);
                        obj.field_bool("forced", true);
                        obj.field_bool("working_copy_unchanged", true);
                        obj.field_str("warning", warning);
                    });
                });
                return write_stdout(ctx, &out);
            }
            ctx.write_warning(warning);
            return write_stdout(ctx, "aborted interactive rebase\n");
        }
        Err(err) => return Err(err),
    };
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let (report, mut bridge) =
        super::prepare_allowing_rebase(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let current_view = load_current_view(repo.store(), &idx)?;
    let current_wc_tree =
        load_change(repo.store(), repo.workspace_working_copy(&current_view)?)?.tree;
    let original_view = load_view(repo.store(), &state.original_view_id)?;
    let original_wc_rev = repo.workspace_working_copy(&original_view)?.clone();
    let original_wc_tree = load_change(repo.store(), &original_wc_rev)?.tree;

    let needs_checkout = current_wc_tree != original_wc_tree;
    let batch = repo.store().batch();
    batch.put(&original_view.encode()?)?;
    let tx_result = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        checkout::CheckoutTx {
            from: &current_wc_tree,
            to: &original_wc_tree,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &original_view,
                created: std::slice::from_ref(&original_wc_rev),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: !needs_checkout,
        },
    )?;
    let op = tx_result.op;
    if let Some(wc_state) = tx_result.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_result.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    remove_state(&repo)?;
    if ctx.is_json() {
        let out = json::success_stream("rebase", 256, |w| {
            w.object(|obj| {
                obj.field_str("schema", REBASE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_bool("noop", false);
                obj.field_bool("aborted", true);
                obj.field_str("state", "aborted");
                obj.field_str("op_id", &op.render());
                obj.field_u64("rebased_count", 0);
                obj.field_str("working_copy", &original_wc_rev.render());
                obj.field_array("created_revisions", |_| {});
                obj.field_array("conflicts", |_| {});
            });
        });
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }
    write_stdout(ctx, "aborted interactive rebase\n")
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn is_non_interactive_step(step: &TodoStep) -> bool {
    matches!(
        step,
        TodoStep::Pick(_) | TodoStep::Fixup(_) | TodoStep::Drop(_)
    )
}

enum BatchConflict {
    Pick(ObjectId),
    Fixup(ObjectId),
}

fn execute_non_interactive_batch(
    state: &mut RebaseState,
    ctx: &RunContext,
    cached_trees: &mut Option<CachedTrees>,
    auto_resolved_paths: &mut Vec<Vec<u8>>,
) -> Result<Option<BatchConflict>, CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let hash_alg = repo.config().hash;
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), state.no_reuse_resolutions);
    let incoming = cached_trees.take();
    let (conflict, exported) = repo.with_store_batch(|batch| {
        let mut cache = match incoming {
            Some(cached) => TreeCache::with_cached_trees(batch, cached),
            None => {
                let mut c = TreeCache::new(batch);
                c.load_local_stats(&repo);
                c
            }
        };
        let mut conflict = None;
        while state.remaining.front().is_some_and(is_non_interactive_step) {
            let Some(step) = state.remaining.pop_front() else {
                break;
            };
            match step {
                TodoStep::Drop(oid) => {
                    state.rewritten.insert(oid, state.current_head.clone());
                }
                TodoStep::Pick(oid) => {
                    let old_change = load_change(batch, &oid)?;
                    let now = SystemClock.now();
                    let (new_id, conflicts, auto_resolved) = replay_revision_with_cache(
                        &mut cache,
                        hash_alg,
                        &oid,
                        &old_change,
                        vec![state.current_head.clone()],
                        now,
                        res_cache.as_ref(),
                    )?;
                    auto_resolved_paths.extend(auto_resolved);
                    state.current_head = new_id.clone();
                    state.had_commit_step = true;
                    state.rewritten.insert(oid, new_id.clone());
                    state.created.push(new_id.clone());
                    if !conflicts.is_empty() {
                        conflict = Some(BatchConflict::Pick(new_id));
                        break;
                    }
                }
                TodoStep::Fixup(oid) => {
                    if !state.had_commit_step {
                        return Err(CliError::Integrate(
                            "cannot squash or fixup without a previous commit in the todo list"
                                .to_owned(),
                        ));
                    }
                    let prev_change = load_change(batch, &state.current_head)?;
                    let src_change = load_change(batch, &oid)?;
                    let src_parent_tree = parents_tree(
                        &mut cache,
                        hash_alg,
                        &src_change.parents,
                        ConflictOrigin::Rebase,
                    )?
                    .tree;
                    let (merged_tree, conflicts) = if src_parent_tree == prev_change.tree {
                        (src_change.tree.clone(), Vec::new())
                    } else {
                        let merged = tree_merge::merge_trees_with_resolution_cache(
                            &mut cache,
                            hash_alg,
                            &src_parent_tree,
                            &prev_change.tree,
                            &src_change.tree,
                            ConflictOrigin::Rebase,
                            res_cache.as_ref(),
                        )?;
                        auto_resolved_paths.extend(merged.auto_resolved);
                        (merged.tree, merged.conflicts)
                    };
                    let folded = Change {
                        id: prev_change.id,
                        parents: prev_change.parents,
                        predecessors: vec![state.current_head.clone(), oid.clone()],
                        tree: merged_tree,
                        description: prev_change.description,
                        time: SystemClock.now(),
                    };
                    let folded_id = batch.put(&folded.encode()?)?;
                    let old_head = state.current_head.clone();
                    state.current_head = folded_id.clone();
                    for mapped in state.rewritten.values_mut() {
                        if *mapped == old_head {
                            *mapped = folded_id.clone();
                        }
                    }
                    state.rewritten.insert(oid, folded_id.clone());
                    state.created.push(folded_id.clone());
                    if !conflicts.is_empty() {
                        conflict = Some(BatchConflict::Fixup(folded_id));
                        break;
                    }
                }
                _ => unreachable!("guarded by is_non_interactive_step"),
            }
        }
        cache.persist_local_stats(&repo);
        Ok((conflict, cache.into_cached_trees()))
    })?;
    *cached_trees = Some(exported);
    Ok(conflict)
}

fn execute_todo_state(
    mut state: RebaseState,
    force: bool,
    ctx: &RunContext,
    mut cached_trees: Option<CachedTrees>,
) -> Result<(), CliError> {
    let mut disk_tree: Option<ObjectId> = None;
    let mut auto_resolved_paths: Vec<Vec<u8>> = Vec::new();
    while let Some(next) = state.remaining.front() {
        if is_non_interactive_step(next) {
            if let Some(conflict) = execute_non_interactive_batch(
                &mut state,
                ctx,
                &mut cached_trees,
                &mut auto_resolved_paths,
            )? {
                pause_rebase(&state, disk_tree, force, ctx)?;
                return Err(match conflict {
                    BatchConflict::Pick(final_id) => CliError::Integrate(format!(
                        "conflict while rebasing {}; resolve conflicts and run 'ord rebase --continue' or 'ord rebase --abort'",
                        rev_prefix(&final_id)
                    )),
                    BatchConflict::Fixup(folded_id) => CliError::Integrate(format!(
                        "conflict while squashing into {}; resolve conflicts and run 'ord rebase --continue' or 'ord rebase --abort'",
                        rev_prefix(&folded_id)
                    )),
                });
            }
            continue;
        }

        let Some(step) = state.remaining.pop_front() else {
            break;
        };
        match step {
            TodoStep::Reword(ref oid) | TodoStep::Edit(ref oid) => {
                let oid = oid.clone();
                let is_reword = matches!(step, TodoStep::Reword(_));
                let is_edit = matches!(step, TodoStep::Edit(_));

                let (replayed_id, replayed_change, conflicts, editor_spec) = {
                    let repo = ctx.open_repo(LockMode::Write)?;
                    let hash_alg = repo.config().hash;
                    let res_cache =
                        open_resolution_cache_if_enabled(repo.dir(), state.no_reuse_resolutions);
                    let old_change = load_change(repo.store(), &oid)?;
                    let now = SystemClock.now();
                    let incoming = cached_trees.take();
                    let (new_id, conflicts, auto_resolved, exported) =
                        repo.with_store_batch(|batch| {
                            let mut cache = match incoming {
                                Some(cached) => TreeCache::with_cached_trees(batch, cached),
                                None => {
                                    let mut c = TreeCache::new(batch);
                                    c.load_local_stats(&repo);
                                    c
                                }
                            };
                            let (new_id, conflicts, auto_resolved) = replay_revision_with_cache(
                                &mut cache,
                                hash_alg,
                                &oid,
                                &old_change,
                                vec![state.current_head.clone()],
                                now,
                                res_cache.as_ref(),
                            )?;
                            cache.persist_local_stats(&repo);
                            Ok((new_id, conflicts, auto_resolved, cache.into_cached_trees()))
                        })?;
                    auto_resolved_paths.extend(auto_resolved);
                    cached_trees = Some(exported);
                    let new_change = load_change(repo.store(), &new_id)?;
                    let spec = if is_reword {
                        Some(resolve_scripted_or_interactive_editor_for_repo(
                            &repo,
                            ctx,
                            ctx.stdin_is_interactive(),
                            "ord rebase -i/--interactive (reword)",
                            REBASE_INTERACTIVE_HINT,
                        )?)
                    } else {
                        None
                    };
                    (new_id, new_change, conflicts, spec)
                };

                let final_id = if let Some(spec) = editor_spec {
                    let initial =
                        String::from_utf8_lossy(&replayed_change.description).into_owned();
                    let new_desc = prompt_message_with(&spec, &initial)?;
                    let repo = ctx.open_repo(LockMode::Write)?;
                    let reworded = Change {
                        description: new_desc.into_bytes(),
                        ..replayed_change
                    };
                    repo.store().put(&reworded.encode()?)?
                } else {
                    replayed_id
                };

                state.current_head = final_id.clone();
                state.had_commit_step = true;
                state.rewritten.insert(oid, final_id.clone());
                state.created.push(final_id.clone());

                if !conflicts.is_empty() {
                    pause_rebase(&state, disk_tree, force, ctx)?;
                    return Err(CliError::Integrate(format!(
                        "conflict while rebasing {}; resolve conflicts and run 'ord rebase --continue' or 'ord rebase --abort'",
                        rev_prefix(&final_id)
                    )));
                }
                if is_edit {
                    let op = pause_rebase(&state, disk_tree, force, ctx)?;
                    auto_resolved_paths.sort();
                    auto_resolved_paths.dedup();
                    if ctx.is_json() {
                        let out = json::success_stream("rebase", 384, |w| {
                            w.object(|obj| {
                                obj.field_str("schema", REBASE_JSON_SCHEMA);
                                obj.field_bool("dry_run", false);
                                obj.field_bool("noop", false);
                                obj.field_bool("paused", true);
                                obj.field_str("state", "paused");
                                obj.field_str("op_id", &op.render());
                                obj.field_u64("rebased_count", state.created.len() as u64);
                                obj.field_str("working_copy", &final_id.render());
                                obj.field_u64("remaining_steps", state.remaining.len() as u64);
                                obj.field_array("created_revisions", |arr| {
                                    for rev in &state.created {
                                        arr.str(&rev.render());
                                    }
                                });
                                obj.field_array("conflicts", |_| {});
                                obj.field_array("auto_resolved", |arr| {
                                    for p in &auto_resolved_paths {
                                        arr.str(&String::from_utf8_lossy(p));
                                    }
                                });
                            });
                        });
                        return write_stdout(ctx, &out);
                    }
                    let mut out = format_auto_resolved_summary(
                        &auto_resolved_paths,
                        false,
                        ctx.presentation().style(),
                    );
                    out.push_str(&format!(
                        "stopped at {} for editing; run 'ord rebase --continue' or 'ord rebase --abort'\n",
                        rev_prefix(&final_id)
                    ));
                    return write_stdout(ctx, &out);
                }
            }
            TodoStep::Squash(oid) => {
                if !state.had_commit_step {
                    return Err(CliError::Integrate(
                        "cannot squash or fixup without a previous commit in the todo list"
                            .to_owned(),
                    ));
                }
                let (prev_change, merged_tree, conflicts, combined_template, editor_spec) = {
                    let repo = ctx.open_repo(LockMode::Write)?;
                    let hash_alg = repo.config().hash;
                    let res_cache =
                        open_resolution_cache_if_enabled(repo.dir(), state.no_reuse_resolutions);
                    let prev_change = load_change(repo.store(), &state.current_head)?;
                    let src_change = load_change(repo.store(), &oid)?;
                    let incoming = cached_trees.take();
                    let (merged_tree, conflicts, auto_resolved, exported) =
                        repo.with_store_batch(|batch| {
                            let mut cache = match incoming {
                                Some(cached) => TreeCache::with_cached_trees(batch, cached),
                                None => {
                                    let mut c = TreeCache::new(batch);
                                    c.load_local_stats(&repo);
                                    c
                                }
                            };
                            let src_parent_tree = parents_tree(
                                &mut cache,
                                hash_alg,
                                &src_change.parents,
                                ConflictOrigin::Rebase,
                            )?
                            .tree;
                            let (merged_tree, conflicts, auto_resolved) =
                                if src_parent_tree == prev_change.tree {
                                    (src_change.tree.clone(), Vec::new(), Vec::new())
                                } else {
                                    let merged = tree_merge::merge_trees_with_resolution_cache(
                                        &mut cache,
                                        hash_alg,
                                        &src_parent_tree,
                                        &prev_change.tree,
                                        &src_change.tree,
                                        ConflictOrigin::Rebase,
                                        res_cache.as_ref(),
                                    )?;
                                    (merged.tree, merged.conflicts, merged.auto_resolved)
                                };
                            cache.persist_local_stats(&repo);
                            Ok((
                                merged_tree,
                                conflicts,
                                auto_resolved,
                                cache.into_cached_trees(),
                            ))
                        })?;
                    auto_resolved_paths.extend(auto_resolved);
                    cached_trees = Some(exported);
                    let prev_msg = String::from_utf8_lossy(&prev_change.description).into_owned();
                    let src_msg = String::from_utf8_lossy(&src_change.description).into_owned();
                    let combined_template = if prev_msg.is_empty() {
                        src_msg
                    } else if src_msg.is_empty() {
                        prev_msg
                    } else {
                        format!("{prev_msg}\n\n{src_msg}")
                    };
                    let spec = resolve_scripted_or_interactive_editor_for_repo(
                        &repo,
                        ctx,
                        ctx.stdin_is_interactive(),
                        "ord rebase -i/--interactive (squash)",
                        REBASE_INTERACTIVE_HINT,
                    )?;
                    (prev_change, merged_tree, conflicts, combined_template, spec)
                };

                let final_description =
                    prompt_message_with(&editor_spec, &combined_template)?.into_bytes();

                let folded_id = {
                    let repo = ctx.open_repo(LockMode::Write)?;
                    let folded = Change {
                        id: prev_change.id,
                        parents: prev_change.parents,
                        predecessors: vec![state.current_head.clone(), oid.clone()],
                        tree: merged_tree,
                        description: final_description,
                        time: SystemClock.now(),
                    };
                    repo.store().put(&folded.encode()?)?
                };

                let old_head = state.current_head.clone();
                state.current_head = folded_id.clone();
                for mapped in state.rewritten.values_mut() {
                    if *mapped == old_head {
                        *mapped = folded_id.clone();
                    }
                }
                state.rewritten.insert(oid, folded_id.clone());
                state.created.push(folded_id.clone());

                if !conflicts.is_empty() {
                    pause_rebase(&state, disk_tree, force, ctx)?;
                    return Err(CliError::Integrate(format!(
                        "conflict while squashing into {}; resolve conflicts and run 'ord rebase --continue' or 'ord rebase --abort'",
                        rev_prefix(&folded_id)
                    )));
                }
            }
            TodoStep::Exec(cmd) => {
                // Materialize `state.current_head`'s tree into the working copy,
                // then release all repository locks before running the command.
                let work_root =
                    materialize_tree_for_exec(&state.current_head, &mut disk_tree, force, ctx)?;
                let status = run_shell_command(&work_root, &cmd)?;
                if !status.success() {
                    pause_rebase(&state, disk_tree, force, ctx)?;
                    return Err(CliError::RebaseExecFailed {
                        command: cmd,
                        status: status.code(),
                    });
                }
            }
            TodoStep::Pick(_) | TodoStep::Fixup(_) | TodoStep::Drop(_) => {
                unreachable!("handled by execute_non_interactive_batch");
            }
        }
    }

    auto_resolved_paths.sort();
    auto_resolved_paths.dedup();
    finish_interactive_rebase(state, disk_tree, force, &auto_resolved_paths, ctx)
}

fn materialize_tree_for_exec(
    head_id: &ObjectId,
    disk_tree: &mut Option<ObjectId>,
    force: bool,
    ctx: &RunContext,
) -> Result<PathBuf, CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let view = load_current_view(repo.store(), &idx)?;
    let current_wc_tree = load_change(repo.store(), repo.workspace_working_copy(&view)?)?.tree;
    let from_tree = disk_tree.as_ref().unwrap_or(&current_wc_tree);
    let target_tree = load_change(repo.store(), head_id)?.tree;
    if *from_tree != target_tree {
        checkout::begin(&repo, from_tree, &target_tree)?;
        checkout::checkout(&repo, &mut idx, &signer, from_tree, &target_tree)?;
        *disk_tree = Some(target_tree);
    }
    Ok(repo.root().to_path_buf())
}

fn run_shell_command(work_root: &Path, cmd: &str) -> Result<std::process::ExitStatus, CliError> {
    let mut command =
        pqvcs_cli_core::executable::shell_command(cmd, Some(work_root)).map_err(|source| {
            CliError::Integrate(format!("failed to run exec command '{cmd}': {source}"))
        })?;
    command.status().map_err(|source| {
        CliError::Integrate(format!("failed to run exec command '{cmd}': {source}"))
    })
}

fn pause_rebase(
    state: &RebaseState,
    disk_tree: Option<ObjectId>,
    force: bool,
    ctx: &RunContext,
) -> Result<ObjectId, CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let view = load_current_view(repo.store(), &idx)?;
    let old_wc_tree =
        disk_tree.unwrap_or(load_change(repo.store(), repo.workspace_working_copy(&view)?)?.tree);
    let target_tree = load_change(repo.store(), &state.current_head)?.tree;
    let next_view =
        view.with_workspace_revision(repo.workspace_name().as_bytes(), state.current_head.clone())?;

    let (pause_op_kind, pause_outputs): (u64, Vec<ObjectId>) = if state.created.is_empty() {
        (op_type::RESTORE, vec![state.current_head.clone()])
    } else {
        (op_type::REBASE, state.created.clone())
    };
    let needs_checkout = old_wc_tree != target_tree;
    let batch = repo.store().batch();
    batch.put(&next_view.encode()?)?;
    let tx_result = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        checkout::CheckoutTx {
            from: &old_wc_tree,
            to: &target_tree,
            ops: &[PendingOp {
                op_type: pause_op_kind,
                view: &next_view,
                created: &pause_outputs,
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: None,
            skip_checkout: !needs_checkout,
        },
    )?;
    let op = tx_result.op;
    save_state(&repo, state)?;
    super::finish_with_context(&repo, &mut idx, &signer, None)
        .map(|()| op.clone())
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn finish_interactive_rebase(
    mut state: RebaseState,
    disk_tree: Option<ObjectId>,
    force: bool,
    auto_resolved_paths: &[Vec<u8>],
    ctx: &RunContext,
) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let current_view = load_current_view(repo.store(), &idx)?;
    let old_wc_tree = disk_tree
        .unwrap_or(load_change(repo.store(), repo.workspace_working_copy(&current_view)?)?.tree);
    let base_view = load_view(repo.store(), &state.original_view_id)?;
    let head_change = load_change(repo.store(), &state.current_head)?;

    let batch = repo.store().batch();
    let final_wc_rev = if let Some(orig_empty_wc) = state.trailing_empty_wc.take() {
        let new_wc_change = Change {
            id: ChangeId::random()?,
            parents: vec![state.current_head.clone()],
            predecessors: vec![orig_empty_wc.clone()],
            tree: head_change.tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let new_wc_id = batch.put(&new_wc_change.encode()?)?;
        state.rewritten.insert(orig_empty_wc, new_wc_id.clone());
        state.created.push(new_wc_id.clone());
        new_wc_id
    } else {
        state.current_head.clone()
    };

    let next_view = base_view
        .remap_revisions(|id| {
            state
                .rewritten
                .get(id)
                .cloned()
                .unwrap_or_else(|| id.clone())
        })
        .with_workspace_revision(repo.workspace_name().as_bytes(), final_wc_rev.clone())?;
    batch.put(&next_view.encode()?)?;

    let new_wc_tree = head_change.tree;
    let needs_checkout = old_wc_tree != new_wc_tree;
    let (final_op_kind, final_outputs): (u64, Vec<ObjectId>) = if state.created.is_empty() {
        (op_type::RESTORE, vec![final_wc_rev.clone()])
    } else {
        (op_type::REBASE, state.created.clone())
    };
    let tx_result = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        checkout::CheckoutTx {
            from: &old_wc_tree,
            to: &new_wc_tree,
            ops: &[PendingOp {
                op_type: final_op_kind,
                view: &next_view,
                created: &final_outputs,
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: None,
            skip_checkout: !needs_checkout,
        },
    )?;
    let op = tx_result.op;
    remove_state(&repo)?;

    let rebased_count = state.created.len();
    if ctx.is_json() {
        let next_wc = repo
            .workspace_working_copy(&next_view)
            .unwrap_or(&final_wc_rev);
        let conflicted_revs =
            collect_live_conflicts(repo.store(), &state, &final_wc_rev).map_err(|source| {
                CliError::RecordedThenFailed {
                    op: id_prefix(&op),
                    source: Box::new(source),
                }
            })?;
        let out = format_finished_rebase_json(
            &op,
            rebased_count,
            next_wc,
            &state.created,
            &conflicted_revs,
            auto_resolved_paths,
        );
        return super::finish_with_context(&repo, &mut idx, &signer, None)
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let out = format_rebase_summary(
        rebased_count,
        auto_resolved_paths,
        ctx.presentation().style(),
    );
    write_stdout(ctx, &out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, None))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

#[cfg(test)]
mod non_interactive_tests;
