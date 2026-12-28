//! Interactive rebase (`ord rebase -i`, `--exec`, `--continue`, `--abort`)
//! with lock-free `$EDITOR` / subprocess execution and signed operation-log
//! recording so `ord undo` and `ord verify` work cleanly.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::editor::{prompt_message_with, prompt_raw_with, resolve_interactive_editor_for_repo};
use super::integrate::{
    after_snapshot, dedup_preserving_order, descendants_of, ensure_no_existing_conflicts,
    load_change, load_current_view, parents_tree, reachable_children, resolve_revisions,
    resolve_single, rev_prefix, topo_sort,
};
use super::rebase::{replay_revision, RebaseArgs, REBASE_JSON_SCHEMA};
pub(crate) use super::rebase_todo::has_rebase_in_progress;
use super::rebase_todo::{
    format_todo_list, load_state, parse_todo_list, remove_state, save_state, RebaseState, TodoStep,
};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::PendingOp;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::tree::{CachedTrees, TreeCache};
use crate::wc::tree_merge;

const REBASE_INTERACTIVE_HINT: &str = "run 'ord rebase' without '-i'/'--interactive', or re-run in an interactive terminal without '--non-interactive'";

fn first_line_summary(description: &[u8]) -> String {
    let text = String::from_utf8_lossy(description);
    text.lines().next().unwrap_or("").trim().to_owned()
}

/// Entry point for `ord rebase -i` / `--exec` / `--continue` / `--abort`.
pub(crate) fn run_interactive_rebase(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.abort {
        return abort_rebase(args, ctx);
    }
    if args.continue_rebase {
        return continue_rebase(args, ctx);
    }
    start_interactive_rebase_with_terminal(args, ctx, ctx.stdin_is_interactive())
}

pub(crate) fn start_interactive_rebase_with_terminal(
    args: &RebaseArgs,
    ctx: &RunContext,
    is_terminal: bool,
) -> Result<(), CliError> {
    if args.interactive && ctx.is_non_interactive_enforced() {
        return Err(CliError::interactive_required(
            "ord rebase -i/--interactive cannot launch an interactive editor in non-interactive mode",
            REBASE_INTERACTIVE_HINT,
        ));
    }
    // Phase 1: prepare snapshot, collect commits to rebase, and resolve editor
    // while holding the repo lock, then release the lock before `$EDITOR`.
    let (
        editor_spec,
        original_view_id,
        dest_id,
        commits_with_summaries,
        trailing_empty_wc,
        precheck_cached,
    ) = {
        let repo = ctx.open_repo(LockMode::Write)?;
        super::bisect::refuse_bisect_in_progress(&repo)?;
        refuse_git_in_progress(&repo, args.force)?;
        if has_rebase_in_progress(&repo) {
            return Err(CliError::Integrate(
                "an interactive rebase is already in progress; run 'ord rebase --continue' or 'ord rebase --abort'"
                    .to_owned(),
            ));
        }
        let editor_spec = if args.interactive {
            Some(resolve_interactive_editor_for_repo(
                &repo,
                ctx,
                is_terminal,
                "ord rebase -i/--interactive",
                REBASE_INTERACTIVE_HINT,
            )?)
        } else {
            None
        };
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
        let destinations = dedup_preserving_order(
            resolve_revisions(&repo, repo.store(), &idx, &view, &args.destination)
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?,
        );
        let Some(dest_id) = destinations.first().cloned() else {
            return Err(CliError::Integrate(
                "rebase requires at least one destination revision".to_owned(),
            ));
        };

        let active_wc = repo.workspace_working_copy(&view)?;
        let mut cache = TreeCache::new(repo.store());
        cache.load_local_stats(&repo);
        let dest_change = load_change(repo.store(), &dest_id)?;
        ensure_no_existing_conflicts(&mut cache, &dest_id, &dest_change, active_wc, "rebase onto")?;

        let (order, trailing_empty_wc) =
            collect_interactive_order(&repo, repo.store(), &idx, &view, &destinations, args)?;
        if order.is_empty() {
            cache.persist_local_stats(&repo);
            super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
            return write_stdout(ctx, "nothing to rebase\n");
        }

        let mut commits_with_summaries = Vec::with_capacity(order.len());
        for oid in &order {
            let change = load_change(repo.store(), oid)?;
            ensure_no_existing_conflicts(&mut cache, oid, &change, active_wc, "rebase")?;
            commits_with_summaries.push((oid.clone(), first_line_summary(&change.description)));
        }
        cache.persist_local_stats(&repo);

        (
            editor_spec,
            view_id,
            dest_id,
            commits_with_summaries,
            trailing_empty_wc,
            cache.into_cached_trees(),
        )
    };
    // Lock is released here before launching `$EDITOR`.

    let known_oids: Vec<ObjectId> = commits_with_summaries
        .iter()
        .map(|(oid, _)| oid.clone())
        .collect();

    let steps = if let Some(spec) = editor_spec {
        let template = format_todo_list(&commits_with_summaries, &args.exec);
        let raw = prompt_raw_with(&spec, "ord-rebase-todo", &template)?;
        let parsed = parse_todo_list(&raw, &known_oids)?;
        if parsed.is_empty() {
            return write_stdout(ctx, "interactive rebase aborted (empty todo list)\n");
        }
        parsed
    } else {
        let mut generated = Vec::new();
        for (oid, _) in &commits_with_summaries {
            generated.push(TodoStep::Pick(oid.clone()));
            for cmd in &args.exec {
                generated.push(TodoStep::Exec(cmd.clone()));
            }
        }
        generated
    };

    let state = RebaseState {
        original_view_id,
        current_head: dest_id,
        had_commit_step: false,
        trailing_empty_wc,
        rewritten: HashMap::new(),
        created: Vec::new(),
        remaining: steps.into(),
    };

    execute_todo_state(state, args.force, ctx, Some(precheck_cached))
}

fn collect_interactive_order(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &crate::ops::OpIndex,
    view: &View,
    destinations: &[ObjectId],
    args: &RebaseArgs,
) -> Result<(Vec<ObjectId>, Option<ObjectId>), CliError> {
    let children = reachable_children(store, view)?;
    let to_rebase: HashSet<ObjectId> = if let Some(rev_expr) = args.revision.as_deref() {
        let target = resolve_single(repo, store, idx, view, rev_expr)?;
        let mut set = HashSet::new();
        set.insert(target);
        set
    } else if let Some(src_expr) = args.source.as_deref() {
        let source = resolve_single(repo, store, idx, view, src_expr)?;
        let mut set = descendants_of([source.clone()], &children);
        set.insert(source);
        set
    } else {
        let branch_expr = args.branch.as_deref().unwrap_or("@");
        let branch_rev = resolve_single(repo, store, idx, view, branch_expr)?;
        let dest_ancestors = revset::ancestors_of_with(store, destinations.to_vec())?;
        let branch_ancestors = revset::ancestors_of_with(store, [branch_rev])?;
        branch_ancestors
            .difference(&dest_ancestors)
            .cloned()
            .collect()
    };

    let mut order = topo_sort(store, &to_rebase)?;

    // If the last revision in `order` is an empty trailing working-copy
    // placeholder (`@` with empty description, identical tree to its single
    // parent, and no branch pointing directly to it), detach it from the todo
    // list and re-attach a fresh empty working-copy change at the tip when done.
    let active_wc = repo.workspace_working_copy(view)?;
    let mut trailing_empty_wc = None;
    if let Some(last) = order.last()
        && last == active_wc
    {
        let wc_change = load_change(store, last)?;
        let has_branch = view.branches().iter().any(|(_, tip)| tip == last);
        if !has_branch
            && wc_change.description.is_empty()
            && wc_change.parents.len() == 1
            && let Some(parent_id) = wc_change.parents.first()
        {
            let parent_change = load_change(store, parent_id)?;
            if wc_change.tree == parent_change.tree {
                trailing_empty_wc = order.pop();
            }
        }
    }

    Ok((order, trailing_empty_wc))
}

fn continue_rebase(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    let state = {
        let repo = ctx.open_repo(LockMode::Write)?;
        refuse_git_in_progress(&repo, args.force)?;
        let mut state = load_state(&repo)?;
        let mut idx = super::open_index_write(&repo)?;
        let key_store = crate::keys::device_key_store()?;
        let signer =
            LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
        let (report, _bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
        print_snapshot_warnings(ctx, &report);

        // If the user modified files while paused (e.g. during `edit` or after
        // a failed `exec` / conflict), fold the working-copy tree into
        // `state.current_head`.
        let view = load_current_view(repo.store(), &idx)?;
        let active_wc = repo.workspace_working_copy(&view)?;
        let wc_change = load_change(repo.store(), active_wc)?;
        let head_change = load_change(repo.store(), &state.current_head)?;
        if wc_change.tree != head_change.tree {
            let amended = Change {
                id: head_change.id,
                parents: head_change.parents.clone(),
                predecessors: vec![state.current_head.clone()],
                tree: wc_change.tree,
                description: head_change.description,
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
    let state = load_state(&repo)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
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
) -> Result<Option<BatchConflict>, CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let hash_alg = repo.config().hash;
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
                    let (new_id, conflicts) = replay_revision(
                        &mut cache,
                        hash_alg,
                        &oid,
                        &old_change,
                        vec![state.current_head.clone()],
                        now,
                    )?;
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
                        let merged = tree_merge::merge_trees_with_cache(
                            &mut cache,
                            hash_alg,
                            &src_parent_tree,
                            &prev_change.tree,
                            &src_change.tree,
                            ConflictOrigin::Rebase,
                        )?;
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
    while let Some(next) = state.remaining.front() {
        if is_non_interactive_step(next) {
            if let Some(conflict) =
                execute_non_interactive_batch(&mut state, ctx, &mut cached_trees)?
            {
                pause_rebase(&state, force, ctx)?;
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
                    let old_change = load_change(repo.store(), &oid)?;
                    let now = SystemClock.now();
                    let incoming = cached_trees.take();
                    let (new_id, conflicts, exported) = repo.with_store_batch(|batch| {
                        let mut cache = match incoming {
                            Some(cached) => TreeCache::with_cached_trees(batch, cached),
                            None => {
                                let mut c = TreeCache::new(batch);
                                c.load_local_stats(&repo);
                                c
                            }
                        };
                        let (new_id, conflicts) = replay_revision(
                            &mut cache,
                            hash_alg,
                            &oid,
                            &old_change,
                            vec![state.current_head.clone()],
                            now,
                        )?;
                        cache.persist_local_stats(&repo);
                        Ok((new_id, conflicts, cache.into_cached_trees()))
                    })?;
                    cached_trees = Some(exported);
                    let new_change = load_change(repo.store(), &new_id)?;
                    let spec = if is_reword {
                        Some(resolve_interactive_editor_for_repo(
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
                    pause_rebase(&state, force, ctx)?;
                    return Err(CliError::Integrate(format!(
                        "conflict while rebasing {}; resolve conflicts and run 'ord rebase --continue' or 'ord rebase --abort'",
                        rev_prefix(&final_id)
                    )));
                }
                if is_edit {
                    pause_rebase(&state, force, ctx)?;
                    return write_stdout(
                        ctx,
                        &format!(
                            "stopped at {} for editing; run 'ord rebase --continue' or 'ord rebase --abort'\n",
                            rev_prefix(&final_id)
                        ),
                    );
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
                    let prev_change = load_change(repo.store(), &state.current_head)?;
                    let src_change = load_change(repo.store(), &oid)?;
                    let incoming = cached_trees.take();
                    let (merged_tree, conflicts, exported) = repo.with_store_batch(|batch| {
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
                        let (merged_tree, conflicts) = if src_parent_tree == prev_change.tree {
                            (src_change.tree.clone(), Vec::new())
                        } else {
                            let merged = tree_merge::merge_trees_with_cache(
                                &mut cache,
                                hash_alg,
                                &src_parent_tree,
                                &prev_change.tree,
                                &src_change.tree,
                                ConflictOrigin::Rebase,
                            )?;
                            (merged.tree, merged.conflicts)
                        };
                        cache.persist_local_stats(&repo);
                        Ok((merged_tree, conflicts, cache.into_cached_trees()))
                    })?;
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
                    let spec = resolve_interactive_editor_for_repo(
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
                    pause_rebase(&state, force, ctx)?;
                    return Err(CliError::Integrate(format!(
                        "conflict while squashing into {}; resolve conflicts and run 'ord rebase --continue' or 'ord rebase --abort'",
                        rev_prefix(&folded_id)
                    )));
                }
            }
            TodoStep::Exec(cmd) => {
                // Materialize `state.current_head`'s tree into the working copy,
                // then release all repository locks before running the command.
                let work_root = materialize_tree_for_exec(&state.current_head, force, ctx)?;
                let status = run_shell_command(&work_root, &cmd)?;
                if !status.success() {
                    let code = status
                        .code()
                        .map_or_else(|| "signal".to_owned(), |c| c.to_string());
                    pause_rebase(&state, force, ctx)?;
                    return Err(CliError::Integrate(format!(
                        "exec command failed (exit status {code}): {}\nfix the issue and run 'ord rebase --continue' or 'ord rebase --abort'",
                        escape(cmd.as_bytes())
                    )));
                }
            }
            TodoStep::Pick(_) | TodoStep::Fixup(_) | TodoStep::Drop(_) => {
                unreachable!("handled by execute_non_interactive_batch");
            }
        }
    }

    finish_interactive_rebase(state, force, ctx)
}

fn materialize_tree_for_exec(
    head_id: &ObjectId,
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
    let target_tree = load_change(repo.store(), head_id)?.tree;
    if current_wc_tree != target_tree {
        checkout::begin(&repo, &current_wc_tree, &target_tree)?;
        checkout::checkout(&repo, &mut idx, &signer, &current_wc_tree, &target_tree)?;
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

fn pause_rebase(state: &RebaseState, force: bool, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let view = load_current_view(repo.store(), &idx)?;
    let old_wc_tree = load_change(repo.store(), repo.workspace_working_copy(&view)?)?.tree;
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
    super::finish_with_context(&repo, &mut idx, &signer, None).map_err(|source| {
        CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        }
    })
}

fn finish_interactive_rebase(
    mut state: RebaseState,
    force: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let current_view = load_current_view(repo.store(), &idx)?;
    let old_wc_tree = load_change(repo.store(), repo.workspace_working_copy(&current_view)?)?.tree;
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
        let out = json::success_stream("rebase", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", REBASE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_bool("noop", false);
                obj.field_str("op_id", &op.render());
                obj.field_u64("rebased_count", rebased_count as u64);
                obj.field_str(
                    "working_copy",
                    &repo
                        .workspace_working_copy(&next_view)
                        .unwrap_or(&final_wc_rev)
                        .render(),
                );
                obj.field_array("created_revisions", |arr| {
                    for rev in &state.created {
                        arr.str(&rev.render());
                    }
                });
                obj.field_array("conflicts", |_| {});
            });
        });
        return super::finish_with_context(&repo, &mut idx, &signer, None)
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let out = format!(
        "rebased {} {}\n",
        rebased_count,
        if rebased_count == 1 {
            "revision"
        } else {
            "revisions"
        }
    );
    write_stdout(ctx, &out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, None))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    #[test]
    fn todo_list_round_trip_parses_all_actions() {
        let id1 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rev1");
        let id2 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rev2");
        let id3 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rev3");
        let known = vec![id1.clone(), id2.clone(), id3.clone()];

        let raw = format!(
            "# comment\n\
             pick {} first\n\
             x echo hello\n\
             reword {} second\n\
             s {} third\n\
             f {}\n\
             d {}\n\
             e {}\n",
            rev_prefix(&id1),
            rev_prefix(&id2),
            rev_prefix(&id3),
            rev_prefix(&id1),
            rev_prefix(&id2),
            rev_prefix(&id3),
        );
        let steps = parse_todo_list(&raw, &known).unwrap();
        assert_eq!(
            steps,
            vec![
                TodoStep::Pick(id1.clone()),
                TodoStep::Exec("echo hello".to_owned()),
                TodoStep::Reword(id2.clone()),
                TodoStep::Squash(id3.clone()),
                TodoStep::Fixup(id1),
                TodoStep::Drop(id2),
                TodoStep::Edit(id3),
            ]
        );
    }
}

#[cfg(test)]
mod non_interactive_tests;
