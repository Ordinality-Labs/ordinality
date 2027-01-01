//! `ord undo --revision <REV> [--parent N] [--yes] [--dry-run] [--force] [--exclude PATH]... [PATH]...`
//! (M9 Requirement R18 / SCRUM-352).
//!
//! Selectively reverses a single historical revision's file changes via 3-way
//! merge while preserving later independent edits and turning unresolvable
//! overlap into first-class `pqvcs/conflict/v1` objects. Records the applied
//! working-copy update as a forward signed operation using the existing frozen
//! `op_type::RESTORE` (code 5) op code.

use std::collections::BTreeSet;
use std::io::BufRead;

use pqvcs_cli_engine::commands::file_diff::hunk_select::HunkSelection;
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::PatchRenderMode;
use super::integrate::{after_snapshot, select_before_tree};
use super::save::{id_prefix, write_stdout};
use super::undo_engine::{
    build_target, confirm, filter_changed_paths_with, plan_changed_paths, render_done_with_header,
    render_plan_json, render_preview, render_preview_diffs, Action, Plan, PlanDiffCache, PlanJson,
};
use super::undo_hunks::{
    compute_effective_before_tree, finish_interactive_outcome, persist_effective_before_tree,
    run_interactive_selection, verify_no_drift, DriftBaseline, InteractiveOutcome,
    InteractiveTarget, DRIFT_MESSAGE,
};
use crate::commands::dry_run::run_dry_run;
use crate::commands::save::{paths_for_repo, print_snapshot_warnings};
use crate::commands::undo::UndoArgs;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{load_change_from_store, load_view};
use crate::ops::{OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

/// Everything computed before confirmation for `ord undo --revision`.
#[derive(Debug)]
struct PreparedRevision {
    target_rev_id: ObjectId,
    rev_hex: String,
    after_tree: ObjectId,
    selection: Option<HunkSelection>,
    plans: Vec<Plan>,
    current_view: View,
    current_change: Change,
}

/// Reverts a single revision's file changes via 3-way merge, keeping later edits.
pub fn undo_revision(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    let interactive = if args.interactive {
        let stdin = std::io::stdin();
        let is_terminal = ctx.stdin_is_interactive();
        let mut locked = stdin.lock();
        let outcome = prompt_revision_hunks(args, ctx, is_terminal, &mut locked)?;
        drop(locked);
        match finish_interactive_outcome(ctx, outcome)? {
            Some(selected) => Some(selected),
            None => return Ok(()),
        }
    } else {
        None
    };
    undo_revision_exec(args, ctx, interactive)
}

#[cfg(any(test, debug_assertions))]
pub(crate) fn undo_revision_with_terminal_and_input(
    args: &UndoArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    let interactive = if args.interactive {
        let outcome = prompt_revision_hunks(args, ctx, is_terminal, input)?;
        match finish_interactive_outcome(ctx, outcome)? {
            Some(selected) => Some(selected),
            None => return Ok(()),
        }
    } else {
        None
    };
    undo_revision_exec(args, ctx, interactive)
}

fn prompt_revision_hunks(
    args: &UndoArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<InteractiveOutcome, CliError> {
    run_interactive_selection(
        args,
        ctx,
        is_terminal,
        input,
        |repo, idx, simulated_view, include, exclude, folding| {
            let resolved = resolve_revision_target(
                repo,
                repo.store(),
                idx,
                args,
                simulated_view,
                include,
                exclude,
                folding,
            )?;
            Ok(InteractiveTarget {
                before_tree: resolved.before_tree,
                after_tree: resolved.after_tree,
                changed: resolved.changed,
                label: format!("revision {}", resolved.rev_hex),
            })
        },
    )
}

fn undo_revision_exec(
    args: &UndoArgs,
    ctx: &RunContext,
    interactive: Option<(HunkSelection, DriftBaseline)>,
) -> Result<(), CliError> {
    if args.dry_run {
        return undo_revision_dry_run(args, ctx);
    }
    if ctx.is_json() && !args.yes {
        return Err(CliError::NeedsYes);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, args.force)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let exclude = paths_for_repo(&repo, ctx.work_dir(), &args.exclude)?;
    let folding = repo.config().name_folding();
    let mut idx = super::open_index_write(&repo)?;
    if let Some((_, ref baseline)) = interactive {
        verify_no_drift(&repo, &idx, baseline)?;
    }
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;

    let (report, mut bridge) = crate::commands::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let prepared = prepare_revision(
        &repo,
        &overlay,
        &idx,
        args,
        None,
        &include,
        &exclude,
        folding,
        interactive.as_ref().map(|(sel, _)| sel),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if let Some((_, ref baseline)) = interactive
        && prepared.current_change.tree != baseline.wc_tree
    {
        return Err(after_snapshot(
            snapshot_op.as_ref(),
            CliError::Integrate(DRIFT_MESSAGE.to_owned()),
        ));
    }
    if prepared.plans.is_empty() {
        if ctx.is_json() {
            let out = render_plan_json(&PlanJson {
                mode: "revision",
                dry_run: false,
                op: None,
                run_id: None,
                target_op_id: None,
                target_revision_id: Some(&prepared.target_rev_id),
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
        }
        let text = format!("nothing to undo for revision {}\n", prepared.rev_hex);
        return write_stdout(ctx, &text).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    }
    let style = ctx.presentation().style();
    if !ctx.is_json() {
        let preview = render_preview(&prepared.plans, style);
        if let Err(e) = write_stdout(ctx, &preview) {
            return Err(after_snapshot(snapshot_op.as_ref(), e));
        }
    }
    if let Some(plan) = prepared
        .plans
        .iter()
        .find(|plan| plan.action == Action::Refuse)
    {
        return Err(after_snapshot(
            snapshot_op.as_ref(),
            CliError::UndoRevisionExistingConflict {
                path: escape(&plan.path),
            },
        ));
    }
    let mut diff_cache = PlanDiffCache::new(&overlay, &prepared.plans);
    if !ctx.is_json() && (args.stat || args.patch) {
        let extra = render_preview_diffs(
            &mut diff_cache,
            args.stat,
            args.patch,
            style,
            PatchRenderMode::from_context(ctx),
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        if let Err(e) = write_stdout(ctx, &extra) {
            return Err(after_snapshot(snapshot_op.as_ref(), e));
        }
    }
    let confirmed = confirm(ctx, args.yes, &mut diff_cache, style)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if !confirmed {
        return Ok(());
    }

    if let Some(ref selection) = prepared.selection {
        persist_effective_before_tree(&repo, &prepared.after_tree, selection)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let target = build_target(
        &repo,
        &prepared.current_view,
        &prepared.current_change,
        &prepared.plans,
        |path| CliError::UndoRevisionExistingConflict { path },
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let batch = repo.store().batch();
    batch
        .put(&target.view.encode()?)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
    let tx_result = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        checkout::CheckoutTx {
            from: &prepared.current_change.tree,
            to: &target.tree,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &target.view,
                created: std::slice::from_ref(&target.revision),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: false,
        },
    )
    .map_err(|err| {
        if matches!(err, CliError::RecordedThenFailed { .. }) {
            err
        } else {
            after_snapshot(snapshot_op.as_ref(), err)
        }
    })?;
    let op = tx_result.op;
    if let Some(wc_state) = tx_result.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_result.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    let checkout_report = tx_result.report;

    if ctx.is_json() {
        let out = render_plan_json(&PlanJson {
            mode: "revision",
            dry_run: false,
            op: Some(&op),
            run_id: None,
            target_op_id: None,
            target_revision_id: Some(&prepared.target_rev_id),
            plans: &prepared.plans,
            target: Some(&target),
            checkout_report: Some(&checkout_report),
        });
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let text = render_done_with_header(
        &format!("undid revision {}\n", prepared.rev_hex),
        &prepared.plans,
        &target,
        &checkout_report,
        style,
    );
    write_stdout(ctx, &text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord undo --revision <REV> --dry-run`. Opens under the
/// shared lock and never calls `commands::prepare`, `confirm`, or mutates
/// `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working copy.
fn undo_revision_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord undo", |state| {
        let include = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let exclude = paths_for_repo(state.repo, ctx.work_dir(), &args.exclude)?;
        let folding = state.repo.config().name_folding();
        let prepared = prepare_revision(
            state.repo,
            state.overlay,
            state.idx,
            args,
            state.simulated_view.clone(),
            &include,
            &exclude,
            folding,
            None,
        )?;
        let style = ctx.presentation().style();
        if let Some(plan) = prepared
            .plans
            .iter()
            .find(|plan| plan.action == Action::Refuse)
        {
            if !ctx.is_json() {
                let preview = render_preview(&prepared.plans, style);
                write_stdout(ctx, &preview)?;
            }
            return Err(CliError::UndoRevisionExistingConflict {
                path: escape(&plan.path),
            });
        }
        if ctx.is_json() {
            let out = render_plan_json(&PlanJson {
                mode: "revision",
                dry_run: true,
                op: None,
                run_id: None,
                target_op_id: None,
                target_revision_id: Some(&prepared.target_rev_id),
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out);
        }
        if prepared.plans.is_empty() {
            let text = format!("nothing to undo for revision {}\n", prepared.rev_hex);
            return write_stdout(ctx, &text);
        }
        let preview = render_preview(&prepared.plans, style);
        write_stdout(ctx, &preview)?;
        if args.stat || args.patch {
            let mut diff_cache = PlanDiffCache::new(state.overlay, &prepared.plans);
            let extra = render_preview_diffs(
                &mut diff_cache,
                args.stat,
                args.patch,
                style,
                PatchRenderMode::from_context(ctx),
            )?;
            write_stdout(ctx, &extra)?;
        }
        Ok(())
    })
}

struct ResolvedRevisionTarget {
    target_rev_id: ObjectId,
    rev_hex: String,
    before_tree: ObjectId,
    after_tree: ObjectId,
    changed: BTreeSet<Vec<u8>>,
    current_view: View,
}

#[allow(clippy::too_many_arguments)]
fn resolve_revision_target(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &UndoArgs,
    simulated_view: Option<View>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    folding: crate::wc::portable::NameFolding,
) -> Result<ResolvedRevisionTarget, CliError> {
    let rev_expr = args
        .revision
        .as_deref()
        .ok_or(CliError::Kernel(KernelError::InvalidParams(
            "undo --revision needs a revision expression",
        )))?;
    let current_view = match simulated_view {
        Some(view) => view,
        None => {
            let current_view_id =
                idx.current_view()
                    .ok_or(CliError::Kernel(KernelError::InvalidParams(
                        "undo --revision needs the init operation first",
                    )))?;
            load_view(store, current_view_id)?
        }
    };
    let target_rev_id = revset::resolve_with(repo, store, idx, Some(&current_view), rev_expr)?;
    let rev_hex = id_prefix(&target_rev_id);
    let target_change = load_change_from_store(store, &target_rev_id)?;
    let after_tree = target_change.tree.clone();

    let mut tree_cache = TreeCache::new(store);
    let before_tree = select_before_tree(
        store,
        &mut tree_cache,
        &target_rev_id,
        &rev_hex,
        &target_change,
        args.parent,
        CliError::UndoRevision,
    )?;

    let mut changed_set = BTreeSet::new();
    tree_cache.diff_paths_into(&before_tree, &after_tree, &mut changed_set)?;
    let changed = filter_changed_paths_with(&changed_set, include, exclude, folding, |path| {
        CliError::PathNotChangedByRevision {
            path,
            revision: rev_expr.to_owned(),
        }
    })?;

    Ok(ResolvedRevisionTarget {
        target_rev_id,
        rev_hex,
        before_tree,
        after_tree,
        changed,
        current_view,
    })
}

/// Resolves the target revision, selects its parent `before` tree, filters
/// changed paths, and plans every path change. Reads objects only; writes nothing
/// to the durable store.
#[allow(clippy::too_many_arguments)]
fn prepare_revision(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &UndoArgs,
    simulated_view: Option<View>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    folding: crate::wc::portable::NameFolding,
    interactive: Option<&HunkSelection>,
) -> Result<PreparedRevision, CliError> {
    let resolved = resolve_revision_target(
        repo,
        store,
        idx,
        args,
        simulated_view,
        include,
        exclude,
        folding,
    )?;
    let mut tree_cache = TreeCache::new(store);
    let (effective_before, selection) = compute_effective_before_tree(
        store,
        &mut tree_cache,
        repo.config().hash,
        &resolved.before_tree,
        &resolved.after_tree,
        &resolved.changed,
        folding,
        &args.hunks,
        interactive,
    )?;

    let current_change =
        load_change_from_store(store, repo.workspace_working_copy(&resolved.current_view)?)?;
    let plans = plan_changed_paths(
        store,
        &mut tree_cache,
        &resolved.changed,
        &effective_before,
        &resolved.after_tree,
        &current_change.tree,
    )?;

    Ok(PreparedRevision {
        target_rev_id: resolved.target_rev_id,
        rev_hex: resolved.rev_hex,
        after_tree: resolved.after_tree,
        selection,
        plans,
        current_view: resolved.current_view,
        current_change,
    })
}

#[cfg(test)]
mod tests;
