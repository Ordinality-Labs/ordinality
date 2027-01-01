//! `ord undo --run PREFIX [--yes]` (Requirement 14).
//!
//! The command previews the file-level effect of reversing one Agent_Run,
//! applies it only after the required confirmation, and records it as a
//! forward undo-by-agent-run Operation. Device-signed Operations interleaved
//! in the run stay untouched, except the Device-signed run closed Operation,
//! which the requirement counts as part of the run.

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
use super::integrate::after_snapshot;
use super::save::{id_prefix, write_stdout};
use super::undo_engine::{
    build_target, confirm, plan_changed_paths, render_done_with_header, render_plan_json,
    render_preview, render_preview_diffs, view_root_tree, Action, Plan, PlanDiffCache, PlanJson,
    Target,
};
use super::undo_hunks::{
    compute_effective_before_tree, finish_interactive_outcome, persist_effective_before_tree,
    run_interactive_selection, verify_no_drift, DriftBaseline, InteractiveOutcome,
    InteractiveTarget, DRIFT_MESSAGE,
};
use crate::commands::agent::{
    changed_by_run_with_cache, filter_changed_paths, resolve_run, run_end,
};
use crate::commands::dry_run::run_dry_run;
use crate::commands::save::{paths_for_repo, print_snapshot_warnings};
use crate::commands::undo::UndoArgs;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{corrupt, load_change_from_store, load_view};
use crate::ops::{IndexedOp, OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::term::Style;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

/// Everything computed before confirmation. Nothing in it owns a repository
/// lock or borrows the operation index.
#[derive(Debug)]
struct Prepared {
    start: IndexedOp,
    run_hex: String,
    after_tree: ObjectId,
    selection: Option<HunkSelection>,
    plans: Vec<Plan>,
    current_view: View,
    current_change: Change,
}

/// Reverts one agent run's file changes, keeping later work.
pub fn undo_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let interactive = if args.interactive {
        let stdin = std::io::stdin();
        let is_terminal = ctx.stdin_is_interactive();
        let mut locked = stdin.lock();
        let outcome = prompt_run_hunks(args, ctx, is_terminal, &mut locked)?;
        drop(locked);
        match finish_interactive_outcome(ctx, outcome)? {
            Some(selected) => Some(selected),
            None => return Ok(()),
        }
    } else {
        None
    };
    undo_run_exec(args, ctx, interactive)
}

#[cfg(any(test, debug_assertions))]
pub(crate) fn undo_run_with_terminal_and_input(
    args: &UndoArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let interactive = if args.interactive {
        let outcome = prompt_run_hunks(args, ctx, is_terminal, input)?;
        match finish_interactive_outcome(ctx, outcome)? {
            Some(selected) => Some(selected),
            None => return Ok(()),
        }
    } else {
        None
    };
    undo_run_exec(args, ctx, interactive)
}

fn prompt_run_hunks(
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
        |repo, idx, _simulated_view, include, exclude, folding| {
            let resolved =
                resolve_run_target(repo, repo.store(), idx, args, include, exclude, folding)?;
            Ok(InteractiveTarget {
                before_tree: resolved.before_tree,
                after_tree: resolved.after_tree,
                changed: resolved.changed,
                label: format!("run {}", resolved.run_hex),
            })
        },
    )
}

fn undo_run_exec(
    args: &UndoArgs,
    ctx: &RunContext,
    interactive: Option<(HunkSelection, DriftBaseline)>,
) -> Result<(), CliError> {
    if args.dry_run {
        return undo_run_dry_run(args, ctx);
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

    // Requirement 8.1 comes first even though the undo-by-run design lists
    // run lookup first: recovery, dead-run closure and the automatic Snapshot
    // are every writing command's first repository changes.
    let (report, mut bridge) = crate::commands::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let prepared = prepare(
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
                mode: "run",
                dry_run: false,
                op: None,
                run_id: Some(&prepared.run_hex),
                target_op_id: Some(&prepared.start.op_id),
                target_revision_id: None,
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
        }
        let text = format!("nothing to undo for run {}\n", prepared.run_hex);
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
            CliError::UndoRunExistingConflict {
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
        |path| CliError::UndoRunExistingConflict { path },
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
                op_type: op_type::UNDO_RUN,
                view: &target.view,
                created: std::slice::from_ref(&target.revision),
                second_input: Some(&prepared.start.op_id),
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
            mode: "run",
            dry_run: false,
            op: Some(&op),
            run_id: Some(&prepared.run_hex),
            target_op_id: Some(&prepared.start.op_id),
            target_revision_id: None,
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

    let text = render_done(&prepared, &target, &checkout_report, style);
    write_stdout(ctx, &text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord undo --run <prefix> --dry-run`. Opens under the
/// shared lock and never calls `commands::prepare`, `confirm`, or mutates
/// `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working copy.
fn undo_run_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord undo", |state| {
        let include = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let exclude = paths_for_repo(state.repo, ctx.work_dir(), &args.exclude)?;
        let folding = state.repo.config().name_folding();
        let prepared = prepare(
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
            return Err(CliError::UndoRunExistingConflict {
                path: escape(&plan.path),
            });
        }
        if ctx.is_json() {
            let out = render_plan_json(&PlanJson {
                mode: "run",
                dry_run: true,
                op: None,
                run_id: Some(&prepared.run_hex),
                target_op_id: Some(&prepared.start.op_id),
                target_revision_id: None,
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out);
        }
        if prepared.plans.is_empty() {
            let text = format!("nothing to undo for run {}\n", prepared.run_hex);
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

struct ResolvedRunTarget {
    start: IndexedOp,
    run_hex: String,
    before_tree: ObjectId,
    after_tree: ObjectId,
    changed: BTreeSet<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
fn resolve_run_target(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &UndoArgs,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    folding: crate::wc::portable::NameFolding,
) -> Result<ResolvedRunTarget, CliError> {
    let prefix = args
        .run
        .as_deref()
        .ok_or(CliError::Kernel(KernelError::InvalidParams(
            "undo --run needs a run prefix",
        )))?;
    let start = resolve_run(idx, prefix)?.clone();
    let end = run_end(idx, &start).clone();
    let mut tree_cache = TreeCache::new(store);
    let changed = changed_by_run_with_cache(store, idx, &start, &end, &mut tree_cache)?;
    let changed = filter_changed_paths(&changed, include, exclude, folding, prefix)?;

    let before_view = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let before_tree = view_root_tree(repo, store, before_view)?;
    let after_tree = view_root_tree(repo, store, &end.output_view)?;
    let run_hex = start
        .run
        .as_deref()
        .map(hex::encode)
        .unwrap_or_else(|| prefix.to_owned());
    Ok(ResolvedRunTarget {
        start,
        run_hex,
        before_tree,
        after_tree,
        changed,
    })
}

/// Resolves the run, computes its before and after Trees, and plans every
/// path change. This function reads objects only; nothing is written to the
/// durable store.
#[allow(clippy::too_many_arguments)]
fn prepare(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &UndoArgs,
    simulated_view: Option<View>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    folding: crate::wc::portable::NameFolding,
    interactive: Option<&HunkSelection>,
) -> Result<Prepared, CliError> {
    let resolved = resolve_run_target(repo, store, idx, args, include, exclude, folding)?;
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

    let current_view = match simulated_view {
        Some(view) => view,
        None => {
            let current_view_id =
                idx.current_view()
                    .ok_or(CliError::Kernel(KernelError::InvalidParams(
                        "undo --run needs the init operation first",
                    )))?;
            load_view(store, current_view_id)?
        }
    };
    let current_wc = repo.workspace_working_copy(&current_view)?;
    let current_change = load_change_from_store(store, current_wc)?;
    let plans = plan_changed_paths(
        store,
        &mut tree_cache,
        &resolved.changed,
        &effective_before,
        &resolved.after_tree,
        &current_change.tree,
    )?;
    Ok(Prepared {
        start: resolved.start,
        run_hex: resolved.run_hex,
        after_tree: resolved.after_tree,
        selection,
        plans,
        current_view,
        current_change,
    })
}

/// What happened, including Checkout's recovery and follow-up information.
fn render_done(
    prepared: &Prepared,
    target: &Target,
    report: &checkout::CheckoutReport,
    style: Style,
) -> String {
    render_done_with_header(
        &format!("undid agent run {}\n", prepared.run_hex),
        &prepared.plans,
        target,
        report,
        style,
    )
}

#[cfg(test)]
mod tests;
