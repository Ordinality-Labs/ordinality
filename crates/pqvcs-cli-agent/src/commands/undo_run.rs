//! `ord undo --run PREFIX [--yes]` (Requirement 14).
//!
//! The command previews the file-level effect of reversing one Agent_Run,
//! applies it only after the required confirmation, and records it as a
//! forward undo-by-agent-run Operation. Device-signed Operations interleaved
//! in the run stay untouched, except the Device-signed run closed Operation,
//! which the requirement counts as part of the run.

#[cfg(test)]
use std::collections::BTreeMap;

use pqvcs_kernel::clock::{Clock, SystemClock};
#[cfg(test)]
use pqvcs_kernel::encoding::Canonical;
#[cfg(test)]
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
#[cfg(test)]
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

#[cfg(test)]
use crate::wc::state::Entry;
#[cfg(test)]
use crate::wc::tree::build_tree;

use super::integrate::after_snapshot;
use super::save::{id_prefix, write_stdout};
use crate::commands::agent::{
    changed_by_run_with_cache, filter_changed_paths, resolve_run, run_end,
};
use crate::commands::dry_run::run_dry_run;
use crate::commands::save::{paths_for_repo, print_snapshot_warnings};
use crate::commands::undo::{UndoArgs, UNDO_JSON_SCHEMA};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{corrupt, load_change_from_store, load_view};
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

#[cfg(test)]
use super::undo_common::{
    apply_shape, build_plan_diffs, confirm_in, descendant_prefix, next_collision, shape_entry,
    FlatTree, Plan,
};
use super::undo_common::{
    build_target, confirm, plan_changed_paths, render_done, render_plan_json, render_preview,
    render_preview_diffs, view_root_tree, Action, PlanDiffCache, Prepared,
};

/// Reverts one agent run's file changes, keeping later work.
pub fn undo_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return undo_run_dry_run(args, ctx);
    }
    if args.json && !args.yes {
        return Err(CliError::NeedsYes);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, args.force)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let exclude = paths_for_repo(&repo, ctx.work_dir(), &args.exclude)?;
    let case_insensitive = repo.config().case_insensitive;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;

    // Requirement 8.1 comes first even though the undo-by-run design lists
    // run lookup first: recovery, dead-run closure and the automatic Snapshot
    // are every writing command's first repository changes.
    let (report, mut bridge) = crate::commands::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let prepared = prepare(
        repo.store(),
        &idx,
        args,
        None,
        &include,
        &exclude,
        case_insensitive,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if prepared.plans.is_empty() {
        if args.json {
            let out = json::success_stream("undo", 256, |w| {
                w.object(|obj| {
                    obj.field_str("schema", UNDO_JSON_SCHEMA);
                    obj.field_str("mode", "run");
                    obj.field_bool("dry_run", false);
                    obj.field_bool("noop", true);
                    obj.field_null("op_id");
                    obj.field_str("run_id", &prepared.run_hex);
                    obj.field_str("target_op_id", &prepared.start.op_id.render());
                    obj.field_array("plans", |_| {});
                });
            });
            return write_stdout(&out).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
        }
        let text = format!("nothing to undo for run {}\n", prepared.run_hex);
        return write_stdout(&text).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    }
    let style = ctx.presentation().style();
    if !args.json {
        let preview = render_preview(&prepared.plans, style);
        if let Err(e) = write_stdout(&preview) {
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
    let mut diff_cache = PlanDiffCache::new(repo.store(), &prepared.plans);
    if !args.json && (args.stat || args.patch) {
        let extra = render_preview_diffs(&mut diff_cache, args.stat, args.patch, style)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        if let Err(e) = write_stdout(&extra) {
            return Err(after_snapshot(snapshot_op.as_ref(), e));
        }
    }
    let confirmed = confirm(args.yes, &mut diff_cache, style)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if !confirmed {
        return Ok(());
    }

    let target =
        build_target(&repo, &prepared).map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    checkout::begin(&repo, &prepared.current_change.tree, &target.tree)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::UNDO_RUN,
        &target.view,
        std::slice::from_ref(&target.revision),
        Some(&prepared.start.op_id),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let (checkout_report, wc_state) = checkout::checkout_with_state(
        &repo,
        &mut idx,
        &signer,
        &prepared.current_change.tree,
        &target.tree,
        bridge.take_wc_state(),
    )
    .map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })?;
    bridge.set_wc_state(wc_state);

    if args.json {
        let out = render_plan_json(
            "run",
            false,
            Some(&op),
            Some(&prepared.run_hex),
            &prepared,
            Some(&target),
            Some(&checkout_report),
        );
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(&out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let text = render_done(&prepared, &target, &checkout_report, style);
    write_stdout(&text)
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
        let case_insensitive = state.repo.config().case_insensitive;
        let prepared = prepare(
            state.overlay,
            state.idx,
            args,
            state.simulated_view.clone(),
            &include,
            &exclude,
            case_insensitive,
        )?;
        let style = ctx.presentation().style();
        if let Some(plan) = prepared
            .plans
            .iter()
            .find(|plan| plan.action == Action::Refuse)
        {
            if !args.json {
                let preview = render_preview(&prepared.plans, style);
                write_stdout(&preview)?;
            }
            return Err(CliError::UndoRunExistingConflict {
                path: escape(&plan.path),
            });
        }
        if args.json {
            let out = render_plan_json(
                "run",
                true,
                None,
                Some(&prepared.run_hex),
                &prepared,
                None,
                None,
            );
            return write_stdout(&out);
        }
        if prepared.plans.is_empty() {
            let text = format!("nothing to undo for run {}\n", prepared.run_hex);
            return write_stdout(&text);
        }
        let preview = render_preview(&prepared.plans, style);
        write_stdout(&preview)?;
        if args.stat || args.patch {
            let mut diff_cache = PlanDiffCache::new(state.overlay, &prepared.plans);
            let extra = render_preview_diffs(&mut diff_cache, args.stat, args.patch, style)?;
            write_stdout(&extra)?;
        }
        Ok(())
    })
}

/// Resolves the run, computes its before and after Trees, and plans every
/// path change. This function reads objects only; nothing is written.
fn prepare(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &UndoArgs,
    simulated_view: Option<View>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<Prepared, CliError> {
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
    let changed = filter_changed_paths(&changed, include, exclude, case_insensitive, prefix)?;

    let before_view = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let before_tree = view_root_tree(store, before_view)?;
    let after_tree = view_root_tree(store, &end.output_view)?;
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
    let current_change = load_change_from_store(store, &current_view.working_copy)?;
    let plans = plan_changed_paths(
        store,
        &mut tree_cache,
        &changed,
        &before_tree,
        &after_tree,
        &current_change.tree,
    )?;
    let run_hex = start
        .run
        .as_deref()
        .map(hex::encode)
        .unwrap_or_else(|| prefix.to_owned());
    Ok(Prepared {
        start,
        run_hex,
        plans,
        current_view,
        current_change,
    })
}

#[cfg(test)]
mod tests;
