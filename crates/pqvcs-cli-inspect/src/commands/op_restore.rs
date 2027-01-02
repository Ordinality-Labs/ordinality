//! `ord op restore <OP> [--dry-run] [--force] [--json]`: restores the output
//! state of a past operation by recording a new signed forward operation.

use pqvcs_cli_engine::commands::op_picker::{
    pick_operation, pick_operation_with_terminal, verify_no_drift as verify_op_picker_no_drift,
    OpPickerMode, OpPickerOutcome,
};
use pqvcs_cli_engine::commands::recovery_confirm::{
    confirm_tree_transition, confirm_tree_transition_with_terminal, TreeTransitionConfirm,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::KernelError;

use super::diff::PatchRenderMode;
use super::dry_run::{
    compute_wc_diff, render_dry_run_preview, render_tree_diff_preview, run_dry_run,
    write_wc_diff_fields,
};
use super::integrate::after_snapshot;
use super::log::{print, type_name};
use super::op::{
    diff_branches, load_view, write_branch_deltas, write_branch_deltas_json, BranchDelta,
    OpRestoreArgs,
};
use super::save::id_prefix;
use super::undo::{refuse_git_in_progress, render_recovery_done, working_copy_tree};
use super::{open_index_write, prepare_for_recovery, RunContext};
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::op_resolve::resolve_op_or_latest;
use crate::ops::{IndexedOp, PendingOp};
use crate::repo::LockMode;
use crate::wc::checkout::{self, CheckoutTx};

pub(super) fn op_restore(args: &OpRestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    op_restore_with_confirm_io(args, ctx, None)
}

/// Test-only entrypoint allowing integration tests to drive interactive
/// `ord op restore` confirmation deterministically without allocating a PTY.
#[cfg(any(test, debug_assertions))]
pub fn op_restore_with_terminal_and_input_for_test<R: std::io::BufRead>(
    args: &OpRestoreArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    op_restore_with_confirm_io(args, ctx, Some((is_terminal, input)))
}

fn op_restore_with_confirm_io(
    args: &OpRestoreArgs,
    ctx: &RunContext,
    mut confirm_io: Option<(bool, &mut dyn std::io::BufRead)>,
) -> Result<(), CliError> {
    if args.interactive {
        if args.dry_run {
            return Err(CliError::InvalidUsage(
                "cannot combine -i/--interactive with --dry-run".to_owned(),
            ));
        }
        if args.op.is_some() {
            return Err(CliError::InvalidUsage(
                "cannot combine -i/--interactive with an explicit <OP>".to_owned(),
            ));
        }
    }
    if args.dry_run {
        return op_restore_dry_run(args, ctx);
    }

    let (target_spec, drift_baseline) = if args.interactive {
        let outcome = match confirm_io.as_mut() {
            Some((is_terminal, input)) => pick_operation_with_terminal(
                ctx,
                OpPickerMode::Restore,
                args.force,
                *is_terminal,
                *input,
            )?,
            None => pick_operation(ctx, OpPickerMode::Restore, args.force)?,
        };
        match outcome {
            OpPickerOutcome::Selected { op_id, baseline } => (op_id.render(), Some(baseline)),
            OpPickerOutcome::Cancelled => return Ok(()),
        }
    } else {
        let spec = args.op.clone().ok_or_else(|| {
            CliError::InvalidUsage("ord op restore requires <OP> or -i/--interactive".to_owned())
        })?;
        (spec, None)
    };

    if ctx.is_json() && !args.yes {
        return Err(CliError::NeedsYes);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = open_index_write(&repo)?;
    if let Some(ref baseline) = drift_baseline {
        verify_op_picker_no_drift(&repo, &idx, baseline, OpPickerMode::Restore)?;
    }
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    for warning in &report.warnings {
        ctx.write_warning(&warning.to_string());
    }

    let (target, view, current_view, from, to) = (|| -> Result<_, CliError> {
        let target = resolve_op_or_latest(&idx, &target_spec)?;
        let view = load_view(repo.store(), &target.output_view)?;
        let current = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "op restore needs the init operation first",
            ))?;
        let current_view = load_view(repo.store(), &current)?;
        let from = working_copy_tree(&repo, repo.store(), &current_view)?;
        let to = working_copy_tree(&repo, repo.store(), &view)?;
        Ok((target, view, current_view, from, to))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let branches = diff_branches(Some(&current_view), &view);
    let preview_header = format!(
        "would restore operation {} ({})",
        id_prefix(&target.op_id),
        type_name(target.op_type),
    );
    let req = TreeTransitionConfirm {
        store: repo.store(),
        header: &preview_header,
        from: &from,
        to: &to,
        branches: &branches,
        show_branch_deltas: true,
        show_stat: args.stat,
        show_patch: args.patch,
        yes: args.yes,
        prompt: "Restore this operation?",
        decline_message: "not restoring; no changes applied",
    };
    let confirmed = match confirm_io {
        Some((is_terminal, input)) => {
            let mut output = ctx.stdout_writer();
            confirm_tree_transition_with_terminal(ctx, &req, is_terminal, input, &mut output)
        }
        None => confirm_tree_transition(ctx, &req),
    }
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;
    if !confirmed {
        return Ok(());
    }

    let pending_op = PendingOp {
        op_type: op_type::OP_RESTORE,
        view: &view,
        created: &[],
        second_input: Some(&target.op_id),
    };
    let tx_res = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        CheckoutTx {
            from: &from,
            to: &to,
            ops: std::slice::from_ref(&pending_op),
            batch: None,
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: false,
        },
    )
    .map_err(|error| match error {
        CliError::RecordedThenFailed { .. } => error,
        other => after_snapshot(report.op.as_ref(), other),
    })?;
    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    let op = tx_res.op;
    let checkout_report = tx_res.report;
    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        .and_then(|()| {
            if ctx.is_json() {
                let wc_diff = compute_wc_diff(repo.store(), &from, &to)?;
                let body = write_op_restore_json(
                    false,
                    Some(&op),
                    &target,
                    repo.workspace_working_copy(&view)?,
                    &wc_diff,
                    Some(&checkout_report),
                    &branches,
                );
                return print(&body, ctx);
            }
            let style = ctx.presentation().style();
            let mut out = render_recovery_done(
                "restored operation",
                &id_prefix(&target.op_id),
                &type_name(target.op_type),
                Some(&id_prefix(&op)),
                &checkout_report,
                &branches,
                style,
            );
            if args.stat || args.patch {
                out.push_str(&render_tree_diff_preview(
                    repo.store(),
                    &from,
                    &to,
                    args.stat,
                    args.patch,
                    style,
                    PatchRenderMode::from_context(ctx),
                )?);
            }
            ctx.print_human(&out)
        })
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn op_restore_dry_run(args: &OpRestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    let op_spec = args.op.as_deref().ok_or_else(|| {
        CliError::InvalidUsage("ord op restore --dry-run requires an explicit <OP>".to_owned())
    })?;
    run_dry_run(ctx, args.force, "ord op restore", |state| {
        let target = resolve_op_or_latest(state.idx, op_spec)?;
        let target_view = load_view(state.overlay, &target.output_view)?;
        let current_view = state.effective_view()?;
        let from = working_copy_tree(state.repo, state.overlay, &current_view)?;
        let to = working_copy_tree(state.repo, state.overlay, &target_view)?;
        let branches = diff_branches(Some(&current_view), &target_view);

        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &from, &to)?;
            let body = write_op_restore_json(
                true,
                None,
                &target,
                state.repo.workspace_working_copy(&target_view)?,
                &wc_diff,
                None,
                &branches,
            );
            return print(&body, ctx);
        }

        let style = ctx.presentation().style();
        let header = format!(
            "would restore operation {} ({})",
            id_prefix(&target.op_id),
            type_name(target.op_type),
        );
        let mut out = render_dry_run_preview(state.overlay, &header, &from, &to, style)?;
        write_branch_deltas(&mut out, &branches, style);
        if args.stat || args.patch {
            out.push_str(&render_tree_diff_preview(
                state.overlay,
                &from,
                &to,
                args.stat,
                args.patch,
                style,
                PatchRenderMode::from_context(ctx),
            )?);
        }
        ctx.print_human(&out)
    })
}

fn write_op_restore_json(
    dry_run: bool,
    op_id: Option<&ObjectId>,
    target: &IndexedOp,
    working_copy: &ObjectId,
    wc_diff: &super::dry_run::DryRunWcDiff,
    checkout_report: Option<&checkout::CheckoutReport>,
    branches: &[BranchDelta],
) -> String {
    let capacity = 512usize.saturating_add(branches.len().saturating_mul(256));
    let op_str = op_id.map(ObjectId::render);
    json::success_stream("op restore", capacity, |w| {
        w.object(|obj| {
            obj.field_bool("dry_run", dry_run);
            obj.field_opt_str("op_id", op_str.as_deref());
            obj.field_str("target_op_id", &target.op_id.render());
            obj.field_str("target_op_type", &type_name(target.op_type));
            obj.field_str("working_copy", &working_copy.render());
            write_wc_diff_fields(obj, wc_diff);
            if let Some(report) = checkout_report {
                obj.field_object("checkout", |co| {
                    co.field_u64("written", report.written.len() as u64);
                    co.field_u64("removed", report.removed.len() as u64);
                    co.field_u64("rescued", report.rescued.len() as u64);
                    co.field_u64("unmaterialized", report.unmaterialized.len() as u64);
                    co.field_u64("pending", report.pending.len() as u64);
                });
            }
            obj.field_array("branches", |arr| write_branch_deltas_json(arr, branches));
        });
    })
}

#[cfg(test)]
mod tests;
