//! Shared execution and dry-run helpers for M9-compatible commit-reshaping
//! commands (`ord describe`, `ord squash`, `ord split`, `ord abandon`).
//!
//! Every reshaping command records a single `op_type::REBASE` operation on the
//! frozen M8 1.0 wire format so one `ord undo` reverses the entire rewrite and
//! `super::finish_with_context` keeps colocated Git state synchronized.

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::dry_run::{compute_wc_diff, render_wc_diff, run_dry_run, write_wc_diff_fields};
use super::integrate::{
    after_snapshot, format_conflict_summary, format_dry_run_conflicts, load_current_view,
};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;

/// Planned rewrite produced by a commit-reshaping command.
pub(crate) struct ReshapePlan {
    pub(crate) old_wc_tree: ObjectId,
    pub(crate) new_wc_tree: ObjectId,
    pub(crate) next_view: View,
    pub(crate) created: Vec<ObjectId>,
    pub(crate) summary: String,
    pub(crate) conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
}

/// Runs a reshaping command under `LockMode::Write`: checks the Git-in-progress
/// guard, snapshots any working-copy edits, computes `plan` inside a store
/// batch, checks out the updated working copy if its tree changed, records a
/// single `op_type::REBASE` operation, and syncs colocated Git.
pub(crate) fn run_reshape<F>(
    ctx: &RunContext,
    key_store: &KeyStore,
    force: bool,
    command: &str,
    compute: F,
) -> Result<(), CliError>
where
    F: FnOnce(&Repo, &dyn ObjectStore, &OpIndex, &View) -> Result<ReshapePlan, CliError>,
{
    run_reshape_with_output(
        ctx,
        key_store,
        force,
        |repo, store, idx, view| compute(repo, store, idx, view).map(|plan| (Some(plan), ())),
        |ctx, plan, op, ()| {
            let (Some(plan), Some(op)) = (plan, op) else {
                return Ok(());
            };
            if ctx.is_json() {
                let out = json::success_stream(command, 384, |w| {
                    w.object(|obj| {
                        obj.field_bool("dry_run", false);
                        obj.field_str("op_id", &op.render());
                        obj.field_str("working_copy", &plan.next_view.working_copy.render());
                        obj.field_array("created_revisions", |arr| {
                            for rev in &plan.created {
                                arr.str(&rev.render());
                            }
                        });
                        obj.field_array("conflicts", |arr| {
                            for (rev, paths) in &plan.conflicted_revs {
                                arr.object(|c| {
                                    c.field_str("revision", &rev.render());
                                    c.field_bool(
                                        "is_working_copy",
                                        *rev == plan.next_view.working_copy,
                                    );
                                    c.field_array("paths", |p_arr| {
                                        for p in paths {
                                            p_arr.str(&String::from_utf8_lossy(p));
                                        }
                                    });
                                });
                            }
                        });
                    });
                });
                return write_stdout(ctx, &out);
            }
            let mut out = plan.summary.clone();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if !plan.conflicted_revs.is_empty() {
                out.push_str(&format_conflict_summary(
                    &plan.conflicted_revs,
                    &plan.next_view.working_copy,
                ));
            }
            ctx.print_human(&out)
        },
    )
}

/// Runs a reshaping command under `LockMode::Write` with custom human/JSON output
/// rendering and optional noop short-circuiting when `compute` returns `None`
/// for the [`ReshapePlan`].
pub(crate) fn run_reshape_with_output<R, F, Emit>(
    ctx: &RunContext,
    key_store: &KeyStore,
    force: bool,
    compute: F,
    emit: Emit,
) -> Result<(), CliError>
where
    F: FnOnce(
        &Repo,
        &dyn ObjectStore,
        &OpIndex,
        &View,
    ) -> Result<(Option<ReshapePlan>, R), CliError>,
    Emit: FnOnce(&RunContext, Option<&ReshapePlan>, Option<&ObjectId>, R) -> Result<(), CliError>,
{
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer =
        LazySigner::new(&repo, key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    if !ctx.is_json() {
        print_snapshot_warnings(ctx, &report);
    }
    let snapshot_op = report.op.clone();

    let (maybe_plan, extra) = (|| -> Result<(Option<ReshapePlan>, R), CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        repo.with_store_batch(|batch| compute(&repo, batch, &idx, &view))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let Some(plan) = maybe_plan else {
        return emit(ctx, None, None, extra).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    };

    let needs_checkout = plan.old_wc_tree != plan.new_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &plan.old_wc_tree, &plan.new_wc_tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::REBASE,
        &plan.next_view,
        &plan.created,
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        let (_, wc_state) = checkout::checkout_with_state(
            &repo,
            &mut idx,
            &signer,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
            bridge.take_wc_state(),
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
        bridge.set_wc_state(wc_state);
    }

    let finish_result = if ctx.is_json() {
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| emit(ctx, Some(&plan), Some(&op), extra))
    } else {
        emit(ctx, Some(&plan), Some(&op), extra)
            .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
    };
    finish_result.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
}

/// Read-only `--dry-run` runner shared by the reshaping commands. Opens under
/// `LockMode::Read` and never writes to `.ord/oplog`, `.ord/objects`,
/// `.ord/wc-state`, or the working copy.
pub(crate) fn run_reshape_dry_run<F>(
    ctx: &RunContext,
    force: bool,
    command: &str,
    compute: F,
) -> Result<(), CliError>
where
    F: FnOnce(&Repo, &dyn ObjectStore, &OpIndex, &View) -> Result<ReshapePlan, CliError>,
{
    run_reshape_dry_run_with_output(
        ctx,
        force,
        command,
        |repo, store, idx, view| compute(repo, store, idx, view).map(|plan| (Some(plan), ())),
        |ctx, store, plan, ()| {
            let Some(plan) = plan else {
                return Ok(());
            };
            if ctx.is_json() {
                let json_cmd = command.strip_prefix("ord ").unwrap_or(command);
                let wc_diff = compute_wc_diff(store, &plan.old_wc_tree, &plan.new_wc_tree)?;
                let out = json::success_stream(json_cmd, 384, |w| {
                    w.object(|obj| {
                        obj.field_bool("dry_run", true);
                        obj.field_opt_str("op_id", None);
                        obj.field_str("working_copy", &plan.next_view.working_copy.render());
                        obj.field_array("created_revisions", |arr| {
                            for rev in &plan.created {
                                arr.str(&rev.render());
                            }
                        });
                        obj.field_array("conflicts", |arr| {
                            for (rev, paths) in &plan.conflicted_revs {
                                arr.object(|c| {
                                    c.field_str("revision", &rev.render());
                                    c.field_bool(
                                        "is_working_copy",
                                        *rev == plan.next_view.working_copy,
                                    );
                                    c.field_array("paths", |p_arr| {
                                        for p in paths {
                                            p_arr.str(&String::from_utf8_lossy(p));
                                        }
                                    });
                                });
                            }
                        });
                        write_wc_diff_fields(obj, &wc_diff);
                    });
                });
                return write_stdout(ctx, &out);
            }
            let mut out = plan.summary.clone();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format_dry_run_conflicts(&plan.conflicted_revs));
            out.push_str(&render_wc_diff(
                store,
                &plan.old_wc_tree,
                &plan.new_wc_tree,
                ctx.presentation().style(),
            )?);
            write_stdout(ctx, &out)
        },
    )
}

/// Read-only `--dry-run` runner with custom human/JSON output rendering.
pub(crate) fn run_reshape_dry_run_with_output<R, F, Emit>(
    ctx: &RunContext,
    force: bool,
    command: &str,
    compute: F,
    emit: Emit,
) -> Result<(), CliError>
where
    F: FnOnce(
        &Repo,
        &dyn ObjectStore,
        &OpIndex,
        &View,
    ) -> Result<(Option<ReshapePlan>, R), CliError>,
    Emit: FnOnce(&RunContext, &dyn ObjectStore, Option<&ReshapePlan>, R) -> Result<(), CliError>,
{
    run_dry_run(ctx, force, command, |state| {
        let view = state.effective_view()?;
        let (plan, extra) = compute(state.repo, state.overlay, state.idx, &view)?;
        emit(ctx, state.overlay, plan.as_ref(), extra)
    })
}

/// Builds a short 8-character prefix for a `ChangeId`.
pub(crate) fn change_prefix(id: &pqvcs_kernel::history::ChangeId) -> String {
    id.render().chars().take(8).collect()
}
