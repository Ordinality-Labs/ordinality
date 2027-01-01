//! `ord agent rollback [<name> | --to-start] [--run <prefix>] [--dry-run]`.
//!
//! Restores the working copy to a named checkpoint or to the run's `RUN_START`
//! state by recording a standard forward `op_type::OP_RESTORE` operation.

use std::fmt::Write as _;

use pqvcs_cli_engine::commands::bisect::refuse_bisect_in_progress;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::record::op_type;

use super::super::dry_run::{
    compute_wc_diff, render_dry_run_preview, run_dry_run, write_wc_diff_fields,
};
use super::super::integrate::after_snapshot;
use super::super::save::{id_prefix, write_stdout};
use super::super::undo::{
    active_agent_run_bytes, refuse_git_in_progress, working_copy_tree, write_checkout_notices,
};
use super::super::{finish_with_context, prepare_before_snapshot_for_recovery, RunContext};
use super::checkpoint::{read_run_checkpoints, resolve_target_run};
use super::run_end;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::keys::Signer;
use crate::ops::{IndexedOp, OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout::{self, CheckoutTx};
use crate::wc::scan::{record_scan_returning_state, scan_revision_with_store_and_context};

/// Arguments of `ord agent rollback`.
#[derive(Debug)]
pub struct AgentRollbackArgs {
    /// Named checkpoint to restore.
    pub name: Option<String>,
    /// Restore the working copy to the target run's `run start` state.
    pub to_start: bool,
    /// The agent run whose checkpoint to restore (a Run_ID hex prefix; defaults to the active run).
    pub run: Option<String>,
    /// Show what rollback would change without modifying the repository or working copy.
    pub dry_run: bool,
    /// Allow rollback during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
}

/// Resolved rollback target inside a verified agent run.
struct RollbackTarget {
    run_hex: String,
    label: String,
    to_start: bool,
    target_op: IndexedOp,
}

/// Executes `ord agent rollback`.
pub(super) fn agent_rollback(args: &AgentRollbackArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if args.dry_run {
        return agent_rollback_dry_run(args, ctx);
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;

    let active_run: Option<[u8; 16]> = if ctx.in_agent_run() {
        match signer.resolve()? {
            Signer::Agent { run, .. } => Some(*run),
            Signer::Device(_) => None,
        }
    } else {
        None
    };

    let resolved = resolve_rollback_target(&repo, &idx, args, ctx, active_run.as_ref())?;
    let target_view = load_view(repo.store(), &resolved.target_op.output_view)?;
    let to = working_copy_tree(&repo, repo.store(), &target_view)?;

    let mut bridge = prepare_before_snapshot_for_recovery(&repo, &mut idx, &signer, &signer)?;
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_context(&repo, &idx, &[], &batch, Some(&mut bridge))?;
    for warning in &scan.report.warnings {
        ctx.write_warning(&warning.to_string());
    }
    let snapshot_op = if scan.changed.is_some() {
        batch.finish()?;
        let (report, state) = record_scan_returning_state(&repo, &mut idx, &signer, scan)?;
        bridge.set_wc_state(state);
        report.op
    } else {
        drop(batch);
        bridge.set_wc_state(scan.state);
        None
    };

    let from = (|| -> Result<_, CliError> {
        let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
        let current_view = load_view(repo.store(), &current)?;
        working_copy_tree(&repo, repo.store(), &current_view)
    })()
    .map_err(|error| after_snapshot(snapshot_op.as_ref(), error))?;

    let pending_op = PendingOp {
        op_type: op_type::OP_RESTORE,
        view: &target_view,
        created: &[],
        second_input: Some(&resolved.target_op.op_id),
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
        other => after_snapshot(snapshot_op.as_ref(), other),
    })?;
    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    let op = tx_res.op;
    let checkout_report = tx_res.report;

    if ctx.is_json() {
        return finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| {
                json::print_success_stream(ctx, "agent rollback", |w| {
                    w.object(|obj| {
                        obj.field_bool("dry_run", false);
                        obj.field_str("run_id", &resolved.run_hex);
                        obj.field_bool("to_start", resolved.to_start);
                        if resolved.to_start {
                            obj.field_null("checkpoint");
                        } else {
                            let label = crate::display::escape_cow(resolved.label.as_bytes());
                            obj.field_str("checkpoint", &label);
                        }
                        obj.field_str("op_id", &op.render());
                        obj.field_str("target_op_id", &resolved.target_op.op_id.render());
                        obj.field_str("view_id", &resolved.target_op.output_view.render());
                        obj.field_object("checkout", |co| {
                            co.field_u64("written", checkout_report.written.len() as u64);
                            co.field_u64("removed", checkout_report.removed.len() as u64);
                            co.field_u64("rescued", checkout_report.rescued.len() as u64);
                            co.field_u64(
                                "unmaterialized",
                                checkout_report.unmaterialized.len() as u64,
                            );
                            co.field_u64("pending", checkout_report.pending.len() as u64);
                        });
                    });
                })
            })
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    let target_desc = if resolved.to_start {
        "run start".to_owned()
    } else {
        format!("checkpoint {}", escape(resolved.label.as_bytes()))
    };
    let _ = writeln!(
        out,
        "{} to {} ({})",
        style.ok("rolled back"),
        style.branch_badge(&target_desc),
        style.revision_id_unique(&id_prefix(&resolved.target_op.op_id)),
    );
    let written = checkout_report.written.len();
    let removed = checkout_report.removed.len();
    let total = written.saturating_add(removed);
    if total == 0 {
        let _ = writeln!(out, "{}", style.dim("no working-copy path changes"));
    } else {
        let _ = writeln!(
            out,
            "{total} {} changed: {written} written, {removed} removed",
            if total == 1 { "path" } else { "paths" },
        );
    }
    write_checkout_notices(&mut out, &checkout_report, style);

    ctx.print_human(&out)
        .and_then(|()| finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord agent rollback --dry-run`.
fn agent_rollback_dry_run(args: &AgentRollbackArgs, ctx: &RunContext) -> Result<(), CliError> {
    let active_run = active_agent_run_bytes(ctx)?;
    run_dry_run(ctx, args.force, "ord agent rollback", |state| {
        let resolved =
            resolve_rollback_target(state.repo, state.idx, args, ctx, active_run.as_ref())?;
        let target_view = load_view(state.overlay, &resolved.target_op.output_view)?;
        let from_view = state.effective_view()?;
        let from = working_copy_tree(state.repo, state.overlay, &from_view)?;
        let to = working_copy_tree(state.repo, state.overlay, &target_view)?;

        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &from, &to)?;
            let out = json::success_stream("agent rollback", 384, |w| {
                w.object(|obj| {
                    obj.field_bool("dry_run", true);
                    obj.field_str("run_id", &resolved.run_hex);
                    obj.field_bool("to_start", resolved.to_start);
                    if resolved.to_start {
                        obj.field_null("checkpoint");
                    } else {
                        let label = crate::display::escape_cow(resolved.label.as_bytes());
                        obj.field_str("checkpoint", &label);
                    }
                    obj.field_str("target_op_id", &resolved.target_op.op_id.render());
                    obj.field_str("view_id", &resolved.target_op.output_view.render());
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }

        let header = if resolved.to_start {
            format!(
                "would roll back to run start ({})",
                id_prefix(&resolved.target_op.op_id)
            )
        } else {
            format!(
                "would roll back to checkpoint {} ({})",
                escape(resolved.label.as_bytes()),
                id_prefix(&resolved.target_op.op_id)
            )
        };
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &from,
            &to,
            ctx.presentation().style(),
        )?;
        ctx.print_human(&out)
    })
}

/// Resolves and validates the target operation for `ord agent rollback`.
fn resolve_rollback_target(
    repo: &Repo,
    idx: &OpIndex,
    args: &AgentRollbackArgs,
    ctx: &RunContext,
    active_run: Option<&[u8; 16]>,
) -> Result<RollbackTarget, CliError> {
    let start = resolve_target_run(idx, args.run.as_deref(), ctx)?;
    let end = run_end(idx, start);
    let target_run = start
        .run
        .as_deref()
        .and_then(|r| <[u8; 16]>::try_from(r).ok())
        .ok_or_else(|| CliError::UnknownRun(args.run.clone().unwrap_or_default()))?;
    let run_hex = hex::encode(target_run);

    if let Some(active) = active_run
        && active != &target_run
    {
        return Err(CliError::AgentRunBoundary(format!(
            "refusing to roll back to another agent run ({})",
            run_hex.get(..8).unwrap_or(&run_hex)
        )));
    }

    if args.to_start {
        if let Some(active) = active_run {
            idx.check_agent_op_boundary(active, op_type::OP_RESTORE, &start.op_id)?;
        }
        return Ok(RollbackTarget {
            run_hex,
            label: "run-start".to_owned(),
            to_start: true,
            target_op: start.clone(),
        });
    }

    let name = args.name.as_deref().ok_or(CliError::BadAgentArgs(
        "specify a checkpoint name or --to-start",
    ))?;
    let checkpoints = read_run_checkpoints(repo, &target_run);
    let entry = checkpoints
        .into_iter()
        .find(|cp| cp.name == name)
        .ok_or_else(|| {
            CliError::InvalidUsage(format!(
                "unknown checkpoint '{}' for agent run {}",
                escape(name.as_bytes()),
                run_hex.get(..8).unwrap_or(&run_hex)
            ))
        })?;

    let target_op = idx
        .by_id(&entry.op_id)
        .ok_or_else(|| CliError::UnknownOperation(entry.op_id.render()))?;

    let in_run_bounds = target_op.position >= start.position
        && target_op.position <= end.position
        && target_op.run.as_deref() == Some(target_run.as_slice());
    if !in_run_bounds {
        return Err(CliError::AgentRunBoundary(format!(
            "checkpoint '{}' references operation {} outside agent run {}",
            escape(name.as_bytes()),
            id_prefix(&entry.op_id),
            run_hex.get(..8).unwrap_or(&run_hex)
        )));
    }
    if target_op.output_view != entry.view_id {
        return Err(CliError::InvalidUsage(format!(
            "checkpoint '{}' view does not match recorded operation {}",
            escape(name.as_bytes()),
            id_prefix(&entry.op_id)
        )));
    }
    if let Some(active) = active_run {
        idx.check_agent_op_boundary(active, op_type::OP_RESTORE, &target_op.op_id)?;
    }

    Ok(RollbackTarget {
        run_hex,
        label: entry.name,
        to_start: false,
        target_op: target_op.clone(),
    })
}

impl clap::Args for AgentRollbackArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .value_name("NAME")
                .conflicts_with("to_start")
                .required_unless_present("to_start")
                .help("Named checkpoint to restore"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("to_start")
                .long("to-start")
                .conflicts_with("name")
                .help("Restore the working copy to the target run's `run start` state"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("run").long("run").value_name("PREFIX").help("The agent run whose checkpoint to restore (a Run_ID hex prefix; defaults to the active run)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what rollback would change without modifying the repository or working copy"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow rollback during an active Git operation (overrides the Git-operation guard)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentRollbackArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_opt(matches, "name")?,
            to_start: pqvcs_cli_runtime::cli_args::take_flag(matches, "to_start"),
            run: pqvcs_cli_runtime::cli_args::take_opt(matches, "run")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
