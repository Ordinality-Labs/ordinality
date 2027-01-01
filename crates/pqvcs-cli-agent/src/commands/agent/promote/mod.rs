//! Non-destructive promotion of a finished winning agent run into the current
//! workspace (`ord agent promote <run>`).
//!
//! When the target workspace still matches the winning run's start base tree
//! (or when `--force` is passed), applies the winning run's output tree via a
//! forward Device-signed `op_type::OP_RESTORE` transaction
//! (`checkout::execute_transaction`). When the target workspace has drifted
//! since the run started and `--force` is absent, runs a deterministic 3-way
//! tree merge (`merge_trees`) recording overlaps as `pqvcs/conflict/v1` entries
//! and writes the merged `Change` revision via frozen `op_type::RESTORE`.
//! Optionally records a Device-signed `SAVE` revision when `--save` or `-m` is
//! supplied (refusing `--save` if the merged tree contains unresolved
//! conflicts), records a local-only discarded marker in
//! `.ord/runs/<run_id>/metadata` for losing runs via `--discard <run>...`,
//! and cleans up ephemeral secondary workspaces provisioned by
//! `ord agent --isolated` unless `--keep-workspaces` is passed (never touching
//! user-managed workspaces, `default`, the caller's active workspace, or any
//! workspace with an active agent run lock).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;

use pqvcs_cli_core::workspace_registry;
use pqvcs_cli_engine::commands::bisect::refuse_bisect_in_progress;
use pqvcs_cli_engine::commands::editor::{
    prompt_message_with, resolve_interactive_editor_for_repo,
};
use pqvcs_cli_engine::commands::workspace::{
    refuse_protected_workspace_removal, remove_workspace, RemoveWorkspaceOptions, RemovedWorkspace,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

mod merge;

use super::super::dry_run::{compute_wc_diff, render_wc_diff, run_dry_run, write_wc_diff_fields};
use super::super::integrate::after_snapshot;
use super::super::save::{id_prefix, record_save_commit, write_stdout};
use super::super::undo::{refuse_git_in_progress, working_copy_tree, write_checkout_notices};
use super::super::{finish_with_context, prepare_before_snapshot_for_recovery, RunContext};
use super::metadata::{read_run_metadata, write_run_metadata};
use super::workspace_view::{resolve_run_workspace, view_workspace_wc_rev};
use super::{classify_run_status_with_open, resolve_run, run_end, RunStatus};
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::helpers::{corrupt, load_change_from_store, load_view};
use crate::json;
use crate::keys::{device_signer_verified, ensure_key_store_outside_repo};
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::scan::{record_scan_returning_state, scan_revision_with_store_and_context};
use merge::{
    build_save_change, execute_promote_transaction, plan_promote_tree, write_dry_run_merge_notices,
    write_live_conflict_notices, write_promote_merge_json_fields, PromoteTxInput, PromoteTxOutcome,
};

/// Arguments of `ord agent promote`.
#[derive(Debug)]
pub struct AgentPromoteArgs {
    /// The finished winning agent run to promote (a Run_ID hex prefix).
    pub run: String,
    /// Record a Device-signed `SAVE` revision after restoring the winning tree.
    pub save: bool,
    /// Save message for the promoted revision (implies `--save`).
    pub message: Option<String>,
    /// Mark one or more losing agent runs as discarded in local metadata (repeatable).
    pub discard: Vec<String>,
    /// Preview file writes, removals, discard targets, and ephemeral workspace cleanup without modifying `.ord/` or the working copy.
    pub dry_run: bool,
    /// Preserve ephemeral secondary workspaces created by `ord agent --isolated` instead of removing them after promotion.
    pub keep_workspaces: bool,
    /// Bypass 3-way drift merge (restore winning snapshot verbatim) and override the active Git-operation guard.
    pub force: bool,
}

/// One ephemeral secondary workspace scheduled for cleanup after promotion.
struct CleanupWorkspacePlan {
    name: String,
    path: Option<PathBuf>,
}

/// Validated promotion target and discard list resolved before mutating state.
struct ResolvedPromote {
    run_hex: String,
    workspace: Vec<u8>,
    end_op: IndexedOp,
    base_tree: ObjectId,
    winning_wc_rev: ObjectId,
    winning_change: Change,
    discard_targets: Vec<([u8; 16], String)>,
    cleanup_workspaces: Vec<CleanupWorkspacePlan>,
}

/// Executes `ord agent promote`.
pub(super) fn agent_promote(args: &AgentPromoteArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if ctx.in_agent_run() {
        return Err(CliError::BadAgentArgs(
            "ord agent promote must be run outside an agent run; nothing was modified — exit the agent session and re-run from the supervisor shell",
        ));
    }
    let wants_save = args.save || args.message.is_some();

    if args.dry_run {
        return agent_promote_dry_run(args, ctx, wants_save);
    }

    // Validate interactive editor eligibility before acquiring the write lock or
    // committing `OP_RESTORE`, so headless/`--json`/`--non-interactive` runs fail
    // fast without mutating the working copy or oplog.
    let save_editor = if wants_save && args.message.is_none() {
        let repo = ctx.open_repo(LockMode::Read)?;
        Some(resolve_interactive_editor_for_repo(
            &repo,
            ctx,
            ctx.stdin_is_interactive(),
            "ord agent promote --save",
            "pass '-m <MESSAGE>' to provide the save message without launching an editor",
        )?)
    } else {
        None
    };

    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let resolved = resolve_promote_plan(&repo, repo.store(), &idx, args)?;

    let key_store = ctx.key_store()?;
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let mut stderr = ctx.stderr_writer();
    let signer = device_signer_verified(&repo, &verified_key_store, &mut stderr)?;

    // Snapshot any uncommitted working-copy edits first so nothing is lost (R13).
    let mut bridge =
        prepare_before_snapshot_for_recovery(&repo, &mut idx, &signer, &verified_key_store)?;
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

    let run_short = resolved.run_hex.get(..8).unwrap_or(&resolved.run_hex);
    let (current_view, pre_promote_change, from) = (|| -> Result<_, CliError> {
        let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
        let current_view = load_view(repo.store(), &current)?;
        let current_wc_rev = repo.workspace_working_copy(&current_view)?;
        let current_change = load_change_from_store(repo.store(), current_wc_rev)?;
        let from_tree = current_change.tree.clone();
        Ok((current_view, current_change, from_tree))
    })()
    .map_err(|error| after_snapshot(snapshot_op.as_ref(), error))?;

    let PromoteTxOutcome {
        merge_outcome,
        target_view,
        promoted_wc_rev,
        precomputed_save_change,
        restore_op,
        checkout_report,
    } = execute_promote_transaction(
        &repo,
        &mut idx,
        &signer,
        &mut bridge,
        &PromoteTxInput {
            run_short,
            base_tree: &resolved.base_tree,
            winning_wc_rev: &resolved.winning_wc_rev,
            winning_change: &resolved.winning_change,
            end_op_id: &resolved.end_op.op_id,
            current_view: &current_view,
            pre_promote_change: &pre_promote_change,
            from_tree: &from,
            force: args.force,
            wants_save,
            snapshot_op: snapshot_op.as_ref(),
        },
    )?;

    // Optional Device-signed SAVE revision.
    let mut save_op: Option<ObjectId> = None;
    let mut bridge_opt = Some(bridge);
    let (repo, mut idx) = if wants_save {
        let save_change = match precomputed_save_change {
            Some(change) => change,
            None => build_save_change(
                repo.store(),
                &resolved.winning_change,
                &pre_promote_change,
                &merge_outcome.conflicts,
                run_short,
                false,
            )
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&restore_op),
                source: Box::new(source),
            })?,
        };
        let (repo, idx, description) = if let Some(msg) = args.message.as_deref() {
            (repo, idx, msg.to_owned())
        } else {
            let editor_spec = save_editor
                .as_ref()
                .ok_or_else(|| CliError::RecordedThenFailed {
                    op: id_prefix(&restore_op),
                    source: Box::new(CliError::Editor(
                        "ord agent promote --save requires a resolved interactive editor"
                            .to_owned(),
                    )),
                })?;
            let template = promote_save_editor_template(&resolved.run_hex);
            bridge_opt = None;
            drop(idx);
            drop(repo);
            let prompted = prompt_message_with(editor_spec, &template).map_err(|source| {
                CliError::RecordedThenFailed {
                    op: id_prefix(&restore_op),
                    source: Box::new(source),
                }
            })?;
            let repo =
                ctx.open_repo(LockMode::Write)
                    .map_err(|source| CliError::RecordedThenFailed {
                        op: id_prefix(&restore_op),
                        source: Box::new(source),
                    })?;
            let idx = super::super::open_index_write(&repo).map_err(|source| {
                CliError::RecordedThenFailed {
                    op: id_prefix(&restore_op),
                    source: Box::new(source),
                }
            })?;
            (repo, idx, prompted)
        };
        let mut idx = idx;
        let recorded = record_save_commit(
            &repo,
            &mut idx,
            &signer,
            &target_view,
            &promoted_wc_rev,
            &save_change,
            description.as_bytes(),
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&restore_op),
            source: Box::new(source),
        })?;
        save_op = Some(recorded.op);
        (repo, idx)
    } else {
        (repo, idx)
    };

    // Local-only discarded markers in `.ord/runs/<run_id>/metadata`.
    let recorded_op_ref = save_op.as_ref().unwrap_or(&restore_op);
    for (run_bytes, _run_hex) in &resolved.discard_targets {
        let mut meta = read_run_metadata(&repo, run_bytes);
        if !meta.discarded {
            meta.discarded = true;
            write_run_metadata(&repo, run_bytes, &meta).map_err(|source| {
                CliError::RecordedThenFailed {
                    op: id_prefix(recorded_op_ref),
                    source: Box::new(source),
                }
            })?;
        }
    }

    // Remove ephemeral secondary workspaces provisioned by `ord agent --isolated`.
    let mut removed_workspaces: Vec<RemovedWorkspace> =
        Vec::with_capacity(resolved.cleanup_workspaces.len());
    if !args.keep_workspaces {
        for plan in &resolved.cleanup_workspaces {
            let removed = remove_workspace(
                &repo,
                &mut idx,
                &signer,
                &plan.name,
                RemoveWorkspaceOptions {
                    force: false,
                    allow_unsaved_changes: true,
                },
            )
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(recorded_op_ref),
                source: Box::new(source),
            })?;
            removed_workspaces.push(removed);
        }
    }

    let workspace_str = String::from_utf8_lossy(&resolved.workspace).into_owned();
    let discarded_ids: Vec<&str> = resolved
        .discard_targets
        .iter()
        .map(|(_, hex)| hex.as_str())
        .collect();

    if ctx.is_json() {
        return finish_with_context(&repo, &mut idx, &signer, bridge_opt.as_mut())
            .and_then(|()| {
                json::print_success_stream(ctx, "agent promote", |w| {
                    w.object(|obj| {
                        obj.field_bool("dry_run", false);
                        obj.field_str("run_id", &resolved.run_hex);
                        let ws = escape_cow(workspace_str.as_bytes());
                        obj.field_str("workspace", &ws);
                        obj.field_str("op_id", &restore_op.render());
                        obj.field_str("target_op_id", &resolved.end_op.op_id.render());
                        obj.field_str("view_id", &resolved.end_op.output_view.render());
                        write_promote_merge_json_fields(obj, &merge_outcome, args.force);
                        let save_op_str = save_op.as_ref().map(ObjectId::render);
                        obj.field_opt_str("save_op_id", save_op_str.as_deref());
                        obj.field_array("discarded_runs", |arr| {
                            for id in &discarded_ids {
                                arr.str(id);
                            }
                        });
                        obj.field_bool("keep_workspaces", args.keep_workspaces);
                        obj.field_array("removed_workspaces", |arr| {
                            for removed in &removed_workspaces {
                                let name = escape_cow(removed.name.as_bytes());
                                let path_str =
                                    removed.path.as_ref().map(|p| p.display().to_string());
                                let op_id = removed.op.render();
                                arr.object(|item| {
                                    item.field_str("name", &name);
                                    item.field_opt_str("path", path_str.as_deref());
                                    item.field_bool("removed_directory", removed.removed_directory);
                                    item.field_bool(
                                        "git_worktree_removed",
                                        removed.git_worktree_removed,
                                    );
                                    item.field_str("op_id", &op_id);
                                });
                            }
                        });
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
                op: id_prefix(recorded_op_ref),
                source: Box::new(source),
            });
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    if merge_outcome.merged {
        let _ = writeln!(
            out,
            "{} agent run {} via 3-way merge onto drifted workspace (op {})",
            style.ok("promoted"),
            style.change_id_unique(run_short),
            style.revision_id_unique(&id_prefix(&restore_op)),
        );
    } else if merge_outcome.drifted && args.force {
        let _ = writeln!(
            out,
            "{} agent run {} (--force replaced drifted workspace, op {})",
            style.ok("promoted"),
            style.change_id_unique(run_short),
            style.revision_id_unique(&id_prefix(&restore_op)),
        );
    } else {
        let _ = writeln!(
            out,
            "{} agent run {} (op {})",
            style.ok("promoted"),
            style.change_id_unique(run_short),
            style.revision_id_unique(&id_prefix(&restore_op)),
        );
    }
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
    write_live_conflict_notices(&mut out, &merge_outcome.conflicts, style);
    if let Some(save_id) = save_op.as_ref() {
        let _ = writeln!(
            out,
            "{} promoted tree (op {})",
            style.ok("saved"),
            style.revision_id_unique(&id_prefix(save_id)),
        );
    }
    if !discarded_ids.is_empty() {
        let short_list: Vec<&str> = discarded_ids
            .iter()
            .map(|id| id.get(..8).unwrap_or(id))
            .collect();
        let _ = writeln!(
            out,
            "marked {} run(s) discarded in local metadata: {}",
            discarded_ids.len(),
            short_list.join(", "),
        );
    }
    for ws in &removed_workspaces {
        match ws.path.as_deref() {
            Some(path) => {
                let _ = writeln!(
                    out,
                    "{} ephemeral workspace {} ({})",
                    style.ok("removed"),
                    style.branch_badge(&escape(ws.name.as_bytes())),
                    style.path(&escape(path.as_os_str().as_encoded_bytes())),
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "{} ephemeral workspace {}",
                    style.ok("removed"),
                    style.branch_badge(&escape(ws.name.as_bytes())),
                );
            }
        }
    }
    write_checkout_notices(&mut out, &checkout_report, style);

    ctx.print_human(&out)
        .and_then(|()| finish_with_context(&repo, &mut idx, &signer, bridge_opt.as_mut()))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(recorded_op_ref),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord agent promote --dry-run`.
fn agent_promote_dry_run(
    args: &AgentPromoteArgs,
    ctx: &RunContext,
    wants_save: bool,
) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord agent promote", |state| {
        let resolved = resolve_promote_plan(state.repo, state.overlay, state.idx, args)?;
        let run_short = resolved.run_hex.get(..8).unwrap_or(&resolved.run_hex);
        let from_view = state.effective_view()?;
        let from = working_copy_tree(state.repo, state.overlay, &from_view)?;
        let merge_outcome = plan_promote_tree(
            state.overlay,
            state.repo.config().hash,
            &resolved.base_tree,
            &from,
            &resolved.winning_change.tree,
            args.force,
            run_short,
        )?;
        let to = merge_outcome.tree.clone();
        let workspace_str = String::from_utf8_lossy(&resolved.workspace).into_owned();
        let discarded_ids: Vec<&str> = resolved
            .discard_targets
            .iter()
            .map(|(_, hex)| hex.as_str())
            .collect();

        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &from, &to)?;
            let out = json::success_stream("agent promote", 384, |w| {
                w.object(|obj| {
                    obj.field_bool("dry_run", true);
                    obj.field_str("run_id", &resolved.run_hex);
                    let ws = escape_cow(workspace_str.as_bytes());
                    obj.field_str("workspace", &ws);
                    obj.field_str("target_op_id", &resolved.end_op.op_id.render());
                    obj.field_str("view_id", &resolved.end_op.output_view.render());
                    write_promote_merge_json_fields(obj, &merge_outcome, args.force);
                    obj.field_bool("save", wants_save);
                    obj.field_bool(
                        "save_blocked_by_conflicts",
                        wants_save && !merge_outcome.conflicts.is_empty(),
                    );
                    obj.field_array("discarded_runs", |arr| {
                        for id in &discarded_ids {
                            arr.str(id);
                        }
                    });
                    obj.field_bool("keep_workspaces", args.keep_workspaces);
                    obj.field_array("removed_workspaces", |arr| {
                        for plan in &resolved.cleanup_workspaces {
                            let name = escape_cow(plan.name.as_bytes());
                            let path_str = plan.path.as_ref().map(|p| p.display().to_string());
                            arr.object(|item| {
                                item.field_str("name", &name);
                                item.field_opt_str("path", path_str.as_deref());
                            });
                        }
                    });
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }

        let style = ctx.presentation().style();
        let header = format!(
            "would promote agent run {run_short} (workspace {}, op {})",
            escape(workspace_str.as_bytes()),
            id_prefix(&resolved.end_op.op_id)
        );
        let mut out = String::new();
        let _ = writeln!(out, "{}", style.header(&header));
        write_dry_run_merge_notices(&mut out, &merge_outcome, args.force, style);
        out.push_str(&render_wc_diff(state.overlay, &from, &to, style)?);
        if wants_save {
            if !merge_outcome.conflicts.is_empty() {
                let count = merge_outcome.conflicts.len();
                let plural = if count == 1 { "conflict" } else { "conflicts" };
                let _ = writeln!(
                    out,
                    "would refuse --save because 3-way merge produces {count} unresolved {plural}; promote without --save, resolve with 'ord resolve', then run 'ord save'"
                );
            } else {
                match args.message.as_deref() {
                    Some(msg) => {
                        let _ = writeln!(
                            out,
                            "would record Device-signed SAVE revision: {}",
                            escape(msg.as_bytes())
                        );
                    }
                    None => {
                        let _ = writeln!(out, "would record Device-signed SAVE revision");
                    }
                }
            }
        }
        if !discarded_ids.is_empty() {
            let short_list: Vec<&str> = discarded_ids
                .iter()
                .map(|id| id.get(..8).unwrap_or(id))
                .collect();
            let _ = writeln!(
                out,
                "would mark {} run(s) discarded in local metadata: {}",
                discarded_ids.len(),
                short_list.join(", "),
            );
        }
        for plan in &resolved.cleanup_workspaces {
            match plan.path.as_deref() {
                Some(path) => {
                    let _ = writeln!(
                        out,
                        "would remove ephemeral workspace {} ({})",
                        escape(plan.name.as_bytes()),
                        escape(path.as_os_str().as_encoded_bytes()),
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "would remove ephemeral workspace {}",
                        escape(plan.name.as_bytes()),
                    );
                }
            }
        }
        ctx.print_human(&out)
    })
}

/// Resolves and validates the winning run and optional `--discard` targets.
fn resolve_promote_plan(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &AgentPromoteArgs,
) -> Result<ResolvedPromote, CliError> {
    let start = resolve_run(idx, &args.run)?;
    let end = run_end(idx, start);
    let run_bytes = start
        .run
        .as_deref()
        .and_then(|r| <[u8; 16]>::try_from(r).ok())
        .ok_or_else(|| CliError::UnknownRun(args.run.clone()))?;
    let run_hex = hex::encode(run_bytes);
    let short = run_hex.get(..8).unwrap_or(&run_hex);

    let status = classify_run_status_with_open(repo, start, end, idx.run_is_open(&start.op_id))?;
    match status {
        RunStatus::Active => {
            return Err(CliError::Integrate(format!(
                "cannot promote agent run {short}: the run is still active; working copy and repository history were left unchanged; wait for the run to finish before running 'ord agent promote {short}'"
            )));
        }
        RunStatus::Dead => {
            return Err(CliError::Integrate(format!(
                "cannot promote agent run {short}: the run died without ending or closing; working copy and repository history were left unchanged; close it first with 'ord agent close {short}'"
            )));
        }
        RunStatus::Ended | RunStatus::Closed => {}
    }

    let metadata = read_run_metadata(repo, &run_bytes);
    let workspace = resolve_run_workspace(store, idx, start, end, &metadata)?;
    let base_view_id = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let start_view = load_view(store, base_view_id)?;
    let base_wc_rev = view_workspace_wc_rev(&start_view, &workspace);
    let base_tree = load_change_from_store(store, base_wc_rev)?.tree;
    let end_view = load_view(store, &end.output_view)?;
    let winning_wc_rev = view_workspace_wc_rev(&end_view, &workspace).clone();
    let winning_change = load_change_from_store(store, &winning_wc_rev)?;

    let mut seen_discards = BTreeSet::new();
    let mut discard_targets = Vec::with_capacity(args.discard.len());
    for prefix in &args.discard {
        let d_start = resolve_run(idx, prefix)?;
        let d_bytes = d_start
            .run
            .as_deref()
            .and_then(|r| <[u8; 16]>::try_from(r).ok())
            .ok_or_else(|| CliError::UnknownRun(prefix.clone()))?;
        let d_hex = hex::encode(d_bytes);
        if d_bytes == run_bytes {
            return Err(CliError::InvalidUsage(format!(
                "cannot discard run {short} while promoting it as the winner"
            )));
        }
        if seen_discards.insert(d_bytes) {
            discard_targets.push((d_bytes, d_hex));
        }
    }

    let mut cleanup_workspaces = Vec::new();
    if !args.keep_workspaces {
        let current_view = match idx.current_view() {
            Some(view_id) => Some(load_view(store, view_id)?),
            None => None,
        };
        let mut seen_ws = BTreeSet::new();
        let mut maybe_add_cleanup = |ws_name: String| -> Result<(), CliError> {
            let exists_in_view = current_view
                .as_ref()
                .is_some_and(|v| v.workspace(ws_name.as_bytes()).is_some());
            if !exists_in_view || !seen_ws.insert(ws_name.clone()) {
                return Ok(());
            }
            refuse_protected_workspace_removal(repo, idx, &ws_name)?;
            let path = workspace_registry::read_workspace_root(repo.dir(), &ws_name)
                .ok()
                .flatten();
            cleanup_workspaces.push(CleanupWorkspacePlan {
                name: ws_name,
                path,
            });
            Ok(())
        };

        if metadata.ephemeral_workspace {
            let ws_name = metadata
                .workspace_name
                .clone()
                .unwrap_or_else(|| String::from_utf8_lossy(&workspace).into_owned());
            maybe_add_cleanup(ws_name)?;
        }
        for (d_bytes, _) in &discard_targets {
            let d_meta = read_run_metadata(repo, d_bytes);
            if d_meta.ephemeral_workspace
                && let Some(ws_name) = d_meta.workspace_name
            {
                maybe_add_cleanup(ws_name)?;
            }
        }
    }

    Ok(ResolvedPromote {
        run_hex,
        workspace,
        end_op: end.clone(),
        base_tree,
        winning_wc_rev,
        winning_change,
        discard_targets,
        cleanup_workspaces,
    })
}

fn promote_save_editor_template(run_hex: &str) -> String {
    format!(
        "\n# Please enter the save message for promoted agent run {run_hex}.\n\
         # Lines starting with '#' will be ignored, and an empty message aborts the save.\n"
    )
}

impl clap::Args for AgentPromoteArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .required(true)
                .value_name("PREFIX")
                .help("The finished winning agent run to promote (a Run_ID hex prefix)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("save")
                .long("save")
                .help("Record a Device-signed `SAVE` revision after restoring the winning tree"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("TEXT")
                .help("Save message for the promoted revision (implies `--save`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("discard").long("discard").value_name("PREFIX").help("Mark one or more losing agent runs as discarded in local metadata (repeatable)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview file writes, removals, discard targets, and ephemeral workspace cleanup without modifying `.ord/` or the working copy"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("keep_workspaces").long("keep-workspaces").help("Preserve ephemeral secondary workspaces created by `ord agent --isolated` instead of removing them after promotion"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Bypass 3-way drift merge (restore winning snapshot verbatim) and override the active Git-operation guard"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentPromoteArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            run: pqvcs_cli_runtime::cli_args::take_req(matches, "run")?,
            save: pqvcs_cli_runtime::cli_args::take_flag(matches, "save"),
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
            discard: pqvcs_cli_runtime::cli_args::take_vec(matches, "discard")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            keep_workspaces: pqvcs_cli_runtime::cli_args::take_flag(matches, "keep_workspaces"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
