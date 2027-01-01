//! `ord undo [--op X] [--force]` (Requirement 12). `ord undo --run` is in
//! [`undo_run`](super::undo_run).

use std::path::PathBuf;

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
use crate::commands::dry_run::{
    compute_wc_diff, render_dry_run_preview, render_tree_diff_preview, run_dry_run,
    write_wc_diff_fields,
};
use crate::commands::{prepare_before_snapshot, prepare_before_snapshot_for_recovery, RunContext};
use crate::error::CliError;
use crate::git::colocate as git_colocate;
use crate::git::config::{self as git_config, FoundGitConfig};
use crate::git::remotes::{
    lookup_tracking_transitions, read_branch_tracking_config, record_tracking_transitions,
    restore_branch_tracking_config, BranchTrackingTransition,
};
use crate::head::HeadTransition;
use crate::helpers::load_view;
use crate::json;
use crate::keys::{Signer, AGENT_RUN_VAR};
use crate::op_resolve::resolve_op;
use crate::ops::{IndexedOp, OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::term::Style;
use crate::wc::checkout::{self, CheckoutTx};
use crate::wc::scan::{record_scan_returning_state, scan_revision_with_store_and_context};

pub(crate) use pqvcs_cli_engine::commands::undo_helpers::write_checkout_notices;
use pqvcs_cli_engine::commands::undo_helpers::{diff_branches, render_recovery_done, BranchDelta};
pub use pqvcs_cli_engine::commands::undo_helpers::{
    refuse_git_in_progress, warn_dry_run_preflight, working_copy_tree, REDO_JSON_SCHEMA,
    UNDO_JSON_SCHEMA,
};

/// Arguments of `ord undo`, shared with `ord undo --run`, `ord undo --revision`,
/// and `ord undo --op <OP> --selective`.
#[derive(Debug, Default)]
pub struct UndoArgs {
    /// Undo this Operation (an Op_ID prefix) instead of the latest one.
    pub op: Option<String>,
    /// Undo only the target operation's file changes via 3-way merge, keeping newer operations.
    pub selective: bool,
    /// Undo one agent run's file changes (a Run_ID prefix).
    pub run: Option<String>,
    /// Undo a single revision's file changes via 3-way merge, keeping later edits.
    pub revision: Option<String>,
    /// Parent index (1-based) to reverse against when --revision names a merge revision.
    pub parent: Option<usize>,
    /// Apply an undo by agent run, revision, or selective undo without asking.
    pub yes: bool,
    /// Allow undo during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
    /// Show what undo would change without modifying the repository or working copy.
    pub dry_run: bool,
    /// Show per-file diffstat for the undo preview or summary.
    pub stat: bool,
    /// Show unified patches for the undo preview or summary.
    pub patch: bool,
    /// Interactively select individual diff hunks to undo.
    pub interactive: bool,
    /// Non-interactively select hunks to undo (`<path>:<indices>`, e.g. `src/lib.rs:1,3`).
    pub hunks: Vec<String>,
    /// Exclude these file or directory paths when undoing an agent run, revision, or selective operation.
    pub exclude: Vec<PathBuf>,
    /// Undo only these file or directory paths from the agent run, revision, or selective operation.
    pub paths: Vec<PathBuf>,
}

/// Resolves the `(op_id_prefix, op_type_name)` label for a redo target by
/// following `target.second_input` to the original undone operation when it
/// exists and is not itself an `op_type::UNDO`. Falls back to `target`
/// otherwise.
pub fn redo_target_label(idx: &OpIndex, target: &IndexedOp) -> (String, String) {
    redo_target_label_with(|id| idx.by_id(id), target)
}

fn redo_target_label_with<'a>(
    lookup: impl Fn(&ObjectId) -> Option<&'a IndexedOp>,
    target: &IndexedOp,
) -> (String, String) {
    if let Some(original) = target
        .second_input
        .as_ref()
        .and_then(lookup)
        .filter(|op| op.op_type != op_type::UNDO)
    {
        return (
            id_prefix(&original.op_id),
            super::log_helpers::type_name(original.op_type),
        );
    }
    (
        id_prefix(&target.op_id),
        super::log_helpers::type_name(target.op_type),
    )
}

/// Which operation `apply_undo_operation` should target.
#[derive(Debug)]
pub enum UndoTargetKind<'a> {
    /// Latest undoable operation (`ord undo`).
    LatestUndo,
    /// Explicit operation prefix (`ord undo --op <prefix>`).
    OpPrefix(&'a str),
    /// Latest active undo operation (`ord redo`).
    Redo,
}

/// Undoes the latest Operation, or the one `--op` names.
pub fn undo(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.revision.is_some() {
        return super::undo_revision::undo_revision(args, ctx);
    }
    if args.selective {
        return super::undo_selective::undo_selective(args, ctx);
    }
    if args.dry_run {
        return undo_dry_run(args, ctx);
    }
    let kind = match args.op.as_deref() {
        Some(prefix) => UndoTargetKind::OpPrefix(prefix),
        None => UndoTargetKind::LatestUndo,
    };
    apply_undo_operation(kind, args.force, args.stat, args.patch, ctx.is_json(), ctx)
}

/// Test-only entrypoint allowing integration tests to drive interactive
/// `ord undo -i` deterministically across `--revision`, `--run`, and
/// `--op --selective` without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn undo_with_terminal_and_input_for_test<R: std::io::BufRead>(
    args: &UndoArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    if args.run.is_some() {
        return super::undo_run::undo_run_with_terminal_and_input(args, ctx, is_terminal, input);
    }
    if args.revision.is_some() {
        return super::undo_revision::undo_revision_with_terminal_and_input(
            args,
            ctx,
            is_terminal,
            input,
        );
    }
    if args.selective {
        return super::undo_selective::undo_selective_with_terminal_and_input(
            args,
            ctx,
            is_terminal,
            input,
        );
    }
    undo(args, ctx)
}

/// Shared execution path for `ord undo`, `ord undo --op`, and `ord redo`.
pub fn apply_undo_operation(
    kind: UndoTargetKind<'_>,
    force: bool,
    stat: bool,
    patch: bool,
    as_json: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;

    // Every writing command starts with `prepare`; `ord undo` uses recovery
    // preparation so an unexportable pending Git export cannot block recovery.
    let mut bridge = match kind {
        UndoTargetKind::LatestUndo | UndoTargetKind::OpPrefix(_) => {
            prepare_before_snapshot_for_recovery(&repo, &mut idx, &signer, &signer)?
        }
        UndoTargetKind::Redo => prepare_before_snapshot(&repo, &mut idx, &signer, &signer)?,
    };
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

    let active_run: Option<[u8; 16]> = if ctx.in_agent_run() {
        match signer.resolve()? {
            Signer::Agent { run, .. } => Some(*run),
            Signer::Device(_) => None,
        }
    } else {
        None
    };

    // `prepare` may have appended a Snapshot; a failure before the undo/redo
    // itself is appended must still name it (Requirement 18.4).
    let (target, current_view, view, from, to, head_transition) = (|| -> Result<_, CliError> {
        let (target, nothing_err) = match kind {
            UndoTargetKind::OpPrefix(prefix) => {
                let target = resolve_op(&idx, prefix)?;
                if let Some(run) = active_run.as_ref() {
                    idx.check_agent_op_boundary(run, op_type::UNDO, &target.op_id)?;
                }
                (target, CliError::NothingToUndo)
            }
            UndoTargetKind::LatestUndo => {
                let target = match active_run.as_ref() {
                    Some(run) => idx.undo_target_for_run(run),
                    None => idx.undo_target(),
                };
                (
                    target.cloned().ok_or(CliError::NothingToUndo)?,
                    CliError::NothingToUndo,
                )
            }
            UndoTargetKind::Redo => {
                let target = match active_run.as_ref() {
                    Some(run) => idx.redo_target_for_run(run),
                    None => idx.redo_target(),
                };
                (
                    target.cloned().ok_or(CliError::NothingToRedo)?,
                    CliError::NothingToRedo,
                )
            }
        };
        let before = target.input_view.clone().ok_or(nothing_err)?;
        let view = load_view(repo.store(), &before)?;
        let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
        let current_view = load_view(repo.store(), &current)?;
        let from = working_copy_tree(&repo, repo.store(), &current_view)?;
        let to = working_copy_tree(&repo, repo.store(), &view)?;
        let head_transition = plan_head_after_undo(&repo, &view, &target.op_id)?;
        Ok((target, current_view, view, from, to, head_transition))
    })()
    .map_err(|error| after_snapshot(snapshot_op.as_ref(), error))?;

    let (action, display_id, display_type) = match kind {
        UndoTargetKind::LatestUndo | UndoTargetKind::OpPrefix(_) => (
            "undid",
            id_prefix(&target.op_id),
            super::log_helpers::type_name(target.op_type),
        ),
        UndoTargetKind::Redo => {
            let (id, op_type_name) = redo_target_label(&idx, &target);
            ("redid", id, op_type_name)
        }
    };

    let pending_op = PendingOp {
        op_type: op_type::UNDO,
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
            head_transition,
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
    let is_redo = matches!(kind, UndoTargetKind::Redo);

    if as_json {
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| reconcile_git_tracking_after_undo(&repo, &target.op_id, &op))
            .and_then(|()| {
                let (cmd, schema) = if is_redo {
                    ("redo", REDO_JSON_SCHEMA)
                } else {
                    ("undo", UNDO_JSON_SCHEMA)
                };
                let wc_rev = repo.workspace_working_copy(&view)?;
                let out = json::success_stream(cmd, 384, |w| {
                    w.object(|obj| {
                        obj.field_str("schema", schema);
                        if !is_redo {
                            obj.field_str("mode", "op");
                        }
                        obj.field_bool("dry_run", false);
                        obj.field_str("op_id", &op.render());
                        obj.field_str("target_op_id", &target.op_id.render());
                        obj.field_str(
                            "target_op_type",
                            &super::log_helpers::type_name(target.op_type),
                        );
                        obj.field_str("working_copy", &wc_rev.render());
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
                });
                write_stdout(ctx, &out)
            })
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })
    } else {
        let branches = diff_branches(Some(&current_view), &view);
        let style = ctx.presentation().style();
        let mut text = render_undo_done(
            action,
            &display_id,
            &display_type,
            &checkout_report,
            &branches,
            style,
        );
        if stat || patch {
            let extra = render_tree_diff_preview(
                repo.store(),
                &from,
                &to,
                stat,
                patch,
                style,
                PatchRenderMode::from_context(ctx),
            )
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
            text.push_str(&extra);
        }
        ctx.print_human(&text)
            .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
            .and_then(|()| reconcile_git_tracking_after_undo(&repo, &target.op_id, &op))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })
    }
}

/// Restores colocated `.git/config` branch tracking keys recorded for
/// `target_op_id` and records the reverse transition under `undo_op_id` so
/// `ord redo` replays the tracking change.
///
/// Skips gracefully when the repository is not colocated, when
/// `.ord/git/tracking-history` is absent/truncated/lacks `target_op_id`, or
/// when Git is unavailable.
fn reconcile_git_tracking_after_undo(
    repo: &Repo,
    target_op_id: &ObjectId,
    undo_op_id: &ObjectId,
) -> Result<(), CliError> {
    if !git_colocate::is_colocated(repo) {
        return Ok(());
    }
    let Ok(Some(transitions)) = lookup_tracking_transitions(repo, target_op_id) else {
        return Ok(());
    };
    let git = match git_config::find_and_read(repo) {
        Ok(FoundGitConfig::Ready(git, _)) => git,
        Ok(FoundGitConfig::Unavailable(_)) | Err(_) => return Ok(()),
    };
    let mut reverse = Vec::with_capacity(transitions.len());
    for transition in transitions {
        let current = read_branch_tracking_config(&git, &transition.branch)?;
        restore_branch_tracking_config(&git, &transition.branch, &transition.before)?;
        reverse.push(BranchTrackingTransition {
            branch: transition.branch,
            before: current,
            after: transition.before,
        });
    }
    if !reverse.is_empty() {
        record_tracking_transitions(repo, undo_op_id, &reverse)?;
    }
    Ok(())
}

fn plan_head_after_undo(
    repo: &Repo,
    restored_view: &View,
    undone_op: &ObjectId,
) -> Result<Option<HeadTransition>, CliError> {
    let current = crate::head::read(repo)?;
    let recorded_before = pqvcs_cli_core::head::lookup_before(repo, undone_op)?;
    if current.is_none() && recorded_before.is_none() {
        return Ok(None);
    }
    let wc_rev = repo.workspace_working_copy(restored_view)?;
    let wc = Change::decode(&repo.store().get(wc_rev)?).map_err(KernelError::from)?;
    let wc_parent = wc.parents.first();
    let (candidate, from_history) = match recorded_before {
        Some(before) => (before, true),
        None => (current.clone(), false),
    };
    if let Some(desired) = pqvcs_cli_core::head::reconcile_for_view(
        restored_view,
        wc_parent,
        candidate.as_ref(),
        from_history,
    ) && current.as_ref() != Some(&desired)
    {
        return Ok(Some(HeadTransition {
            before: current,
            next: desired,
        }));
    }
    Ok(None)
}

/// Renders the completion summary, changed paths, branch pointer deltas, and
/// checkout notices for live `ord undo` and `ord redo`.
fn render_undo_done(
    action: &str,
    target_id: &str,
    target_type: &str,
    report: &checkout::CheckoutReport,
    branches: &[BranchDelta],
    style: Style,
) -> String {
    render_recovery_done(
        action,
        target_id,
        target_type,
        None,
        report,
        branches,
        style,
    )
}

/// Resolves the 16-byte active agent `Run_ID` from [`RunContext`] credentials
/// or `ORD_AGENT_RUN`, returning `Ok(None)` outside an agent run.
pub(crate) fn active_agent_run_bytes(ctx: &RunContext) -> Result<Option<[u8; 16]>, CliError> {
    if !ctx.in_agent_run() {
        return Ok(None);
    }
    let raw = match ctx.agent_credentials().and_then(|c| c.run()) {
        Some(run) => run.to_owned(),
        None => pqvcs_cli_core::env::var_os(AGENT_RUN_VAR)
            .and_then(|v| v.into_string().ok())
            .ok_or(CliError::AgentEnv(
                "ORD_AGENT_RUN is missing or not valid UTF-8",
            ))?,
    };
    let decoded =
        hex::decode(raw.trim()).map_err(|_| CliError::AgentEnv("invalid ORD_AGENT_RUN"))?;
    let run = <[u8; 16]>::try_from(decoded.as_slice())
        .map_err(|_| CliError::AgentEnv("ORD_AGENT_RUN must be 16 hex-encoded bytes"))?;
    Ok(Some(run))
}

/// Read-only preview of `ord undo [--op <prefix>] --dry-run`. Opens under the
/// shared lock and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`,
/// or the working copy.
fn undo_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    let active_run = active_agent_run_bytes(ctx)?;
    run_dry_run(ctx, args.force, "ord undo", |state| {
        let (header, target_op, target_op_type, from_view, to_view) =
            match (&args.op, state.simulated_view.clone()) {
                (None, Some(sim_view)) => {
                    let recorded_current = state
                        .idx
                        .current_view()
                        .cloned()
                        .ok_or(CliError::NothingToUndo)?;
                    let to_view = load_view(state.overlay, &recorded_current)?;
                    (
                        "would undo unsaved working-copy changes (snapshot)".to_owned(),
                        None,
                        "snapshot".to_owned(),
                        sim_view,
                        to_view,
                    )
                }
                (Some(prefix), sim_view) => {
                    let target = resolve_op(state.idx, prefix)?;
                    if let Some(run) = active_run.as_ref() {
                        state
                            .idx
                            .check_agent_op_boundary(run, op_type::UNDO, &target.op_id)?;
                    }
                    let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
                    let to_view = load_view(state.overlay, &before)?;
                    let from_view = match sim_view {
                        Some(view) => view,
                        None => {
                            let current = state
                                .idx
                                .current_view()
                                .cloned()
                                .ok_or(CliError::NothingToUndo)?;
                            load_view(state.overlay, &current)?
                        }
                    };
                    let op_type_str = super::log_helpers::type_name(target.op_type);
                    (
                        format!("would undo {} ({})", id_prefix(&target.op_id), op_type_str,),
                        Some(target.op_id),
                        op_type_str,
                        from_view,
                        to_view,
                    )
                }
                (None, None) => {
                    let target = match active_run.as_ref() {
                        Some(run) => state.idx.undo_target_for_run(run),
                        None => state.idx.undo_target(),
                    }
                    .cloned()
                    .ok_or(CliError::NothingToUndo)?;
                    let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
                    let to_view = load_view(state.overlay, &before)?;
                    let current = state
                        .idx
                        .current_view()
                        .cloned()
                        .ok_or(CliError::NothingToUndo)?;
                    let from_view = load_view(state.overlay, &current)?;
                    let op_type_str = super::log_helpers::type_name(target.op_type);
                    (
                        format!("would undo {} ({})", id_prefix(&target.op_id), op_type_str,),
                        Some(target.op_id),
                        op_type_str,
                        from_view,
                        to_view,
                    )
                }
            };

        let from = working_copy_tree(state.repo, state.overlay, &from_view)?;
        let to = working_copy_tree(state.repo, state.overlay, &to_view)?;
        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &from, &to)?;
            let out = json::success_stream("undo", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", UNDO_JSON_SCHEMA);
                    obj.field_str("mode", "op");
                    obj.field_bool("dry_run", true);
                    match &target_op {
                        Some(id) => obj.field_str("target_op_id", &id.render()),
                        None => obj.field_null("target_op_id"),
                    }
                    obj.field_str("target_op_type", &target_op_type);
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }
        let style = ctx.presentation().style();
        let mut out = render_dry_run_preview(state.overlay, &header, &from, &to, style)?;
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

impl clap::Args for UndoArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.group(clap::ArgGroup::new("confirmable_undo").args([
            "selective",
            "run",
            "revision",
        ]));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("op")
                .long("op")
                .value_name("OP")
                .conflicts_with_all(["run", "revision"])
                .help("Undo this Operation (an Op_ID prefix) instead of the latest one"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("selective").long("selective").conflicts_with_all(["run", "revision"]).requires("op").help("Undo only the target operation's file changes via 3-way merge, keeping newer operations"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .long("run")
                .value_name("RUN")
                .conflicts_with_all(["op", "revision"])
                .help("Undo one agent run's file changes (a Run_ID prefix)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .conflicts_with_all(["op", "run"])
                .help("Undo a single revision's file changes via 3-way merge, keeping later edits"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("parent").long("parent").value_name("N").conflicts_with_all(["op", "run"]).requires("revision").help("Parent index (1-based) to reverse against when --revision names a merge revision"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("yes")
                .short('y')
                .long("yes")
                .requires("confirmable_undo")
                .help("Apply an undo by agent run, revision, or selective undo without asking"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .short('f')
                .long("force")
                .help(
                    "Allow undo during an active Git operation (overrides the Git-operation guard)",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help(
                    "Show what undo would change without modifying the repository or working copy",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-file diffstat for the undo preview or summary"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .help("Show unified patches for the undo preview or summary"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("interactive")
                .short('i')
                .long("interactive")
                .requires("confirmable_undo")
                .conflicts_with_all(["hunks", "dry_run", "json"])
                .help("Interactively select individual diff hunks to undo"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("hunks")
                .long("hunks")
                .action(clap::ArgAction::Append)
                .value_name("SPEC")
                .requires("confirmable_undo")
                .help("Non-interactively select hunks to undo (`<path>:<indices>`, e.g. `src/lib.rs:1,3`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("exclude")
                .long("exclude")
                .value_name("PATH")
                .requires("confirmable_undo")
                .help(
                    "Exclude these file or directory paths when undoing an agent run, revision, or selective operation",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .requires("confirmable_undo")
                .help("Undo only these file or directory paths from the agent run, revision, or selective operation"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for UndoArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            op: pqvcs_cli_runtime::cli_args::take_opt(matches, "op")?,
            selective: pqvcs_cli_runtime::cli_args::take_flag(matches, "selective"),
            run: pqvcs_cli_runtime::cli_args::take_opt(matches, "run")?,
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            parent: pqvcs_cli_runtime::cli_args::take_opt(matches, "parent")?,
            yes: pqvcs_cli_runtime::cli_args::take_flag(matches, "yes"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
            interactive: pqvcs_cli_runtime::cli_args::take_flag(matches, "interactive"),
            hunks: pqvcs_cli_runtime::cli_args::take_vec(matches, "hunks")?,
            exclude: pqvcs_cli_runtime::cli_args::take_vec(matches, "exclude")?,
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
