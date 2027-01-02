//! Interactive hunk-level review and optional save promotion for finished agent runs
//! (`ord agent review <PREFIX>`).
//!
//! Runs a keep-oriented interactive hunk selection between a finished agent run's
//! `before_tree` and `after_tree` while holding NO repository write lock, verifies
//! that neither the repository view nor the working copy drifted during prompting,
//! reverses rejected hunks via `undo_engine` (using 3-way merge or first-class
//! conflicts when later human edits exist), records a Device-signed `UNDO_RUN`
//! operation when any changes were rejected, and optionally records a Device-signed
//! `SAVE` revision when `--save` or `-m` is supplied.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::BufRead;
use std::path::PathBuf;

use pqvcs_cli_core::prefs::DiffSyntaxMode;
use pqvcs_cli_engine::commands::bisect::refuse_bisect_in_progress;
use pqvcs_cli_engine::commands::editor::{
    prompt_message_with, resolve_interactive_editor_for_repo, InteractiveEditor,
};
use pqvcs_cli_engine::commands::file_diff::hunk_select::{
    build_candidates, materialize_selected_tree, prompt_select_hunks, resolve_hunk_syntax_for_repo,
    FileDiffCandidate, FileDiffKind, HunkSelection, SelectedFile,
};
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{
    changed_by_run_with_cache, classify_run_status_with_open, filter_changed_paths, paths_for_repo,
    resolve_run, run_end, RunStatus,
};
use crate::commands::integrate::{after_snapshot, empty_tree_id};
use crate::commands::save::{id_prefix, print_snapshot_warnings, record_save_commit, write_stdout};
use crate::commands::undo::refuse_git_in_progress;
use crate::commands::undo_engine::{
    build_target, plan_changed_paths, render_done_with_header, view_root_tree, Action, Plan,
};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{corrupt, load_change_from_store, load_view};
use crate::json;
use crate::keys::{device_signer_verified, ensure_key_store_outside_repo};
use crate::ops::{IndexedOp, OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::term::Style;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

const DRIFT_MESSAGE: &str =
    "working copy or repository state changed during interactive review; please retry";

/// Arguments of `ord agent review`.
#[derive(Debug)]
pub struct AgentReviewArgs {
    /// The finished agent run to review (a Run_ID hex prefix).
    pub run: String,
    /// Exclude these file or directory paths from review.
    pub exclude: Vec<PathBuf>,
    /// Promote the accepted working-copy state into a described `SAVE` revision.
    pub save: bool,
    /// Save message for the promoted revision (implies `--save`).
    pub message: Option<String>,
    /// List reviewable files and change counts without modifying `.ord/` or the working copy.
    pub dry_run: bool,
    /// Limit review to these file or directory paths.
    pub paths: Vec<PathBuf>,
}

/// Read-only pre-prompt snapshot captured before releasing `LockMode::Read`.
struct PrePromptState {
    start: IndexedOp,
    run_hex: String,
    before_tree: ObjectId,
    after_tree: ObjectId,
    candidates: Vec<FileDiffCandidate>,
    view_id: Option<ObjectId>,
    ops_len: usize,
    wc_tree: ObjectId,
    editor: Result<InteractiveEditor, CliError>,
    syntax_mode: DiffSyntaxMode,
}

/// Runs `ord agent review` using standard input.
pub(super) fn agent_review(args: &AgentReviewArgs, ctx: &RunContext) -> Result<(), CliError> {
    let stdin = std::io::stdin();
    let is_terminal = ctx.stdin_is_interactive();
    let mut locked = stdin.lock();
    agent_review_with_terminal_and_input(args, ctx, is_terminal, &mut locked)
}

/// Runs `ord agent review` with explicit terminal status and input stream so
/// tests can drive interactive hunk review deterministically without a PTY.
#[cfg(any(test, debug_assertions))]
pub fn agent_review_with_terminal_and_input_for_test<R: BufRead>(
    args: &AgentReviewArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    agent_review_with_terminal_and_input(args, ctx, is_terminal, input)
}

fn agent_review_with_terminal_and_input(
    args: &AgentReviewArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if !args.dry_run {
        if ctx.in_agent_run() {
            return Err(CliError::BadAgentArgs(
                "ord agent review must be run outside an agent run",
            ));
        }
        if ctx.is_json() {
            return Err(CliError::interactive_required(
                "ord agent review requires an interactive terminal (use --dry-run with --json)",
                "pass '--dry-run' to inspect reviewable changes without interactive prompts",
            ));
        }
        ctx.require_interactive(is_terminal, "ord agent review")
            .map_err(|err| {
                CliError::interactive_required(
                    err.to_string(),
                    "pass '--dry-run' to inspect reviewable changes without interactive prompts",
                )
            })?;
    }

    let pre = {
        let repo = ctx.open_repo(LockMode::Read)?;
        if !args.dry_run {
            refuse_bisect_in_progress(&repo)?;
            refuse_git_in_progress(&repo, false)?;
        }
        let idx = crate::commands::open_index_read_only(&repo)?;
        let start = resolve_run(&idx, &args.run)?.clone();
        let end = run_end(&idx, &start).clone();
        let status =
            classify_run_status_with_open(&repo, &start, &end, idx.run_is_open(&start.op_id))?;
        let run_hex = start
            .run
            .as_deref()
            .map(hex::encode)
            .unwrap_or_else(|| args.run.clone());
        match status {
            RunStatus::Active => {
                return Err(CliError::Integrate(format!(
                    "agent run {run_hex} is still active; wait for it to finish before reviewing"
                )));
            }
            RunStatus::Dead => {
                let short: String = run_hex.chars().take(8).collect();
                return Err(CliError::Integrate(format!(
                    "agent run {run_hex} has not ended or closed; close it first with 'ord agent close {short}'"
                )));
            }
            RunStatus::Ended | RunStatus::Closed => {}
        }

        let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
        let exclude = paths_for_repo(&repo, ctx.work_dir(), &args.exclude)?;
        let folding = repo.config().name_folding();
        let mut tree_cache = TreeCache::new(repo.store());
        let changed = changed_by_run_with_cache(repo.store(), &idx, &start, &end, &mut tree_cache)?;
        let selected_paths =
            filter_changed_paths(&changed, &include, &exclude, folding, &args.run)?;

        let before_view = start
            .input_view
            .as_ref()
            .ok_or_else(|| corrupt(start.position))?;
        let before_tree = view_root_tree(&repo, repo.store(), before_view)?;
        let after_tree = view_root_tree(&repo, repo.store(), &end.output_view)?;

        let candidates = if selected_paths.is_empty() {
            Vec::new()
        } else {
            let filter_vec: Vec<Vec<u8>> = selected_paths.iter().cloned().collect();
            let mut built = build_candidates(
                repo.store(),
                &before_tree,
                &after_tree,
                &filter_vec,
                folding,
            )?;
            built.retain(|c| selected_paths.contains(&c.path));
            built
        };

        if args.dry_run {
            return render_dry_run(ctx, &run_hex, &start.op_id, &candidates);
        }

        if candidates.is_empty() {
            let text = format!("nothing to review for run {run_hex}\n");
            return write_stdout(ctx, &text);
        }

        let view_id = idx.current_view().cloned();
        let ops_len = idx.ops().len();
        let wc_tree = scan_current_wc_tree(&repo, &idx)?;
        let editor = resolve_interactive_editor_for_repo(
            &repo,
            ctx,
            is_terminal,
            "ord agent review",
            "pass '-m <MESSAGE>' or '--dry-run' to avoid launching an editor",
        );
        let syntax_mode = resolve_hunk_syntax_for_repo(&repo, ctx)?;

        PrePromptState {
            start,
            run_hex,
            before_tree,
            after_tree,
            candidates,
            view_id,
            ops_len,
            wc_tree,
            editor,
            syntax_mode,
        }
    };
    // `repo` and its `LockMode::Read` lock are dropped before interactive prompting.

    let style = ctx.presentation().style();
    let selection = {
        let mut out_writer = ctx.stdout_writer();
        prompt_select_hunks(
            &pre.candidates,
            "Keep",
            input,
            &mut out_writer,
            style,
            pre.syntax_mode,
            &pre.editor,
        )?
    };
    if selection.aborted {
        return write_stdout(ctx, "review aborted; no changes applied\n");
    }

    apply_review_selection(args, ctx, pre, &selection, style)
}

fn apply_review_selection(
    args: &AgentReviewArgs,
    ctx: &RunContext,
    pre: PrePromptState,
    selection: &HunkSelection,
    style: Style,
) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, false)?;
    let mut idx = crate::commands::open_index_write(&repo)?;

    // Verify no repository or working-copy drift occurred during prompting
    // BEFORE calling `commands::prepare`, so drift leaves `.ord/oplog` untouched.
    if idx.current_view() != pre.view_id.as_ref() || idx.ops().len() != pre.ops_len {
        return Err(CliError::Integrate(DRIFT_MESSAGE.to_owned()));
    }
    let post_wc_tree = scan_current_wc_tree(&repo, &idx)?;
    if post_wc_tree != pre.wc_tree {
        return Err(CliError::Integrate(DRIFT_MESSAGE.to_owned()));
    }

    let key_store = ctx.key_store()?;
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let mut stderr = ctx.stderr_writer();
    let signer = device_signer_verified(&repo, &verified_key_store, &mut stderr)?;

    let (report, mut bridge) =
        crate::commands::prepare(&repo, &mut idx, &signer, &verified_key_store, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let current_view_id = idx.current_view().cloned().ok_or_else(|| {
        after_snapshot(
            snapshot_op.as_ref(),
            KernelError::InvalidParams("agent review needs the init operation first").into(),
        )
    })?;
    let current_view = load_view(repo.store(), &current_view_id)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let active_wc_rev = repo
        .workspace_working_copy(&current_view)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
        .clone();
    let current_change = load_change_from_store(repo.store(), &active_wc_rev)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if current_change.tree != pre.wc_tree {
        return Err(after_snapshot(
            snapshot_op.as_ref(),
            CliError::Integrate(DRIFT_MESSAGE.to_owned()),
        ));
    }

    let rejected_paths = collect_rejected_paths(selection);
    let plans = if rejected_paths.is_empty() {
        Vec::new()
    } else {
        plan_rejected_paths(
            &repo,
            &pre.before_tree,
            &pre.after_tree,
            &current_change.tree,
            selection,
            &rejected_paths,
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
    };

    if let Some(plan) = plans.iter().find(|plan| plan.action == Action::Refuse) {
        return Err(after_snapshot(
            snapshot_op.as_ref(),
            CliError::UndoRunExistingConflict {
                path: escape(&plan.path),
            },
        ));
    }

    let mut undo_op: Option<ObjectId> = None;
    let mut post_review_view: View = current_view;
    let mut post_review_rev: ObjectId = active_wc_rev;
    let mut output = String::new();
    let mut has_conflicts = false;

    if !plans.is_empty() {
        // Persist accepted blobs/trees in the object store so `build_target`
        // and any recorded `Conflict` sides reference durable objects.
        repo.with_store_batch(|batch| {
            let mut tree_cache = TreeCache::new(batch);
            materialize_selected_tree(
                &mut tree_cache,
                batch,
                repo.config().hash,
                &pre.before_tree,
                selection,
            )
        })
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

        let target = build_target(&repo, &post_review_view, &current_change, &plans, |path| {
            CliError::UndoRunExistingConflict { path }
        })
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
                from: &current_change.tree,
                to: &target.tree,
                ops: &[PendingOp {
                    op_type: op_type::UNDO_RUN,
                    view: &target.view,
                    created: std::slice::from_ref(&target.revision),
                    second_input: Some(&pre.start.op_id),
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
        has_conflicts = plans.iter().any(|p| p.action == Action::Conflict);
        let header = format!(
            "reviewed agent run {} (reverted {} path(s), op {})\n",
            pre.run_hex,
            plans.len(),
            id_prefix(&op)
        );
        output.push_str(&render_done_with_header(
            &header,
            &plans,
            &target,
            &tx_result.report,
            style,
        ));
        post_review_view = target.view;
        post_review_rev = target.revision;
        undo_op = Some(op);
    } else {
        let _ = writeln!(
            output,
            "reviewed agent run {} (accepted all changes)",
            pre.run_hex
        );
    }

    let wants_save = args.save || args.message.is_some();
    if wants_save {
        if has_conflicts {
            write_stdout(ctx, &output)
                .and_then(|()| {
                    crate::commands::finish_with_context(
                        &repo,
                        &mut idx,
                        &signer,
                        Some(&mut bridge),
                    )
                })
                .map_err(|source| {
                    wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), source)
                })?;
            return Err(CliError::Integrate(
                "review recorded conflicts; resolve them with 'ord resolve' before running 'ord save'"
                    .to_owned(),
            ));
        }
        let save_change = load_change_from_store(repo.store(), &post_review_rev)
            .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;
        ensure_non_empty_save_diff(&repo, &save_change)
            .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;

        let (repo, mut idx, mut bridge_opt, description) =
            if let Some(msg) = args.message.as_deref() {
                (repo, idx, Some(bridge), msg.to_owned())
            } else {
                let editor_spec = pre
                    .editor
                    .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;
                let post_review_view_id = idx.current_view().cloned();
                let post_review_ops_len = idx.ops().len();
                let template = review_save_editor_template(&pre.run_hex, &save_change.description);
                // Release the repository write lock before spawning the interactive editor.
                drop(bridge);
                drop(idx);
                drop(repo);

                let prompted = prompt_message_with(&editor_spec, &template)
                    .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;

                let repo = ctx
                    .open_repo(LockMode::Write)
                    .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;
                refuse_bisect_in_progress(&repo)
                    .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;
                refuse_git_in_progress(&repo, false)
                    .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;
                let idx = crate::commands::open_index_write(&repo)
                    .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;

                if idx.current_view() != post_review_view_id.as_ref()
                    || idx.ops().len() != post_review_ops_len
                {
                    return Err(wrap_after_review(
                        undo_op.as_ref(),
                        snapshot_op.as_ref(),
                        CliError::Integrate(DRIFT_MESSAGE.to_owned()),
                    ));
                }
                let post_editor_wc_tree = scan_current_wc_tree(&repo, &idx)
                    .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;
                if post_editor_wc_tree != save_change.tree {
                    return Err(wrap_after_review(
                        undo_op.as_ref(),
                        snapshot_op.as_ref(),
                        CliError::Integrate(DRIFT_MESSAGE.to_owned()),
                    ));
                }

                (repo, idx, None, prompted)
            };

        let recorded = record_save_commit(
            &repo,
            &mut idx,
            &signer,
            &post_review_view,
            &post_review_rev,
            &save_change,
            description.as_bytes(),
        )
        .map_err(|e| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), e))?;
        let _ = writeln!(
            output,
            "saved reviewed changes (op {})",
            id_prefix(&recorded.op)
        );
        return write_stdout(ctx, &output)
            .and_then(|()| {
                crate::commands::finish_with_context(&repo, &mut idx, &signer, bridge_opt.as_mut())
            })
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&recorded.op),
                source: Box::new(source),
            });
    }

    write_stdout(ctx, &output)
        .and_then(|()| {
            crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        })
        .map_err(|source| wrap_after_review(undo_op.as_ref(), snapshot_op.as_ref(), source))
}

fn ensure_non_empty_save_diff(repo: &Repo, save_change: &Change) -> Result<(), CliError> {
    let base_tree = match save_change.parents.first() {
        Some(parent) => load_change_from_store(repo.store(), parent)?.tree,
        None => empty_tree_id(repo.store())?,
    };
    if save_change.tree == base_tree {
        return Err(CliError::NothingToSave);
    }
    Ok(())
}

fn review_save_editor_template(run_hex: &str, existing_description: &[u8]) -> String {
    let existing = String::from_utf8_lossy(existing_description);
    let mut out = String::new();
    if !existing.is_empty() {
        out.push_str(&existing);
        if !existing.ends_with('\n') {
            out.push('\n');
        }
    }
    let _ = write!(
        out,
        "\n# Please enter the save message for reviewed agent run {run_hex}.\n\
         # Lines starting with '#' will be ignored, and an empty message aborts the save.\n"
    );
    out
}

fn wrap_after_review(
    undo_op: Option<&ObjectId>,
    snapshot_op: Option<&ObjectId>,
    source: CliError,
) -> CliError {
    if let Some(op) = undo_op {
        CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(source),
        }
    } else {
        after_snapshot(snapshot_op, source)
    }
}

fn scan_current_wc_tree(repo: &Repo, idx: &OpIndex) -> Result<ObjectId, CliError> {
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = crate::wc::scan::scan_revision_with_store(repo, idx, &[], &overlay)?;
    let rev_id = match &scan.changed {
        Some((_, snap_rev)) => snap_rev.clone(),
        None => {
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "agent review needs the init operation first",
            ))?;
            let view = load_view(&overlay, view_id)?;
            repo.workspace_working_copy(&view)?.clone()
        }
    };
    Ok(load_change_from_store(&overlay, &rev_id)?.tree)
}

fn collect_rejected_paths(selection: &HunkSelection) -> BTreeSet<Vec<u8>> {
    let mut rejected_paths = BTreeSet::new();
    for file in &selection.files {
        match file {
            SelectedFile::TextHunks { path, rejected, .. } if !rejected.is_empty() => {
                rejected_paths.insert(path.clone());
            }
            SelectedFile::WholeFile {
                path,
                accepted: false,
                ..
            } => {
                rejected_paths.insert(path.clone());
            }
            _ => {}
        }
    }
    rejected_paths
}

fn plan_rejected_paths(
    repo: &Repo,
    before_tree: &ObjectId,
    after_tree: &ObjectId,
    current_tree: &ObjectId,
    selection: &HunkSelection,
    rejected_paths: &BTreeSet<Vec<u8>>,
) -> Result<Vec<Plan>, CliError> {
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let mut tree_cache = TreeCache::new(&overlay);
    let accepted_tree = materialize_selected_tree(
        &mut tree_cache,
        &overlay,
        repo.config().hash,
        before_tree,
        selection,
    )?;
    plan_changed_paths(
        &overlay,
        &mut tree_cache,
        rejected_paths,
        &accepted_tree,
        after_tree,
        current_tree,
    )
}

fn render_dry_run(
    ctx: &RunContext,
    run_hex: &str,
    start_op_id: &ObjectId,
    candidates: &[FileDiffCandidate],
) -> Result<(), CliError> {
    let total_hunks: usize = candidates
        .iter()
        .map(|c| match &c.kind {
            FileDiffKind::TextHunks { hunks, .. } => hunks.len(),
            FileDiffKind::WholeFile { .. } => 1,
        })
        .fold(0usize, usize::saturating_add);

    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent review", |w| {
            w.object(|obj| {
                obj.field_bool("dry_run", true);
                obj.field_str("run_id", run_hex);
                obj.field_str("start_op", &start_op_id.render());
                obj.field_bool("noop", candidates.is_empty());
                obj.field_u64("file_count", candidates.len() as u64);
                obj.field_u64("change_count", total_hunks as u64);
                obj.field_array("files", |arr| {
                    for candidate in candidates {
                        arr.object(|item| {
                            item.field_str("path", &String::from_utf8_lossy(&candidate.path));
                            match &candidate.kind {
                                FileDiffKind::TextHunks { hunks, .. } => {
                                    item.field_str("kind", "text");
                                    item.field_u64("hunks", hunks.len() as u64);
                                }
                                FileDiffKind::WholeFile { summary, .. } => {
                                    item.field_str("kind", "whole_file");
                                    item.field_u64("hunks", 1);
                                    item.field_str("summary", summary);
                                }
                            }
                        });
                    }
                });
            });
        });
    }

    if candidates.is_empty() {
        let text = format!("nothing to review for run {run_hex}\n");
        return write_stdout(ctx, &text);
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} ({} file(s), {} reviewable change(s))",
        style.header(&format!("reviewable changes for agent run {run_hex}")),
        candidates.len(),
        total_hunks
    );
    for candidate in candidates {
        let path_display = escape(&candidate.path);
        match &candidate.kind {
            FileDiffKind::TextHunks { hunks, .. } => {
                let label = if hunks.len() == 1 { "hunk" } else { "hunks" };
                let _ = writeln!(out, "  {path_display}  ({} {label})", hunks.len());
            }
            FileDiffKind::WholeFile { summary, .. } => {
                let _ = writeln!(out, "  {path_display}  ({summary})");
            }
        }
    }
    write_stdout(ctx, &out)
}

impl clap::Args for AgentReviewArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .required(true)
                .value_name("PREFIX")
                .help("The finished agent run to review (a Run_ID hex prefix)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("exclude")
                .long("exclude")
                .value_name("PATH")
                .help("Exclude these file or directory paths from review"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("save")
                .long("save")
                .help("Promote the accepted working-copy state into a described `SAVE` revision"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("TEXT")
                .help("Save message for the promoted revision (implies `--save`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("List reviewable files and change counts without modifying `.ord/` or the working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .help("Limit review to these file or directory paths"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AgentReviewArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            run: pqvcs_cli_runtime::cli_args::take_req(matches, "run")?,
            exclude: pqvcs_cli_runtime::cli_args::take_vec(matches, "exclude")?,
            save: pqvcs_cli_runtime::cli_args::take_flag(matches, "save"),
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
