//! Shared interactive (`-i`/`--interactive`) and non-interactive (`--hunks`)
//! hunk selection helpers for `ord undo --revision`, `ord undo --run`, and
//! `ord undo --op <OP> --selective`.

use std::collections::BTreeSet;
use std::io::BufRead;

use pqvcs_cli_engine::commands::editor::resolve_interactive_editor_for_repo;
use pqvcs_cli_engine::commands::file_diff::hunk_select::{
    build_candidates, materialize_remaining_tree, prompt_select_hunks,
    resolve_hunk_syntax_for_repo, HunkSelection,
};
use pqvcs_cli_engine::commands::file_diff::hunk_spec::select_tree_hunks;
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::save::{paths_for_repo, write_stdout};
use crate::commands::undo::{refuse_git_in_progress, UndoArgs};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::helpers::{load_change_from_store, load_view};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeCache;

/// Error message emitted when the repository or working copy changes while
/// waiting on lock-free interactive hunk selection.
pub(crate) const DRIFT_MESSAGE: &str =
    "working copy or repository state changed during interactive undo; please retry";

/// Snapshot of repository and working-copy state captured under `LockMode::Read`
/// before releasing the lock for interactive prompting.
#[derive(Debug, Clone)]
pub(crate) struct DriftBaseline {
    pub view_id: Option<ObjectId>,
    pub ops_len: usize,
    pub wc_tree: ObjectId,
}

/// Resolved target diff for interactive hunk selection.
#[derive(Debug)]
pub(crate) struct InteractiveTarget {
    pub before_tree: ObjectId,
    pub after_tree: ObjectId,
    pub changed: BTreeSet<Vec<u8>>,
    pub label: String,
}

/// Result of running lock-free interactive hunk selection.
#[derive(Debug)]
pub(crate) enum InteractiveOutcome {
    /// User accepted at least one hunk or whole-file change.
    Selected {
        selection: HunkSelection,
        baseline: DriftBaseline,
    },
    /// No diff candidates were available for the target.
    NothingToUndo { label: String },
    /// User aborted with `q` or stdin reached EOF.
    Aborted,
    /// User finished prompting without accepting any hunks.
    NoneSelected,
}

/// Scans the current working-copy tree into an in-memory overlay without
/// mutating `.ord/`. Also returns the simulated [`View`] if the working copy
/// has unsaved edits.
pub(crate) fn scan_current_wc_tree_and_view(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<(ObjectId, Option<View>), CliError> {
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = crate::wc::scan::scan_revision_with_store(repo, idx, &[], &overlay)?;
    let (rev_id, simulated_view) = match scan.changed {
        Some((view, snap_rev)) => (snap_rev, Some(view)),
        None => {
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "undo requires the init operation first",
            ))?;
            let view = load_view(&overlay, view_id)?;
            let wc = repo.workspace_working_copy(&view)?.clone();
            (wc, None)
        }
    };
    Ok((
        load_change_from_store(&overlay, &rev_id)?.tree,
        simulated_view,
    ))
}

/// Verifies that neither the repository oplog/view nor the working-copy tree
/// changed since `baseline` was captured.
pub(crate) fn verify_no_drift(
    repo: &Repo,
    idx: &OpIndex,
    baseline: &DriftBaseline,
) -> Result<(), CliError> {
    if idx.current_view() != baseline.view_id.as_ref() || idx.ops().len() != baseline.ops_len {
        return Err(CliError::Integrate(DRIFT_MESSAGE.to_owned()));
    }
    let (post_wc_tree, _) = scan_current_wc_tree_and_view(repo, idx)?;
    if post_wc_tree != baseline.wc_tree {
        return Err(CliError::Integrate(DRIFT_MESSAGE.to_owned()));
    }
    Ok(())
}

/// Runs lock-free interactive hunk selection (`-i`/`--interactive`) with verb
/// `"Undo"`:
///
/// 1. Enforces interactive terminal / non-JSON / non-dry-run guards.
/// 2. Acquires `LockMode::Read`, resolves the target diff and drift baseline,
///    builds hunk candidates, and drops the read lock before prompting.
/// 3. Prompts per hunk with NO repository lock held.
pub(crate) fn run_interactive_selection<F>(
    args: &UndoArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut dyn BufRead,
    resolve_target: F,
) -> Result<InteractiveOutcome, CliError>
where
    F: FnOnce(
        &Repo,
        &OpIndex,
        Option<View>,
        &[Vec<u8>],
        &[Vec<u8>],
        NameFolding,
    ) -> Result<InteractiveTarget, CliError>,
{
    if args.dry_run {
        return Err(CliError::InvalidUsage(
            "cannot combine -i/--interactive with --dry-run".to_owned(),
        ));
    }
    if !args.hunks.is_empty() {
        return Err(CliError::InvalidUsage(
            "cannot combine -i/--interactive with --hunks".to_owned(),
        ));
    }
    if ctx.is_json() {
        return Err(CliError::interactive_required(
            "ord undo -i/--interactive cannot be used with --json",
            "pass '--hunks <path>:<indices>' with '--yes --json' for non-interactive hunk undo",
        ));
    }
    ctx.require_interactive(is_terminal, "ord undo -i/--interactive")
        .map_err(|err| {
            CliError::interactive_required(
                err.to_string(),
                "pass '--hunks <path>:<indices>' and '--yes' to undo hunks non-interactively",
            )
        })?;

    let (candidates, baseline, editor, syntax_mode) = {
        let repo = ctx.open_repo(LockMode::Read)?;
        refuse_git_in_progress(&repo, args.force)?;
        let idx = super::open_index_read_only(&repo)?;
        let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
        let exclude = paths_for_repo(&repo, ctx.work_dir(), &args.exclude)?;
        let folding = repo.config().name_folding();
        let (wc_tree, simulated_view) = scan_current_wc_tree_and_view(&repo, &idx)?;
        let baseline = DriftBaseline {
            view_id: idx.current_view().cloned(),
            ops_len: idx.ops().len(),
            wc_tree,
        };
        let target = resolve_target(&repo, &idx, simulated_view, &include, &exclude, folding)?;
        if target.changed.is_empty() {
            return Ok(InteractiveOutcome::NothingToUndo {
                label: target.label,
            });
        }
        let filter_vec: Vec<Vec<u8>> = target.changed.iter().cloned().collect();
        let mut candidates = build_candidates(
            repo.store(),
            &target.before_tree,
            &target.after_tree,
            &filter_vec,
            folding,
        )?;
        candidates.retain(|c| target.changed.contains(&c.path));
        if candidates.is_empty() {
            return Ok(InteractiveOutcome::NothingToUndo {
                label: target.label,
            });
        }
        let editor = resolve_interactive_editor_for_repo(
            &repo,
            ctx,
            is_terminal,
            "ord undo -i",
            "pass '--hunks <path>:<indices>' to undo hunks non-interactively",
        );
        let syntax_mode = resolve_hunk_syntax_for_repo(&repo, ctx)?;
        (candidates, baseline, editor, syntax_mode)
    };
    // `repo` and its `LockMode::Read` lock are dropped before interactive prompting.

    let style = ctx.presentation().style();
    let selection = {
        let mut out_writer = ctx.stdout_writer();
        prompt_select_hunks(
            &candidates,
            "Undo",
            input,
            &mut out_writer,
            style,
            syntax_mode,
            &editor,
        )?
    };
    if selection.aborted {
        return Ok(InteractiveOutcome::Aborted);
    }
    if !selection.has_accepted() {
        return Ok(InteractiveOutcome::NoneSelected);
    }
    Ok(InteractiveOutcome::Selected {
        selection,
        baseline,
    })
}

/// Computes the effective `before_tree` for `plan_changed_paths`.
///
/// When interactive `selection` or non-interactive `--hunks` specs are active,
/// computes the remaining tree over `before_tree -> after_tree` via
/// [`materialize_remaining_tree`] into `store` (which should be a
/// [`ScanOverlayStore`] during planning/dry-run) so accepted hunks are reversed
/// while rejected hunks stay intact.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_effective_before_tree(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    before_tree: &ObjectId,
    after_tree: &ObjectId,
    changed: &BTreeSet<Vec<u8>>,
    folding: NameFolding,
    raw_specs: &[String],
    interactive: Option<&HunkSelection>,
) -> Result<(ObjectId, Option<HunkSelection>), CliError> {
    if let Some(selection) = interactive {
        let effective =
            materialize_remaining_tree(tree_cache, store, hash_alg, after_tree, selection)?;
        return Ok((effective, Some(selection.clone())));
    }
    if raw_specs.is_empty() {
        return Ok((before_tree.clone(), None));
    }
    if changed.is_empty() {
        return Err(CliError::Integrate(
            "no diff hunks available for the target; refresh diff and retry".to_owned(),
        ));
    }
    let filter_vec: Vec<Vec<u8>> = changed.iter().cloned().collect();
    let selection = select_tree_hunks(
        store,
        before_tree,
        after_tree,
        &filter_vec,
        folding,
        raw_specs,
        None,
        "no hunks selected to undo",
    )?;
    let effective =
        materialize_remaining_tree(tree_cache, store, hash_alg, after_tree, &selection)?;
    Ok((effective, Some(selection)))
}

/// Handles non-selected interactive outcomes (printing status and returning
/// `Ok(None)`) or unwraps `InteractiveOutcome::Selected` into its selection and
/// drift baseline.
pub(crate) fn finish_interactive_outcome(
    ctx: &RunContext,
    outcome: InteractiveOutcome,
) -> Result<Option<(HunkSelection, DriftBaseline)>, CliError> {
    match outcome {
        InteractiveOutcome::Selected {
            selection,
            baseline,
        } => Ok(Some((selection, baseline))),
        InteractiveOutcome::NothingToUndo { label } => {
            write_stdout(ctx, &format!("nothing to undo for {label}\n"))?;
            Ok(None)
        }
        InteractiveOutcome::Aborted => {
            write_stdout(ctx, "undo aborted; no changes applied\n")?;
            Ok(None)
        }
        InteractiveOutcome::NoneSelected => {
            write_stdout(ctx, "no hunks selected; nothing to undo\n")?;
            Ok(None)
        }
    }
}

/// Persists the materialized remaining tree and its partial-file blobs into the
/// durable repository object store right before `build_target`, so checkout and
/// any recorded `Conflict` sides reference durable objects.
pub(crate) fn persist_effective_before_tree(
    repo: &Repo,
    after_tree: &ObjectId,
    selection: &HunkSelection,
) -> Result<ObjectId, CliError> {
    repo.with_store_batch(|batch| {
        let mut tree_cache = TreeCache::new(batch);
        materialize_remaining_tree(
            &mut tree_cache,
            batch,
            repo.config().hash,
            after_tree,
            selection,
        )
    })
}
