//! Shared lock-free interactive working-copy `-p`/`--patch` selection helper
//! for `ord restore`, `ord shelve push`, and `ord stash push`.
//!
//! Scans the working copy under a short-lived [`LockMode::Read`], builds
//! hunk-selection candidates via [`build_candidates`], drops the read lock
//! before prompting stdin via [`prompt_select_hunks`], and records the
//! repository view, operation-log length, working-copy tree, and base tree so
//! callers can detect concurrent modifications after acquiring
//! [`LockMode::Write`].

use std::io::BufRead;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::hunk_select::{build_candidates, prompt_select_hunks, HunkSelection};
use crate::commands::integrate::load_change;
use crate::commands::undo_helpers::refuse_git_in_progress;
use crate::commands::{open_index_read_only, RunContext};
use crate::error::CliError;
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;

const STALE_STATE_MSG: &str =
    "working copy or repository state changed during interactive hunk selection; please retry";

/// Diff parameters resolved under [`LockMode::Read`] before interactive hunk
/// selection.
#[derive(Debug, Clone)]
pub struct WorkingCopyPatchSpec {
    /// Base tree passed to [`build_candidates`].
    pub diff_base_tree: ObjectId,
    /// Target tree passed to [`build_candidates`].
    pub diff_target_tree: ObjectId,
    /// Semantic base/source tree verified for staleness before applying.
    pub expected_base_tree: ObjectId,
    /// Repository-relative path filters passed to [`build_candidates`].
    pub include_paths: Vec<Vec<u8>>,
    /// Prompt verb displayed to the user (e.g. `"Discard"`, `"Restore"`, `"Shelve"`, `"Stash"`).
    pub verb: &'static str,
}

/// Interactive hunk selection together with the repository snapshot metadata
/// observed before prompting, used to detect concurrent modifications.
#[derive(Debug, Clone)]
pub struct WorkingCopyPatchSelection {
    /// Accepted and rejected hunks/files chosen by the user.
    pub selection: HunkSelection,
    expected_view_id: Option<ObjectId>,
    expected_ops_len: usize,
    expected_wc_tree: ObjectId,
    expected_base_tree: ObjectId,
}

impl WorkingCopyPatchSelection {
    /// Verifies that the operation log has not advanced since the read-lock
    /// scan. Call this right after opening the write-locked [`OpIndex`] and
    /// before running `prepare()` so concurrent oplog changes abort cleanly.
    pub fn verify_oplog_unchanged(&self, idx: &OpIndex) -> Result<(), CliError> {
        if idx.current_view() != self.expected_view_id.as_ref()
            || idx.ops().len() != self.expected_ops_len
        {
            return Err(CliError::Integrate(STALE_STATE_MSG.to_owned()));
        }
        Ok(())
    }

    /// Verifies that the working-copy tree and base/source tree still match
    /// what the user reviewed during interactive hunk selection.
    pub fn verify_trees_unchanged(
        &self,
        wc_tree: &ObjectId,
        base_tree: &ObjectId,
    ) -> Result<(), CliError> {
        if *wc_tree != self.expected_wc_tree || *base_tree != self.expected_base_tree {
            return Err(CliError::Integrate(STALE_STATE_MSG.to_owned()));
        }
        Ok(())
    }
}

/// Rejects `-p`/`--patch` when combined with `--json` or non-interactive stdin.
pub fn validate_patch_mode(
    command: &str,
    ctx: &RunContext,
    is_terminal: bool,
) -> Result<(), CliError> {
    if ctx.is_json() {
        return Err(CliError::Editor(format!(
            "{command} -p/--patch cannot be combined with --json"
        )));
    }
    if !is_terminal {
        return Err(CliError::Editor(format!(
            "{command} -p/--patch requires an interactive terminal"
        )));
    }
    Ok(())
}

/// Scans the working copy under [`LockMode::Read`], builds interactive hunk
/// candidates via [`build_candidates`], drops the read lock before prompting
/// `input`, and returns the selection with staleness verification metadata.
#[allow(clippy::too_many_arguments)]
pub fn select_working_copy_hunks<F, E1, E2>(
    ctx: &RunContext,
    force: bool,
    init_error: &'static str,
    input: &mut dyn BufRead,
    resolve_spec: F,
    empty_err: E1,
    none_selected_err: E2,
) -> Result<WorkingCopyPatchSelection, CliError>
where
    F: FnOnce(
        &Repo,
        &dyn ObjectStore,
        &OpIndex,
        &View,
        &Change,
    ) -> Result<WorkingCopyPatchSpec, CliError>,
    E1: FnOnce() -> CliError,
    E2: FnOnce() -> CliError,
{
    let (
        candidates,
        verb,
        expected_view_id,
        expected_ops_len,
        expected_wc_tree,
        expected_base_tree,
    ) = {
        let repo = ctx.open_repo(LockMode::Read)?;
        refuse_git_in_progress(&repo, force)?;
        let idx = open_index_read_only(&repo)?;
        let expected_view_id = idx.current_view().cloned();
        let expected_ops_len = idx.ops().len();
        let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
        let simulated_view = if idx.current_view().is_some() {
            let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
            scan.changed.map(|(view, _)| view)
        } else {
            None
        };
        let view = match simulated_view {
            Some(view) => view,
            None => {
                let view_id = expected_view_id
                    .as_ref()
                    .ok_or(KernelError::InvalidParams(init_error))?;
                load_view(&overlay, view_id)?
            }
        };
        let current = load_change(&overlay, repo.workspace_working_copy(&view)?)?;
        let spec = resolve_spec(&repo, &overlay, &idx, &view, &current)?;
        let candidates = build_candidates(
            &overlay,
            &spec.diff_base_tree,
            &spec.diff_target_tree,
            &spec.include_paths,
            repo.config().case_insensitive,
        )?;
        if candidates.is_empty() {
            return Err(empty_err());
        }
        (
            candidates,
            spec.verb,
            expected_view_id,
            expected_ops_len,
            current.tree,
            spec.expected_base_tree,
        )
    };
    // `repo` and its read lock are dropped before interactive hunk prompting.
    let mut out_writer = ctx.stdout_writer();
    let selection = prompt_select_hunks(
        &candidates,
        verb,
        input,
        &mut out_writer,
        ctx.presentation().style(),
    )?;
    if !selection.has_accepted() {
        return Err(none_selected_err());
    }
    Ok(WorkingCopyPatchSelection {
        selection,
        expected_view_id,
        expected_ops_len,
        expected_wc_tree,
        expected_base_tree,
    })
}
