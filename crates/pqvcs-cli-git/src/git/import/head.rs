//! Reconciling local `.ord/head` state after a colocated Git import.

use pqvcs_cli_core::head::{self, LocalHead};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};

use super::load;
use crate::git::drift::branch_for_ref;

/// Reconciles `.ord/head` after recording a `GIT_IMPORT` operation.
///
/// When `adopted_git_head` is `true`, `.ord/head` adopts Git's observed
/// `git_head` (including same-commit branch switches and detachments). When
/// `adopted_git_head` is `false`, `.ord/head` is reconciled against `view` and
/// the active workspace working-copy parent so Ordinality's local branch
/// tracking is preserved across drift and unrelated Git ref updates while
/// clearing any dangling branch deleted or moved by Git.
pub(super) fn reconcile_local_head_after_import(
    repo: &Repo,
    op_id: &ObjectId,
    git_head: &HeadState,
    view: &View,
    adopted_git_head: bool,
) -> Result<(), CliError> {
    let Some(current) = head::read(repo)? else {
        return Ok(());
    };
    let desired = if adopted_git_head {
        match git_head {
            HeadState::Attached(ref_name) => match branch_for_ref(ref_name) {
                Some(branch) if view.branch(&branch).is_some() => LocalHead::Attached(branch),
                _ => LocalHead::Detached,
            },
            HeadState::Detached(_) => LocalHead::Detached,
            HeadState::Unborn(ref_name) => match branch_for_ref(ref_name) {
                Some(branch) => LocalHead::Attached(branch),
                None => LocalHead::Detached,
            },
        }
    } else {
        let wc_id = repo.workspace_working_copy(view)?;
        let wc: Change = load(repo.store(), wc_id)?;
        let Some(reconciled) =
            head::reconcile_for_view(view, wc.parents.first(), Some(&current), false)
        else {
            return Ok(());
        };
        reconciled
    };
    if current != desired {
        head::write_transition(repo, op_id, Some(current), &desired)?;
    }
    Ok(())
}
