//! Linked Git worktree bridge hooks for colocated secondary workspaces.

use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::hash::ObjectId;

use crate::{provider, unregistered_provider_error};

/// Outcome of preparing a linked Git worktree for a secondary workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitWorktreeSetup {
    /// Attached to an already-existing linked Git worktree of this repository.
    Attached,
    /// Created a new linked Git worktree that should be removed on rollback.
    Created,
}

/// Attaches an existing linked Git worktree or creates a new detached linked
/// Git worktree at `ws_root` for a colocated secondary workspace, adding `.ord`
/// to its Git exclude file.
pub fn prepare_linked_git_worktree(
    repo: &Repo,
    idx: &OpIndex,
    ws_root: &Path,
    base_rev: Option<&ObjectId>,
) -> Result<GitWorktreeSetup, CliError> {
    if let Some(p) = provider() {
        return p.prepare_linked_git_worktree(repo, idx, ws_root, base_rev);
    }
    Err(unregistered_provider_error())
}

/// Returns whether `ws_root` is a linked Git worktree belonging to `primary_root`.
pub fn is_linked_git_worktree_of(primary_root: &Path, ws_root: &Path) -> bool {
    provider().is_some_and(|p| p.is_linked_git_worktree_of(primary_root, ws_root))
}

/// Force-removes the linked Git worktree at `ws_root` from `primary_root`.
pub fn remove_linked_git_worktree(primary_root: &Path, ws_root: &Path) -> Result<(), CliError> {
    if let Some(p) = provider() {
        return p.remove_linked_git_worktree(primary_root, ws_root);
    }
    Err(unregistered_provider_error())
}

/// Prunes stale linked Git worktree metadata under `primary_root`.
pub fn prune_linked_git_worktrees(primary_root: &Path) -> Result<(), CliError> {
    if let Some(p) = provider() {
        return p.prune_linked_git_worktrees(primary_root);
    }
    Err(unregistered_provider_error())
}
