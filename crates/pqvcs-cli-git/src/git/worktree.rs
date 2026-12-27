//! Shared linked Git worktree helpers used by `ord workspace` and `ord agent`.

use std::fs;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::hash::ObjectId;

use super::binary::Git;
use super::colocate;
use super::mapping;

/// Result of preparing a linked Git worktree for a secondary workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkedWorktreeOutcome {
    /// Whether `ws_root` is now backed by a linked Git worktree.
    pub attached_or_created: bool,
    /// Whether this call created a brand-new linked Git worktree (and should
    /// remove it on rollback).
    pub created_new: bool,
}

/// Attaches an existing linked Git worktree at `ws_root` or creates a new
/// detached linked Git worktree checked out to `base_rev` (or `HEAD`).
pub fn prepare_linked_worktree(
    repo: &Repo,
    idx: &OpIndex,
    ws_root: &Path,
    base_rev: Option<&ObjectId>,
) -> Result<LinkedWorktreeOutcome, CliError> {
    let primary_root = repo.primary_root()?;
    let primary_git = colocate::resolve_git_dirs(&primary_root)?;
    if ws_root.join(".git").exists() {
        let ws_git = colocate::resolve_git_dirs(ws_root)?;
        let primary_common =
            fs::canonicalize(&primary_git.common_dir).unwrap_or(primary_git.common_dir);
        let ws_common = fs::canonicalize(&ws_git.common_dir).unwrap_or(ws_git.common_dir);
        if !ws_git.is_linked_worktree || ws_common != primary_common {
            return Err(CliError::Workspace(format!(
                "target '{}' has a .git entry that is not a linked Git worktree of this repository",
                ws_root.display()
            )));
        }
        colocate::add_exclude_for_root(ws_root)?;
        Ok(LinkedWorktreeOutcome {
            attached_or_created: true,
            created_new: false,
        })
    } else {
        if let Some(parent) = ws_root.parent() {
            fs::create_dir_all(parent).map_err(|source| CliError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let commit_hex = resolve_git_commit_for_worktree(repo, idx, &primary_root, base_rev)?;
        run_git_worktree_add(&primary_root, ws_root, &commit_hex)?;
        if let Err(err) = colocate::add_exclude_for_root(ws_root) {
            let _ = remove_linked_worktree(&primary_root, ws_root);
            return Err(err);
        }
        Ok(LinkedWorktreeOutcome {
            attached_or_created: true,
            created_new: true,
        })
    }
}

/// Removes a linked Git worktree at `ws_root` from `primary_root`.
pub fn remove_linked_worktree(primary_root: &Path, ws_root: &Path) -> Result<(), CliError> {
    if let Ok(git) = Git::find(primary_root) {
        let _ = git.worktree_remove(ws_root);
    }
    Ok(())
}

fn resolve_git_commit_for_worktree(
    repo: &Repo,
    idx: &OpIndex,
    primary_root: &Path,
    base_rev: Option<&ObjectId>,
) -> Result<String, CliError> {
    if let Some(rev) = base_rev {
        let mapping = mapping::load(repo, idx)?;
        if let Some(git_id) = mapping.git_for_revision(rev) {
            return Ok(hex::encode(git_id.bytes()));
        }
    }
    let git = Git::find(primary_root).map_err(|unavail| {
        CliError::Workspace(format!(
            "cannot create a linked Git worktree: {}",
            unavail.0
        ))
    })?;
    let hex = git.rev_parse_head().map_err(|_| {
        CliError::Workspace(
            "cannot create a linked Git worktree before the first Git commit; run `ord save` first"
                .to_owned(),
        )
    })?;
    if hex.is_empty() {
        return Err(CliError::Workspace(
            "git rev-parse HEAD returned an empty commit ID".to_owned(),
        ));
    }
    Ok(hex)
}

fn run_git_worktree_add(
    primary_root: &Path,
    ws_root: &Path,
    commit_hex: &str,
) -> Result<(), CliError> {
    let git = Git::find(primary_root).map_err(|unavail| {
        CliError::Workspace(format!("git worktree add failed: {}", unavail.0))
    })?;
    git.worktree_add(ws_root, commit_hex)
        .map_err(|err| match err {
            CliError::Git { stderr, .. } => {
                CliError::Workspace(format!("git worktree add failed: {}", stderr.trim()))
            }
            other => other,
        })
}
