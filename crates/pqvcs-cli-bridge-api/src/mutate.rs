//! Mutate command (`ord init`, `ord workspace`) Git bridge contracts.

use std::any::Any;
use std::collections::HashMap;
use std::fmt::Debug;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::hash::ObjectId;

use crate::inspect::StatusUpstream;
use crate::{fallback_is_colocated, provider, unregistered_provider_error, BridgeContext};

/// Opaque preflight Git state captured before `ord init` creates `.ord`.
pub trait PreflightGitHandle: Any + Debug + Send {
    /// Downcast hook for `pqvcs-cli-git`.
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

/// Result of attempting to colocate a newly initialized repository with Git.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColocateAfterInitOutcome {
    /// Git binary was unavailable; colocation was left off with this reason.
    Unavailable(String),
    /// Repository was colocated (or already had `.git`); includes Git identity if present.
    Colocated {
        /// Raw `user.name` bytes from Git config, if configured.
        user_name: Option<Vec<u8>>,
        /// Raw `user.email` bytes from Git config, if configured.
        user_email: Option<Vec<u8>>,
    },
    /// No Git config was returned (colocation skipped/no-op).
    Skipped,
}

/// Outcome of attaching or creating a linked Git worktree for `ord workspace add`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorktreeSetupOutcome {
    /// Whether a new Git worktree was created (and should be removed on rollback).
    pub created_git_worktree: bool,
    /// Whether a linked Git worktree was either attached or created.
    pub attached_or_created: bool,
}

/// Runs Git colocation preflight before `ord init` creates `.ord`.
pub fn preflight_init(root: &Path) -> Result<Option<Box<dyn PreflightGitHandle>>, CliError> {
    if let Some(p) = provider() {
        return p.preflight_init(root);
    }
    Ok(None)
}

/// Colocates a newly initialized repository with Git using optional `preflight`,
/// caching the resolved Git handle and config into `ctx`.
pub fn colocate_after_init(
    repo: &Repo,
    preflight: Option<Box<dyn PreflightGitHandle>>,
    ctx: &mut BridgeContext,
) -> Result<ColocateAfterInitOutcome, CliError> {
    if let Some(p) = provider() {
        return p.colocate_after_init(repo, preflight, ctx);
    }
    Ok(ColocateAfterInitOutcome::Unavailable(
        "colocated Git bridge provider is not registered".to_owned(),
    ))
}

/// Formats interoperability notices (hooks, LFS, submodules) shown after
/// colocating a repository in `ord init` / `ord git colocate`.
pub fn format_colocation_interop_notices(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &BridgeContext,
) -> Result<String, CliError> {
    if let Some(p) = provider() {
        return p.format_colocation_interop_notices(repo, idx, ctx);
    }
    if !fallback_is_colocated(repo) {
        return Ok(String::new());
    }
    Err(unregistered_provider_error())
}

/// Attaches an existing linked Git worktree or creates a new one for
/// `ord workspace add`.
pub fn attach_or_create_git_worktree(
    repo: &Repo,
    idx: &OpIndex,
    ws_root: &Path,
    base_rev: Option<&ObjectId>,
) -> Result<WorktreeSetupOutcome, CliError> {
    if let Some(p) = provider() {
        return p.attach_or_create_git_worktree(repo, idx, ws_root, base_rev);
    }
    Err(unregistered_provider_error())
}

/// Best-effort removal of a linked Git worktree on `ord workspace add` rollback.
pub fn remove_git_worktree(primary_root: &Path, ws_root: &Path) {
    if let Some(p) = provider() {
        p.remove_git_worktree(primary_root, ws_root);
    }
}

/// Observes configured Git upstream tracking counts for all local branches in
/// a colocated repository, returning an empty map when not colocated or when
/// no branch has a configured upstream.
pub fn observe_branch_upstreams(repo: &Repo) -> HashMap<Vec<u8>, StatusUpstream> {
    if let Some(p) = provider() {
        return p.observe_branch_upstreams(repo);
    }
    HashMap::new()
}
