//! Rehearse read-only Git probe, tree conversion, and PR/remote contracts.

use std::fmt::Debug;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::{fallback_is_colocated, provider, unregistered_provider_error};

/// Readiness state of a probed Git candidate commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RehearseGitState {
    /// All objects are present and importable.
    Available,
    /// Object ID uses the other Git hash format.
    FormatMismatch,
    /// Commit or tree objects are missing locally.
    MissingObjects,
    /// Repository is shallow and base lies on or past the shallow boundary.
    Shallow,
    /// Commit has a malformed or unsupported object/tree mode.
    Unsupported,
    /// Git failed while probing the commit.
    Unreadable,
}

/// Result of probing one Git commit candidate for rehearsal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RehearseGitProbe {
    /// Probe readiness state.
    pub state: RehearseGitState,
    /// Resolved commit hex ID, if known.
    pub head: Option<String>,
    /// Merge-base commit hex ID when available.
    pub base: Option<String>,
    /// Human-readable reason when not available.
    pub reason: Option<String>,
    /// Suggested recovery command when objects are missing or shallow.
    pub hint: Option<String>,
}

/// How an explicit argument resolved against Git.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RehearseGitResolved {
    /// A commit-ish that names this object id.
    Oid(String),
    /// A full object id of the other hash format.
    FormatMismatch(String),
    /// Git does not know the name.
    NotFound,
    /// Git failed; the text says how.
    Failed(String),
}

/// Converted Git tree result for candidate tree loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RehearseConvertedTree {
    /// Converted Ordinality merge-base tree `ObjectId`, or `None` if no common ancestor.
    pub merge_base_tree: Option<ObjectId>,
    /// Converted Ordinality candidate root tree `ObjectId`.
    pub candidate_tree: ObjectId,
}

/// Stateful Git-to-Ordinality tree converter bound to a disposable overlay store
/// and pinned base commit.
pub trait RehearseGitTreeConverter: Debug {
    /// Returns the converted base tree `ObjectId`.
    fn base_tree(&self) -> &ObjectId;

    /// Converts a Git commit hex id and its merge base with `base_head` into
    /// Ordinality trees inside the overlay store.
    fn convert_commit(&mut self, commit_hex: &str) -> Result<RehearseConvertedTree, CliError>;
}

/// Read-only handle to a colocated Git repository for `ord rehearse`.
pub trait RehearseGitCtx: Debug {
    /// Git object format (`Sha1` or `Sha256`).
    fn format(&self) -> ObjectFormat;

    /// Current `HEAD` commit hex id, if any.
    fn head(&self) -> Option<&str>;

    /// Lists `(refname, oid)` pairs from `git for-each-ref`.
    fn list_refs(&self) -> Result<Vec<(String, String)>, CliError>;

    /// Resolves a commit-ish specification against Git.
    fn resolve(&self, spec: &str) -> RehearseGitResolved;

    /// Probes whether `oid` is ready for rehearsal.
    fn probe(&self, oid: &str, fetch: &str) -> RehearseGitProbe;

    /// Returns the merge base of two commits, using the per-command cache.
    fn merge_base(&self, a: &str, b: &str) -> Result<Option<String>, CliError>;

    /// Reads the raw commit object body for `hex_id`.
    fn read_commit_body(&self, hex_id: &str) -> Result<Vec<u8>, CliError>;

    /// Opens a stateful Git-to-Ordinality tree converter anchored at `base_head`.
    fn open_tree_converter<'a>(
        &'a self,
        repo: &'a Repo,
        out: &'a dyn ObjectStore,
        base_head: &str,
    ) -> Result<Box<dyn RehearseGitTreeConverter + 'a>, CliError>;
}

/// Whether Git can be asked at all during `ord rehearse`.
#[derive(Debug)]
pub enum RehearseGitAccess {
    /// The repository has no colocated Git, so there are no Git candidates.
    NotColocated,
    /// Colocated, but Git cannot be used now; the text says why.
    Unavailable(String),
    /// Git answers.
    Ready(Box<dyn RehearseGitCtx>),
}

/// Opens read-only Git access for `ord rehearse`.
pub fn open_rehearse_git(repo: &Repo) -> RehearseGitAccess {
    if let Some(p) = provider() {
        return p.open_rehearse_git(repo);
    }
    if !fallback_is_colocated(repo) {
        return RehearseGitAccess::NotColocated;
    }
    RehearseGitAccess::Unavailable("colocated Git bridge provider is not registered".to_owned())
}

/// Resolves the push remote for `repo` (honoring `explicit`, branch config, or `origin`).
pub fn resolve_push_remote(repo: &Repo, explicit: Option<&str>) -> Result<String, CliError> {
    if let Some(p) = provider() {
        return p.resolve_push_remote(repo, explicit);
    }
    Err(unregistered_provider_error())
}

/// Returns the currently attached local Git branch name (without `refs/heads/`), if any.
pub fn current_attached_branch(repo: &Repo) -> Result<Option<String>, CliError> {
    if let Some(p) = provider() {
        return p.current_attached_branch(repo);
    }
    Err(unregistered_provider_error())
}

/// Resolves the remote trunk branch name for `remote` (e.g. `main`), if configured.
pub fn resolve_remote_trunk(repo: &Repo, remote: &str) -> Result<Option<String>, CliError> {
    if let Some(p) = provider() {
        return p.resolve_remote_trunk(repo, remote);
    }
    Err(unregistered_provider_error())
}

/// Reads the URL configured for `remote` in the colocated Git repository.
pub fn git_remote_url(repo: &Repo, remote: &str) -> Result<String, CliError> {
    if let Some(p) = provider() {
        return p.git_remote_url(repo, remote);
    }
    Err(unregistered_provider_error())
}

/// Resolves `refs/heads/<branch>` to its hex commit ID, or `None` if absent.
pub fn git_rev_parse_branch_head(repo: &Repo, branch: &str) -> Result<Option<String>, CliError> {
    if let Some(p) = provider() {
        return p.git_rev_parse_branch_head(repo, branch);
    }
    Err(unregistered_provider_error())
}

/// Collects local stack branches reachable from the working copy that need export or push.
pub fn collect_stack_branches(
    repo: &Repo,
    idx: &OpIndex,
    remote: &str,
    include_trunk: bool,
) -> Result<Vec<String>, CliError> {
    if let Some(p) = provider() {
        return p.collect_stack_branches(repo, idx, remote, include_trunk);
    }
    Err(unregistered_provider_error())
}

/// Runs `git push --force-with-lease <remote> <branches...>` against `repo_root`.
pub fn git_push_branches(
    repo_root: &std::path::Path,
    remote: &str,
    branches: &[String],
) -> Result<(), CliError> {
    if let Some(p) = provider() {
        return p.git_push_branches(repo_root, remote, branches);
    }
    Err(unregistered_provider_error())
}

/// Returns the subset of `branches` whose Ordinality revision is ahead of the
/// corresponding colocated Git branch ref and needs export before pushing.
pub fn branches_needing_export(
    repo: &Repo,
    idx: &OpIndex,
    branches: &[String],
) -> Result<Vec<String>, CliError> {
    if let Some(p) = provider() {
        return p.branches_needing_export(repo, idx, branches);
    }
    Err(unregistered_provider_error())
}

/// Runs `git fetch --prune <remote> <branch>` against `repo_root`.
pub fn git_fetch_prune(
    repo_root: &std::path::Path,
    remote: &str,
    branch: &str,
) -> Result<(), CliError> {
    if let Some(p) = provider() {
        return p.git_fetch_prune(repo_root, remote, branch);
    }
    Err(unregistered_provider_error())
}

/// Best-effort fast-forward of local `refs/heads/<trunk>` to `refs/remotes/<remote>/<trunk>`
/// when not currently attached to `trunk`.
pub fn git_fast_forward_local_trunk(repo_root: &std::path::Path, remote: &str, trunk: &str) {
    if let Some(p) = provider() {
        p.git_fast_forward_local_trunk(repo_root, remote, trunk);
    }
}
