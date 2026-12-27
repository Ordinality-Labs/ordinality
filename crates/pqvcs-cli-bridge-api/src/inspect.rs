//! Read-only inspect (`status`, `log`, `file`, `who`, `doctor`, `orphan`, `verify`)
//! Git bridge contracts.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Debug;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::FlatEntries;
use pqvcs_kernel::git::{GitCommitRecord, GitId, GitLink, GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use crate::{fallback_is_colocated, provider, unregistered_provider_error, BridgeContext};

/// Read-only view over a loaded Git-to-Ordinality revision mapping.
pub trait GitMappingView: Any + Debug + Send + Sync {
    /// Downcast hook for `pqvcs-cli-git`.
    fn as_any(&self) -> &dyn Any;

    /// Returns the Git commit ID mapped to `revision`, if any.
    fn git_for_revision(&self, revision: &ObjectId) -> Option<&GitId>;

    /// Returns the Ordinality revision mapped to `git_id`, if any.
    fn revision_for_git(&self, git_id: &GitId) -> Option<&ObjectId>;

    /// Returns remote-tracking branches (`<remote>/<branch>` -> Revision).
    fn remote_branches(&self) -> BTreeMap<Vec<u8>, ObjectId>;

    /// Returns the latest `GitSyncRecord`, if any.
    fn sync_point(&self) -> Option<&GitSyncRecord>;
}

/// Operation-level summary for a `GIT_IMPORT` or `GIT_EXPORT` operation in `ord log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitOperationSummary {
    /// Number of commits imported or exported.
    pub commits: usize,
    /// Managed refs that differ from the previous `GitSyncRecord` (sorted, with `HEAD` first if changed).
    pub refs_since_previous_sync: Vec<Vec<u8>>,
}

/// Ahead/behind counts against the configured upstream ref for `ord status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusUpstream {
    /// Display name bytes of the upstream ref (e.g. `b"origin/main"`).
    pub name: Vec<u8>,
    /// Commits ahead of upstream.
    pub ahead: u64,
    /// Commits behind upstream.
    pub behind: u64,
    /// Whether the configured upstream ref no longer exists (`[gone]`).
    pub gone: bool,
}

/// One non-matching submodule reported by `ord status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSubmoduleItem {
    /// Submodule path bytes.
    pub path: Vec<u8>,
    /// Human-readable status description.
    pub description: String,
}

/// One missing Git LFS object reported by `ord status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusLfsMissingItem {
    /// Path bytes of the LFS pointer file.
    pub path: Vec<u8>,
    /// Full LFS object OID string.
    pub oid: String,
    /// Expected object size in bytes.
    pub size: u64,
}

/// Active colocated Git session for `ord status`, encapsulating live refs,
/// upstream status, sparse paths, lazy `.gitattributes`, LFS checks, and CRLF cleaning.
pub trait StatusGitSession: Debug {
    /// Live `HEAD` state.
    fn head(&self) -> &HeadState;

    /// Commit ID pointed to by `HEAD`, if attached (and born) or detached.
    fn head_commit(&self) -> Option<&GitId>;

    /// Managed Git refs map (`refs/...` -> `GitId`).
    fn refs(&self) -> &BTreeMap<Vec<u8>, GitId>;

    /// Upstream ahead/behind status, if configured.
    fn upstream(&self) -> Option<&StatusUpstream>;

    /// Active Git operation in progress (e.g. `"merge"`, `"rebase"`), if any.
    fn operation(&self) -> Option<&'static str>;

    /// Paths skip-worktree because of Git sparse-checkout (excluding bridge marks).
    fn sparse(&self) -> &[Vec<u8>];

    /// Whether an earlier index update is still pending.
    fn pending_index(&self) -> bool;

    /// Returns missing Git LFS objects referenced by `entries`.
    fn lfs_missing_objects(
        &mut self,
        store: &dyn ObjectStore,
        repo: &Repo,
        entries: &FlatEntries,
    ) -> Result<Vec<StatusLfsMissingItem>, CliError>;

    /// Checks whether Git's clean conversion makes `before` and `after` equal for `path`.
    /// Returns `Ok(None)` when a custom filter would have to run or attributes are unavailable.
    fn clean_removes_difference(
        &mut self,
        store: &dyn ObjectStore,
        repo: &Repo,
        entries: &FlatEntries,
        path: &[u8],
        before: &[u8],
        after: &[u8],
    ) -> Result<Option<bool>, CliError>;
}

/// What `ord status` learned about the colocated Git repository.
#[derive(Debug)]
pub enum StatusGitObservation {
    /// The Bridge can read Git.
    Active(Box<dyn StatusGitSession>),
    /// No supported Git binary is available.
    Unavailable(&'static str),
    /// Git's ownership check refused this repository.
    OwnershipRefused(String),
}

/// Read-only Git snapshot used by `ord orphan`.
#[derive(Debug)]
pub struct OrphanGitSnapshot {
    /// Loaded read-only Git-to-Ordinality mapping.
    pub mapping: Box<dyn GitMappingView>,
    /// Live Git refs if Git was available and readable.
    pub live_refs: Option<BTreeMap<Vec<u8>, GitId>>,
    /// Live Git HEAD state if Git was available and readable.
    pub live_head: Option<HeadState>,
}

/// Operation metadata passed into `verify_git_bridge` by `ord verify`.
#[derive(Debug, Clone)]
pub struct VerifyBridgeOp<'a> {
    /// Operation type discriminant (`op_type::*`).
    pub operation_type: u64,
    /// Operation output object IDs.
    pub outputs: &'a [ObjectId],
}

/// Borrowed walk artifacts passed into `verify_git_bridge` by `ord verify`.
#[derive(Debug)]
pub struct VerifyBridgeWalk<'a> {
    /// Operations in log order (truncated to verification limit).
    pub ops: &'a [VerifyBridgeOp<'a>],
    /// `(op_position, commit_record_id)` pairs reachable from the walk.
    pub git_commits: &'a [(usize, ObjectId)],
    /// `(op_position, link_record_id)` pairs reachable from the walk.
    pub git_links: &'a [(usize, ObjectId)],
    /// Decoded `GitSyncRecord` objects by ID.
    pub git_syncs: &'a HashMap<ObjectId, GitSyncRecord>,
    /// Decoded `GitCommitRecord` objects by ID.
    pub git_commit_records: &'a HashMap<ObjectId, GitCommitRecord>,
    /// Decoded `GitLink` objects by ID.
    pub git_link_records: &'a HashMap<ObjectId, GitLink>,
    /// Decoded `Change` objects by ID.
    pub changes: &'a HashMap<ObjectId, Change>,
}

/// Reads `.ord/git/config` and returns its [`ObjectFormat`] if colocated.
pub fn read_colocate_object_format(repo: &Repo) -> Result<Option<ObjectFormat>, CliError> {
    if let Some(p) = provider() {
        return p.read_colocate_object_format(repo);
    }
    if !fallback_is_colocated(repo) {
        return Ok(None);
    }
    Err(unregistered_provider_error())
}

/// Returns a staleness warning if colocated Git refs moved since the last sync.
pub fn stale_git_warning(repo: &Repo, idx: &OpIndex) -> Option<&'static str> {
    provider().and_then(|p| p.stale_git_warning(repo, idx))
}

/// Returns a staleness warning reusing a pre-loaded mapping and bridge format.
pub fn stale_git_warning_with_mapping(
    repo: &Repo,
    idx: &OpIndex,
    mapping: Option<&dyn GitMappingView>,
    format: ObjectFormat,
) -> Option<&'static str> {
    provider().and_then(|p| p.stale_git_warning_with_mapping(repo, idx, mapping, format))
}

/// Loads the read-only Git-to-Ordinality mapping using `store`.
pub fn load_mapping_read_only(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    config_format: Option<Option<ObjectFormat>>,
) -> Result<Box<dyn GitMappingView>, CliError> {
    if let Some(p) = provider() {
        return p.load_mapping_read_only(repo, store, idx, config_format);
    }
    Ok(Box::new(EmptyMappingView))
}

/// Combined Git mapping view and per-operation summary map.
pub type GitMappingAndOps = (Box<dyn GitMappingView>, HashMap<usize, GitOperationSummary>);

/// Loads the Git mapping and per-operation import/export summaries in a single pass.
pub fn load_mapping_and_git_operations(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
) -> Result<GitMappingAndOps, CliError> {
    if let Some(p) = provider() {
        return p.load_mapping_and_git_operations(repo, store, idx);
    }
    Ok((Box::new(EmptyMappingView), HashMap::new()))
}

/// Observes live colocated Git state for `ord status`, reusing cached entries in `ctx`.
pub fn observe_status_git(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &mut BridgeContext,
) -> Result<Option<StatusGitObservation>, CliError> {
    if let Some(p) = provider() {
        return p.observe_status_git(repo, idx, ctx);
    }
    if !fallback_is_colocated(repo) {
        return Ok(None);
    }
    Err(unregistered_provider_error())
}

/// Reports non-matching submodules in `entries` relative to `repo.root()`.
pub fn status_submodule_report(
    store: &dyn ObjectStore,
    repo_root: &Path,
    entries: &FlatEntries,
) -> Result<Vec<StatusSubmoduleItem>, CliError> {
    if let Some(p) = provider() {
        return p.status_submodule_report(store, repo_root, entries);
    }
    Ok(Vec::new())
}

/// Finds a supported Git binary for `ord doctor` and returns its version string or reason.
pub fn find_git_version(dir: &Path) -> Result<String, String> {
    if let Some(p) = provider() {
        return p.find_git_version(dir);
    }
    Err("colocated Git bridge provider is not registered".to_owned())
}

/// Validates and returns the `.git` directory path for `root`.
pub fn validate_dot_git_dir(root: &Path) -> Result<PathBuf, CliError> {
    if let Some(p) = provider() {
        return p.validate_dot_git_dir(root);
    }
    Err(unregistered_provider_error())
}

/// Loads the read-only Git mapping and live ref state for `ord orphan`.
pub fn orphan_git_snapshot(repo: &Repo, idx: &OpIndex) -> Result<OrphanGitSnapshot, CliError> {
    if let Some(p) = provider() {
        return p.orphan_git_snapshot(repo, idx);
    }
    Ok(OrphanGitSnapshot {
        mapping: Box::new(EmptyMappingView),
        live_refs: None,
        live_head: None,
    })
}

/// Runs the M3 Git bridge verification checks for `ord verify`.
/// Returns `Ok(Some((op_index, reason)))` on the first bridge violation, or `Ok(None)` if valid.
pub fn verify_git_bridge(
    repo: &Repo,
    walk: &VerifyBridgeWalk<'_>,
) -> Result<Option<(usize, String)>, CliError> {
    if let Some(p) = provider() {
        return p.verify_git_bridge(repo, walk);
    }
    if !fallback_is_colocated(repo)
        && walk.git_syncs.is_empty()
        && walk.git_commits.is_empty()
        && walk.git_links.is_empty()
    {
        return Ok(None);
    }
    Err(unregistered_provider_error())
}

#[derive(Debug)]
struct EmptyMappingView;

impl GitMappingView for EmptyMappingView {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn git_for_revision(&self, _revision: &ObjectId) -> Option<&GitId> {
        None
    }

    fn revision_for_git(&self, _git_id: &GitId) -> Option<&ObjectId> {
        None
    }

    fn remote_branches(&self) -> BTreeMap<Vec<u8>, ObjectId> {
        BTreeMap::new()
    }

    fn sync_point(&self) -> Option<&GitSyncRecord> {
        None
    }
}
