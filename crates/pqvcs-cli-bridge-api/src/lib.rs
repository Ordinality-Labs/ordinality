//! `pqvcs-cli-bridge-api`: thin Git bridge contract, [`BridgeContext`],
//! summary/policy types, and `OnceLock` provider registration hook.
//!
//! This crate depends only on `pqvcs-cli-core` and `pqvcs-kernel`, breaking the
//! serial compilation edge between `pqvcs-cli-engine` and `pqvcs-cli-git`.

// No panics on input data (Requirements 1.2, 18.2). Tests may unwrap and index.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::wc::tree::{CachedTrees, SnapshotTreeState};
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

/// Explicit `HEAD` attachment preference for a colocated Git export (e.g. from
/// `ord switch` or `ord undo` reversing a switch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesiredHead {
    /// Attach `HEAD` to this full ref name (e.g. `refs/heads/feat/login`) when
    /// it points to the exported working-copy parent commit.
    Attached(Vec<u8>),
    /// Detach `HEAD` at the exported working-copy parent commit.
    Detached,
}

mod read_only_status;
mod remote_branches;
mod worktree;

pub use read_only_status::{colocated_marks_need_update, verify_colocated_read_only_sync};
pub use remote_branches::current_remote_branches;
pub use worktree::{
    is_linked_git_worktree_of, prepare_linked_git_worktree, prune_linked_git_worktrees,
    remove_linked_git_worktree, GitWorktreeSetup,
};

/// How colocated Git import, export, and recovery handle a missing/unsupported
/// Git binary or a `safe.directory` ownership refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GitUnavailablePolicy {
    /// Warn on stderr and continue without syncing Git (best-effort for
    /// implicit bridge hooks in normal writing commands).
    #[default]
    WarnAndContinue,
    /// Return a `CliError` so explicit sync commands fail non-zero.
    Fail,
}

/// Policy for resuming an interrupted colocated Git export during pre-snapshot
/// preparation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportResumePolicy {
    /// Fail if a pending export is blocked by an unexportable reference conflict.
    Strict,
    /// Allow recovery commands (`ord undo`, `ord tag delete`) to supersede a
    /// blocked pending export.
    AllowRecoverySupersede,
}

/// Summary of commits and parked refs imported from colocated Git.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportSummary {
    /// Number of Git commits imported into the repository.
    pub commits: usize,
    /// Parked Git refs created during import (for example, `refs/ord/parked/main/1`).
    pub parked_refs: Vec<Vec<u8>>,
    /// Whether import was skipped because Git was unavailable or refused ownership.
    pub unavailable: bool,
}

impl ImportSummary {
    /// Returns `true` when no commits were imported, no refs were parked, and
    /// Git did not degrade as unavailable.
    pub fn is_empty(&self) -> bool {
        self.commits == 0 && self.parked_refs.is_empty() && !self.unavailable
    }

    /// Merges another import summary into this one.
    pub fn extend(&mut self, other: Self) {
        self.commits = self.commits.saturating_add(other.commits);
        self.parked_refs.extend(other.parked_refs);
        self.unavailable |= other.unavailable;
    }
}

/// Kind of Git ref change applied during export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefChangeKind {
    /// A new Git ref was created.
    Created,
    /// An existing Git ref was moved to a new commit.
    Updated,
    /// An existing Git ref was deleted.
    Deleted,
}

/// One Git ref update applied during export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRefChange {
    /// The full Git ref name (for example, `refs/heads/main`).
    pub name: Vec<u8>,
    /// Whether the ref was created, updated, or deleted.
    pub kind: RefChangeKind,
}

/// Summary of commits, refs, `HEAD` changes, and warnings from a Git export.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExportSummary {
    /// Number of commits exported to Git.
    pub commits: usize,
    /// Git refs created, updated, or deleted during export.
    pub updates: Vec<ExportRefChange>,
    /// Applied `HEAD` update, if `HEAD` changed.
    pub head: Option<HeadState>,
    /// Warnings reported during export planning.
    pub warnings: Vec<String>,
    /// Commits and parked refs imported during export-retry loops.
    pub reimported: ImportSummary,
    /// Whether export was skipped because Git was unavailable or refused ownership.
    pub unavailable: bool,
}

impl ExportSummary {
    /// Returns `true` when no commits, refs, `HEAD` changes, warnings,
    /// retry imports, or unavailability degradation were produced.
    pub fn is_empty(&self) -> bool {
        self.commits == 0
            && self.updates.is_empty()
            && self.head.is_none()
            && self.warnings.is_empty()
            && self.reimported.is_empty()
            && !self.unavailable
    }
}

/// Type-erased Git-specific cache stored inside [`BridgeContext`] and owned by
/// `pqvcs-cli-git`.
pub trait GitBridgeCache: Any + Debug + Send + Sync {
    /// Returns this cache as `&dyn Any` for concrete downcasting in `pqvcs-cli-git`.
    fn as_any(&self) -> &dyn Any;
    /// Returns this cache as `&mut dyn Any` for concrete downcasting in `pqvcs-cli-git`.
    fn as_any_mut(&mut self) -> &mut dyn Any;
    /// Clears Git-specific cached entries invalidated by an export.
    fn invalidate_after_export(&mut self);
}

/// Opaque post-commit finalizer for a staged colocated Git import, owned by
/// `pqvcs-cli-git` and executed after the coalesced oplog commit (Barrier 2).
pub trait StagedImportCommit: Debug + Send {
    /// Runs post-import side effects (`head::reconcile_local_head_after_import`,
    /// parked-ref warnings, `ref_state_cache::refresh_after_write`, and
    /// [`BridgeContext`] updates) using the recorded `GIT_IMPORT` operation ID.
    fn finish_after_commit(
        self: Box<Self>,
        repo: &Repo,
        idx: &OpIndex,
        import_op_id: &ObjectId,
        ctx: &mut BridgeContext,
    ) -> Result<(), CliError>;
}

/// Handle returned by [`stage_import_before_snapshot`] when colocated Git
/// changes were staged into a caller-owned object store (typically
/// `&FsStoreBatch`) and are waiting for Barrier 1 (`batch.finish()`) and
/// Barrier 2 (`record_batch_coalesced_with_op_ids`).
#[derive(Debug)]
pub struct StagedImport {
    /// Imported [`View`] staged into the caller's batch (not yet recorded in `OpIndex`).
    pub view: View,
    /// Content-addressed ID of [`Self::view`].
    pub view_id: ObjectId,
    /// Content-addressed ID of the staged [`GitSyncRecord`] for `GIT_IMPORT`.
    pub sync_id: ObjectId,
    /// Optional updated [`WcState`] produced during import (when special
    /// path-state records were filtered), to feed into the working-copy scan
    /// and persist after Barrier 2.
    pub wc_state: Option<WcState>,
    /// Summary of imported commits and parked refs.
    pub summary: ImportSummary,
    commit: Box<dyn StagedImportCommit>,
}

impl StagedImport {
    /// Constructs a new [`StagedImport`] handle.
    pub fn new(
        view: View,
        view_id: ObjectId,
        sync_id: ObjectId,
        wc_state: Option<WcState>,
        summary: ImportSummary,
        commit: Box<dyn StagedImportCommit>,
    ) -> Self {
        Self {
            view,
            view_id,
            sync_id,
            wc_state,
            summary,
            commit,
        }
    }

    /// Executes post-import side effects after Barrier 2 using the recorded
    /// `GIT_IMPORT` operation ID.
    pub fn finish_after_commit(
        self,
        repo: &Repo,
        idx: &OpIndex,
        import_op_id: &ObjectId,
        ctx: &mut BridgeContext,
    ) -> Result<(), CliError> {
        self.commit
            .finish_after_commit(repo, idx, import_op_id, ctx)
    }
}

/// Outcome of staging a colocated Git import into a caller-owned object store.
#[derive(Debug)]
pub enum StagedImportOutcome {
    /// No `GIT_IMPORT` operation is needed (not colocated, already synced,
    /// unborn/empty repository, or Git unavailable with `WarnAndContinue`).
    NoOp(ImportSummary),
    /// A `GIT_IMPORT` operation and its referenced objects were staged into the
    /// caller's store and await Barrier 1 + Barrier 2.
    Staged(Box<StagedImport>),
}

/// Cached per-invocation Git bridge and working-copy state shared across
/// command preparation, rendering, and completion so routine colocated
/// commands avoid repeating Git discovery, config reads, ref scans, mapping
/// replays, working-copy state loads, and bridge-mark loads.
#[derive(Debug, Default)]
pub struct BridgeContext {
    wc_state: Option<WcState>,
    snapshot_tree: Option<SnapshotTreeState>,
    view_change: Option<(ObjectId, View, Change)>,
    bridge_marked: Option<BTreeSet<Vec<u8>>>,
    desired_head: Option<DesiredHead>,
    git_cache: Option<Box<dyn GitBridgeCache>>,
}

impl BridgeContext {
    /// Returns a reference to the opaque Git-specific cache, if initialized.
    pub fn git_cache(&self) -> Option<&dyn GitBridgeCache> {
        self.git_cache.as_deref()
    }

    /// Returns a mutable reference to the opaque Git-specific cache, if initialized.
    pub fn git_cache_mut(&mut self) -> Option<&mut (dyn GitBridgeCache + 'static)> {
        self.git_cache.as_deref_mut()
    }

    /// Initializes the opaque Git-specific cache if absent and returns a mutable
    /// reference to it.
    pub fn get_or_insert_git_cache(
        &mut self,
        init: impl FnOnce() -> Box<dyn GitBridgeCache>,
    ) -> &mut (dyn GitBridgeCache + 'static) {
        self.git_cache.get_or_insert_with(init).as_mut()
    }

    /// Returns the cached [`WcState`], if any.
    pub fn wc_state(&self) -> Option<&WcState> {
        self.wc_state.as_ref()
    }

    /// Takes the cached [`WcState`], if any.
    pub fn take_wc_state(&mut self) -> Option<WcState> {
        self.wc_state.take()
    }

    /// Stores a [`WcState`] for reuse in this command.
    pub fn set_wc_state(&mut self, state: WcState) {
        self.wc_state = Some(state);
    }

    /// Clears the cached [`WcState`].
    pub fn invalidate_wc_state(&mut self) {
        self.wc_state = None;
    }

    /// Returns the cached [`SnapshotTreeState`], if any.
    pub fn snapshot_tree(&self) -> Option<&SnapshotTreeState> {
        self.snapshot_tree.as_ref()
    }

    /// Takes the cached [`SnapshotTreeState`], if any.
    pub fn take_snapshot_tree(&mut self) -> Option<SnapshotTreeState> {
        self.snapshot_tree.take()
    }

    /// Stores a [`SnapshotTreeState`] for downstream reuse in this command.
    pub fn set_snapshot_tree(&mut self, snapshot: SnapshotTreeState) {
        self.snapshot_tree = Some(snapshot);
    }

    /// Clears the cached [`SnapshotTreeState`].
    pub fn invalidate_snapshot_tree(&mut self) {
        self.snapshot_tree = None;
    }

    /// Takes the cached [`CachedTrees`] from [`Self::snapshot_tree`], if any,
    /// leaving an empty placeholder until restored via
    /// [`Self::set_cached_trees`].
    pub fn take_cached_trees(&mut self) -> Option<CachedTrees> {
        self.snapshot_tree
            .as_mut()
            .map(|snapshot| std::mem::replace(&mut snapshot.cached_trees, CachedTrees::empty()))
    }

    /// Restores updated [`CachedTrees`] into [`Self::snapshot_tree`] when
    /// present so downstream phases (such as colocated Git export) reuse trees
    /// loaded during checkout.
    pub fn set_cached_trees(&mut self, cached_trees: CachedTrees) {
        if let Some(snapshot) = self.snapshot_tree.as_mut() {
            snapshot.cached_trees = cached_trees;
        }
    }

    /// Stores the decoded [`View`] and working-copy [`Change`] for `view_id`
    /// so later phases (such as `finish_with_context`) avoid re-decoding them.
    pub fn set_view_change(&mut self, view_id: ObjectId, view: View, working_copy: Change) {
        self.view_change = Some((view_id, view, working_copy));
    }

    /// Returns the cached [`View`] and working-copy [`Change`] for `view_id`,
    /// consulting any matching [`SnapshotTreeState`] first.
    pub fn view_change(&self, view_id: &ObjectId) -> Option<(&View, &Change)> {
        if let Some(snapshot) = self
            .snapshot_tree
            .as_ref()
            .filter(|snapshot| snapshot.view_id == *view_id)
        {
            return Some((&snapshot.view, &snapshot.working_copy));
        }
        self.view_change
            .as_ref()
            .filter(|(id, _, _)| id == view_id)
            .map(|(_, view, change)| (view, change))
    }

    /// Returns the cached bridge-marked paths, if any.
    pub fn bridge_marked(&self) -> Option<&BTreeSet<Vec<u8>>> {
        self.bridge_marked.as_ref()
    }

    /// Stores bridge-marked paths for reuse in this command.
    pub fn set_bridge_marked(&mut self, marked: BTreeSet<Vec<u8>>) {
        self.bridge_marked = Some(marked);
    }

    /// Returns the explicit `HEAD` attachment preference for the next export, if any.
    pub fn desired_head(&self) -> Option<&DesiredHead> {
        self.desired_head.as_ref()
    }

    /// Takes the explicit `HEAD` attachment preference for the next export, if any.
    pub fn take_desired_head(&mut self) -> Option<DesiredHead> {
        self.desired_head.take()
    }

    /// Sets an explicit `HEAD` attachment preference for the next colocated Git export.
    pub fn set_desired_head(&mut self, head: DesiredHead) {
        self.desired_head = Some(head);
    }

    /// Clears state that a Git export mutates (`Mapping`, `sync_point`,
    /// `GitState`, `snapshot_tree`, `view_change`, `bridge_marked`, and
    /// `export_pending`).
    pub fn invalidate_after_export(&mut self) {
        self.snapshot_tree = None;
        self.view_change = None;
        self.bridge_marked = None;
        if let Some(cache) = self.git_cache.as_deref_mut() {
            cache.invalidate_after_export();
        }
    }
}

/// Process-wide Git bridge provider implemented by `pqvcs-cli-git` and
/// registered at CLI startup so `pqvcs-cli-engine` does not depend on
/// `pqvcs-cli-git`.
pub trait BridgeProvider: Debug + Send + Sync {
    /// Whether `repo` is colocated with Git, optionally using `ctx` for caching.
    fn is_colocated(&self, repo: &Repo, ctx: Option<&mut BridgeContext>) -> bool;

    /// Reads the Git settings and sparse-checkout marks a Snapshot needs.
    fn git_wc_rules(
        &self,
        repo: &Repo,
        ctx: Option<&mut BridgeContext>,
    ) -> Result<GitWcRules, CliError>;

    /// Strictly read-only variant of [`Self::git_wc_rules`].
    fn git_wc_rules_read_only(&self, repo: &Repo) -> Result<GitWcRules, CliError>;

    /// Strictly read-only variant of [`Self::git_wc_rules`] that reuses and
    /// populates `ctx` without writing `.ord/git/config-cache`.
    fn git_wc_rules_read_only_with_context(
        &self,
        repo: &Repo,
        ctx: Option<&mut BridgeContext>,
    ) -> Result<GitWcRules, CliError>;

    /// Reads all paths currently tracked in a colocated Git index without
    /// mutating `.ord` or `.git` state.
    fn colocated_tracked_paths_read_only(&self, repo: &Repo) -> Result<Vec<Vec<u8>>, CliError>;

    /// Resumes any pending colocated Git export before snapshotting.
    fn resume_export(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        ctx: &mut BridgeContext,
        resume_policy: ExportResumePolicy,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<(), CliError>;

    /// Imports colocated Git ref changes before snapshotting.
    fn import_before_snapshot(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        ctx: &mut BridgeContext,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<ImportSummary, CliError>;

    /// Stages colocated Git ref changes into `object_store` (typically a shared
    /// `&FsStoreBatch`) without flushing objects or appending to `.ord/oplog`.
    fn stage_import_before_snapshot(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        object_store: &dyn ObjectStore,
        ctx: &mut BridgeContext,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<StagedImportOutcome, CliError>;

    /// Completes a writing command by exporting to colocated Git when needed.
    fn finish_with_context(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        ctx: Option<&mut BridgeContext>,
    ) -> Result<(), CliError>;

    /// Runs an explicit Git export for `ord git sync`.
    fn finish_sync_with_context(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        ctx: Option<&mut BridgeContext>,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<ExportSummary, CliError>;

    /// Refuses to mutate a colocated repository while a Git operation is in
    /// progress unless `force` is set.
    fn refuse_git_in_progress(&self, repo: &Repo, force: bool) -> Result<(), CliError>;

    /// Returns whether a colocated Git operation (merge/rebase/etc.) is active.
    fn has_git_in_progress(&self, repo: &Repo) -> Result<bool, CliError>;

    /// Returns whether `.ord/git/export-pending` exists for `repo`.
    fn has_pending_export(&self, repo: &Repo) -> bool;

    /// Returns whether colocated Git refs have changed since the last sync.
    fn has_pending_import(&self, repo: &Repo, idx: &OpIndex) -> Result<bool, CliError>;

    /// Verifies strictly read-only whether a colocated repository needs neither
    /// Git import nor Git export before a read-only status scan, seeding `ctx`
    /// on success.
    fn verify_colocated_read_only_sync(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        ctx: &mut BridgeContext,
    ) -> Result<bool, CliError>;

    /// Returns whether remembered skip-worktree marks differ from `wc_state`.
    fn colocated_marks_need_update(
        &self,
        repo: &Repo,
        wc_state: &WcState,
        ctx: &BridgeContext,
    ) -> Result<bool, CliError>;

    /// Reads the colocated Git `core.editor` configuration, if available.
    fn read_colocated_git_editor(&self, repo: &Repo) -> Option<String>;

    /// Reads the colocated Git `commit.template` path, if available (read-only).
    fn read_colocated_git_commit_template(&self, repo: &Repo) -> Option<PathBuf>;

    /// Reads the colocated Git `user.name` and `user.email` identity, if available (read-only).
    fn read_colocated_git_identity(&self, repo: &Repo) -> Option<(Option<String>, Option<String>)>;

    /// Returns remote-tracking branches from the latest `GitSyncRecord` mapped
    /// to Revisions.
    fn current_remote_branches(
        &self,
        repo: &Repo,
        store: &dyn ObjectStore,
        idx: &OpIndex,
    ) -> Result<BTreeMap<Vec<u8>, ObjectId>, CliError>;

    /// Attaches an existing linked Git worktree or creates a new detached
    /// linked Git worktree at `ws_root` for a colocated secondary workspace,
    /// adding `.ord` to its Git exclude file.
    fn prepare_linked_git_worktree(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        ws_root: &Path,
        base_rev: Option<&ObjectId>,
    ) -> Result<GitWorktreeSetup, CliError>;

    /// Returns whether `ws_root` is a linked Git worktree belonging to the
    /// primary Git repository at `primary_root`.
    fn is_linked_git_worktree_of(&self, primary_root: &Path, ws_root: &Path) -> bool;

    /// Force-removes the linked Git worktree at `ws_root` from `primary_root`.
    fn remove_linked_git_worktree(
        &self,
        primary_root: &Path,
        ws_root: &Path,
    ) -> Result<(), CliError>;

    /// Prunes stale linked Git worktree metadata under `primary_root`.
    fn prune_linked_git_worktrees(&self, primary_root: &Path) -> Result<(), CliError>;
}

static BRIDGE_PROVIDER: OnceLock<&'static dyn BridgeProvider> = OnceLock::new();

/// Registers the process-wide Git bridge provider implemented by
/// `pqvcs-cli-git`. Subsequent calls are harmless no-ops.
pub fn register_bridge_provider(provider: &'static dyn BridgeProvider) {
    let _ = BRIDGE_PROVIDER.set(provider);
}

fn provider() -> Option<&'static dyn BridgeProvider> {
    BRIDGE_PROVIDER.get().copied()
}

fn fallback_is_colocated(repo: &Repo) -> bool {
    repo.dir().join("git").join("config").exists()
}

fn unregistered_provider_error() -> CliError {
    CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: "colocated Git bridge provider is not registered".to_owned(),
    }
}

/// Whether `repo` is colocated with Git, consulting the registered bridge
/// provider when available.
pub fn is_colocated(repo: &Repo, ctx: Option<&mut BridgeContext>) -> bool {
    if let Some(p) = provider() {
        p.is_colocated(repo, ctx)
    } else {
        fallback_is_colocated(repo)
    }
}

/// Reads the Git working-copy rules for `repo` through the registered bridge
/// provider. Non-colocated repositories succeed even if no provider is registered.
pub fn git_wc_rules(repo: &Repo, ctx: Option<&mut BridgeContext>) -> Result<GitWcRules, CliError> {
    if let Some(p) = provider() {
        return p.git_wc_rules(repo, ctx);
    }
    if !fallback_is_colocated(repo) {
        return Ok(GitWcRules {
            ignore_case: repo.config().case_insensitive,
            excludes: Some(Vec::new()),
            ..GitWcRules::default()
        });
    }
    Err(unregistered_provider_error())
}

/// Strictly read-only variant of [`git_wc_rules`].
pub fn git_wc_rules_read_only(repo: &Repo) -> Result<GitWcRules, CliError> {
    git_wc_rules_read_only_with_context(repo, None)
}

/// Strictly read-only variant of [`git_wc_rules`] that reuses and populates
/// `ctx` without writing `.ord/git/config-cache`.
pub fn git_wc_rules_read_only_with_context(
    repo: &Repo,
    ctx: Option<&mut BridgeContext>,
) -> Result<GitWcRules, CliError> {
    if let Some(p) = provider() {
        return p.git_wc_rules_read_only_with_context(repo, ctx);
    }
    if !fallback_is_colocated(repo) {
        return Ok(GitWcRules {
            ignore_case: repo.config().case_insensitive,
            excludes: Some(Vec::new()),
            ..GitWcRules::default()
        });
    }
    Err(unregistered_provider_error())
}

/// Reads all paths currently tracked in a colocated Git index without
/// mutating `.ord` or `.git` state. Non-colocated repositories return an
/// empty list even if no provider is registered.
pub fn colocated_tracked_paths_read_only(repo: &Repo) -> Result<Vec<Vec<u8>>, CliError> {
    if let Some(p) = provider() {
        return p.colocated_tracked_paths_read_only(repo);
    }
    if !fallback_is_colocated(repo) {
        return Ok(Vec::new());
    }
    Err(unregistered_provider_error())
}

/// Resumes a pending colocated Git export through the registered bridge provider.
pub fn resume_export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &dyn SignerProvider,
    ctx: &mut BridgeContext,
    resume_policy: ExportResumePolicy,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(), CliError> {
    if let Some(p) = provider() {
        return p.resume_export(repo, idx, signer, ctx, resume_policy, unavailable_policy);
    }
    if !fallback_is_colocated(repo) {
        return Ok(());
    }
    Err(unregistered_provider_error())
}

/// Imports colocated Git ref changes before snapshotting through the registered
/// bridge provider.
pub fn import_before_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &dyn SignerProvider,
    ctx: &mut BridgeContext,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<ImportSummary, CliError> {
    if let Some(p) = provider() {
        return p.import_before_snapshot(repo, idx, signer, ctx, unavailable_policy);
    }
    if !fallback_is_colocated(repo) {
        return Ok(ImportSummary::default());
    }
    Err(unregistered_provider_error())
}

/// Stages colocated Git ref changes into `object_store` (typically a shared
/// `&FsStoreBatch`) through the registered bridge provider without flushing
/// objects or recording an oplog operation.
pub fn stage_import_before_snapshot(
    repo: &Repo,
    idx: &OpIndex,
    object_store: &dyn ObjectStore,
    ctx: &mut BridgeContext,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<StagedImportOutcome, CliError> {
    if let Some(p) = provider() {
        return p.stage_import_before_snapshot(repo, idx, object_store, ctx, unavailable_policy);
    }
    if !fallback_is_colocated(repo) {
        return Ok(StagedImportOutcome::NoOp(ImportSummary::default()));
    }
    Err(unregistered_provider_error())
}

/// Completes a writing command by exporting to colocated Git when needed.
pub fn finish_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &dyn SignerProvider,
    ctx: Option<&mut BridgeContext>,
) -> Result<(), CliError> {
    let result = if let Some(p) = provider() {
        p.finish_with_context(repo, idx, signer, ctx)
    } else if !fallback_is_colocated(repo) {
        Ok(())
    } else {
        Err(unregistered_provider_error())
    };
    if result.is_ok() {
        idx.settle_checkpoint_if_needed(repo);
    }
    result
}

/// Runs an explicit Git export for `ord git sync`.
pub fn finish_sync_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &dyn SignerProvider,
    ctx: Option<&mut BridgeContext>,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<ExportSummary, CliError> {
    if let Some(p) = provider() {
        return p.finish_sync_with_context(repo, idx, signer, ctx, unavailable_policy);
    }
    if !fallback_is_colocated(repo) {
        return Err(CliError::NotColocated);
    }
    Err(unregistered_provider_error())
}

/// Refuses to mutate a colocated repository while a Git operation is in
/// progress unless `force` is set.
pub fn refuse_git_in_progress(repo: &Repo, force: bool) -> Result<(), CliError> {
    if let Some(p) = provider() {
        return p.refuse_git_in_progress(repo, force);
    }
    if force || !fallback_is_colocated(repo) {
        return Ok(());
    }
    Err(unregistered_provider_error())
}

/// Returns whether a colocated Git operation is currently in progress.
pub fn has_git_in_progress(repo: &Repo) -> Result<bool, CliError> {
    if let Some(p) = provider() {
        return p.has_git_in_progress(repo);
    }
    if !fallback_is_colocated(repo) {
        return Ok(false);
    }
    Err(unregistered_provider_error())
}

/// Returns whether `<workspace_dir>/git/export-pending` exists for `repo`.
pub fn has_pending_export(repo: &Repo) -> bool {
    if let Some(p) = provider() {
        p.has_pending_export(repo)
    } else {
        repo.workspace_dir()
            .join("git")
            .join("export-pending")
            .exists()
    }
}

/// Returns whether colocated Git refs have changed since the last sync.
pub fn has_pending_import(repo: &Repo, idx: &OpIndex) -> Result<bool, CliError> {
    if let Some(p) = provider() {
        return p.has_pending_import(repo, idx);
    }
    if !fallback_is_colocated(repo) {
        return Ok(false);
    }
    Err(unregistered_provider_error())
}

/// Reads the colocated Git `core.editor` configuration, if available.
pub fn read_colocated_git_editor(repo: &Repo) -> Option<String> {
    provider().and_then(|p| p.read_colocated_git_editor(repo))
}

/// Reads the colocated Git `commit.template` path, if available (read-only).
pub fn read_colocated_git_commit_template(repo: &Repo) -> Option<PathBuf> {
    provider().and_then(|p| p.read_colocated_git_commit_template(repo))
}

/// Reads the colocated Git `user.name` and `user.email` identity, if available (read-only).
pub fn read_colocated_git_identity(repo: &Repo) -> Option<(Option<String>, Option<String>)> {
    provider().and_then(|p| p.read_colocated_git_identity(repo))
}
