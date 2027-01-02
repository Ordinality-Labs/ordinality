//! Public snapshot, revision-scan, and scan-recording entry points.

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;

use crate::wc::overlay::DetachedOverlay;
use crate::wc::state::WcState;
use crate::wc::tree::{SnapshotRetention, SnapshotTreeState};

use super::helpers::{RevisionScan, SnapshotReport};
use super::{
    parallel, scan_revision_with_store_and_rules_configured,
    scan_revision_with_store_and_rules_inner, ExplicitView, ScanTimestamp,
};

/// Reads the working copy and records a snapshot Operation if it changed
/// (design.md, "CLI: snapshot"). Returns the Op_ID, or `None` when nothing
/// changed. Warnings go to standard error.
pub fn snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<Option<ObjectId>, CliError> {
    let report = snapshot_with(repo, idx, signer, &[])?;
    for w in &report.warnings {
        pqvcs_cli_core::helpers::write_warning(&w.to_string());
    }
    Ok(report.op)
}

/// [`snapshot`], adding the untracked paths in `include` (and below them)
/// whatever their size (`ord save --include`, Requirement 8.11), and
/// returning the warnings and too-large files instead of printing them.
/// Paths are relative to the root, `/`-separated.
pub fn snapshot_with(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let (report, _) =
        snapshot_with_rules(repo, idx, signer, include, &[], GitWcRules::default(), None)?;
    Ok(report)
}

/// Same as [`snapshot_with`], using caller-supplied [`GitWcRules`] and optional
/// cached [`WcState`], returning the saved [`WcState`] alongside the report.
pub fn snapshot_with_rules(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<(SnapshotReport, WcState), CliError> {
    let (report, state, _) = snapshot_with_rules_and_options(
        repo,
        idx,
        signer,
        include,
        preserve_conflicts,
        git_rules,
        cached_wc_state,
        true,
        SnapshotRetention::NONE,
    )?;
    Ok((report, state))
}

/// Same as [`snapshot_with_rules`], optionally returning the retained
/// [`SnapshotTreeState`] according to `retention` and allowing callers that
/// perform their own full-repository portability pass to skip Step 6's
/// duplicate `portability_warnings` scan.
#[allow(clippy::too_many_arguments)]
pub fn snapshot_with_rules_and_options(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
    check_portability: bool,
    retention: SnapshotRetention,
) -> Result<(SnapshotReport, WcState, Option<SnapshotTreeState>), CliError> {
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        &[],
        preserve_conflicts,
        &batch,
        ScanTimestamp::Now,
        git_rules,
        cached_wc_state,
        check_portability,
        retention,
        None,
    )?;
    super::commit::record_scan_returning_context_with_batch(repo, idx, signer, scan, Some(batch))
}

/// [`snapshot_with`] that preserves the existing `EntryKind::Conflict` entries
/// and `WC_State` records for `preserve_conflicts` instead of auto-resolving
/// them if edited on disk.
pub fn snapshot_preserving_conflicts(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    preserve_conflicts: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let (report, _) = snapshot_with_rules(
        repo,
        idx,
        signer,
        &[],
        preserve_conflicts,
        GitWcRules::default(),
        None,
    )?;
    Ok(report)
}

/// Commits a [`RevisionScan`]: records `op_type::SNAPSHOT` when the working
/// copy changed, saves `WC_State` when needed, and returns the resulting
/// [`SnapshotReport`].
pub fn record_scan(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<SnapshotReport, CliError> {
    let (report, _) = record_scan_returning_state(repo, idx, signer, scan)?;
    Ok(report)
}

/// Same as [`record_scan`], also returning the resulting [`WcState`] for
/// callers that cache it across a command invocation.
pub fn record_scan_returning_state(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<(SnapshotReport, WcState), CliError> {
    let (report, state, _) = record_scan_returning_context(repo, idx, signer, scan)?;
    Ok((report, state))
}

/// Persists a [`DetachedOverlay`] into `repo.store().batch()` and commits the
/// accompanying [`RevisionScan`] through the batch-aware commit path,
/// preserving Linux `syncfs(2)` durability coalescing, `WcState` delta
/// persistence, `TreeStatsIndex` updates, and retained [`SnapshotTreeState`].
pub fn record_detached_scan_returning_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    overlay: DetachedOverlay,
    scan: RevisionScan,
) -> Result<(SnapshotReport, WcState, Option<SnapshotTreeState>), CliError> {
    let batch = repo.store().batch();
    overlay.into_persist_into(&batch)?;
    super::commit::record_scan_returning_context_with_batch(repo, idx, signer, scan, Some(batch))
}

fn record_scan_returning_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<(SnapshotReport, WcState, Option<SnapshotTreeState>), CliError> {
    super::commit::record_scan_returning_context_with_batch(repo, idx, signer, scan, None)
}

/// Steps 1 to 6 of [`snapshot_with`] without recording an Operation or
/// saving WC_State, for callers that record another Operation type with
/// the new Revision (a run closed Operation, Requirement 13.10).
pub fn scan_revision(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
) -> Result<RevisionScan, CliError> {
    scan_revision_with_rules(repo, idx, include, &[], GitWcRules::default(), None)
}

/// [`scan_revision`] with caller-supplied [`GitWcRules`], preserved conflicts,
/// and optional cached [`WcState`].
pub fn scan_revision_with_rules(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_rules_options(
        repo,
        idx,
        include,
        preserve_conflicts,
        git_rules,
        cached_wc_state,
        true,
        SnapshotRetention::NONE,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_revision_with_rules_options(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
    check_portability: bool,
    retention: SnapshotRetention,
) -> Result<RevisionScan, CliError> {
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        &[],
        preserve_conflicts,
        &batch,
        ScanTimestamp::Now,
        git_rules,
        cached_wc_state,
        check_portability,
        retention,
        None,
    )?;
    batch.finish()?;
    Ok(scan)
}

/// [`scan_revision`] over a caller-supplied object store. Objects written
/// while scanning remain the caller's responsibility; no batch is finished
/// here.
pub fn scan_revision_with_store(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_at(repo, idx, include, scan_store, None, git_rules)
}

/// [`scan_revision`] over a caller-supplied object store with an optional
/// explicit revision timestamp. Objects written while scanning remain the
/// caller's responsibility; no batch is finished here.
pub fn scan_revision_with_store_at(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules(
        repo,
        idx,
        include,
        &[],
        scan_store,
        change_time,
        git_rules,
        None,
    )
}

/// [`scan_revision_with_store`] limited to traversing `path_scope` (and its
/// ancestor directories), keeping all non-scoped entries unchanged from the
/// persisted tree. `path_scope` is separate from `include` so it never
/// bypasses `max_new_file_size`.
pub fn scan_revision_with_store_scoped(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    path_scope: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_scoped_inner(
        repo, idx, None, include, path_scope, scan_store, git_rules,
    )
}

/// [`scan_revision_with_store_scoped`] reusing an already-decoded persisted
/// [`View`] while still validating `.ord/wc-rev` via
/// [`Repo::checked_workspace_working_copy`].
#[allow(clippy::too_many_arguments)]
pub fn scan_revision_with_store_scoped_from_view(
    repo: &Repo,
    idx: &OpIndex,
    view_id: &ObjectId,
    view: &View,
    include: &[Vec<u8>],
    path_scope: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_scoped_inner(
        repo,
        idx,
        Some((view_id, view)),
        include,
        path_scope,
        scan_store,
        git_rules,
    )
}

fn scan_revision_with_store_scoped_inner(
    repo: &Repo,
    idx: &OpIndex,
    explicit_view: Option<(&ObjectId, &View)>,
    include: &[Vec<u8>],
    path_scope: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    if !path_scope.is_empty() && !path_scope.iter().any(Vec::is_empty) {
        return super::scoped::scan_revision_read_only_scoped(
            repo,
            idx,
            explicit_view,
            include,
            path_scope,
            scan_store,
            git_rules,
        );
    }
    let explicit_view = match explicit_view {
        Some((view_id, view)) => ExplicitView::Checked { view_id, view },
        None => ExplicitView::LoadCurrent,
    };
    scan_revision_with_store_and_rules_configured(
        repo,
        idx,
        explicit_view,
        include,
        path_scope,
        &[],
        scan_store,
        ScanTimestamp::PreserveExisting,
        git_rules,
        None,
        true,
        SnapshotRetention::NONE,
        None,
        None,
        parallel::PARALLEL_MIN_ENTRIES,
    )
}

/// Full working-copy scan over a caller-supplied object store and [`GitWcRules`].
#[allow(clippy::too_many_arguments)]
pub fn scan_revision_with_store_and_rules(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_options(
        repo,
        idx,
        include,
        preserve_conflicts,
        scan_store,
        change_time,
        git_rules,
        cached_wc_state,
        SnapshotRetention::NONE,
    )
}

/// Full working-copy scan over a caller-supplied object store and [`GitWcRules`],
/// optionally retaining [`SnapshotTreeState`] according to `retention` for
/// downstream reuse in the same command invocation.
#[allow(clippy::too_many_arguments)]
pub fn scan_revision_with_store_and_rules_options(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
    retention: SnapshotRetention,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        &[],
        preserve_conflicts,
        scan_store,
        ScanTimestamp::from_optional(change_time),
        git_rules,
        cached_wc_state,
        true,
        retention,
        None,
    )
}

/// Full working-copy scan over a caller-supplied object store and [`GitWcRules`],
/// starting from an explicit staged [`View`] (not yet recorded in `idx`) so
/// `GIT_IMPORT` and `SNAPSHOT` can share a single `FsStoreBatch`.
#[allow(clippy::too_many_arguments)]
pub fn scan_revision_with_store_from_view(
    repo: &Repo,
    idx: &OpIndex,
    starting_view_id: &ObjectId,
    starting_view: &View,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
    check_portability: bool,
    retention: SnapshotRetention,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_configured(
        repo,
        idx,
        ExplicitView::Staged {
            view_id: starting_view_id,
            view: starting_view,
        },
        include,
        &[],
        preserve_conflicts,
        scan_store,
        ScanTimestamp::from_optional(change_time),
        git_rules,
        cached_wc_state,
        check_portability,
        retention,
        None,
        None,
        parallel::PARALLEL_MIN_ENTRIES,
    )
}

/// Read-only working-copy scan comparing the files on disk against an explicit
/// `base_tree` (for example `BisectState.checked_out_tree` during an active
/// bisect) without trusting the on-disk `.ord/wc-state` stat cache.
pub fn scan_revision_with_store_against_tree(
    repo: &Repo,
    idx: &OpIndex,
    base_tree: &ObjectId,
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        &[],
        &[],
        &[],
        scan_store,
        ScanTimestamp::Now,
        git_rules,
        Some(WcState::default()),
        true,
        SnapshotRetention::NONE,
        Some(base_tree),
    )
}

/// Read-only working-copy scan for `ord status --no-snapshot`, skipping
/// duplicate Step 6 portability checks and retaining [`SnapshotTreeState`]
/// with cached trees (deferring [`FlatEntries`] materialization and skipping
/// `attr_summaries`).
pub fn scan_revision_with_store_for_status(
    repo: &Repo,
    idx: &OpIndex,
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        &[],
        &[],
        &[],
        scan_store,
        ScanTimestamp::Now,
        git_rules,
        None,
        false,
        SnapshotRetention::CACHED_TREES,
        None,
    )
}
