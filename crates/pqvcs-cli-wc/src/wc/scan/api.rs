//! Public snapshot, revision-scan, and scan-recording entry points.

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::tree::TreeStatsIndex;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::wc::state::WcState;
use crate::wc::tree::SnapshotTreeState;

use super::helpers::{RevisionScan, SnapshotReport};
use super::{
    parallel, scan_revision_with_store_and_rules_configured,
    scan_revision_with_store_and_rules_inner,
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
        false,
    )?;
    Ok((report, state))
}

/// Same as [`snapshot_with_rules`], optionally returning the retained
/// [`SnapshotTreeState`] (for callers such as `ord status` that reuse it) and
/// allowing callers that perform their own full-repository portability pass to
/// skip Step 6's duplicate `portability_warnings` scan.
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
    retain_snapshot_tree: bool,
) -> Result<(SnapshotReport, WcState, Option<SnapshotTreeState>), CliError> {
    let scan = scan_revision_with_rules_options(
        repo,
        idx,
        include,
        preserve_conflicts,
        git_rules,
        cached_wc_state,
        check_portability,
        retain_snapshot_tree,
    )?;
    record_scan_returning_context(repo, idx, signer, scan)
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

fn record_scan_returning_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<(SnapshotReport, WcState, Option<SnapshotTreeState>), CliError> {
    let RevisionScan {
        changed,
        mut state,
        save_state,
        state_delta,
        mut report,
        snapshot_tree,
        pending_tree_stats,
    } = scan;
    let did_change = changed.is_some();
    if let Some((view, rev)) = changed {
        report.op = Some(record(
            repo,
            idx,
            signer.resolve()?,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&rev),
            None,
        )?);
    }
    if did_change || save_state {
        state.save_with_delta(repo, state_delta.as_ref())?;
        TreeStatsIndex::persist_entries(repo, &pending_tree_stats);
    }
    Ok((report, state, snapshot_tree))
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
        false,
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
    retain_snapshot_tree: bool,
) -> Result<RevisionScan, CliError> {
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        &[],
        preserve_conflicts,
        &batch,
        None,
        git_rules,
        cached_wc_state,
        check_portability,
        retain_snapshot_tree,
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
    if !path_scope.is_empty() && !path_scope.iter().any(Vec::is_empty) {
        return super::scoped::scan_revision_read_only_scoped(
            repo, idx, include, path_scope, scan_store, git_rules,
        );
    }
    let change_time = idx
        .current_view()
        .and_then(|view_id| scan_store.get(view_id).ok())
        .and_then(|bytes| View::decode(&bytes).ok())
        .and_then(|view| repo.checked_workspace_working_copy(&view).ok().cloned())
        .and_then(|ws_rev| scan_store.get(&ws_rev).ok())
        .and_then(|bytes| Change::decode(&bytes).ok())
        .map(|old_rev| old_rev.time);
    scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        path_scope,
        &[],
        scan_store,
        change_time,
        git_rules,
        None,
        true,
        false,
        None,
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
        false,
    )
}

/// Full working-copy scan over a caller-supplied object store and [`GitWcRules`],
/// optionally retaining [`SnapshotTreeState`] for downstream reuse in the same
/// command invocation.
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
    retain_snapshot_tree: bool,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        &[],
        preserve_conflicts,
        scan_store,
        change_time,
        git_rules,
        cached_wc_state,
        true,
        retain_snapshot_tree,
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
    retain_snapshot_tree: bool,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_configured(
        repo,
        idx,
        Some((starting_view_id, starting_view)),
        include,
        &[],
        preserve_conflicts,
        scan_store,
        change_time,
        git_rules,
        cached_wc_state,
        check_portability,
        retain_snapshot_tree,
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
        None,
        git_rules,
        Some(WcState::default()),
        true,
        false,
        Some(base_tree),
    )
}

/// Read-only working-copy scan for `ord status --no-snapshot`, skipping
/// duplicate Step 6 portability checks and retaining [`SnapshotTreeState`].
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
        None,
        git_rules,
        None,
        false,
        true,
        None,
    )
}
