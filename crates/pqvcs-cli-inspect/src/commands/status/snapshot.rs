//! Snapshot tree state reuse for `ord status`.

use std::collections::BTreeSet;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::bisect::BisectStatus;
use super::{collect_status_with_store_and_view, emit_scan_warnings, RescueItem, StatusReport};
use crate::commands::bisect::BisectState;
use crate::commands::integrate::load_change;
use crate::commands::log::prefix;
use crate::commands::{open_index_read_only, BridgeContext, RunContext};
use crate::error::CliError;
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::term::CHANGE_PREFIX;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::state::{FlatEntries, PathState, WcState};
use crate::wc::tree::{EmptyDirs, SnapshotTreeState, TreeCache};
use pqvcs_cli_engine::wc::scan;
use pqvcs_cli_git::BridgeContextGitExt;

pub(super) struct LazyCurrentEntries {
    effective_tree: ObjectId,
    entries: Option<FlatEntries>,
}

impl LazyCurrentEntries {
    pub(super) fn get(
        &mut self,
        cache: &mut TreeCache<'_>,
        state: &WcState,
    ) -> Result<&FlatEntries, CliError> {
        if self.entries.is_none() {
            let entries = if state.can_derive_flat_entries(&self.effective_tree) {
                FlatEntries::from_wc_records(&state.records)
            } else {
                let mut entries = FlatEntries::new();
                cache.flatten_entries(&self.effective_tree, &mut entries, None, EmptyDirs::Omit)?;
                entries
            };
            self.entries = Some(entries);
        }
        self.entries
            .as_ref()
            .ok_or_else(|| CliError::from(KernelError::InvalidParams("missing status entries")))
    }

    #[cfg(test)]
    pub(super) fn is_materialized(&self) -> bool {
        self.entries.is_some()
    }
}

pub(super) struct ResolvedStatusSnapshot<'a> {
    pub(super) view: View,
    pub(super) change: Change,
    pub(super) effective_tree: ObjectId,
    pub(super) cache: TreeCache<'a>,
    pub(super) current_entries: LazyCurrentEntries,
}

pub(super) fn load_bisect_status(repo: &Repo) -> Result<Option<BisectStatus>, CliError> {
    Ok(BisectState::load(repo)?
        .as_ref()
        .map(BisectStatus::from_state))
}

fn has_checkout_marker(repo: &Repo) -> bool {
    std::fs::symlink_metadata(pqvcs_cli_wc::wc::checkout::marker_path(repo)).is_ok()
}

pub(super) fn select_status_lock_mode(
    primary_dir: &std::path::Path,
    workspace_dir: &std::path::Path,
    checked_non_colocated: &mut bool,
) -> LockMode {
    if std::fs::symlink_metadata(workspace_dir.join("bisect-state.json")).is_ok() {
        return LockMode::Read;
    }
    if pqvcs_cli_core::helpers::is_real_file(&primary_dir.join("git").join("config")) {
        return LockMode::Write;
    }
    *checked_non_colocated = true;
    if std::fs::symlink_metadata(workspace_dir.join("checkout-pending")).is_ok() {
        return LockMode::Write;
    }
    LockMode::Read
}

/// Opens the repository in a single discovery pass with up-front lock mode
/// selection, serves read-only bisect or clean non-colocated fast paths when
/// possible, and returns `Ok(Some(repo))` holding `LockMode::Write` only when
/// the write path is needed.
pub(super) fn try_status_read_only_or_open_write(
    ctx: &RunContext,
    emit: &mut impl FnMut(&StatusReport) -> Result<(), CliError>,
) -> Result<Option<Repo>, CliError> {
    let mut checked_non_colocated = false;
    let repo = ctx.open_repo_with_mode_selector(|primary_dir, workspace_dir| {
        select_status_lock_mode(primary_dir, workspace_dir, &mut checked_non_colocated)
    })?;
    if repo.lock_mode() == LockMode::Write {
        return Ok(Some(repo));
    }
    let bisect = load_bisect_status(&repo)?;
    if bisect.is_some() {
        status_read_only_with_repo(&repo, ctx, bisect, emit)?;
        return Ok(None);
    }
    if try_read_only_fast_path(&repo, ctx, checked_non_colocated, emit)? {
        return Ok(None);
    }
    drop(repo);
    ctx.open_repo(LockMode::Write).map(Some)
}

pub(super) fn try_read_only_fast_path(
    repo: &Repo,
    ctx: &RunContext,
    known_not_colocated: bool,
    emit: &mut impl FnMut(&StatusReport) -> Result<(), CliError>,
) -> Result<bool, CliError> {
    let (idx, read_report) = OpIndex::open_read_only(repo)?;
    if read_report.unrecovered_tail_bytes != 0
        || idx.has_uncheckpointed_ops()
        || idx.has_open_agent_runs()
        || has_checkout_marker(repo)
        || (!known_not_colocated && crate::git::colocate::is_colocated(repo))
    {
        return Ok(false);
    }
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let mut bridge = BridgeContext::default();
    bridge.seed_not_colocated();
    let mut scan = scan_read_only_for_status_with_bridge(repo, &idx, &overlay, None, bridge)?;
    if scan.view_override.is_some() || scan.save_state || scan.has_pending {
        return Ok(false);
    }
    let mut warnings = Vec::new();
    emit_scan_warnings(&scan.report, ctx.is_json(), ctx, &mut warnings);
    let status_report = collect_status_with_store_and_view(
        repo,
        &overlay,
        &idx,
        None,
        None,
        &scan.report,
        &mut scan.bridge,
        warnings,
    )?;
    emit(&status_report)?;
    Ok(true)
}

/// Inspects the working copy read-only without recording a snapshot, touching keys, or writing `.ord/`/`.git/`.
pub(super) fn status_read_only(
    ctx: &RunContext,
    emit: impl FnMut(&StatusReport) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let bisect = load_bisect_status(&repo)?;
    status_read_only_with_repo(&repo, ctx, bisect, emit)
}

pub(super) fn status_read_only_with_repo(
    repo: &Repo,
    ctx: &RunContext,
    bisect: Option<BisectStatus>,
    mut emit: impl FnMut(&StatusReport) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let is_json = ctx.is_json();
    let idx = open_index_read_only(repo)?;
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let mut scan = scan_read_only(repo, &idx, &overlay, bisect.as_ref())?;
    let mut warnings = Vec::new();
    emit_scan_warnings(&scan.report, is_json, ctx, &mut warnings);
    let status_report = collect_status_with_store_and_view(
        repo,
        &overlay,
        &idx,
        scan.view_override,
        bisect,
        &scan.report,
        &mut scan.bridge,
        warnings,
    )?;
    emit(&status_report)
}

pub(crate) struct ReadOnlyScan {
    pub(crate) view_override: Option<View>,
    pub(crate) report: scan::SnapshotReport,
    pub(crate) bridge: BridgeContext,
    pub(crate) observed_wc_rev: Option<Option<ObjectId>>,
}

pub(super) struct ReadOnlyStatusScan {
    pub(super) view_override: Option<View>,
    pub(super) report: scan::SnapshotReport,
    pub(super) bridge: BridgeContext,
    pub(super) observed_wc_rev: Option<Option<ObjectId>>,
    pub(super) save_state: bool,
    pub(super) has_pending: bool,
}

pub(super) fn scan_read_only_for_status(
    repo: &Repo,
    idx: &OpIndex,
    overlay: &dyn ObjectStore,
    bisect: Option<&BisectStatus>,
) -> Result<ReadOnlyStatusScan, CliError> {
    scan_read_only_for_status_with_bridge(repo, idx, overlay, bisect, BridgeContext::default())
}

fn scan_read_only_for_status_with_bridge(
    repo: &Repo,
    idx: &OpIndex,
    overlay: &dyn ObjectStore,
    bisect: Option<&BisectStatus>,
    mut bridge: BridgeContext,
) -> Result<ReadOnlyStatusScan, CliError> {
    let mut scan = match bisect {
        Some(active) => scan::scan_revision_with_store_against_tree_with_context(
            repo,
            idx,
            &active.checked_out_tree,
            overlay,
            Some(&mut bridge),
        )?,
        None => scan::scan_revision_with_store_for_status_with_context(
            repo,
            idx,
            overlay,
            Some(&mut bridge),
        )?,
    };
    let save_state = scan.save_state();
    let has_pending = scan.state.has_pending()
        && scan
            .state
            .records
            .iter()
            .any(|(_, record)| matches!(record.state, PathState::Pending { .. }));
    let snapshot_tree = scan.take_snapshot_tree();
    let observed_wc_rev = scan.take_observed_wc_rev();
    attach_read_only_scan(&mut bridge, scan.state, snapshot_tree);
    Ok(ReadOnlyStatusScan {
        view_override: scan.changed.map(|(view, _)| view),
        report: scan.report,
        bridge,
        observed_wc_rev,
        save_state,
        has_pending,
    })
}

pub(crate) fn scan_read_only(
    repo: &Repo,
    idx: &OpIndex,
    overlay: &dyn ObjectStore,
    bisect: Option<&BisectStatus>,
) -> Result<ReadOnlyScan, CliError> {
    let scan = scan_read_only_for_status(repo, idx, overlay, bisect)?;
    Ok(ReadOnlyScan {
        view_override: scan.view_override,
        report: scan.report,
        bridge: scan.bridge,
        observed_wc_rev: scan.observed_wc_rev,
    })
}

pub(super) fn attach_read_only_scan(
    bridge: &mut BridgeContext,
    state: WcState,
    snapshot_tree: Option<SnapshotTreeState>,
) {
    if let Some(tree) = snapshot_tree {
        bridge.set_snapshot_tree(tree);
    }
    bridge.set_wc_state(state);
}

#[cfg(test)]
pub(super) fn read_only_bridge(
    state: WcState,
    snapshot_tree: Option<SnapshotTreeState>,
) -> BridgeContext {
    let mut bridge = BridgeContext::default();
    attach_read_only_scan(&mut bridge, state, snapshot_tree);
    bridge
}

fn finish_reused_snapshot<'a>(
    store: &'a dyn ObjectStore,
    snapshot: SnapshotTreeState,
) -> Result<ResolvedStatusSnapshot<'a>, CliError> {
    let mut cache = TreeCache::with_cached_trees(store, snapshot.cached_trees);
    let mut entries = snapshot.entries;
    // Preserve EmptyDirs::Omit semantics: filter out empty-directory
    // markers that the snapshot scan retained under EmptyDirs::Keep.
    let mut empty_dir_paths = Vec::new();
    for (path, entry) in entries.iter() {
        if entry.kind == EntryKind::Directory && cache.is_empty_dir_entry(entry)? {
            empty_dir_paths.push(path.to_vec());
        }
    }
    for path in &empty_dir_paths {
        entries.remove(path);
    }
    let effective_tree = snapshot.working_copy.tree.clone();
    Ok(ResolvedStatusSnapshot {
        view: snapshot.view,
        change: snapshot.working_copy,
        effective_tree: effective_tree.clone(),
        cache,
        current_entries: LazyCurrentEntries {
            effective_tree,
            entries: Some(entries),
        },
    })
}

pub(super) fn resolve_status_snapshot<'a>(
    repo: &Repo,
    store: &'a dyn ObjectStore,
    idx: &OpIndex,
    view_override: Option<View>,
    tree_override: Option<&ObjectId>,
    bridge: &mut BridgeContext,
) -> Result<ResolvedStatusSnapshot<'a>, CliError> {
    let view = match view_override {
        Some(view) => {
            if let Some(snapshot) = bridge
                .take_snapshot_tree()
                .filter(|snapshot| snapshot.view == view)
            {
                return finish_reused_snapshot(store, snapshot);
            }
            view
        }
        None => {
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "status needs the init operation first",
            ))?;
            if tree_override.is_none()
                && let Some(snapshot) = bridge
                    .take_snapshot_tree()
                    .filter(|snapshot| snapshot.view_id == *view_id)
            {
                return finish_reused_snapshot(store, snapshot);
            }
            load_view(store, view_id)?
        }
    };
    let change = load_change(store, repo.workspace_working_copy(&view)?)?;
    let effective_tree = tree_override.unwrap_or(&change.tree).clone();
    let cache = TreeCache::new(store);
    Ok(ResolvedStatusSnapshot {
        view,
        change,
        effective_tree: effective_tree.clone(),
        cache,
        current_entries: LazyCurrentEntries {
            effective_tree,
            entries: None,
        },
    })
}

pub(super) fn rescue_items(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    cache: &mut TreeCache<'_>,
) -> Result<Vec<RescueItem>, CliError> {
    if !idx.has_rescue_ops() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for op in idx.ops().iter().filter(|op| op.op_type == op_type::RESCUE) {
        for revision in &op.created {
            let change = load_change(store, revision)?;
            let count = match &op.input_view {
                Some(input_view) => {
                    let before_view = load_view(store, input_view)?;
                    let before_wc = repo
                        .workspace_working_copy(&before_view)
                        .unwrap_or_else(|_| before_view.default_working_copy());
                    let before_change = load_change(store, before_wc)?;
                    let mut changed = BTreeSet::new();
                    cache.diff_paths_into(&before_change.tree, &change.tree, &mut changed)?;
                    changed.len()
                }
                None => 0,
            };
            let change_id = change.id.render();
            let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
            let files_count = u64::try_from(count).unwrap_or(u64::MAX);
            out.push(RescueItem {
                change_id,
                summary: format!("rescued {count} files into {change_id_prefix}"),
                change_id_prefix,
                files_count,
            });
        }
    }
    Ok(out)
}
