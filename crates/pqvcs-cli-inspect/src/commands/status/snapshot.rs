//! Snapshot tree state reuse for `ord status`.

use std::collections::BTreeSet;
use std::path::Path;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::bisect::BisectStatus;
use super::{
    collect_status, collect_status_with_store_and_view, emit_scan_warnings, revision_prefix,
    RescueItem, StatusArgs, StatusReport,
};
use crate::commands::bisect::BisectState;
use crate::commands::integrate::load_change;
use crate::commands::log::prefix;
use crate::commands::{
    finish_with_context, open_index_read_only, prepare_for_status, BridgeContext, RunContext,
};
use crate::error::CliError;
use crate::helpers::load_view;
use crate::keys::SignerProvider;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::term::CHANGE_PREFIX;
use crate::wc::overlay::{DetachedOverlay, ScanOverlayStore};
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

    pub(super) fn effective_tree(&self) -> &ObjectId {
        &self.effective_tree
    }

    pub(super) fn materialized(&self) -> Option<&FlatEntries> {
        self.entries.as_ref()
    }

    #[cfg(test)]
    pub(super) fn from_flat_entries(entries: impl Into<FlatEntries>) -> Self {
        Self {
            effective_tree: ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b""),
            entries: Some(entries.into()),
        }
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
    primary_dir: &Path,
    workspace_dir: &Path,
    checked_non_colocated: &mut bool,
) -> LockMode {
    if std::fs::symlink_metadata(workspace_dir.join("bisect-state.json")).is_ok() {
        return LockMode::Read;
    }
    if std::fs::symlink_metadata(workspace_dir.join("checkout-pending")).is_ok()
        || std::fs::symlink_metadata(workspace_dir.join("git").join("export-pending")).is_ok()
    {
        return LockMode::Write;
    }
    *checked_non_colocated =
        !pqvcs_cli_core::helpers::is_real_file(&primary_dir.join("git").join("config"));
    LockMode::Read
}

fn has_pending_records(state: &WcState) -> bool {
    state.has_pending()
        && state
            .records
            .iter()
            .any(|(_, record)| matches!(record.state, PathState::Pending { .. }))
}

fn file_stamp(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.len(), crate::wc::state::mtime_ns(&meta)))
}

struct PreEscalationStamps {
    view_id: Option<ObjectId>,
    ops_len: usize,
    observed_wc_rev: Option<ObjectId>,
    wc_state_stamp: Option<(u64, u64)>,
    wc_journal_stamp: Option<(u64, u64)>,
}

pub(super) struct StagedStatusScan {
    idx: Option<OpIndex>,
    overlay: DetachedOverlay,
    scan: scan::RevisionScan,
    stamps: PreEscalationStamps,
}

pub(super) enum ReadOnlyFastPathOutcome {
    Completed,
    Escalated(Box<StagedStatusScan>),
    Fallback,
}

pub(super) fn try_read_only_fast_path(
    repo: &Repo,
    ctx: &RunContext,
    known_not_colocated: bool,
    emit: &mut impl FnMut(&StatusReport) -> Result<(), CliError>,
) -> Result<ReadOnlyFastPathOutcome, CliError> {
    let (idx, read_report) = OpIndex::open_read_only(repo)?;
    if read_report.unrecovered_tail_bytes != 0
        || idx.has_uncheckpointed_ops()
        || idx.has_open_agent_runs()
        || has_checkout_marker(repo)
    {
        return Ok(ReadOnlyFastPathOutcome::Fallback);
    }
    let colocated = !known_not_colocated && crate::git::colocate::is_colocated(repo);
    let mut bridge = BridgeContext::default();
    if colocated {
        if !pqvcs_cli_engine::commands::verify_colocated_read_only_sync(repo, &idx, &mut bridge)? {
            return Ok(ReadOnlyFastPathOutcome::Fallback);
        }
    } else {
        bridge.seed_not_colocated();
    }
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let mut scan = scan::scan_revision_with_store_for_status_with_context(
        repo,
        &idx,
        &overlay,
        Some(&mut bridge),
    )?;
    if has_pending_records(&scan.state) {
        return Ok(ReadOnlyFastPathOutcome::Fallback);
    }
    if scan.changed.is_some() || scan.save_state() {
        if colocated {
            return Ok(ReadOnlyFastPathOutcome::Fallback);
        }
        let Some(observed_wc_rev) = scan.take_observed_wc_rev() else {
            return Ok(ReadOnlyFastPathOutcome::Fallback);
        };
        let stamps = PreEscalationStamps {
            view_id: idx.current_view().cloned(),
            ops_len: idx.op_count(),
            observed_wc_rev,
            wc_state_stamp: file_stamp(&crate::wc::state::path(repo)),
            wc_journal_stamp: file_stamp(&crate::wc::state::journal_path(repo)),
        };
        let overlay = overlay.into_detached();
        return Ok(ReadOnlyFastPathOutcome::Escalated(Box::new(
            StagedStatusScan {
                idx: Some(idx),
                overlay,
                scan,
                stamps,
            },
        )));
    }
    if colocated
        && pqvcs_cli_engine::commands::colocated_marks_need_update(repo, &scan.state, &bridge)?
    {
        return Ok(ReadOnlyFastPathOutcome::Fallback);
    }
    let snapshot_tree = scan.take_snapshot_tree();
    attach_read_only_scan(&mut bridge, scan.state, snapshot_tree);
    let mut warnings = Vec::new();
    emit_scan_warnings(&scan.report, ctx.is_json(), ctx, &mut warnings);
    let status_report = collect_status_with_store_and_view(
        repo,
        &overlay,
        &idx,
        None,
        None,
        &scan.report,
        &mut bridge,
        warnings,
    )?;
    emit(&status_report)?;
    Ok(ReadOnlyFastPathOutcome::Completed)
}

pub(super) fn try_commit_staged_scan(
    repo: &Repo,
    idx: &mut OpIndex,
    discarded_tail_bytes: u64,
    signer: &(impl SignerProvider + ?Sized),
    staged: StagedStatusScan,
) -> Result<Option<(scan::SnapshotReport, BridgeContext)>, CliError> {
    if discarded_tail_bytes != 0
        || idx.has_open_agent_runs()
        || has_checkout_marker(repo)
        || crate::git::colocate::is_colocated(repo)
        || load_bisect_status(repo)?.is_some()
        || has_pending_records(&staged.scan.state)
        || idx.current_view() != staged.stamps.view_id.as_ref()
        || idx.ops().len() != staged.stamps.ops_len
        || repo.read_wc_rev()? != staged.stamps.observed_wc_rev
        || file_stamp(&crate::wc::state::path(repo)) != staged.stamps.wc_state_stamp
        || file_stamp(&crate::wc::state::journal_path(repo)) != staged.stamps.wc_journal_stamp
    {
        return Ok(None);
    }
    let (report, state, snapshot_tree) =
        pqvcs_cli_wc::wc::scan::record_detached_scan_returning_context(
            repo,
            idx,
            signer,
            staged.overlay,
            staged.scan,
        )?;
    let mut bridge = BridgeContext::default();
    bridge.seed_not_colocated();
    attach_read_only_scan(&mut bridge, state, snapshot_tree);
    Ok(Some((report, bridge)))
}

pub(super) fn status_with_output_and_hook(
    args: &StatusArgs,
    ctx: &RunContext,
    mut emit: impl FnMut(&StatusReport) -> Result<(), CliError>,
    between_locks: impl FnOnce(),
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if args.no_snapshot {
        return status_read_only(ctx, emit);
    }
    let mut checked_non_colocated = false;
    let mut repo = ctx.open_repo_with_mode_selector(|primary_dir, workspace_dir| {
        select_status_lock_mode(primary_dir, workspace_dir, &mut checked_non_colocated)
    })?;
    let mut staged = if repo.lock_mode() == LockMode::Write {
        None
    } else {
        let bisect = load_bisect_status(&repo)?;
        if bisect.is_some() {
            return status_read_only_with_repo(&repo, ctx, bisect, emit);
        }
        let staged = match try_read_only_fast_path(&repo, ctx, checked_non_colocated, &mut emit)? {
            ReadOnlyFastPathOutcome::Completed => return Ok(()),
            ReadOnlyFastPathOutcome::Escalated(staged) => Some(staged),
            ReadOnlyFastPathOutcome::Fallback => None,
        };
        ctx.upgrade_repo_to_write_lock_with_hook(&mut repo, between_locks)?;
        staged
    };

    let is_json = ctx.is_json();
    let (mut idx, open_report) = match staged.as_mut().and_then(|staged| {
        let idx = staged.idx.take()?;
        Some((idx, staged.stamps.view_id.as_ref()))
    }) {
        Some((read_idx, expected_view)) => match read_idx.try_upgrade_to_write(&repo)? {
            Some((upgraded, report)) if upgraded.current_view() == expected_view => {
                (upgraded, report)
            }
            _ => OpIndex::open(&repo)?,
        },
        None => OpIndex::open(&repo)?,
    };
    let mut warnings = Vec::new();
    if open_report.discarded_tail_bytes != 0 {
        let warning = format!(
            "discarded {} bytes of an unacknowledged operation log tail into a sidecar file",
            open_report.discarded_tail_bytes
        );
        if is_json {
            warnings.push(warning);
        } else {
            ctx.presentation().warn(&warning);
        }
    }
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let ops_before = idx.ops().len();
    let snapshot = match staged {
        Some(staged) => match try_commit_staged_scan(
            &repo,
            &mut idx,
            open_report.discarded_tail_bytes,
            &signer,
            *staged,
        ) {
            Ok(Some(prepared)) => Ok(prepared),
            Ok(None) => prepare_for_status(&repo, &mut idx, &signer, &signer),
            Err(source) => Err(source),
        },
        None => prepare_for_status(&repo, &mut idx, &signer, &signer),
    };
    let snapshot_op = if idx.ops().len() == ops_before {
        None
    } else {
        idx.ops().last().map(|op| op.op_id.clone())
    };
    let (report, mut bridge) = match snapshot {
        Ok(prepared) => prepared,
        Err(CliError::BisectInProgress) if snapshot_op.is_none() => {
            drop(signer);
            drop(idx);
            drop(repo);
            return status_read_only(ctx, emit);
        }
        Err(source) => {
            return Err(match snapshot_op {
                Some(op) => CliError::RecordedThenFailed {
                    op: revision_prefix(&op),
                    source: Box::new(source),
                },
                None => source,
            });
        }
    };
    let result = (|| {
        emit_scan_warnings(&report, is_json, ctx, &mut warnings);
        if bridge.wc_state().is_none() {
            bridge.set_wc_state(WcState::load(&repo)?);
        }
        let status_report = collect_status(&repo, &idx, &report, &mut bridge, warnings)?;
        emit(&status_report)?;
        finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
    })();
    if let Err(source) = result {
        return Err(match snapshot_op {
            Some(op) => CliError::RecordedThenFailed {
                op: revision_prefix(&op),
                source: Box::new(source),
            },
            None => source,
        });
    }
    Ok(())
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

pub(crate) fn scan_read_only(
    repo: &Repo,
    idx: &OpIndex,
    overlay: &dyn ObjectStore,
    bisect: Option<&BisectStatus>,
) -> Result<ReadOnlyScan, CliError> {
    let mut bridge = BridgeContext::default();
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
    let snapshot_tree = scan.take_snapshot_tree();
    let observed_wc_rev = scan.take_observed_wc_rev();
    attach_read_only_scan(&mut bridge, scan.state, snapshot_tree);
    Ok(ReadOnlyScan {
        view_override: scan.changed.map(|(view, _)| view),
        report: scan.report,
        bridge,
        observed_wc_rev,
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
    let entries = match snapshot.entries {
        Some(mut entries) => {
            if !snapshot.entries_directory_free {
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
            }
            Some(entries)
        }
        None => None,
    };
    let effective_tree = snapshot.working_copy.tree.clone();
    Ok(ResolvedStatusSnapshot {
        view: snapshot.view,
        change: snapshot.working_copy,
        effective_tree: effective_tree.clone(),
        cache,
        current_entries: LazyCurrentEntries {
            effective_tree,
            entries,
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
