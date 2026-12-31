//! Snapshot tree state reuse for `ord status`.

use std::collections::BTreeSet;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::bisect::BisectStatus;
use super::RescueItem;
use crate::commands::integrate::load_change;
use crate::commands::log::prefix;
use crate::commands::BridgeContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::term::CHANGE_PREFIX;
use crate::wc::state::{FlatEntries, WcState};
use crate::wc::tree::{EmptyDirs, SnapshotTreeState, TreeCache};
use pqvcs_cli_engine::wc::scan;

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
