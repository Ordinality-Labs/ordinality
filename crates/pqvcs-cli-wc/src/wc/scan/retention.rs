//! Snapshot retention, `TreeAttrSummary` streaming, and incremental
//! portability-warning finalization for working-copy scans.

use std::collections::BTreeMap;
use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};

use super::replay::StoredChangedView;
use super::{SnapshotReport, Warning};
use crate::wc::portable::{
    portability_warnings_for_added, portability_warnings_for_added_from_records,
};
use crate::wc::state::{Entry, FlatEntries, WcRecords};
use crate::wc::tree::{
    CachedTrees, SnapshotRetention, SnapshotTreeState, TreeAttrSummary, TreeCache,
};

/// Computes retained `TreeAttrSummary`s, optional `FlatEntries`, and
/// incremental portability warnings on the `WcState` fast path without
/// cloning `FlatEntries` unless `retention.entries` is set.
#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_fast_path_snapshot(
    root: &Path,
    retention: SnapshotRetention,
    check_portability: bool,
    records: &WcRecords,
    entry_delta: &BTreeMap<Vec<u8>, Option<Entry>>,
    added_paths: &[Vec<u8>],
    view_id: ObjectId,
    view: View,
    old_rev: Change,
    changed_parts: Option<StoredChangedView>,
    tree_cache: TreeCache<'_>,
    report: &mut SnapshotReport,
) -> (
    Option<(View, ObjectId)>,
    Vec<ObjectId>,
    Option<SnapshotTreeState>,
) {
    let mut attr_summaries = Vec::new();
    if retention.attr_summaries {
        if let Ok(summary) = TreeAttrSummary::from_wc_records(records) {
            attr_summaries.push((old_rev.tree.clone(), summary));
        }
        if let Some(ref stored) = changed_parts
            && stored.change.tree != old_rev.tree
            && let Ok(summary) =
                TreeAttrSummary::from_wc_records_with_delta(records, Some(entry_delta))
        {
            attr_summaries.push((stored.change.tree.clone(), summary));
        }
    }
    let entries = if retention.entries {
        let mut flat = FlatEntries::from_wc_records(records);
        if !entry_delta.is_empty() {
            flat.apply_entry_delta(entry_delta);
        }
        Some(flat)
    } else {
        None
    };
    if check_portability && !added_paths.is_empty() {
        let added_slices: Vec<&[u8]> = added_paths.iter().map(Vec::as_slice).collect();
        let warnings = match entries.as_ref() {
            Some(flat) => portability_warnings_for_added(root, &added_slices, flat),
            None => portability_warnings_for_added_from_records(
                root,
                &added_slices,
                records,
                entry_delta,
            ),
        };
        for (path, problem) in warnings {
            report.warnings.push(Warning::Portability {
                path: path.to_vec(),
                problem,
            });
        }
    }
    let (changed, created, snap_view_id, snap_view, snap_wc) = match changed_parts {
        Some(s) => (
            Some((s.view.clone(), s.rev)),
            s.created,
            s.view_id,
            s.view,
            s.change,
        ),
        None => (None, Vec::new(), view_id, view, old_rev),
    };
    let snapshot_tree = retention
        .retains_snapshot_tree()
        .then(|| SnapshotTreeState {
            view_id: snap_view_id,
            view: snap_view,
            working_copy: snap_wc,
            entries,
            entries_directory_free: true,
            cached_trees: if retention.cached_trees {
                tree_cache.into_cached_trees()
            } else {
                CachedTrees::empty()
            },
            attr_summaries,
        });
    (changed, created, snapshot_tree)
}

/// Computes retained `TreeAttrSummary`s, optional `FlatEntries`, and
/// incremental portability warnings on the flattened slow path.
#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_slow_path_snapshot(
    root: &Path,
    retention: SnapshotRetention,
    check_portability: bool,
    base_tree_id: &ObjectId,
    mut old: FlatEntries,
    entry_delta: &BTreeMap<Vec<u8>, Option<Entry>>,
    added_paths: &[Vec<u8>],
    view_id: ObjectId,
    view: View,
    old_rev: Change,
    changed_parts: Option<StoredChangedView>,
    tree_cache: TreeCache<'_>,
    report: &mut SnapshotReport,
) -> (
    Option<(View, ObjectId)>,
    Vec<ObjectId>,
    Option<SnapshotTreeState>,
) {
    let mut attr_summaries = Vec::new();
    if retention.attr_summaries
        && let Ok(summary) = TreeAttrSummary::from_flat_entries(&old)
    {
        attr_summaries.push((base_tree_id.clone(), summary));
    }
    if (retention.entries || retention.attr_summaries || !added_paths.is_empty())
        && !entry_delta.is_empty()
    {
        old.apply_entry_delta(entry_delta);
    }
    if retention.attr_summaries
        && let Some(ref stored) = changed_parts
        && stored.change.tree != *base_tree_id
        && let Ok(summary) = TreeAttrSummary::from_flat_entries(&old)
    {
        attr_summaries.push((stored.change.tree.clone(), summary));
    }
    if check_portability && !added_paths.is_empty() {
        let added_slices: Vec<&[u8]> = added_paths.iter().map(Vec::as_slice).collect();
        for (path, problem) in portability_warnings_for_added(root, &added_slices, &old) {
            report.warnings.push(Warning::Portability {
                path: path.to_vec(),
                problem,
            });
        }
    }
    let (changed, created, snap_view_id, snap_view, snap_wc) = match changed_parts {
        Some(stored) => (
            Some((stored.view.clone(), stored.rev)),
            stored.created,
            stored.view_id,
            stored.view,
            stored.change,
        ),
        None => (None, Vec::new(), view_id, view, old_rev),
    };
    let snapshot_tree = retention
        .retains_snapshot_tree()
        .then(|| SnapshotTreeState {
            view_id: snap_view_id,
            view: snap_view,
            working_copy: snap_wc,
            entries: retention.entries.then_some(old),
            entries_directory_free: false,
            cached_trees: if retention.cached_trees {
                tree_cache.into_cached_trees()
            } else {
                CachedTrees::empty()
            },
            attr_summaries,
        });
    (changed, created, snapshot_tree)
}
