//! Snapshot tree state reuse for `ord status`.

use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::integrate::load_change;
use crate::commands::BridgeContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::state::{FlatEntries, WcState};
use crate::wc::tree::{EmptyDirs, SnapshotTreeState, TreeCache};

pub(super) struct ResolvedStatusSnapshot<'a> {
    pub(super) view: View,
    pub(super) change: Change,
    pub(super) cache: TreeCache<'a>,
    pub(super) current_entries: FlatEntries,
}

pub(super) fn read_only_bridge(
    state: WcState,
    snapshot_tree: Option<SnapshotTreeState>,
) -> BridgeContext {
    let mut bridge = BridgeContext::default();
    if let Some(tree) = snapshot_tree {
        bridge.set_snapshot_tree(tree);
    }
    bridge.set_wc_state(state);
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
    Ok(ResolvedStatusSnapshot {
        view: snapshot.view,
        change: snapshot.working_copy,
        cache,
        current_entries: entries,
    })
}

pub(super) fn resolve_status_snapshot<'a>(
    repo: &Repo,
    store: &'a dyn ObjectStore,
    idx: &OpIndex,
    view_override: Option<View>,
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
            if let Some(snapshot) = bridge
                .take_snapshot_tree()
                .filter(|snapshot| snapshot.view_id == *view_id)
            {
                return finish_reused_snapshot(store, snapshot);
            }
            load_view(store, view_id)?
        }
    };
    let change = load_change(store, repo.workspace_working_copy(&view)?)?;
    let mut cache = TreeCache::new(store);
    let current_entries = if let Some(state) = bridge
        .wc_state()
        .filter(|state| state.can_derive_flat_entries(&change.tree))
    {
        FlatEntries::from_wc_records(&state.records)
    } else {
        let mut entries = FlatEntries::new();
        cache.flatten_entries(&change.tree, &mut entries, None, EmptyDirs::Omit)?;
        entries
    };
    Ok(ResolvedStatusSnapshot {
        view,
        change,
        cache,
        current_entries,
    })
}
