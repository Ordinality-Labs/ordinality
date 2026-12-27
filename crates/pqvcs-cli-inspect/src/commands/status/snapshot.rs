//! Snapshot tree state reuse for `ord status`.

use std::collections::BTreeSet;

use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::RescueItem;
use crate::commands::integrate::load_change;
use crate::commands::log::prefix;
use crate::commands::BridgeContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::term::CHANGE_PREFIX;
use crate::wc::state::FlatEntries;
use crate::wc::tree::{EmptyDirs, TreeCache};

pub(super) struct ResolvedStatusSnapshot<'a> {
    pub(super) view: View,
    pub(super) change: Change,
    pub(super) cache: TreeCache<'a>,
    pub(super) current_entries: FlatEntries,
}

pub(super) fn resolve_status_snapshot<'a>(
    repo: &Repo,
    store: &'a dyn ObjectStore,
    idx: &OpIndex,
    view_override: Option<View>,
    tree_override: Option<&pqvcs_kernel::hash::ObjectId>,
    bridge: &mut BridgeContext,
) -> Result<ResolvedStatusSnapshot<'a>, CliError> {
    let view = match view_override {
        Some(view) => view,
        None => {
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "status needs the init operation first",
            ))?;
            if tree_override.is_none()
                && let Some(snapshot) = bridge
                    .take_snapshot_tree()
                    .filter(|snapshot| snapshot.view_id == *view_id)
            {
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
                return Ok(ResolvedStatusSnapshot {
                    view: snapshot.view,
                    change: snapshot.working_copy,
                    cache,
                    current_entries: entries,
                });
            }
            load_view(store, view_id)?
        }
    };
    let change = load_change(store, repo.workspace_working_copy(&view)?)?;
    let effective_tree = tree_override.unwrap_or(&change.tree);
    let mut cache = TreeCache::new(store);
    let mut current_entries = FlatEntries::new();
    cache.flatten_entries(effective_tree, &mut current_entries, None, EmptyDirs::Omit)?;
    Ok(ResolvedStatusSnapshot {
        view,
        change,
        cache,
        current_entries,
    })
}

pub(super) fn rescue_items(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    cache: &mut TreeCache<'_>,
) -> Result<Vec<RescueItem>, CliError> {
    let mut out = Vec::new();
    for op in idx.ops().iter().filter(|op| op.op_type == op_type::RESCUE) {
        for revision in &op.created {
            let change = load_change(store, revision)?;
            let count = match &op.input_view {
                Some(input_view) => {
                    let before_view = load_view(store, input_view)?;
                    let before_wc = repo
                        .workspace_working_copy(&before_view)
                        .unwrap_or(&before_view.working_copy);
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
