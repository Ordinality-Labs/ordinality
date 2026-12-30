//! Workspace-aware `View` and working-copy tree resolution for recorded agent runs.
//!
//! Runs may execute in the `default` workspace or in a linked secondary workspace
//! created with `ord workspace add`. These helpers resolve each run's actual
//! workspace working-copy revision and root tree instead of assuming
//! `View::default_working_copy()`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::metadata::RunMetadata;
use super::{classify_and_stat_change, op_belongs_to_run, FileChangeSummary};
use crate::error::CliError;
use crate::helpers::corrupt;
use crate::ops::{IndexedOp, OpIndex};
use crate::wc::tree::{TreeCache, TreeDiffEntry};

/// Resolves the root tree ID for the default working copy of `view_id`, caching
/// decoded results in `cache`.
pub(super) fn view_root_tree_cached(
    store: &dyn ObjectStore,
    view_id: &ObjectId,
    cache: &mut HashMap<ObjectId, ObjectId>,
) -> Result<ObjectId, CliError> {
    if let Some(tree_id) = cache.get(view_id) {
        return Ok(tree_id.clone());
    }
    let v = View::decode(&store.get(view_id)?).map_err(KernelError::from)?;
    let c = Change::decode(&store.get(v.default_working_copy())?).map_err(KernelError::from)?;
    cache.insert(view_id.clone(), c.tree.clone());
    Ok(c.tree)
}

/// Returns the working-copy revision ID for `workspace` in `view`, falling back
/// to `default` if the workspace is not registered in `view`.
pub(super) fn view_workspace_wc_rev<'a>(view: &'a View, workspace: &[u8]) -> &'a ObjectId {
    view.workspace(workspace)
        .unwrap_or_else(|| view.default_working_copy())
}

/// Resolves the root tree ID for `workspace` in `view_id`, caching decoded
/// results by `(view_id, workspace)`.
pub(super) fn view_workspace_tree_cached(
    store: &dyn ObjectStore,
    view_id: &ObjectId,
    workspace: &[u8],
    cache: &mut HashMap<(ObjectId, Vec<u8>), ObjectId>,
) -> Result<ObjectId, CliError> {
    let key = (view_id.clone(), workspace.to_vec());
    if let Some(tree_id) = cache.get(&key) {
        return Ok(tree_id.clone());
    }
    let view = View::decode(&store.get(view_id)?).map_err(KernelError::from)?;
    let wc_rev = view_workspace_wc_rev(&view, workspace);
    let change = Change::decode(&store.get(wc_rev)?).map_err(KernelError::from)?;
    cache.insert(key, change.tree.clone());
    Ok(change.tree)
}

/// Resolves the workspace name bytes in which an agent run executed.
///
/// Prefers `metadata.workspace_name` when present and registered in the run's end
/// view. Otherwise inspects operations belonging to the run to detect which
/// workspace's working-copy revision changed, preferring secondary workspaces
/// over `default` when detected. Falls back to [`View::DEFAULT_WORKSPACE`].
pub(super) fn resolve_run_workspace(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
    metadata: &RunMetadata,
) -> Result<Vec<u8>, CliError> {
    let end_view = View::decode(&store.get(&end.output_view)?).map_err(KernelError::from)?;
    if let Some(ws) = metadata.workspace_name.as_deref()
        && end_view.workspace(ws.as_bytes()).is_some()
    {
        return Ok(ws.as_bytes().to_vec());
    }

    let mut default_changed = false;
    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let Some(input_id) = op.input_view.as_ref() else {
            continue;
        };
        if input_id == &op.output_view {
            continue;
        }
        let before_view = View::decode(&store.get(input_id)?).map_err(KernelError::from)?;
        let after_view = View::decode(&store.get(&op.output_view)?).map_err(KernelError::from)?;
        for (ws_name, after_rev) in after_view.all_working_copies() {
            if before_view.workspace(ws_name) != Some(after_rev) {
                if ws_name != View::DEFAULT_WORKSPACE {
                    return Ok(ws_name.to_vec());
                }
                default_changed = true;
            }
        }
    }

    if default_changed {
        return Ok(View::DEFAULT_WORKSPACE.to_vec());
    }

    if let Some(start_input_id) = start.input_view.as_ref() {
        let start_view = View::decode(&store.get(start_input_id)?).map_err(KernelError::from)?;
        for (ws_name, after_rev) in end_view.all_working_copies() {
            if start_view.workspace(ws_name) != Some(after_rev)
                && ws_name != View::DEFAULT_WORKSPACE
            {
                return Ok(ws_name.to_vec());
            }
        }
    }

    Ok(View::DEFAULT_WORKSPACE.to_vec())
}

/// Every path changed by an Operation signed with the run's Agent_Key, or by
/// the run closed Operation, between the start and end inclusive, reusing a
/// shared [`TreeCache`] across operations and callers.
pub(crate) fn changed_by_run_with_cache(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
    tree_cache: &mut TreeCache<'_>,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let mut view_trees: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut paths = BTreeSet::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let input = op.input_view.as_ref().ok_or_else(|| corrupt(op.position))?;
        let before_tree = view_root_tree_cached(store, input, &mut view_trees)?;
        let after_tree = view_root_tree_cached(store, &op.output_view, &mut view_trees)?;
        tree_cache.diff_paths_into(&before_tree, &after_tree, &mut paths)?;
    }
    Ok(paths)
}

/// Aggregates net per-file actions (`A`/`M`/`D`) and line diffstats across all
/// operations belonging to an agent run within `workspace`.
pub(super) fn changed_summary_by_run_in_workspace(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
    workspace: &[u8],
    tree_cache: &mut TreeCache<'_>,
) -> Result<Vec<FileChangeSummary>, CliError> {
    let mut view_trees: HashMap<(ObjectId, Vec<u8>), ObjectId> = HashMap::new();
    let mut aggregated: BTreeMap<Vec<u8>, TreeDiffEntry> = BTreeMap::new();

    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let input = op.input_view.as_ref().ok_or_else(|| corrupt(op.position))?;
        let before_tree = view_workspace_tree_cached(store, input, workspace, &mut view_trees)?;
        let after_tree =
            view_workspace_tree_cached(store, &op.output_view, workspace, &mut view_trees)?;
        tree_cache.diff_entries_into(&before_tree, &after_tree, &mut |path, diff| {
            aggregated
                .entry(path)
                .and_modify(|existing| {
                    existing.new = diff.new.clone();
                })
                .or_insert(diff);
        })?;
    }

    let mut summaries = Vec::with_capacity(aggregated.len());
    for (path, diff) in aggregated {
        let (action, stat) = classify_and_stat_change(store, &diff)?;
        summaries.push(FileChangeSummary { path, action, stat });
    }
    Ok(summaries)
}
