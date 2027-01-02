//! Guarded status item collectors for `ord status`.

use std::path::Path;

use pqvcs_cli_core::wc::portable::portability_warnings;
use pqvcs_cli_git::git::lfs;
use pqvcs_cli_git::git::promisor::PromisorEquivalence;
use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, MultiConflict, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::attributes::LazyStatusAttributes;
use super::bisect::BisectStatus;
use super::{
    changed_paths_from_diff, ConflictItem, GitObservation, LfsMissingItem, PathChange,
    PathChangeKind, PathReason, PortabilityItem, SubmoduleItem,
};
use crate::commands::context::effective_active_branch;
use crate::commands::log::prefix;
use crate::error::CliError;
use crate::git::submodule;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::conflict;
use crate::wc::state::{FlatEntries, PathState, WcState};
use crate::wc::tree::TreeCache;

pub(super) fn resolve_active_branch(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    change: &Change,
    git: Option<&GitObservation>,
) -> Option<Vec<u8>> {
    match git {
        Some(GitObservation::Active { state, .. }) => match &state.head {
            HeadState::Attached(name) | HeadState::Unborn(name) => {
                let branch = name
                    .strip_prefix(b"refs/heads/")
                    .map_or(name.as_slice(), |branch| branch);
                (!branch.is_empty()).then(|| branch.to_vec())
            }
            HeadState::Detached(_) => None,
        },
        Some(GitObservation::Unavailable(_) | GitObservation::OwnershipRefused(_)) => {
            effective_active_branch(repo, store, idx, view, change, true)
        }
        None => effective_active_branch(repo, store, idx, view, change, false),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_changes(
    repo: &Repo,
    cache: &mut TreeCache<'_>,
    bisect: Option<&BisectStatus>,
    bisect_tree_override: Option<&ObjectId>,
    change_tree: &ObjectId,
    parent_tree_id: Option<&ObjectId>,
    lazy_attrs: Option<&mut LazyStatusAttributes<'_>>,
    current_entries: Option<&FlatEntries>,
) -> Result<Vec<PathChange>, CliError> {
    if let Some(active) = bisect {
        let on_disk_tree = bisect_tree_override.unwrap_or(change_tree);
        if on_disk_tree == &active.checked_out_tree {
            return Ok(Vec::new());
        }
        let diff = cache.diff_trees(&active.checked_out_tree, on_disk_tree)?;
        let mut equiv = PromisorEquivalence::new(
            repo,
            cache.store(),
            Some(active.checked_out_tree.clone()),
            Some(on_disk_tree.clone()),
        );
        return changed_paths_from_diff(cache, diff, lazy_attrs, Some(&mut equiv));
    }
    match parent_tree_id {
        Some(parent_id) if parent_id == change_tree => Ok(Vec::new()),
        Some(parent_id) => {
            let diff = cache.diff_trees(parent_id, change_tree)?;
            let mut equiv = PromisorEquivalence::new(
                repo,
                cache.store(),
                Some(parent_id.clone()),
                Some(change_tree.clone()),
            );
            changed_paths_from_diff(cache, diff, lazy_attrs, Some(&mut equiv))
        }
        None => Ok(current_entries
            .map(|entries| {
                entries
                    .keys()
                    .map(|path| PathChange {
                        path: path.to_vec(),
                        kind: PathChangeKind::Added,
                    })
                    .collect()
            })
            .unwrap_or_default()),
    }
}

pub(super) fn collect_conflicts(
    store: &dyn ObjectStore,
    entries: &FlatEntries,
) -> Result<Vec<ConflictItem>, CliError> {
    let mut conflicts = Vec::new();
    for (path, entry) in entries
        .iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
    {
        let conflict =
            MultiConflict::decode_any(&store.get(&entry.target)?).map_err(KernelError::from)?;
        let summary = conflict::summarize_multi(store, &conflict)?;
        let (current_label, base_label, other_label) = conflict::side_labels(summary.origin);
        conflicts.push(ConflictItem {
            path: path.to_vec(),
            kind: summary.kind.as_str(),
            origin: conflict::origin_label(summary.origin),
            is_multi_sided: summary.is_multi_sided(),
            sides_count: summary.adds.len(),
            bases_count: summary.bases.len(),
            current_label,
            base_label,
            other_label,
            current_kind: summary.current.kind_name,
            base_kind: summary.after.kind_name,
            other_kind: summary.before.kind_name,
        });
    }
    Ok(conflicts)
}

pub(super) fn collect_portability(root: &Path, entries: &FlatEntries) -> Vec<PortabilityItem> {
    let tree_paths: Vec<&[u8]> = entries.keys().collect();
    portability_warnings(root, &tree_paths)
        .into_iter()
        .map(|(path, problem)| PortabilityItem {
            path: path.to_vec(),
            reason: problem.reason(),
        })
        .collect()
}

pub(super) fn collect_unmaterialized(state: &WcState) -> Vec<PathReason> {
    state
        .records
        .iter()
        .filter_map(|(path, record)| match &record.state {
            PathState::Unmaterialized { reason, .. } => Some(PathReason {
                path: path.to_vec(),
                reason: reason.clone(),
            }),
            _ => None,
        })
        .collect()
}

pub(super) fn collect_pending(state: &WcState) -> Vec<PathReason> {
    state
        .records
        .iter()
        .filter_map(|(path, record)| match &record.state {
            PathState::Pending { reason, .. } => Some(PathReason {
                path: path.to_vec(),
                reason: reason.clone(),
            }),
            _ => None,
        })
        .collect()
}

pub(super) fn collect_submodules(
    store: &dyn ObjectStore,
    root: &Path,
    entries: &FlatEntries,
) -> Result<Vec<SubmoduleItem>, CliError> {
    Ok(submodule::report(store, root, entries.iter())?
        .into_iter()
        .filter(|state| {
            !matches!(
                &state.worktree,
                submodule::SubmoduleWorktree::At(head) if *head == state.recorded
            )
        })
        .map(|state| SubmoduleItem {
            description: state.describe(),
            path: state.path,
        })
        .collect())
}

pub(super) fn collect_lfs_missing(
    repo: &Repo,
    store: &dyn ObjectStore,
    entries: &FlatEntries,
    lazy_attrs: &mut LazyStatusAttributes<'_>,
) -> Result<Vec<LfsMissingItem>, CliError> {
    let Some((attrs, config)) = lazy_attrs.get_for_lfs(store)? else {
        return Ok(Vec::new());
    };
    if !attrs.has_lfs_filter() {
        return Ok(Vec::new());
    }
    let lfs_git_dir = crate::git::colocate::resolve_git_dirs(repo.root())
        .map(|d| d.common_dir)
        .unwrap_or_else(|_| repo.root().join(".git"));
    let storage_dir = lfs::storage_dir(&lfs_git_dir, repo.root(), config.lfs_storage.as_deref());
    Ok(
        lfs::missing_objects_in(store, &storage_dir, entries.iter(), attrs)?
            .into_iter()
            .map(|item| LfsMissingItem {
                oid_prefix: prefix(&item.pointer.oid, 12).to_owned(),
                size: item.pointer.size,
                path: item.path,
            })
            .collect(),
    )
}
