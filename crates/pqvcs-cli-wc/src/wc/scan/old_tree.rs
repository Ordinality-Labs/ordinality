//! Read-only view over the previous working-copy tree (`FlatEntries` or
//! synchronized `WcRecords`) plus shared view-persistence helper for `scan`.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::tree::tree_stats_from_sorted_leaf_paths;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::state::{Entry, FlatEntries, WcRecords, WcState};
use crate::wc::tree::TreeCache;

/// View over the previous working-copy tree entries: either a freshly
/// flattened [`FlatEntries`] or a synchronized [`WcRecords`] on the delta-only
/// fast path.
#[derive(Clone, Copy)]
pub(super) enum OldTree<'a> {
    Flattened(&'a FlatEntries),
    State(&'a WcRecords),
}

impl<'a> OldTree<'a> {
    pub(super) fn len(self) -> usize {
        match self {
            Self::Flattened(f) => f.len(),
            Self::State(r) => r.len(),
        }
    }

    pub(super) fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub(super) fn index_of(self, path: &[u8]) -> Option<usize> {
        match self {
            Self::Flattened(f) => f.index_of(path),
            Self::State(r) => r.index_of(path).filter(|&idx| {
                r.get_index(idx)
                    .is_some_and(|(_, rec)| rec.state.entry_ref().is_some())
            }),
        }
    }

    pub(super) fn contains_key(self, path: &[u8]) -> bool {
        self.index_of(path).is_some()
    }

    pub(super) fn get_ref(self, path: &[u8]) -> Option<(EntryKind, &'a ObjectId)> {
        match self {
            Self::Flattened(f) => f.get(path).map(|e| (e.kind, &e.target)),
            Self::State(r) => r.get(path).and_then(|rec| rec.state.entry_ref()),
        }
    }

    pub(super) fn get_index_ref(self, idx: usize) -> Option<(&'a [u8], EntryKind, &'a ObjectId)> {
        match self {
            Self::Flattened(f) => f.get_index(idx).map(|(p, e)| (p, e.kind, &e.target)),
            Self::State(r) => r
                .get_index(idx)
                .and_then(|(p, rec)| rec.state.entry_ref().map(|(k, t)| (p, k, t))),
        }
    }

    pub(super) fn descendant_indices(self, path: &[u8]) -> Range<usize> {
        match self {
            Self::Flattened(f) => f.descendant_indices(path),
            Self::State(r) => r.descendant_indices(path),
        }
    }

    pub(super) fn for_each_under(
        self,
        prefix: &[u8],
        mut f: impl FnMut(&'a [u8], EntryKind, &'a ObjectId),
    ) {
        if prefix.is_empty() {
            for idx in 0..self.len() {
                if let Some((path, kind, target)) = self.get_index_ref(idx) {
                    f(path, kind, target);
                }
            }
            return;
        }
        if let Some(idx) = self.index_of(prefix)
            && let Some((path, kind, target)) = self.get_index_ref(idx)
        {
            f(path, kind, target);
        }
        for idx in self.descendant_indices(prefix) {
            if let Some((path, kind, target)) = self.get_index_ref(idx) {
                f(path, kind, target);
            }
        }
    }

    pub(super) fn any_nondirectory_under(self, path: &[u8]) -> bool {
        match self {
            Self::Flattened(f) => f.any_under(path, |e| e.kind != EntryKind::Directory),
            Self::State(r) => r.any_under(path, |rec| {
                rec.state
                    .entry_ref()
                    .is_some_and(|(k, _)| k != EntryKind::Directory)
            }),
        }
    }
}

/// Encodes and stores the updated working-copy `Change` and `View` when a scan
/// produced a new root `Tree`.
pub(super) fn store_changed_view(
    repo: &Repo,
    scan_store: &dyn ObjectStore,
    view: &View,
    ws_rev: &ObjectId,
    old_rev: &Change,
    root: ObjectId,
    change_time: Option<u64>,
) -> Result<(ObjectId, View, ObjectId, Change), CliError> {
    let change = Change {
        id: old_rev.id,
        parents: old_rev.parents.clone(),
        predecessors: vec![ws_rev.clone()],
        tree: root,
        description: old_rev.description.clone(),
        time: change_time.unwrap_or_else(|| SystemClock.now()),
    };
    let rev = scan_store.put(&change.encode()?)?;
    let new_view = repo.with_workspace_revision(view, rev.clone())?;
    let new_view_id = scan_store.put(&new_view.encode()?)?;
    Ok((new_view_id, new_view, rev, change))
}

/// Collects submodule paths from a synchronized [`WcState`] without decoding
/// any directory `Tree` objects.
pub(super) fn collect_fast_opaque(old_state: &WcState) -> Vec<Vec<u8>> {
    if !old_state.has_submodules() {
        return Vec::new();
    }
    old_state
        .records
        .iter()
        .filter(|(_, rec)| {
            rec.state
                .entry_ref()
                .is_some_and(|(kind, _)| kind == EntryKind::Submodule)
        })
        .map(|(path, _)| path.to_vec())
        .collect()
}

/// Seeds [`TreeCache`] with verified [`TreeStats`] for `base_tree` on the
/// delta-only fast path, avoiding a full subtree traversal in `patch_tree`.
pub(super) fn seed_fast_path_tree_stats(
    tree_cache: &mut TreeCache<'_>,
    old_state: &WcState,
    base_tree: &ObjectId,
) -> Result<(), CliError> {
    if let Some(stats) = old_state.base_tree_stats {
        tree_cache.seed_stats(base_tree.clone(), stats);
    } else if tree_cache.cached_root_stats(base_tree).is_none() {
        let derived = tree_stats_from_sorted_leaf_paths(
            old_state
                .records
                .iter()
                .filter_map(|(path, rec)| rec.state.entry_ref().map(|_| path)),
        )?;
        tree_cache.seed_stats(base_tree.clone(), derived);
    }
    Ok(())
}

/// Loads `(FlatEntries, opaque)` for `base_tree_id`, deriving directly from
/// `old_state.records` when synchronized with `base_tree_id`, deriving
/// incrementally via [`derive_flat_entries_from_diff`] when synchronized with
/// a different `prev_tree`, or falling back to [`TreeCache::flatten_entries`]
/// otherwise.
pub(super) fn load_old_entries(
    tree_cache: &mut TreeCache<'_>,
    old_state: &WcState,
    base_tree_id: &ObjectId,
) -> Result<(FlatEntries, Vec<Vec<u8>>), CliError> {
    if old_state.can_derive_flat_entries(base_tree_id) {
        let old = FlatEntries::from_wc_records(&old_state.records);
        let opaque = collect_fast_opaque(old_state);
        seed_fast_path_tree_stats(tree_cache, old_state, base_tree_id)?;
        return Ok((old, opaque));
    }
    if let Some(prev_tree) = old_state.base_tree.as_ref()
        && prev_tree != base_tree_id
        && old_state.can_derive_flat_entries(prev_tree)
    {
        let (old, opaque) =
            derive_flat_entries_from_diff(tree_cache, old_state, prev_tree, base_tree_id)?;
        if tree_cache.cached_root_stats(base_tree_id).is_none()
            && !opaque
                .iter()
                .any(|p| old.get(p).is_some_and(|e| e.kind == EntryKind::Directory))
            && let Ok(derived) = tree_stats_from_sorted_leaf_paths(old.iter().map(|(path, _)| path))
        {
            tree_cache.seed_stats(base_tree_id.clone(), derived);
        }
        return Ok((old, opaque));
    }
    let mut old = FlatEntries::new();
    let mut opaque = Vec::new();
    // Empty-directory markers can carry Git foreign-only structure that the
    // filesystem scan cannot observe; keep them as opaque entries.
    tree_cache.flatten_entries(
        base_tree_id,
        &mut old,
        Some(&mut opaque),
        crate::wc::tree::EmptyDirs::Keep,
    )?;
    Ok((old, opaque))
}

/// Derives `(FlatEntries, opaque)` for `base_tree_id` by applying the
/// structural diff from `prev_tree` onto
/// [`FlatEntries::from_wc_records`]`(&old_state.records)`, avoiding a full
/// repository `flatten_entries` walk when `old_state` is synchronized with
/// `prev_tree`.
pub(super) fn derive_flat_entries_from_diff(
    tree_cache: &mut TreeCache<'_>,
    old_state: &WcState,
    prev_tree: &ObjectId,
    base_tree_id: &ObjectId,
) -> Result<(FlatEntries, Vec<Vec<u8>>), CliError> {
    let diff = tree_cache.diff_trees(prev_tree, base_tree_id)?;
    let mut old = FlatEntries::from_wc_records(&old_state.records);
    let mut opaque_paths: Option<BTreeSet<Vec<u8>>> = old_state
        .has_submodules()
        .then(|| collect_fast_opaque(old_state).into_iter().collect());
    let mut delta: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    for (path, entry) in diff {
        let is_opaque = entry
            .new
            .as_ref()
            .is_some_and(|e| matches!(e.kind, EntryKind::Directory | EntryKind::Submodule));
        if is_opaque {
            opaque_paths
                .get_or_insert_with(BTreeSet::new)
                .insert(path.clone());
        } else if let Some(set) = opaque_paths.as_mut() {
            set.remove(&path);
        }
        delta.insert(path, entry.new);
    }
    old.apply_entry_delta(&delta);
    let opaque = opaque_paths
        .map(|set| set.into_iter().collect())
        .unwrap_or_default();
    Ok((old, opaque))
}

/// Collects newly added paths from `entry_delta` for portability checking.
pub(super) fn collect_added_paths(
    check_portability: bool,
    entry_delta: &std::collections::BTreeMap<Vec<u8>, Option<crate::wc::state::Entry>>,
    old: OldTree<'_>,
) -> Vec<Vec<u8>> {
    if !check_portability || entry_delta.is_empty() {
        return Vec::new();
    }
    entry_delta
        .iter()
        .filter(|(path, entry)| entry.is_some() && !old.contains_key(path.as_slice()))
        .map(|(path, _)| path.clone())
        .collect()
}
