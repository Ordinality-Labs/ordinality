//! Read-only view over the previous working-copy tree (`FlatEntries` or
//! synchronized `WcRecords`) plus shared view-persistence helper for `scan`.

use std::ops::Range;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::state::{FlatEntries, WcRecords};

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

/// Encodes and optionally stores the updated working-copy `Change` and `View`
/// when a scan produced a new root `Tree`.
#[allow(clippy::too_many_arguments)]
pub(super) fn store_changed_view(
    repo: &Repo,
    scan_store: &dyn ObjectStore,
    view: &View,
    ws_rev: &ObjectId,
    old_rev: &Change,
    root: ObjectId,
    change_time: Option<u64>,
    persist_snapshot_records: bool,
) -> Result<(ObjectId, View, ObjectId, Change), CliError> {
    let change = Change {
        id: old_rev.id,
        parents: old_rev.parents.clone(),
        predecessors: vec![ws_rev.clone()],
        tree: root,
        description: old_rev.description.clone(),
        time: change_time.unwrap_or_else(|| SystemClock.now()),
    };
    let encoded_change = change.encode()?;
    let rev = if persist_snapshot_records {
        scan_store.put(&encoded_change)?
    } else {
        ObjectId::of_encoded(repo.config().hash, &encoded_change)
    };
    let new_view = repo.with_workspace_revision(view, rev.clone())?;
    let encoded_view = new_view.encode()?;
    let new_view_id = if persist_snapshot_records {
        scan_store.put(&encoded_view)?
    } else {
        ObjectId::of_encoded(repo.config().hash, &encoded_view)
    };
    Ok((new_view_id, new_view, rev, change))
}

/// Collects submodule paths from a synchronized [`WcState`] without decoding
/// any directory `Tree` objects.
pub(super) fn collect_fast_opaque(old_state: &crate::wc::state::WcState) -> Vec<Vec<u8>> {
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
