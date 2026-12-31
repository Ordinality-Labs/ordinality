//! Read-only traversal inputs (`ScanInput`) and path-scope classification
//! (`ScopeMatch`) shared across coordinator and parallel worker threads during
//! working-copy scanning.

use std::collections::{BTreeSet, HashSet};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::portable::NameFolding;
use crate::wc::state::{PathState, WcRecord, WcState};

use super::old_tree::OldTree;
use super::paths::{folded_path_key, under};

/// Timestamp selection for a working-copy scan's newly encoded `Change`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScanTimestamp {
    /// Use the current wall-clock time (`SystemClock::now`).
    Now,
    /// Use an explicit caller-supplied timestamp.
    Explicit(u64),
    /// Reuse `old_rev.time` after decoding the persisted working-copy `Change`.
    PreserveExisting,
}

impl ScanTimestamp {
    pub(super) const fn from_optional(change_time: Option<u64>) -> Self {
        match change_time {
            Some(t) => Self::Explicit(t),
            None => Self::Now,
        }
    }

    pub(super) const fn resolve(self, old_rev_time: u64) -> Option<u64> {
        match self {
            Self::Now => None,
            Self::Explicit(t) => Some(t),
            Self::PreserveExisting => Some(old_rev_time),
        }
    }
}

/// How working-copy scans obtain the starting [`View`].
#[derive(Clone, Copy)]
pub(super) enum ExplicitView<'a> {
    /// Load `idx.current_view()` from `scan_store` and validate `.ord/wc-rev`.
    LoadCurrent,
    /// Reuse an already-decoded persisted `View` while still validating
    /// `.ord/wc-rev` via [`Repo::checked_workspace_working_copy`].
    Checked {
        view_id: &'a ObjectId,
        view: &'a View,
    },
    /// Use a staged `View` not yet reflected in `.ord/wc-rev` (skips the
    /// `.ord/wc-rev` check).
    Staged {
        view_id: &'a ObjectId,
        view: &'a View,
    },
}

impl ExplicitView<'_> {
    pub(super) fn resolve(
        self,
        repo: &Repo,
        idx: &OpIndex,
        scan_store: &dyn ObjectStore,
    ) -> Result<(ObjectId, View, ObjectId), CliError> {
        match self {
            Self::Staged { view_id, view } => {
                let ws_rev = repo.workspace_working_copy(view)?.clone();
                Ok((view_id.clone(), view.clone(), ws_rev))
            }
            Self::Checked { view_id, view } => {
                let ws_rev = repo.checked_workspace_working_copy(view)?.clone();
                Ok((view_id.clone(), view.clone(), ws_rev))
            }
            Self::LoadCurrent => {
                let view_id = idx
                    .current_view()
                    .cloned()
                    .ok_or(KernelError::InvalidParams(
                        "snapshot needs the init operation first",
                    ))?;
                let view = View::decode(&scan_store.get(&view_id)?).map_err(KernelError::from)?;
                let ws_rev = repo.checked_workspace_working_copy(&view)?.clone();
                Ok((view_id, view, ws_rev))
            }
        }
    }
}

/// Result of looking up a single path across `ScanInput::old` and
/// `ScanInput::old_state.records`.
#[derive(Clone, Copy)]
pub(super) struct EntryLookup<'a> {
    pub(super) old_idx: Option<usize>,
    pub(super) old_entry: Option<(EntryKind, &'a ObjectId)>,
    pub(super) rec_idx: Option<usize>,
    pub(super) old_rec: Option<&'a WcRecord>,
}

/// Relationship of a candidate path to [`ScanInput::path_scope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScopeMatch {
    /// Outside `path_scope` and not an ancestor of any scoped path.
    Outside,
    /// Proper ancestor of at least one scoped path (descend only if directory).
    AncestorOnly,
    /// Matches or lies beneath at least one scoped path (scan normally).
    InScope,
}

/// Read-only traversal inputs shared across coordinator and parallel worker
/// threads during working-copy scanning.
pub(super) struct ScanInput<'a> {
    pub(super) max_new: u64,
    pub(super) include: &'a [Vec<u8>],
    /// Optional walk scope limiting filesystem traversal to matching paths and
    /// their ancestor directories (empty means walk the entire repository).
    /// Separate from `include` so `max_new_file_size` is never bypassed.
    pub(super) path_scope: Vec<Vec<u8>>,
    /// Folded keys of `path_scope` when `folding.any()` is true.
    pub(super) scope_folded: Vec<Vec<u8>>,
    /// The Working_Copy_Change's Tree, by path (flattened or from `old_state.records`).
    pub(super) old: OldTree<'a>,
    pub(super) old_state: &'a WcState,
    pub(super) started: u64,
    /// Whether plain files written for symlinks read back as symlinks.
    pub(super) symlinks_as_files: bool,
    /// How names compare on the working copy's volume.
    pub(super) folding: NameFolding,
    /// Paths kept from the previous Tree without reading disk (Git sparse
    /// checkout skip-worktree paths and targeted conflict paths preserved for
    /// `ord resolve`).
    pub(super) skip_paths: BTreeSet<Vec<u8>>,
    /// Folded keys of `skip_paths` when `folding.any()` is true.
    pub(super) skip_folded: BTreeSet<Vec<u8>>,
    /// Special paths (`opaque` submodules and `Unmaterialized`, `Pending`, or
    /// unwritten `ConflictWritten` records) whose on-disk presence `add_back`
    /// queries via `seen`.
    pub(super) watch_seen: HashSet<&'a [u8]>,
    #[cfg(test)]
    pub(super) lookup_binary_searches: AtomicUsize,
}

impl<'a> ScanInput<'a> {
    pub(super) fn has_path_scope(&self) -> bool {
        !self.path_scope.is_empty()
    }

    pub(super) fn scope_match(&self, path: &[u8]) -> ScopeMatch {
        if self.path_scope.is_empty() {
            return ScopeMatch::InScope;
        }
        if self.folding.any() {
            let folded = folded_path_key(self.folding, path);
            let mut ancestor = false;
            for scope in &self.scope_folded {
                if under(&folded, scope) {
                    return ScopeMatch::InScope;
                }
                if under(scope, &folded) {
                    ancestor = true;
                }
            }
            if ancestor {
                ScopeMatch::AncestorOnly
            } else {
                ScopeMatch::Outside
            }
        } else {
            let mut ancestor = false;
            for scope in &self.path_scope {
                if under(path, scope) {
                    return ScopeMatch::InScope;
                }
                if under(scope, path) {
                    ancestor = true;
                }
            }
            if ancestor {
                ScopeMatch::AncestorOnly
            } else {
                ScopeMatch::Outside
            }
        }
    }

    pub(super) fn in_path_scope(&self, path: &[u8]) -> bool {
        self.scope_match(path) == ScopeMatch::InScope
    }

    /// Whether `path` matches a skip-worktree or preserved-conflict entry
    /// (exact or under the volume's `NameFolding`).
    pub(super) fn is_skipped(&self, path: &[u8]) -> bool {
        if self.skip_paths.is_empty() {
            return false;
        }
        if self.skip_paths.contains(path) {
            return true;
        }
        self.folding.any()
            && self
                .skip_folded
                .contains(&folded_path_key(self.folding, path))
    }

    /// Whether the Working_Copy_Change's Tree has a non-directory entry at
    /// `path` or below, or WC_State has a Checkout record there (a Pending_Path
    /// that Checkout wanted removed has no entry, but must still be looked at).
    pub(super) fn tracked_under(&self, path: &[u8]) -> bool {
        self.old.any_nondirectory_under(path)
            || self
                .old_state
                .records
                .any_under(path, |r| !matches!(r.state, PathState::Normal(_)))
    }

    /// Whether `path` is watched for `seen` tracking.
    pub(super) fn is_watched(&self, path: &[u8]) -> bool {
        !self.watch_seen.is_empty() && self.watch_seen.contains(path)
    }

    /// Looks up `path` in both `self.old` and `self.old_state.records`.
    ///
    /// When `self.old` is [`OldTree::State`] pointing to `self.old_state.records`,
    /// performs a single binary search over `records` and derives all four fields
    /// together. Falls back to separate lookups when `self.old` is
    /// [`OldTree::Flattened`].
    pub(super) fn lookup_entry(&self, path: &[u8]) -> EntryLookup<'a> {
        if let OldTree::State(records) = self.old
            && std::ptr::eq(records, &self.old_state.records)
        {
            #[cfg(test)]
            self.lookup_binary_searches.fetch_add(1, Ordering::Relaxed);
            let rec_idx = records.index_of(path);
            let old_rec = rec_idx.and_then(|i| records.get_index(i).map(|(_, r)| r));
            let old_entry = old_rec.and_then(|r| r.state.entry_ref());
            let old_idx = old_entry.and(rec_idx);
            return EntryLookup {
                old_idx,
                old_entry,
                rec_idx,
                old_rec,
            };
        }
        #[cfg(test)]
        self.lookup_binary_searches.fetch_add(2, Ordering::Relaxed);
        let old_idx = self.old.index_of(path);
        let old_entry = old_idx.and_then(|i| self.old.get_index_ref(i).map(|(_, k, t)| (k, t)));
        let rec_idx = self.old_state.records.index_of(path);
        let old_rec = rec_idx.and_then(|i| self.old_state.records.get_index(i).map(|(_, r)| r));
        EntryLookup {
            old_idx,
            old_entry,
            rec_idx,
            old_rec,
        }
    }

    /// Reconstructs an [`EntryLookup`] from previously resolved indices without
    /// repeating binary searches over `self.old` or `self.old_state.records`.
    pub(super) fn lookup_from_indices(
        &self,
        old_idx: Option<usize>,
        rec_idx: Option<usize>,
    ) -> EntryLookup<'a> {
        let old_entry = old_idx.and_then(|i| self.old.get_index_ref(i).map(|(_, k, t)| (k, t)));
        let old_rec = rec_idx.and_then(|i| self.old_state.records.get_index(i).map(|(_, r)| r));
        EntryLookup {
            old_idx,
            old_entry,
            rec_idx,
            old_rec,
        }
    }
}
