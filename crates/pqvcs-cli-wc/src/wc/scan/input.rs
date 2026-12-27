//! Read-only traversal inputs (`ScanInput`) and path-scope classification
//! (`ScopeMatch`) shared across coordinator and parallel worker threads during
//! working-copy scanning.

use std::collections::{BTreeSet, HashSet};

use crate::wc::portable::NameFolding;
use crate::wc::state::{PathState, WcState};

use super::old_tree::OldTree;
use super::paths::{folded_path_key, under};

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
}
