//! Owned snapshot tree-state handoff types shared between working-copy scan
//! and downstream command phases (such as `ord status`).

use std::collections::BTreeMap;
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::state::Entry;
use crate::wc::tree::{BoundedLruMap, TreeCache};

/// Owned, LRU-bounded decoded [`Tree`] cache exported from [`super::tree::TreeCache`]
/// for reuse across phases of a single command invocation.
#[derive(Clone)]
pub struct CachedTrees {
    pub(super) trees: BoundedLruMap<Option<Rc<Tree>>>,
}

impl CachedTrees {
    /// Number of cached [`Tree`] entries currently retained.
    pub fn len(&self) -> usize {
        self.trees.len()
    }

    /// Whether no decoded [`Tree`] entries are currently retained.
    pub fn is_empty(&self) -> bool {
        self.trees.len() == 0
    }

    /// Maximum entry capacity enforced by the underlying LRU map.
    pub fn max_entries(&self) -> usize {
        self.trees.max_entries
    }
}

impl std::fmt::Debug for CachedTrees {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedTrees")
            .field("len", &self.trees.len())
            .field("max_entries", &self.trees.max_entries)
            .finish()
    }
}

impl PartialEq for CachedTrees {
    fn eq(&self, other: &Self) -> bool {
        self.trees.max_entries == other.trees.max_entries
            && self.trees.entries.len() == other.trees.entries.len()
            && self.trees.entries.iter().all(|(id, (value, _))| {
                other
                    .trees
                    .entries
                    .get(id)
                    .is_some_and(|(other_value, _)| value == other_value)
            })
    }
}

impl Eq for CachedTrees {}

/// Working-copy tree state retained from a snapshot scan for downstream reuse
/// within the same command invocation (for example, `prepare` -> `status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotTreeState {
    /// Object ID of [`Self::view`] (must match `idx.current_view()` to reuse).
    pub view_id: ObjectId,
    /// Decoded current [`View`].
    pub view: View,
    /// Decoded working-copy [`Change`] (`view.working_copy`).
    pub working_copy: Change,
    /// Flattened working-copy entries under [`super::tree::EmptyDirs::Keep`].
    pub entries: BTreeMap<Vec<u8>, Entry>,
    /// Bounded decoded [`Tree`] cache populated during the snapshot scan.
    pub cached_trees: CachedTrees,
}

impl<'a> TreeCache<'a> {
    /// Creates a [`TreeCache`] backed by `store`, seeded with decoded trees
    /// previously exported via [`Self::into_cached_trees`] while preserving
    /// their `DEFAULT_TREE_CACHE_CAPACITY` LRU bound.
    pub fn with_cached_trees(store: &'a dyn ObjectStore, cached: CachedTrees) -> Self {
        Self::from_cached_trees(store, cached.trees)
    }

    /// Exports the bounded decoded [`Tree`] cache for reuse in a later phase
    /// of the same command invocation.
    pub fn into_cached_trees(self) -> CachedTrees {
        CachedTrees {
            trees: self.into_trees_map(),
        }
    }
}
