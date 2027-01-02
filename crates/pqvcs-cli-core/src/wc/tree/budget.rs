use std::cmp::Ordering;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::{DecodeError, KernelError};

use super::{TreeCache, TreeStats, MAX_DEPTH, MAX_ENTRIES, MAX_PATH_BYTES};
use crate::error::CliError;

/// Computes exact [`TreeStats`] from a strictly ascending sequence of leaf
/// `/`-separated paths (containing no empty directories and no directory leaf
/// entries) in O(total path bytes) with zero store reads.
pub fn tree_stats_from_sorted_leaf_paths<'a>(
    paths: impl IntoIterator<Item = &'a [u8]>,
) -> Result<TreeStats, CliError> {
    let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
    let mut entries = 0usize;
    let mut path_bytes = 0usize;
    let mut max_depth = 0usize;
    let mut prev_dir: &[u8] = b"";

    for path in paths {
        let dir_prefix = match path.iter().rposition(|&b| b == b'/') {
            Some(pos) => path.get(..pos).unwrap_or_default(),
            None => b"",
        };
        if dir_prefix != prev_dir && !dir_prefix.is_empty() {
            let mut prev_parts = if prev_dir.is_empty() {
                None
            } else {
                Some(prev_dir.split(|&b| b == b'/'))
            };
            let mut diverged = false;
            let mut depth = 0usize;
            let mut prefix_len = 0usize;
            for comp in dir_prefix.split(|&b| b == b'/') {
                depth = depth.saturating_add(1);
                if depth >= MAX_DEPTH {
                    return Err(exceeded("working-copy tree depth limit").into());
                }
                if prefix_len > 0 {
                    prefix_len = prefix_len.saturating_add(1);
                }
                prefix_len = prefix_len.saturating_add(comp.len());
                if !diverged {
                    let prev_comp = prev_parts.as_mut().and_then(Iterator::next);
                    if prev_comp == Some(comp) {
                        continue;
                    }
                    diverged = true;
                }
                entries = entries
                    .checked_add(1)
                    .filter(|&n| n <= MAX_ENTRIES)
                    .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
                path_bytes = path_bytes
                    .checked_add(prefix_len)
                    .filter(|&n| n <= MAX_PATH_BYTES)
                    .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
                if depth > max_depth {
                    max_depth = depth;
                }
            }
        }
        entries = entries
            .checked_add(1)
            .filter(|&n| n <= MAX_ENTRIES)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        path_bytes = path_bytes
            .checked_add(path.len())
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        prev_dir = dir_prefix;
    }

    Ok(TreeStats {
        entries,
        path_bytes,
        max_depth,
        max_depth_exact: true,
    })
}

impl Default for TreeStats {
    fn default() -> Self {
        Self {
            entries: 0,
            path_bytes: 0,
            max_depth: 0,
            max_depth_exact: true,
        }
    }
}

impl TreeStats {
    /// Constructs [`TreeStats`] from its aggregated counts with exact `max_depth`.
    pub const fn from_parts(entries: usize, path_bytes: usize, max_depth: usize) -> Self {
        Self {
            entries,
            path_bytes,
            max_depth,
            max_depth_exact: true,
        }
    }

    /// Constructs a [`TreeStats`] from raw counts after verifying that they
    /// satisfy [`MAX_ENTRIES`], [`MAX_PATH_BYTES`], and [`MAX_DEPTH`].
    pub fn from_verified_parts(
        entries: usize,
        path_bytes: usize,
        max_depth: usize,
    ) -> Option<Self> {
        Self::from_verified_parts_with_exact(entries, path_bytes, max_depth, true)
    }

    /// Constructs a [`TreeStats`] from raw counts and exactness flag after
    /// verifying that they satisfy [`MAX_ENTRIES`], [`MAX_PATH_BYTES`], and
    /// [`MAX_DEPTH`].
    pub(crate) fn from_verified_parts_with_exact(
        entries: usize,
        path_bytes: usize,
        max_depth: usize,
        max_depth_exact: bool,
    ) -> Option<Self> {
        if entries > MAX_ENTRIES || path_bytes > MAX_PATH_BYTES || max_depth >= MAX_DEPTH {
            return None;
        }
        Some(Self {
            entries,
            path_bytes,
            max_depth,
            max_depth_exact: max_depth_exact || max_depth == 0,
        })
    }

    /// Total expanded entry count in this subtree.
    pub const fn entries(self) -> usize {
        self.entries
    }

    /// Total expanded path byte length in this subtree.
    pub const fn path_bytes(self) -> usize {
        self.path_bytes
    }

    /// Maximum relative directory depth (exact or verified upper bound) in this subtree.
    pub const fn max_depth(self) -> usize {
        self.max_depth
    }

    /// Whether [`Self::max_depth`] is exact rather than a verified upper bound.
    pub(crate) const fn max_depth_exact(self) -> bool {
        self.max_depth_exact
    }

    /// True when mounting these stats at `depth` would trigger a depth-limit
    /// error solely because `max_depth` is an upper bound rather than exact.
    pub(crate) const fn needs_exact_depth_at(self, depth: usize) -> bool {
        !self.max_depth_exact
            && depth < MAX_DEPTH
            && depth.saturating_add(self.max_depth) >= MAX_DEPTH
    }

    /// Merges two [`TreeStats`] values for the same tree `ObjectId`, keeping
    /// exact depth over upper-bound depth and tightening upper bounds when
    /// exact `entries` and `path_bytes` agree.
    pub(crate) fn merge_same_tree(self, incoming: Self) -> Self {
        if self.entries != incoming.entries || self.path_bytes != incoming.path_bytes {
            return incoming;
        }
        if incoming.max_depth_exact {
            incoming
        } else if self.max_depth_exact {
            self
        } else {
            let max_depth = self.max_depth.min(incoming.max_depth);
            Self {
                entries: incoming.entries,
                path_bytes: incoming.path_bytes,
                max_depth,
                max_depth_exact: max_depth == 0,
            }
        }
    }

    /// Merges one entry (and optional child subtree stats) into this node's stats.
    pub fn add_entry(&mut self, name_len: usize, child: Option<Self>) -> Result<(), CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if let Some(child) = child {
            let child_depth = child
                .max_depth
                .checked_add(1)
                .filter(|&d| d < MAX_DEPTH)
                .ok_or_else(|| exceeded("working-copy tree depth limit"))?;
            match child_depth.cmp(&self.max_depth) {
                Ordering::Greater => {
                    self.max_depth = child_depth;
                    self.max_depth_exact = child.max_depth_exact;
                }
                Ordering::Equal => {
                    self.max_depth_exact = self.max_depth_exact || child.max_depth_exact;
                }
                Ordering::Less => {}
            }
        }
        self.entries = self
            .entries
            .checked_add(1)
            .filter(|&n| n <= MAX_ENTRIES)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        self.path_bytes = self
            .path_bytes
            .checked_add(name_len)
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        if let Some(child) = child {
            self.entries = self
                .entries
                .checked_add(child.entries)
                .filter(|&n| n <= MAX_ENTRIES)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            self.path_bytes = child
                .entries
                .checked_mul(name_len.saturating_add(1))
                .and_then(|extra| extra.checked_add(child.path_bytes))
                .and_then(|total| self.path_bytes.checked_add(total))
                .filter(|&n| n <= MAX_PATH_BYTES)
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }

    /// Validates these stats when mounted at `depth` and `prefix_len`.
    pub fn check_at(self, depth: usize, prefix_len: usize) -> Result<(), CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if depth.saturating_add(self.max_depth) >= MAX_DEPTH {
            return Err(exceeded("working-copy tree depth limit").into());
        }
        if self.entries > MAX_ENTRIES {
            return Err(exceeded("working-copy tree entry limit").into());
        }
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        self.entries
            .checked_mul(sep_prefix_len)
            .and_then(|extra| extra.checked_add(self.path_bytes))
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        Ok(())
    }
}

/// Entry-count and path-byte budget for bounded Merkle tree traversals.
#[derive(Debug)]
pub struct TreeBudget {
    pub(super) entries: usize,
    pub(super) path_bytes: usize,
}

impl Default for TreeBudget {
    fn default() -> Self {
        Self {
            entries: MAX_ENTRIES,
            path_bytes: MAX_PATH_BYTES,
        }
    }
}

impl TreeBudget {
    /// Returns the compiled `(MAX_ENTRIES, MAX_PATH_BYTES, MAX_DEPTH)` limits
    /// enforced by [`TreeBudget`].
    pub const fn limits() -> (usize, usize, usize) {
        (MAX_ENTRIES, MAX_PATH_BYTES, MAX_DEPTH)
    }

    /// Constructs a [`TreeBudget`] with custom entry-count and path-byte
    /// limits for unit tests.
    #[doc(hidden)]
    pub const fn with_limits(entries: usize, path_bytes: usize) -> Self {
        Self {
            entries,
            path_bytes,
        }
    }

    /// Verifies that `depth` stays within the maximum tree nesting limit.
    pub fn check_depth(&self, depth: usize) -> Result<(), CliError> {
        if depth >= MAX_DEPTH {
            return Err(KernelError::from(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            })
            .into());
        }
        Ok(())
    }

    /// Charges `tree` entries and path bytes against the remaining budget.
    pub fn enter(&mut self, tree: &Tree, prefix: &[u8]) -> Result<(), CliError> {
        let depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        self.enter_raw(
            depth,
            prefix.len(),
            tree.entries().iter().map(|entry| entry.name.len()),
        )
    }

    /// Accounts for raw entry name lengths at `depth` and `prefix_len`.
    pub fn enter_raw<I>(
        &mut self,
        depth: usize,
        prefix_len: usize,
        name_lens: I,
    ) -> Result<(), CliError>
    where
        I: IntoIterator<Item = usize>,
    {
        self.check_depth(depth)?;
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        for name_len in name_lens {
            self.entries = self
                .entries
                .checked_sub(1)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            self.path_bytes = self
                .path_bytes
                .checked_sub(sep_prefix_len.saturating_add(name_len))
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }

    /// Charges precomputed expanded subtree [`TreeStats`] mounted at `depth`
    /// and `prefix_len` against the remaining budget.
    pub fn charge_stats(
        &mut self,
        stats: TreeStats,
        depth: usize,
        prefix_len: usize,
    ) -> Result<(), CliError> {
        stats.check_at(depth, prefix_len)?;
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        self.entries = self
            .entries
            .checked_sub(stats.entries)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        let path_bytes = stats
            .entries
            .checked_mul(sep_prefix_len)
            .and_then(|extra| extra.checked_add(stats.path_bytes))
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        self.path_bytes = self
            .path_bytes
            .checked_sub(path_bytes)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        Ok(())
    }
}

/// Validates that the expanded Ordinality tree rooted at `root_id` fits within
/// [`TreeBudget`] in O(unique trees) using post-order DAG memoization backed by
/// [`TreeCache`], caching decoded [`Tree`] objects and [`TreeStats`] in `cache`
/// for subsequent traversals.
pub fn validate_ord_tree_budget_cached(
    cache: &mut TreeCache<'_>,
    root_id: &ObjectId,
    prefix: &[u8],
) -> Result<(), CliError> {
    struct Frame {
        id: ObjectId,
        parent_name_len: Option<usize>,
        depth: usize,
        stats: TreeStats,
        conflict: super::stats_index::SubtreeConflictState,
        pending_dirs: Vec<(usize, ObjectId)>,
    }

    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    let budget = TreeBudget::default();
    if let Some(&Some(root_stats)) = cache.stats.get(root_id) {
        budget.check_depth(initial_depth)?;
        if !root_stats.needs_exact_depth_at(initial_depth) {
            root_stats.check_at(initial_depth, prefix.len())?;
            return Ok(());
        }
    }

    let enter = |cache: &mut TreeCache<'_>,
                 id: ObjectId,
                 parent_name_len: Option<usize>,
                 depth: usize|
     -> Result<Frame, CliError> {
        budget.check_depth(depth)?;
        let tree = cache.load(&id)?;
        let mut stats = TreeStats::default();
        let mut conflict = super::stats_index::SubtreeConflictState::Clean;
        let mut pending_dirs = Vec::new();
        for entry in tree.entries() {
            if entry.kind == EntryKind::Directory {
                pending_dirs.push((entry.name.len(), entry.target.clone()));
            } else {
                if entry.kind == EntryKind::Conflict {
                    conflict = super::stats_index::SubtreeConflictState::Conflicted;
                }
                stats.add_entry(entry.name.len(), None)?;
            }
        }
        let next_depth = depth.saturating_add(1);
        if budget.check_depth(next_depth).is_ok() {
            let candidates: Vec<&ObjectId> = pending_dirs
                .iter()
                .map(|(_, id)| id)
                .filter(|id| {
                    !matches!(
                        cache.stats.entries.get(*id),
                        Some((Some(s), _)) if !s.needs_exact_depth_at(next_depth)
                    )
                })
                .collect();
            cache.prefetch_trees(&candidates);
        }
        pending_dirs.reverse();
        Ok(Frame {
            id,
            parent_name_len,
            depth,
            stats,
            conflict,
            pending_dirs,
        })
    };

    let mut stack = vec![enter(cache, root_id.clone(), None, initial_depth)?];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Ok(());
            };
            while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                if let Some(&Some(child_stats)) = cache.stats.get(&child_id)
                    && !child_stats.needs_exact_depth_at(child_depth)
                {
                    frame.stats.add_entry(name_len, Some(child_stats))?;
                    frame.conflict = frame
                        .conflict
                        .combine(cache.conflict_state_of_dir(&child_id, true));
                    continue;
                }
                next_child = Some((name_len, child_id, child_depth));
                break;
            }
        }
        if let Some((name_len, child_id, child_depth)) = next_child {
            stack.push(enter(cache, child_id, Some(name_len), child_depth)?);
            continue;
        }
        let Some(frame) = stack.pop() else {
            return Ok(());
        };
        cache.record_stats_and_conflict(frame.id, Some(frame.stats), frame.conflict);
        if let Some(parent) = stack.last_mut() {
            if let Some(name_len) = frame.parent_name_len {
                parent.stats.add_entry(name_len, Some(frame.stats))?;
            }
            parent.conflict = parent.conflict.combine(frame.conflict);
        } else {
            frame.stats.check_at(initial_depth, prefix.len())?;
            return Ok(());
        }
    }
}

#[cfg(test)]
pub(super) fn validate_with_budget(
    store: &dyn pqvcs_kernel::store::ObjectStore,
    root: &Tree,
    mut budget: TreeBudget,
) -> Result<(), CliError> {
    super::flatten_at(
        store,
        root,
        b"",
        None,
        None,
        super::EmptyDirs::Omit,
        &mut budget,
    )
}

#[cfg(test)]
impl TreeCache<'_> {
    pub(super) fn has_descendant_not_under_with_budget(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        empty_dirs: super::EmptyDirs,
        excluded_prefixes: &std::collections::BTreeSet<Vec<u8>>,
        mut budget: TreeBudget,
    ) -> Result<bool, CliError> {
        if path.is_empty() || super::path_at_or_below(excluded_prefixes, path) {
            return Ok(false);
        }
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::Directory {
            return Ok(false);
        }
        let Some(sub) = self.try_load(&entry.target)? else {
            return Ok(false);
        };
        let depth = path.split(|&b| b == b'/').count();
        self.subtree_has_leaf_not_under(
            &sub,
            path,
            depth,
            empty_dirs,
            &mut budget,
            excluded_prefixes,
        )
    }

    pub(super) fn collect_dirs_not_under_with_budget(
        &mut self,
        root: &ObjectId,
        empty_dirs: super::EmptyDirs,
        excluded_prefixes: &std::collections::BTreeSet<Vec<u8>>,
        mut budget: TreeBudget,
    ) -> Result<std::collections::BTreeSet<Vec<u8>>, CliError> {
        let root_tree = self.load(root)?;
        let mut out = std::collections::BTreeSet::new();
        self.collect_dirs_at(
            &root_tree,
            b"",
            0,
            empty_dirs,
            excluded_prefixes,
            &mut budget,
            &mut out,
        )?;
        Ok(out)
    }
}
