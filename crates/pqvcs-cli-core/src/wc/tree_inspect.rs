//! Read-only tree inspection helpers for [`TreeCache`].

use std::cmp::Ordering;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};

use super::tree::{join, SubtreeConflictSummary, TreeBudget, TreeCache, TreeStats};
use crate::error::CliError;

impl std::fmt::Debug for TreeCache<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeCache")
            .field("cached_trees", &self.trees.len())
            .field("cached_kinds", &self.kinds.len())
            .field("cached_stats", &self.stats.len())
            .field("cached_conflict_summaries", &self.conflict_summaries.len())
            .field("cached_leaf_counts", &self.leaf_counts.len())
            .field("has_stats_fallback", &self.stats_fallback.is_some())
            .field("cached_blobs", &self.blobs.len())
            .finish()
    }
}

/// Maximum leading child directories prefetched per level by early-exit
/// conflict walkers so an early conflict hit does not over-fetch.
const EARLY_EXIT_PREFETCH_LIMIT: usize = 16;

enum FirstConflictOutcome {
    Found(Vec<u8>),
    Clean(TreeStats),
}

/// Orders sibling [`TreeEntry`] values in the same byte-lexicographical order as
/// their expanded full paths (treating directory entries as having a virtual
/// trailing `'/'` so e.g. `foo-bar` precedes `foo/z`).
fn cmp_entry_path_order(a: &TreeEntry, b: &TreeEntry) -> Ordering {
    let a_is_dir = a.kind == EntryKind::Directory;
    let b_is_dir = b.kind == EntryKind::Directory;
    let common = a.name.len().min(b.name.len());
    let a_prefix = a.name.get(..common).unwrap_or_default();
    let b_prefix = b.name.get(..common).unwrap_or_default();
    match a_prefix.cmp(b_prefix) {
        Ordering::Equal => {
            let a_next = a
                .name
                .get(common)
                .copied()
                .or_else(|| a_is_dir.then_some(b'/'));
            let b_next = b
                .name
                .get(common)
                .copied()
                .or_else(|| b_is_dir.then_some(b'/'));
            a_next.cmp(&b_next)
        }
        ord => ord,
    }
}

impl TreeCache<'_> {
    fn prefetch_conflict_probe_dirs(&mut self, entries: &[TreeEntry], stop_on_conflicted: bool) {
        let mut candidates: Vec<&ObjectId> = Vec::with_capacity(EARLY_EXIT_PREFETCH_LIMIT);
        for entry in entries {
            if candidates.len() >= EARLY_EXIT_PREFETCH_LIMIT {
                break;
            }
            match entry.kind {
                EntryKind::Conflict => break,
                EntryKind::Directory => match self.peek_conflict_summary(&entry.target) {
                    Some(SubtreeConflictSummary::Conflicted) if stop_on_conflicted => break,
                    Some(SubtreeConflictSummary::Clean(_)) => {}
                    _ => candidates.push(&entry.target),
                },
                EntryKind::File
                | EntryKind::Executable
                | EntryKind::Symlink
                | EntryKind::Submodule => {}
            }
        }
        self.prefetch_trees(&candidates);
    }

    fn prefetch_conflict_probe_entry_refs(&mut self, entries: &[&TreeEntry]) {
        let mut candidates: Vec<&ObjectId> = Vec::with_capacity(EARLY_EXIT_PREFETCH_LIMIT);
        for &entry in entries {
            if candidates.len() >= EARLY_EXIT_PREFETCH_LIMIT {
                break;
            }
            match entry.kind {
                EntryKind::Conflict => break,
                EntryKind::Directory => {
                    if !self.is_clean_conflict_summary(&entry.target) {
                        candidates.push(&entry.target);
                    }
                }
                EntryKind::File
                | EntryKind::Executable
                | EntryKind::Symlink
                | EntryKind::Submodule => {}
            }
        }
        self.prefetch_trees(&candidates);
    }

    /// True when the tree rooted at `root` contains at least one
    /// [`EntryKind::Conflict`] entry, enforced under [`TreeBudget`] bounds
    /// with per-subtree conflict summary memoization in [`TreeCache`].
    pub fn has_conflict(&mut self, root: &ObjectId) -> Result<bool, CliError> {
        if let Some(summary) = self.conflict_summary(root) {
            return match summary {
                SubtreeConflictSummary::Conflicted => Ok(true),
                SubtreeConflictSummary::Clean(stats) => {
                    stats.check_at(0, 0)?;
                    Ok(false)
                }
            };
        }
        let tree = self.load(root)?;
        let mut budget = TreeBudget::default();
        let summary = self.subtree_has_conflict(root, &tree, 0, 0, &mut budget)?;
        Ok(matches!(summary, SubtreeConflictSummary::Conflicted))
    }

    fn subtree_has_conflict(
        &mut self,
        tree_id: &ObjectId,
        tree: &Tree,
        depth: usize,
        prefix_len: usize,
        budget: &mut TreeBudget,
    ) -> Result<SubtreeConflictSummary, CliError> {
        budget.enter_raw(
            depth,
            prefix_len,
            tree.entries().iter().map(|entry| entry.name.len()),
        )?;
        self.prefetch_conflict_probe_dirs(tree.entries(), true);
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        let child_depth = depth.saturating_add(1);
        let mut stats = TreeStats::default();
        for entry in tree.entries() {
            match entry.kind {
                EntryKind::Conflict => {
                    self.insert_conflict_summary(
                        tree_id.clone(),
                        SubtreeConflictSummary::Conflicted,
                    );
                    return Ok(SubtreeConflictSummary::Conflicted);
                }
                EntryKind::Directory => {
                    let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
                    if let Some(summary) = self.conflict_summary(&entry.target) {
                        match summary {
                            SubtreeConflictSummary::Conflicted => {
                                budget.check_depth(child_depth)?;
                                self.insert_conflict_summary(
                                    tree_id.clone(),
                                    SubtreeConflictSummary::Conflicted,
                                );
                                return Ok(SubtreeConflictSummary::Conflicted);
                            }
                            SubtreeConflictSummary::Clean(child_stats)
                                if !child_stats.needs_exact_depth_at(child_depth) =>
                            {
                                budget.charge_stats(child_stats, child_depth, child_prefix_len)?;
                                stats.add_entry(entry.name.len(), Some(child_stats))?;
                                continue;
                            }
                            SubtreeConflictSummary::Clean(_) => {}
                        }
                    }
                    if let Some(sub) = self.try_load(&entry.target)? {
                        match self.subtree_has_conflict(
                            &entry.target,
                            &sub,
                            child_depth,
                            child_prefix_len,
                            budget,
                        )? {
                            SubtreeConflictSummary::Conflicted => {
                                self.insert_conflict_summary(
                                    tree_id.clone(),
                                    SubtreeConflictSummary::Conflicted,
                                );
                                return Ok(SubtreeConflictSummary::Conflicted);
                            }
                            SubtreeConflictSummary::Clean(child_stats) => {
                                stats.add_entry(entry.name.len(), Some(child_stats))?;
                            }
                        }
                    } else {
                        stats.add_entry(entry.name.len(), None)?;
                    }
                }
                EntryKind::File
                | EntryKind::Executable
                | EntryKind::Symlink
                | EntryKind::Submodule => {
                    stats.add_entry(entry.name.len(), None)?;
                }
            }
        }
        let summary = SubtreeConflictSummary::Clean(stats);
        self.insert_conflict_summary(tree_id.clone(), summary);
        Ok(summary)
    }

    /// Returns the first [`EntryKind::Conflict`] path in `root` in
    /// byte-lexicographical order, or `None` if clean, reusing
    /// [`TreeCache`]'s bounded conflict-summary cache and enforcing
    /// [`TreeBudget`] limits.
    pub fn first_conflict_path(&mut self, root: &ObjectId) -> Result<Option<Vec<u8>>, CliError> {
        if let Some(SubtreeConflictSummary::Clean(stats)) = self.conflict_summary(root) {
            stats.check_at(0, 0)?;
            return Ok(None);
        }
        let tree = self.load(root)?;
        let mut budget = TreeBudget::default();
        match self.first_conflict_in_subtree(root, &tree, b"", 0, &mut budget)? {
            FirstConflictOutcome::Found(path) => Ok(Some(path)),
            FirstConflictOutcome::Clean(_) => Ok(None),
        }
    }

    fn first_conflict_in_subtree(
        &mut self,
        tree_id: &ObjectId,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        budget: &mut TreeBudget,
    ) -> Result<FirstConflictOutcome, CliError> {
        budget.enter_raw(
            depth,
            prefix.len(),
            tree.entries().iter().map(|entry| entry.name.len()),
        )?;
        let entries = tree.entries();
        let is_sorted = entries.windows(2).all(|w| match (w.first(), w.get(1)) {
            (Some(a), Some(b)) => cmp_entry_path_order(a, b) != Ordering::Greater,
            _ => true,
        });

        let mut stats = TreeStats::default();
        if is_sorted {
            self.prefetch_conflict_probe_dirs(entries, false);
            for entry in entries {
                if let Some(found) =
                    self.visit_first_conflict_entry(entry, prefix, depth, budget, &mut stats)?
                {
                    self.insert_conflict_summary(
                        tree_id.clone(),
                        SubtreeConflictSummary::Conflicted,
                    );
                    return Ok(FirstConflictOutcome::Found(found));
                }
            }
        } else {
            let mut ordered: Vec<&TreeEntry> = entries.iter().collect();
            ordered.sort_by(|a, b| cmp_entry_path_order(a, b));
            self.prefetch_conflict_probe_entry_refs(&ordered);
            for entry in ordered {
                if let Some(found) =
                    self.visit_first_conflict_entry(entry, prefix, depth, budget, &mut stats)?
                {
                    self.insert_conflict_summary(
                        tree_id.clone(),
                        SubtreeConflictSummary::Conflicted,
                    );
                    return Ok(FirstConflictOutcome::Found(found));
                }
            }
        }

        self.insert_conflict_summary(tree_id.clone(), SubtreeConflictSummary::Clean(stats));
        Ok(FirstConflictOutcome::Clean(stats))
    }

    fn visit_first_conflict_entry(
        &mut self,
        entry: &TreeEntry,
        prefix: &[u8],
        depth: usize,
        budget: &mut TreeBudget,
        stats: &mut TreeStats,
    ) -> Result<Option<Vec<u8>>, CliError> {
        match entry.kind {
            EntryKind::Conflict => Ok(Some(join(prefix, &entry.name))),
            EntryKind::Directory => {
                let child_depth = depth.saturating_add(1);
                let sep_prefix_len = prefix.len().saturating_add(usize::from(!prefix.is_empty()));
                let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
                if let Some(SubtreeConflictSummary::Clean(child_stats)) =
                    self.conflict_summary(&entry.target)
                    && !child_stats.needs_exact_depth_at(child_depth)
                {
                    budget.charge_stats(child_stats, child_depth, child_prefix_len)?;
                    stats.add_entry(entry.name.len(), Some(child_stats))?;
                } else if let Some(sub) = self.try_load(&entry.target)? {
                    let path = join(prefix, &entry.name);
                    match self.first_conflict_in_subtree(
                        &entry.target,
                        &sub,
                        &path,
                        child_depth,
                        budget,
                    )? {
                        FirstConflictOutcome::Found(found) => return Ok(Some(found)),
                        FirstConflictOutcome::Clean(child_stats) => {
                            stats.add_entry(entry.name.len(), Some(child_stats))?;
                        }
                    }
                } else {
                    stats.add_entry(entry.name.len(), None)?;
                }
                Ok(None)
            }
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink | EntryKind::Submodule => {
                stats.add_entry(entry.name.len(), None)?;
                Ok(None)
            }
        }
    }

    /// Appends all [`EntryKind::Conflict`] paths under `tree_id` (mounted at
    /// `prefix` and `depth`) into `out`, charging `budget` and reusing
    /// [`TreeCache`]'s bounded conflict-summary cache.
    pub fn collect_conflict_paths(
        &mut self,
        tree_id: &ObjectId,
        prefix: &[u8],
        depth: usize,
        budget: &mut TreeBudget,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), CliError> {
        if let Some(SubtreeConflictSummary::Clean(stats)) = self.conflict_summary(tree_id)
            && !stats.needs_exact_depth_at(depth)
        {
            budget.charge_stats(stats, depth, prefix.len())?;
            return Ok(());
        }
        let tree = self.load(tree_id)?;
        self.collect_conflict_paths_in_subtree(tree_id, &tree, prefix, depth, budget, out)?;
        Ok(())
    }

    /// Appends all [`EntryKind::Conflict`] paths under an optional child tree
    /// `tree_id` (mounted at `prefix` and `depth`) into `out`, charging `budget`
    /// and skipping non-tree targets without error.
    pub fn collect_optional_conflict_paths(
        &mut self,
        tree_id: &ObjectId,
        prefix: &[u8],
        depth: usize,
        budget: &mut TreeBudget,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), CliError> {
        if let Some(SubtreeConflictSummary::Clean(stats)) = self.conflict_summary(tree_id)
            && !stats.needs_exact_depth_at(depth)
        {
            budget.charge_stats(stats, depth, prefix.len())?;
            return Ok(());
        }
        let Some(tree) = self.try_load(tree_id)? else {
            return Ok(());
        };
        self.collect_conflict_paths_in_subtree(tree_id, &tree, prefix, depth, budget, out)?;
        Ok(())
    }

    fn collect_conflict_paths_in_subtree(
        &mut self,
        tree_id: &ObjectId,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        budget: &mut TreeBudget,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<SubtreeConflictSummary, CliError> {
        budget.enter_raw(
            depth,
            prefix.len(),
            tree.entries().iter().map(|entry| entry.name.len()),
        )?;
        let candidates: Vec<&ObjectId> = tree
            .entries()
            .iter()
            .filter(|entry| {
                entry.kind == EntryKind::Directory && !self.is_clean_conflict_summary(&entry.target)
            })
            .map(|entry| &entry.target)
            .collect();
        self.prefetch_trees(&candidates);
        let mut stats = Some(TreeStats::default());
        let child_depth = depth.saturating_add(1);
        let sep_prefix_len = prefix.len().saturating_add(usize::from(!prefix.is_empty()));
        for entry in tree.entries() {
            match entry.kind {
                EntryKind::Conflict => {
                    out.push(join(prefix, &entry.name));
                    stats = None;
                }
                EntryKind::Directory => {
                    let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
                    if let Some(SubtreeConflictSummary::Clean(child_stats)) =
                        self.conflict_summary(&entry.target)
                        && !child_stats.needs_exact_depth_at(child_depth)
                    {
                        budget.charge_stats(child_stats, child_depth, child_prefix_len)?;
                        if let Some(ref mut current_stats) = stats {
                            current_stats.add_entry(entry.name.len(), Some(child_stats))?;
                        }
                    } else if let Some(sub) = self.try_load(&entry.target)? {
                        let path = join(prefix, &entry.name);
                        match self.collect_conflict_paths_in_subtree(
                            &entry.target,
                            &sub,
                            &path,
                            child_depth,
                            budget,
                            out,
                        )? {
                            SubtreeConflictSummary::Clean(child_stats) => {
                                if let Some(ref mut current_stats) = stats {
                                    current_stats.add_entry(entry.name.len(), Some(child_stats))?;
                                }
                            }
                            SubtreeConflictSummary::Conflicted => {
                                stats = None;
                            }
                        }
                    } else if let Some(ref mut current_stats) = stats {
                        current_stats.add_entry(entry.name.len(), None)?;
                    }
                }
                EntryKind::File
                | EntryKind::Executable
                | EntryKind::Symlink
                | EntryKind::Submodule => {
                    if let Some(ref mut current_stats) = stats {
                        current_stats.add_entry(entry.name.len(), None)?;
                    }
                }
            }
        }
        let summary = match stats {
            Some(clean_stats) => SubtreeConflictSummary::Clean(clean_stats),
            None => SubtreeConflictSummary::Conflicted,
        };
        self.insert_conflict_summary(tree_id.clone(), summary);
        Ok(summary)
    }

    /// Counts flattened leaf entries in `root` under `EmptyDirs::Keep` semantics
    /// and [`TreeBudget`] bounds in O(unique trees) using post-order DAG
    /// memoization.
    pub fn leaf_count(&mut self, root: &ObjectId) -> Result<usize, CliError> {
        struct Frame {
            id: ObjectId,
            parent_name_len: Option<usize>,
            depth: usize,
            stats: TreeStats,
            leaves: usize,
            has_conflict: bool,
            pending_dirs: Vec<(usize, ObjectId)>,
        }

        let budget = TreeBudget::default();
        if let Some(&(root_stats, root_leaves, _)) = self.leaf_counts.get(root) {
            root_stats.check_at(0, 0)?;
            return Ok(root_leaves);
        }
        let root_tree = self.load(root)?;
        budget.check_depth(0)?;

        let make_frame = |id: ObjectId,
                          tree: &Tree,
                          parent_name_len: Option<usize>,
                          depth: usize|
         -> Result<Frame, CliError> {
            let mut stats = TreeStats::default();
            let mut leaves = 0usize;
            let mut has_conflict = false;
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                if entry.kind == EntryKind::Directory {
                    pending_dirs.push((entry.name.len(), entry.target.clone()));
                } else {
                    if entry.kind == EntryKind::Conflict {
                        has_conflict = true;
                    }
                    stats.add_entry(entry.name.len(), None)?;
                    leaves = leaves.saturating_add(1);
                }
            }
            pending_dirs.reverse();
            Ok(Frame {
                id,
                parent_name_len,
                depth,
                stats,
                leaves,
                has_conflict,
                pending_dirs,
            })
        };

        let root_frame = make_frame(root.clone(), &root_tree, None, 0)?;
        {
            let candidates: Vec<&ObjectId> = root_frame
                .pending_dirs
                .iter()
                .rev()
                .map(|(_, id)| id)
                .filter(|id| !self.leaf_counts.entries.contains_key(*id))
                .collect();
            self.prefetch_trees(&candidates);
        }
        let mut stack = vec![root_frame];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Ok(0);
                };
                while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                    let child_depth = frame.depth.saturating_add(1);
                    if let Some(&(child_stats, child_leaves, child_conflict)) =
                        self.leaf_counts.get(&child_id)
                    {
                        budget.check_depth(child_depth)?;
                        frame.stats.add_entry(name_len, Some(child_stats))?;
                        let contributed_leaves = if child_stats.entries == 0 {
                            1
                        } else {
                            child_leaves
                        };
                        frame.leaves = frame.leaves.saturating_add(contributed_leaves);
                        frame.has_conflict |= child_conflict;
                        continue;
                    }
                    let Some(sub_tree) = self.try_load(&child_id)? else {
                        self.insert_stats(child_id, None);
                        frame.stats.add_entry(name_len, None)?;
                        frame.leaves = frame.leaves.saturating_add(1);
                        continue;
                    };
                    if sub_tree.entries().is_empty() {
                        let empty_stats = TreeStats::default();
                        self.record_clean_subtree(child_id.clone(), empty_stats);
                        self.leaf_counts.insert(child_id, (empty_stats, 0, false));
                        frame.stats.add_entry(name_len, Some(empty_stats))?;
                        frame.leaves = frame.leaves.saturating_add(1);
                        continue;
                    }
                    budget.check_depth(child_depth)?;
                    next_child = Some((name_len, child_id, sub_tree, child_depth));
                    break;
                }
            }
            if let Some((name_len, child_id, sub_tree, child_depth)) = next_child {
                let child_frame = make_frame(child_id, &sub_tree, Some(name_len), child_depth)?;
                let candidates: Vec<&ObjectId> = child_frame
                    .pending_dirs
                    .iter()
                    .rev()
                    .map(|(_, id)| id)
                    .filter(|id| !self.leaf_counts.entries.contains_key(*id))
                    .collect();
                self.prefetch_trees(&candidates);
                stack.push(child_frame);
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Ok(0);
            };
            if frame.has_conflict {
                self.insert_stats(frame.id.clone(), Some(frame.stats));
                self.record_conflicted_subtree(frame.id.clone());
            } else {
                self.record_clean_subtree(frame.id.clone(), frame.stats);
            }
            self.leaf_counts
                .insert(frame.id, (frame.stats, frame.leaves, frame.has_conflict));
            if let Some(parent) = stack.last_mut() {
                if let Some(name_len) = frame.parent_name_len {
                    parent.stats.add_entry(name_len, Some(frame.stats))?;
                }
                parent.leaves = parent.leaves.saturating_add(frame.leaves);
                parent.has_conflict |= frame.has_conflict;
            } else {
                frame.stats.check_at(0, 0)?;
                return Ok(frame.leaves);
            }
        }
    }
}
