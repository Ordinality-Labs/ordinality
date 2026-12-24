//! Read-only tree inspection helpers for [`TreeCache`].

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};

use super::tree::{EntryClass, SubtreeConflictSummary, TreeBudget, TreeCache, TreeStats};
use crate::error::CliError;

impl TreeCache<'_> {
    /// True when the tree rooted at `root` contains at least one
    /// [`EntryKind::Conflict`] entry, enforced under [`TreeBudget`] bounds.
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
                            SubtreeConflictSummary::Clean(child_stats) => {
                                budget.charge_stats(child_depth, child_prefix_len, child_stats)?;
                                stats.add_entry(entry.name.len(), Some(child_stats))?;
                            }
                        }
                    } else if let Some(sub) = self.try_load(&entry.target)? {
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

    /// Counts flattened leaf entries in `root` under `EmptyDirs::Keep` semantics
    /// and [`TreeBudget`] bounds.
    pub fn leaf_count(&mut self, root: &ObjectId) -> Result<usize, CliError> {
        let tree = self.load(root)?;
        let mut budget = TreeBudget::default();
        self.subtree_leaf_count(&tree, 0, 0, &mut budget)
    }

    fn subtree_leaf_count(
        &mut self,
        tree: &Tree,
        depth: usize,
        prefix_len: usize,
        budget: &mut TreeBudget,
    ) -> Result<usize, CliError> {
        budget.enter_raw(
            depth,
            prefix_len,
            tree.entries().iter().map(|entry| entry.name.len()),
        )?;
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        let child_depth = depth.saturating_add(1);
        let mut count = 0usize;
        for entry in tree.entries() {
            match self.classify_entry(entry)? {
                EntryClass::ExpandedDir(sub) => {
                    let sub_count = self.subtree_leaf_count(
                        &sub,
                        child_depth,
                        sep_prefix_len.saturating_add(entry.name.len()),
                        budget,
                    )?;
                    count = count.saturating_add(sub_count);
                }
                EntryClass::Leaf => {
                    count = count.saturating_add(1);
                }
            }
        }
        Ok(count)
    }
}
