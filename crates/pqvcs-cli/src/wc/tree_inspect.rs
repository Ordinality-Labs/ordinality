//! Read-only tree inspection helpers for [`TreeCache`].

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};

use super::tree::{EmptyDirs, EntryClass, TreeBudget, TreeCache};
use crate::error::CliError;

impl TreeCache<'_> {
    /// True when the tree rooted at `root` contains at least one
    /// [`EntryKind::Conflict`] entry, enforced under [`TreeBudget`] bounds.
    pub(crate) fn has_conflict(&mut self, root: &ObjectId) -> Result<bool, CliError> {
        let tree = self.load(root)?;
        let mut budget = TreeBudget::default();
        self.subtree_has_conflict(&tree, 0, 0, &mut budget)
    }

    fn subtree_has_conflict(
        &mut self,
        tree: &Tree,
        depth: usize,
        prefix_len: usize,
        budget: &mut TreeBudget,
    ) -> Result<bool, CliError> {
        budget.enter_raw(
            depth,
            prefix_len,
            tree.entries().iter().map(|entry| entry.name.len()),
        )?;
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            match entry.kind {
                EntryKind::Conflict => return Ok(true),
                EntryKind::Directory => {
                    if let Some(sub) = self.try_load(&entry.target)? {
                        if self.subtree_has_conflict(
                            &sub,
                            child_depth,
                            sep_prefix_len.saturating_add(entry.name.len()),
                            budget,
                        )? {
                            return Ok(true);
                        }
                    }
                }
                EntryKind::File
                | EntryKind::Executable
                | EntryKind::Symlink
                | EntryKind::Submodule => {}
            }
        }
        Ok(false)
    }

    /// Counts flattened leaf entries in `root` under [`EmptyDirs::Keep`] semantics
    /// and [`TreeBudget`] bounds.
    pub(crate) fn leaf_count(&mut self, root: &ObjectId) -> Result<usize, CliError> {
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
            match self.classify_entry_with(entry, EmptyDirs::Keep)? {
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
