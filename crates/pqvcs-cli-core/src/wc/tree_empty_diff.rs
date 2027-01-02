//! Empty-tree structural diff helper for [`TreeCache`].

use std::collections::BTreeMap;

use pqvcs_kernel::hash::ObjectId;

use super::tree::{EmptyDirs, TreeBudget, TreeCache, TreeDiffEntry};
use crate::error::CliError;

impl<'a> TreeCache<'a> {
    /// Structurally diffs an empty tree against `new_root` under
    /// [`EmptyDirs::Keep`] semantics and [`TreeBudget`] limits, without
    /// requiring an empty tree object in the store.
    pub fn diff_from_empty(
        &mut self,
        new_root: &ObjectId,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        let mut out = BTreeMap::new();
        let new = self.load(new_root)?;
        let mut budget = TreeBudget::default();
        self.collect_tree_leaves(
            &new,
            b"",
            0,
            true,
            EmptyDirs::Keep,
            &mut budget,
            &mut |path, diff| {
                out.insert(path, diff);
            },
        )?;
        Ok(out)
    }

    #[cfg(test)]
    pub(super) fn diff_from_empty_with_budget(
        &mut self,
        new_root: &ObjectId,
        mut budget: TreeBudget,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        let mut out = BTreeMap::new();
        let new = self.load(new_root)?;
        self.collect_tree_leaves(
            &new,
            b"",
            0,
            true,
            EmptyDirs::Keep,
            &mut budget,
            &mut |path, diff| {
                out.insert(path, diff);
            },
        )?;
        Ok(out)
    }
}
