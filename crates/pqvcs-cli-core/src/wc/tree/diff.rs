//! Structural tree diffing and leaf collection for [`TreeCache`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Tree, TreeEntry};

use crate::error::CliError;

use super::{
    join, tree_entry_to_entry, EmptyDirs, EntryClass, TreeBudget, TreeCache, TreeDiffEntry,
};

enum TreeRef<'a> {
    Borrowed(&'a Tree),
    Owned(Rc<Tree>),
}

impl TreeRef<'_> {
    fn as_tree(&self) -> &Tree {
        match self {
            Self::Borrowed(tree) => tree,
            Self::Owned(tree) => tree,
        }
    }
}

struct CollectFrame<'a> {
    tree: TreeRef<'a>,
    prefix: Vec<u8>,
    depth: usize,
    idx: usize,
}

struct DiffFrame<'a> {
    old: TreeRef<'a>,
    new: TreeRef<'a>,
    prefix: Vec<u8>,
    depth: usize,
    old_idx: usize,
    new_idx: usize,
}

impl TreeCache<'_> {
    /// Structurally diffs two root trees under [`EmptyDirs::Keep`] semantics,
    /// skipping subtrees whose `kind` and `target` match in O(1).
    pub fn diff_trees(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        self.diff_trees_with(old_root, new_root, EmptyDirs::Keep)
    }

    /// Structurally diffs two root trees under the requested [`EmptyDirs`]
    /// semantics, skipping subtrees whose `kind` and `target` match in O(1).
    pub fn diff_trees_with(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        empty_dirs: EmptyDirs,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        let mut out = BTreeMap::new();
        if old_root == new_root {
            return Ok(out);
        }
        let old = self.load(old_root)?;
        let new = self.load(new_root)?;
        let mut old_budget = TreeBudget::default();
        let mut new_budget = TreeBudget::default();
        self.diff_trees_at(
            &old,
            &new,
            b"",
            0,
            empty_dirs,
            &mut old_budget,
            &mut new_budget,
            &mut |path, diff| {
                out.insert(path, diff);
            },
        )?;
        Ok(out)
    }

    #[cfg(test)]
    pub(super) fn diff_trees_with_budget(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        empty_dirs: EmptyDirs,
        mut old_budget: TreeBudget,
        mut new_budget: TreeBudget,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        let mut out = BTreeMap::new();
        if old_root == new_root {
            return Ok(out);
        }
        let old = self.load(old_root)?;
        let new = self.load(new_root)?;
        self.diff_trees_at(
            &old,
            &new,
            b"",
            0,
            empty_dirs,
            &mut old_budget,
            &mut new_budget,
            &mut |path, diff| {
                out.insert(path, diff);
            },
        )?;
        Ok(out)
    }

    /// Collects every leaf entry in `root` as an added [`TreeDiffEntry`]
    /// (`old: None, new: Some(...)`) under the requested [`EmptyDirs`]
    /// semantics. Used for diffing parentless root revisions against an empty
    /// tree.
    pub fn diff_from_empty_with(
        &mut self,
        root: &ObjectId,
        empty_dirs: EmptyDirs,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        let mut out = BTreeMap::new();
        let tree = self.load(root)?;
        let mut budget = TreeBudget::default();
        self.collect_tree_leaves(
            &tree,
            b"",
            0,
            true,
            empty_dirs,
            &mut budget,
            &mut |path, diff| {
                out.insert(path, diff);
            },
        )?;
        Ok(out)
    }

    /// Structurally diffs two root trees under [`EmptyDirs::Keep`] semantics,
    /// inserting every changed path into `out`.
    pub fn diff_paths_into(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        out: &mut BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        self.diff_entries_into(old_root, new_root, &mut |path, _| {
            out.insert(path);
        })
    }

    /// Structurally diffs two root trees under [`EmptyDirs::Keep`] semantics,
    /// invoking `emit` for each changed path and its before/after leaf entry.
    pub fn diff_entries_into<F>(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        if old_root == new_root {
            return Ok(());
        }
        let old = self.load(old_root)?;
        let new = self.load(new_root)?;
        let mut old_budget = TreeBudget::default();
        let mut new_budget = TreeBudget::default();
        self.diff_trees_at(
            &old,
            &new,
            b"",
            0,
            EmptyDirs::Keep,
            &mut old_budget,
            &mut new_budget,
            emit,
        )
    }

    #[cfg(test)]
    pub(super) fn diff_entries_into_with_budget<F>(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        mut old_budget: TreeBudget,
        mut new_budget: TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        if old_root == new_root {
            return Ok(());
        }
        let old = self.load(old_root)?;
        let new = self.load(new_root)?;
        self.diff_trees_at(
            &old,
            &new,
            b"",
            0,
            EmptyDirs::Keep,
            &mut old_budget,
            &mut new_budget,
            emit,
        )
    }

    /// Inserts every leaf path present in `root` into `out`.
    pub fn collect_paths_into(
        &mut self,
        root: &ObjectId,
        out: &mut BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        let tree = self.load(root)?;
        let mut budget = TreeBudget::default();
        self.collect_tree_leaves(
            &tree,
            b"",
            0,
            true,
            EmptyDirs::Keep,
            &mut budget,
            &mut |path, _| {
                out.insert(path);
            },
        )
    }

    #[cfg(test)]
    pub(super) fn collect_paths_into_with_budget(
        &mut self,
        root: &ObjectId,
        out: &mut BTreeSet<Vec<u8>>,
        mut budget: TreeBudget,
    ) -> Result<(), CliError> {
        let tree = self.load(root)?;
        self.collect_tree_leaves(
            &tree,
            b"",
            0,
            true,
            EmptyDirs::Keep,
            &mut budget,
            &mut |path, _| {
                out.insert(path);
            },
        )
    }

    fn enter_collect_frame<'a>(
        &mut self,
        tree: TreeRef<'a>,
        prefix: Vec<u8>,
        depth: usize,
        budget: &mut TreeBudget,
    ) -> Result<CollectFrame<'a>, CliError> {
        budget.enter_raw(
            depth,
            prefix.len(),
            tree.as_tree()
                .entries()
                .iter()
                .map(|entry| entry.name.len()),
        )?;
        self.prefetch_dir_entries(tree.as_tree().entries());
        Ok(CollectFrame {
            tree,
            prefix,
            depth,
            idx: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::wc) fn collect_tree_leaves<F>(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        let mut stack = vec![self.enter_collect_frame(
            TreeRef::Borrowed(tree),
            prefix.to_vec(),
            depth,
            budget,
        )?];
        while let Some(frame) = stack.last_mut() {
            let Some(entry) = frame.tree.as_tree().entries().get(frame.idx) else {
                stack.pop();
                continue;
            };
            frame.idx = frame.idx.saturating_add(1);
            let path = join(&frame.prefix, &entry.name);
            match self.classify_entry_with(entry, empty_dirs)? {
                EntryClass::ExpandedDir(sub) => {
                    let child = self.enter_collect_frame(
                        TreeRef::Owned(sub),
                        path,
                        frame.depth.saturating_add(1),
                        budget,
                    )?;
                    stack.push(child);
                }
                EntryClass::Leaf => {
                    let leaf = tree_entry_to_entry(entry);
                    let diff = if is_new {
                        TreeDiffEntry {
                            old: None,
                            new: Some(leaf),
                        }
                    } else {
                        TreeDiffEntry {
                            old: Some(leaf),
                            new: None,
                        }
                    };
                    emit(path, diff);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_entry_leaves<F>(
        &mut self,
        entry: &TreeEntry,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        let path = join(prefix, &entry.name);
        match self.classify_entry_with(entry, empty_dirs)? {
            EntryClass::ExpandedDir(sub) => self.collect_tree_leaves(
                &sub,
                &path,
                depth.saturating_add(1),
                is_new,
                empty_dirs,
                budget,
                emit,
            ),
            EntryClass::Leaf => {
                let leaf = tree_entry_to_entry(entry);
                let diff = if is_new {
                    TreeDiffEntry {
                        old: None,
                        new: Some(leaf),
                    }
                } else {
                    TreeDiffEntry {
                        old: Some(leaf),
                        new: None,
                    }
                };
                emit(path, diff);
                Ok(())
            }
        }
    }

    fn enter_diff_frame<'a>(
        &mut self,
        old: TreeRef<'a>,
        new: TreeRef<'a>,
        prefix: Vec<u8>,
        depth: usize,
        old_budget: &mut TreeBudget,
        new_budget: &mut TreeBudget,
    ) -> Result<DiffFrame<'a>, CliError> {
        old_budget.check_depth(depth)?;
        new_budget.check_depth(depth)?;
        self.prefetch_diff_trees(old.as_tree(), new.as_tree());
        Ok(DiffFrame {
            old,
            new,
            prefix,
            depth,
            old_idx: 0,
            new_idx: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn diff_trees_at<F>(
        &mut self,
        old: &Tree,
        new: &Tree,
        prefix: &[u8],
        depth: usize,
        empty_dirs: EmptyDirs,
        old_budget: &mut TreeBudget,
        new_budget: &mut TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        let mut stack = vec![self.enter_diff_frame(
            TreeRef::Borrowed(old),
            TreeRef::Borrowed(new),
            prefix.to_vec(),
            depth,
            old_budget,
            new_budget,
        )?];

        while let Some(frame) = stack.last_mut() {
            let old_entry = frame.old.as_tree().entries().get(frame.old_idx);
            let new_entry = frame.new.as_tree().entries().get(frame.new_idx);
            match (old_entry, new_entry) {
                (Some(old_entry), Some(new_entry)) => match old_entry.name.cmp(&new_entry.name) {
                    Ordering::Less => {
                        frame.old_idx = frame.old_idx.saturating_add(1);
                        old_budget.enter_raw(
                            frame.depth,
                            frame.prefix.len(),
                            std::iter::once(old_entry.name.len()),
                        )?;
                        self.collect_entry_leaves(
                            old_entry,
                            &frame.prefix,
                            frame.depth,
                            false,
                            empty_dirs,
                            old_budget,
                            emit,
                        )?;
                    }
                    Ordering::Greater => {
                        frame.new_idx = frame.new_idx.saturating_add(1);
                        new_budget.enter_raw(
                            frame.depth,
                            frame.prefix.len(),
                            std::iter::once(new_entry.name.len()),
                        )?;
                        self.collect_entry_leaves(
                            new_entry,
                            &frame.prefix,
                            frame.depth,
                            true,
                            empty_dirs,
                            new_budget,
                            emit,
                        )?;
                    }
                    Ordering::Equal => {
                        frame.old_idx = frame.old_idx.saturating_add(1);
                        frame.new_idx = frame.new_idx.saturating_add(1);
                        old_budget.enter_raw(
                            frame.depth,
                            frame.prefix.len(),
                            std::iter::once(old_entry.name.len()),
                        )?;
                        new_budget.enter_raw(
                            frame.depth,
                            frame.prefix.len(),
                            std::iter::once(new_entry.name.len()),
                        )?;
                        if old_entry.kind == new_entry.kind && old_entry.target == new_entry.target
                        {
                            continue;
                        }
                        let path = join(&frame.prefix, &old_entry.name);
                        let child_depth = frame.depth.saturating_add(1);
                        match (
                            self.classify_entry_with(old_entry, empty_dirs)?,
                            self.classify_entry_with(new_entry, empty_dirs)?,
                        ) {
                            (
                                EntryClass::ExpandedDir(old_sub),
                                EntryClass::ExpandedDir(new_sub),
                            ) => {
                                let child = self.enter_diff_frame(
                                    TreeRef::Owned(old_sub),
                                    TreeRef::Owned(new_sub),
                                    path,
                                    child_depth,
                                    old_budget,
                                    new_budget,
                                )?;
                                stack.push(child);
                            }
                            (EntryClass::ExpandedDir(old_sub), EntryClass::Leaf) => {
                                emit(
                                    path.clone(),
                                    TreeDiffEntry {
                                        old: None,
                                        new: Some(tree_entry_to_entry(new_entry)),
                                    },
                                );
                                self.collect_tree_leaves(
                                    &old_sub,
                                    &path,
                                    child_depth,
                                    false,
                                    empty_dirs,
                                    old_budget,
                                    emit,
                                )?;
                            }
                            (EntryClass::Leaf, EntryClass::ExpandedDir(new_sub)) => {
                                emit(
                                    path.clone(),
                                    TreeDiffEntry {
                                        old: Some(tree_entry_to_entry(old_entry)),
                                        new: None,
                                    },
                                );
                                self.collect_tree_leaves(
                                    &new_sub,
                                    &path,
                                    child_depth,
                                    true,
                                    empty_dirs,
                                    new_budget,
                                    emit,
                                )?;
                            }
                            (EntryClass::Leaf, EntryClass::Leaf) => {
                                emit(
                                    path,
                                    TreeDiffEntry {
                                        old: Some(tree_entry_to_entry(old_entry)),
                                        new: Some(tree_entry_to_entry(new_entry)),
                                    },
                                );
                            }
                        }
                    }
                },
                (Some(old_entry), None) => {
                    frame.old_idx = frame.old_idx.saturating_add(1);
                    old_budget.enter_raw(
                        frame.depth,
                        frame.prefix.len(),
                        std::iter::once(old_entry.name.len()),
                    )?;
                    self.collect_entry_leaves(
                        old_entry,
                        &frame.prefix,
                        frame.depth,
                        false,
                        empty_dirs,
                        old_budget,
                        emit,
                    )?;
                }
                (None, Some(new_entry)) => {
                    frame.new_idx = frame.new_idx.saturating_add(1);
                    new_budget.enter_raw(
                        frame.depth,
                        frame.prefix.len(),
                        std::iter::once(new_entry.name.len()),
                    )?;
                    self.collect_entry_leaves(
                        new_entry,
                        &frame.prefix,
                        frame.depth,
                        true,
                        empty_dirs,
                        new_budget,
                        emit,
                    )?;
                }
                (None, None) => {
                    stack.pop();
                }
            }
        }
        Ok(())
    }
}
