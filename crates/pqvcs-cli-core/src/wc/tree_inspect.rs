//! Read-only tree inspection helpers for [`TreeCache`].

use std::collections::HashMap;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};

use super::tree::{TreeBudget, TreeCache, TreeStats};
use crate::error::CliError;

impl TreeCache<'_> {
    /// True when the tree rooted at `root` contains at least one
    /// [`EntryKind::Conflict`] entry, enforced under [`TreeBudget`] bounds in
    /// O(unique trees) using post-order DAG memoization.
    pub fn has_conflict(&mut self, root: &ObjectId) -> Result<bool, CliError> {
        struct Frame {
            id: ObjectId,
            parent_name_len: Option<usize>,
            depth: usize,
            stats: TreeStats,
            has_conflict: bool,
            pending_dirs: Vec<(usize, ObjectId)>,
        }

        let budget = TreeBudget::default();
        let root_tree = self.load(root)?;
        budget.check_depth(0)?;

        let make_frame = |id: ObjectId,
                          tree: &Tree,
                          parent_name_len: Option<usize>,
                          depth: usize|
         -> Result<Frame, CliError> {
            let mut stats = TreeStats::default();
            let mut has_conflict = false;
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                match entry.kind {
                    EntryKind::Conflict => {
                        has_conflict = true;
                        stats.add_entry(entry.name.len(), None)?;
                    }
                    EntryKind::Directory => {
                        pending_dirs.push((entry.name.len(), entry.target.clone()));
                    }
                    EntryKind::File
                    | EntryKind::Executable
                    | EntryKind::Symlink
                    | EntryKind::Submodule => {
                        stats.add_entry(entry.name.len(), None)?;
                    }
                }
            }
            pending_dirs.reverse();
            Ok(Frame {
                id,
                parent_name_len,
                depth,
                stats,
                has_conflict,
                pending_dirs,
            })
        };

        let mut memo: HashMap<ObjectId, (TreeStats, bool)> = HashMap::new();
        let mut stack = vec![make_frame(root.clone(), &root_tree, None, 0)?];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Ok(false);
                };
                while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                    let child_depth = frame.depth.saturating_add(1);
                    if let Some(&(child_stats, child_has_conflict)) = memo.get(&child_id) {
                        budget.check_depth(child_depth)?;
                        frame.stats.add_entry(name_len, Some(child_stats))?;
                        frame.has_conflict |= child_has_conflict;
                        continue;
                    }
                    let Some(sub_tree) = self.try_load(&child_id)? else {
                        frame.stats.add_entry(name_len, None)?;
                        continue;
                    };
                    budget.check_depth(child_depth)?;
                    next_child = Some((name_len, child_id, sub_tree, child_depth));
                    break;
                }
            }
            if let Some((name_len, child_id, sub_tree, child_depth)) = next_child {
                stack.push(make_frame(
                    child_id,
                    &sub_tree,
                    Some(name_len),
                    child_depth,
                )?);
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Ok(false);
            };
            memo.insert(frame.id, (frame.stats, frame.has_conflict));
            if let Some(parent) = stack.last_mut() {
                if let Some(name_len) = frame.parent_name_len {
                    parent.stats.add_entry(name_len, Some(frame.stats))?;
                }
                parent.has_conflict |= frame.has_conflict;
            } else {
                frame.stats.check_at(0, 0)?;
                return Ok(frame.has_conflict);
            }
        }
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
            pending_dirs: Vec<(usize, ObjectId)>,
        }

        let budget = TreeBudget::default();
        let root_tree = self.load(root)?;
        budget.check_depth(0)?;

        let make_frame = |id: ObjectId,
                          tree: &Tree,
                          parent_name_len: Option<usize>,
                          depth: usize|
         -> Result<Frame, CliError> {
            let mut stats = TreeStats::default();
            let mut leaves = 0usize;
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                if entry.kind == EntryKind::Directory {
                    pending_dirs.push((entry.name.len(), entry.target.clone()));
                } else {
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
                pending_dirs,
            })
        };

        let mut memo: HashMap<ObjectId, (TreeStats, usize)> = HashMap::new();
        let mut stack = vec![make_frame(root.clone(), &root_tree, None, 0)?];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Ok(0);
                };
                while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                    let child_depth = frame.depth.saturating_add(1);
                    if let Some(&(child_stats, child_leaves)) = memo.get(&child_id) {
                        budget.check_depth(child_depth)?;
                        frame.stats.add_entry(name_len, Some(child_stats))?;
                        frame.leaves = frame.leaves.saturating_add(child_leaves);
                        continue;
                    }
                    let Some(sub_tree) = self.try_load(&child_id)? else {
                        frame.stats.add_entry(name_len, None)?;
                        frame.leaves = frame.leaves.saturating_add(1);
                        continue;
                    };
                    if sub_tree.entries().is_empty() {
                        frame.stats.add_entry(name_len, None)?;
                        frame.leaves = frame.leaves.saturating_add(1);
                        continue;
                    }
                    budget.check_depth(child_depth)?;
                    next_child = Some((name_len, child_id, sub_tree, child_depth));
                    break;
                }
            }
            if let Some((name_len, child_id, sub_tree, child_depth)) = next_child {
                stack.push(make_frame(
                    child_id,
                    &sub_tree,
                    Some(name_len),
                    child_depth,
                )?);
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Ok(0);
            };
            memo.insert(frame.id, (frame.stats, frame.leaves));
            if let Some(parent) = stack.last_mut() {
                if let Some(name_len) = frame.parent_name_len {
                    parent.stats.add_entry(name_len, Some(frame.stats))?;
                }
                parent.leaves = parent.leaves.saturating_add(frame.leaves);
            } else {
                frame.stats.check_at(0, 0)?;
                return Ok(frame.leaves);
            }
        }
    }
}
