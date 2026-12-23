//! Single-pass streaming status walk over a cached [`Tree`].
//!
//! Collects conflicts, submodules, root-change added paths, per-directory
//! portability warnings, and caller-selected leaf entries in one traversal
//! without flattening the whole repository into a `BTreeMap<Vec<u8>, Entry>`.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};

use super::{tree_entry_to_entry, EmptyDirs, TreeBudget, TreeCache};
use crate::error::CliError;
use crate::wc::portable::{
    fold_key, path_too_long_with_base, root_base_units, windows_name_problem, Problem,
};
use crate::wc::state::Entry;

/// Summary collected by [`TreeCache::walk_status_tree`] in a single pass.
#[derive(Debug, Default)]
pub struct StatusTreeSummary {
    /// Conflict entries (`EntryKind::Conflict`) in full-path byte order.
    pub conflicts: Vec<(Vec<u8>, ObjectId)>,
    /// Submodule entries (`EntryKind::Submodule`) keyed by path.
    pub submodules: BTreeMap<Vec<u8>, Entry>,
    /// All non-empty-dir leaf paths in full-path byte order (populated only
    /// when `collect_all_paths` is `true`, e.g. for root changes).
    pub all_paths: Vec<Vec<u8>>,
    /// Portability warnings in full-path byte order, matching
    /// [`crate::wc::portable::portability_warnings`].
    pub portability: Vec<(Vec<u8>, Problem)>,
}

enum ActiveEntry<'a> {
    ExpandedDir(&'a TreeEntry, Rc<Tree>),
    Leaf(&'a TreeEntry),
}

impl<'a> ActiveEntry<'a> {
    fn entry(&self) -> &'a TreeEntry {
        match self {
            Self::ExpandedDir(entry, _) | Self::Leaf(entry) => entry,
        }
    }
}

struct WalkContext<'a> {
    repo_root: &'a Path,
    base_units: usize,
    collect_all_paths: bool,
    budget: TreeBudget,
    path_buf: Vec<u8>,
    seen_folded: HashSet<Vec<u8>>,
    summary: StatusTreeSummary,
}

impl TreeCache<'_> {
    /// Walks `root_id` once under [`EmptyDirs::Omit`] semantics, collecting
    /// conflicts, submodules, optional root-change leaf paths, and portability
    /// warnings without building a full-tree `BTreeMap<Vec<u8>, Entry>`.
    ///
    /// `on_leaf` is invoked for every emitted leaf `(path, entry)` so callers
    /// can collect targeted subsets (such as `filter=lfs` candidates) during
    /// the same walk.
    pub fn walk_status_tree<F>(
        &mut self,
        root_id: &ObjectId,
        repo_root: &Path,
        collect_all_paths: bool,
        mut on_leaf: F,
    ) -> Result<StatusTreeSummary, CliError>
    where
        F: FnMut(&[u8], &TreeEntry),
    {
        let root = self.load(root_id)?;
        let mut ctx = WalkContext {
            repo_root,
            base_units: root_base_units(repo_root),
            collect_all_paths,
            budget: TreeBudget::default(),
            path_buf: Vec::new(),
            seen_folded: HashSet::new(),
            summary: StatusTreeSummary::default(),
        };
        self.walk_status_level(&root, 0, None, false, &mut ctx, &mut on_leaf)?;
        // Sort output vectors by full path bytes to match BTreeMap<Vec<u8>, Entry>
        // order even when directory names share prefixes with punctuation ('-', '.' < '/').
        ctx.summary
            .conflicts
            .sort_by(|(a, _), (b, _)| a.as_slice().cmp(b.as_slice()));
        ctx.summary.all_paths.sort();
        ctx.summary
            .portability
            .sort_by(|(a, _), (b, _)| a.as_slice().cmp(b.as_slice()));
        Ok(ctx.summary)
    }

    fn walk_status_level<F>(
        &mut self,
        tree: &Tree,
        depth: usize,
        ancestor_name_problem: Option<Problem>,
        ancestor_case_clash: bool,
        ctx: &mut WalkContext<'_>,
        on_leaf: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(&[u8], &TreeEntry),
    {
        ctx.budget.enter(tree, &ctx.path_buf)?;
        let child_depth = depth.saturating_add(1);
        let depth_budget = TreeBudget::default();

        // Classify entries under EmptyDirs::Omit so empty expandable directories
        // do not participate in sibling case-clash detection or emit leaves.
        let mut active = Vec::with_capacity(tree.entries().len());
        for entry in tree.entries() {
            if entry.kind == EntryKind::Directory {
                if let Some(sub) = self.try_load(&entry.target)? {
                    if self.subtree_has_leaf(&sub, child_depth, EmptyDirs::Omit, &depth_budget)? {
                        active.push(ActiveEntry::ExpandedDir(entry, sub));
                    }
                    continue;
                }
            }
            active.push(ActiveEntry::Leaf(entry));
        }

        // Compute sibling case-clash losers for this directory before recursing
        // so `ctx.seen_folded` can be reused across the whole walk.
        // `tree.entries()` is already sorted in byte order, so the first entry
        // per folded key wins and later collisions lose.
        let mut losing_indices = Vec::new();
        if active.len() >= 2 {
            ctx.seen_folded.clear();
            for (idx, item) in active.iter().enumerate() {
                if !ctx.seen_folded.insert(fold_key(&item.entry().name)) {
                    losing_indices.push(idx);
                }
            }
        }

        let mut loser_cursor = 0usize;
        for (idx, item) in active.into_iter().enumerate() {
            let is_loser = losing_indices.get(loser_cursor) == Some(&idx);
            if is_loser {
                loser_cursor = loser_cursor.saturating_add(1);
            }
            let entry = item.entry();
            let name_problem = ancestor_name_problem.or_else(|| windows_name_problem(&entry.name));
            let case_clash = ancestor_case_clash || is_loser;

            let saved_len = ctx.path_buf.len();
            if saved_len > 0 {
                ctx.path_buf.push(b'/');
            }
            ctx.path_buf.extend_from_slice(&entry.name);

            match item {
                ActiveEntry::ExpandedDir(_, sub) => {
                    self.walk_status_level(
                        &sub,
                        child_depth,
                        name_problem,
                        case_clash,
                        ctx,
                        on_leaf,
                    )?;
                }
                ActiveEntry::Leaf(leaf) => {
                    if let Some(problem) = name_problem
                        .or_else(|| case_clash.then_some(Problem::CaseClash))
                        .or_else(|| {
                            path_too_long_with_base(ctx.repo_root, ctx.base_units, &ctx.path_buf)
                                .then_some(Problem::PathTooLong)
                        })
                    {
                        ctx.summary
                            .portability
                            .push((ctx.path_buf.clone(), problem));
                    }
                    if leaf.kind == EntryKind::Conflict {
                        ctx.summary
                            .conflicts
                            .push((ctx.path_buf.clone(), leaf.target.clone()));
                    } else if leaf.kind == EntryKind::Submodule {
                        ctx.summary
                            .submodules
                            .insert(ctx.path_buf.clone(), tree_entry_to_entry(leaf));
                    }
                    if ctx.collect_all_paths {
                        ctx.summary.all_paths.push(ctx.path_buf.clone());
                    }
                    on_leaf(&ctx.path_buf, leaf);
                }
            }

            ctx.path_buf.truncate(saved_len);
        }
        Ok(())
    }
}
