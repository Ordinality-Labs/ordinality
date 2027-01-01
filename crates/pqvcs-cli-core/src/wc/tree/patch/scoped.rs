//! Path-scoped tree flattening (`TreeCache::flatten_entries_scoped`).

use std::collections::BTreeMap;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};

use crate::error::CliError;
use crate::wc::portable::NameFolding;
use crate::wc::state::FlatEntries;

use super::super::{tree_entry_to_entry, EmptyDirs, TreeBudget, TreeCache, TreeStats};

#[derive(Default)]
struct ScopeNode {
    in_scope: bool,
    children: BTreeMap<Vec<u8>, ScopeNode>,
}

impl ScopeNode {
    fn from_scopes(path_scope: &[Vec<u8>], folding: NameFolding) -> Self {
        let mut root = Self::default();
        let fold = folding.any();
        for scope in path_scope {
            if scope.is_empty() {
                root.in_scope = true;
                root.children.clear();
                continue;
            }
            let mut node = &mut root;
            for comp in scope.split(|&b| b == b'/') {
                if node.in_scope {
                    break;
                }
                let key = if fold {
                    folding.key(comp)
                } else {
                    comp.to_vec()
                };
                node = node.children.entry(key).or_default();
            }
            node.in_scope = true;
            node.children.clear();
        }
        root
    }
}

impl TreeCache<'_> {
    /// Flattens only the entries of `root_id` that lie at or beneath
    /// `path_scope` (respecting `folding`), descending only into ancestor and
    /// in-scope directory trees so unchanged sibling directory objects are
    /// never opened.
    pub fn flatten_entries_scoped(
        &mut self,
        root_id: &ObjectId,
        path_scope: &[Vec<u8>],
        folding: NameFolding,
        out: &mut FlatEntries,
        opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
    ) -> Result<(), CliError> {
        if path_scope.is_empty() || path_scope.iter().any(Vec::is_empty) {
            return self.flatten_entries(root_id, out, opaque, empty_dirs);
        }
        let mut budget = TreeBudget::default();
        self.flatten_entries_scoped_with_budget(
            root_id,
            path_scope,
            folding,
            out,
            opaque,
            empty_dirs,
            &mut budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn flatten_entries_scoped_with_budget(
        &mut self,
        root_id: &ObjectId,
        path_scope: &[Vec<u8>],
        folding: NameFolding,
        out: &mut FlatEntries,
        opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
    ) -> Result<(), CliError> {
        let scope_trie = ScopeNode::from_scopes(path_scope, folding);
        let root = self.load(root_id)?;
        let mut path_buf = Vec::new();
        if scope_trie.in_scope {
            let _ = self.flatten_entries_at(
                root_id,
                &root,
                &mut path_buf,
                out,
                opaque,
                empty_dirs,
                budget,
            )?;
        } else {
            let mut key_buf = Vec::new();
            self.flatten_entries_scoped_at(
                &root,
                &mut path_buf,
                &mut key_buf,
                0,
                &scope_trie,
                folding,
                out,
                opaque,
                empty_dirs,
                budget,
            )?;
        }
        out.finish_unsorted();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn flatten_entries_scoped_at(
        &mut self,
        tree: &Tree,
        path_buf: &mut Vec<u8>,
        key_buf: &mut Vec<u8>,
        depth: usize,
        scope: &ScopeNode,
        folding: NameFolding,
        out: &mut FlatEntries,
        mut opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
    ) -> Result<(), CliError> {
        budget.check_depth(depth)?;
        let prev_len = path_buf.len();
        if !folding.any() {
            for (comp, child) in &scope.children {
                let Ok(idx) = tree
                    .entries()
                    .binary_search_by(|entry| entry.name.as_slice().cmp(comp.as_slice()))
                else {
                    continue;
                };
                let Some(entry) = tree.entries().get(idx) else {
                    continue;
                };
                if prev_len > 0 {
                    path_buf.push(b'/');
                }
                path_buf.extend_from_slice(&entry.name);
                self.visit_scoped_entry(
                    entry,
                    child,
                    path_buf,
                    key_buf,
                    depth,
                    folding,
                    out,
                    opaque.as_deref_mut(),
                    empty_dirs,
                    budget,
                )?;
                path_buf.truncate(prev_len);
            }
            return Ok(());
        }
        for entry in tree.entries() {
            folding.key_into(&entry.name, key_buf);
            let Some(child) = scope.children.get(key_buf.as_slice()) else {
                continue;
            };
            if prev_len > 0 {
                path_buf.push(b'/');
            }
            path_buf.extend_from_slice(&entry.name);
            self.visit_scoped_entry(
                entry,
                child,
                path_buf,
                key_buf,
                depth,
                folding,
                out,
                opaque.as_deref_mut(),
                empty_dirs,
                budget,
            )?;
            path_buf.truncate(prev_len);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_scoped_entry(
        &mut self,
        entry: &TreeEntry,
        scope: &ScopeNode,
        path_buf: &mut Vec<u8>,
        key_buf: &mut Vec<u8>,
        depth: usize,
        folding: NameFolding,
        out: &mut FlatEntries,
        opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
    ) -> Result<(), CliError> {
        if !scope.in_scope {
            budget.enter_raw(depth, 0, [path_buf.len()])?;
            if entry.kind == EntryKind::Directory
                && let Some(sub) = self.try_load(&entry.target)?
                && (!matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty())
            {
                self.flatten_entries_scoped_at(
                    &sub,
                    path_buf,
                    key_buf,
                    depth.saturating_add(1),
                    scope,
                    folding,
                    out,
                    opaque,
                    empty_dirs,
                    budget,
                )?;
            }
            return Ok(());
        }
        budget.enter_raw(depth, 0, [path_buf.len()])?;
        if entry.kind == EntryKind::Directory {
            if let Some(sub) = self.try_load(&entry.target)? {
                if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                    let _ = self.flatten_entries_at(
                        &entry.target,
                        &sub,
                        path_buf,
                        out,
                        opaque,
                        empty_dirs,
                        budget,
                    )?;
                    return Ok(());
                }
                self.record_computed_stats(entry.target.clone(), Some(TreeStats::default()));
            } else {
                self.record_computed_stats(entry.target.clone(), None);
            }
        }
        if matches!(entry.kind, EntryKind::Directory | EntryKind::Submodule)
            && let Some(opaque) = opaque
        {
            opaque.push(path_buf.clone());
        }
        out.push_unsorted(path_buf, tree_entry_to_entry(entry));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
