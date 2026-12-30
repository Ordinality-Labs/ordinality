//! Path-scoped tree flattening (`TreeCache::flatten_entries_scoped`).

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};

use crate::error::CliError;
use crate::wc::portable::NameFolding;
use crate::wc::state::FlatEntries;

use super::super::{tree_entry_to_entry, EmptyDirs, TreeBudget, TreeCache, TreeStats};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopedPathMatch {
    Outside,
    AncestorOnly,
    InScope,
}

fn path_under(path: &[u8], prefix: &[u8]) -> bool {
    prefix.is_empty()
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'/'))
}

fn folded_path_key(folding: NameFolding, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for (i, comp) in path.split(|&b| b == b'/').enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(&folding.key(comp));
    }
    out
}

fn classify_scoped_path(
    path: &[u8],
    path_scope: &[Vec<u8>],
    scope_folded: &[Vec<u8>],
    folding: NameFolding,
) -> ScopedPathMatch {
    if folding.any() {
        let folded = folded_path_key(folding, path);
        let mut ancestor = false;
        for scope in scope_folded {
            if path_under(&folded, scope) {
                return ScopedPathMatch::InScope;
            }
            if path_under(scope, &folded) {
                ancestor = true;
            }
        }
        if ancestor {
            ScopedPathMatch::AncestorOnly
        } else {
            ScopedPathMatch::Outside
        }
    } else {
        let mut ancestor = false;
        for scope in path_scope {
            if path_under(path, scope) {
                return ScopedPathMatch::InScope;
            }
            if path_under(scope, path) {
                ancestor = true;
            }
        }
        if ancestor {
            ScopedPathMatch::AncestorOnly
        } else {
            ScopedPathMatch::Outside
        }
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
        let scope_folded: Vec<Vec<u8>> = if folding.any() {
            path_scope
                .iter()
                .map(|p| folded_path_key(folding, p))
                .collect()
        } else {
            Vec::new()
        };
        let root = self.load(root_id)?;
        let mut path_buf = Vec::new();
        self.flatten_entries_scoped_at(
            &root,
            &mut path_buf,
            0,
            path_scope,
            &scope_folded,
            folding,
            out,
            opaque,
            empty_dirs,
            budget,
        )?;
        out.finish_unsorted();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn flatten_entries_scoped_at(
        &mut self,
        tree: &Tree,
        path_buf: &mut Vec<u8>,
        depth: usize,
        path_scope: &[Vec<u8>],
        scope_folded: &[Vec<u8>],
        folding: NameFolding,
        out: &mut FlatEntries,
        mut opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
    ) -> Result<(), CliError> {
        budget.check_depth(depth)?;
        let prev_len = path_buf.len();
        if !folding.any() {
            let mut target_comps: Vec<&[u8]> = Vec::new();
            for scope in path_scope {
                let rest = if prev_len == 0 {
                    Some(scope.as_slice())
                } else {
                    scope
                        .strip_prefix(path_buf.as_slice())
                        .and_then(|r| r.strip_prefix(b"/"))
                };
                if let Some(rest) = rest
                    && !rest.is_empty()
                {
                    let comp = match rest.iter().position(|&b| b == b'/') {
                        Some(cut) => rest.get(..cut).unwrap_or(rest),
                        None => rest,
                    };
                    target_comps.push(comp);
                }
            }
            target_comps.sort_unstable();
            target_comps.dedup();
            for comp in target_comps {
                let Ok(idx) = tree
                    .entries()
                    .binary_search_by(|entry| entry.name.as_slice().cmp(comp))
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
                let scope_match = classify_scoped_path(path_buf, path_scope, scope_folded, folding);
                self.visit_scoped_entry(
                    entry,
                    scope_match,
                    path_buf,
                    depth,
                    path_scope,
                    scope_folded,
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
            if prev_len > 0 {
                path_buf.push(b'/');
            }
            path_buf.extend_from_slice(&entry.name);
            let scope_match = classify_scoped_path(path_buf, path_scope, scope_folded, folding);
            if scope_match != ScopedPathMatch::Outside {
                self.visit_scoped_entry(
                    entry,
                    scope_match,
                    path_buf,
                    depth,
                    path_scope,
                    scope_folded,
                    folding,
                    out,
                    opaque.as_deref_mut(),
                    empty_dirs,
                    budget,
                )?;
            }
            path_buf.truncate(prev_len);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_scoped_entry(
        &mut self,
        entry: &TreeEntry,
        scope_match: ScopedPathMatch,
        path_buf: &mut Vec<u8>,
        depth: usize,
        path_scope: &[Vec<u8>],
        scope_folded: &[Vec<u8>],
        folding: NameFolding,
        out: &mut FlatEntries,
        opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
    ) -> Result<(), CliError> {
        match scope_match {
            ScopedPathMatch::Outside => Ok(()),
            ScopedPathMatch::AncestorOnly => {
                budget.enter_raw(depth, 0, [path_buf.len()])?;
                if entry.kind == EntryKind::Directory
                    && let Some(sub) = self.try_load(&entry.target)?
                    && (!matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty())
                {
                    self.flatten_entries_scoped_at(
                        &sub,
                        path_buf,
                        depth.saturating_add(1),
                        path_scope,
                        scope_folded,
                        folding,
                        out,
                        opaque,
                        empty_dirs,
                        budget,
                    )?;
                }
                Ok(())
            }
            ScopedPathMatch::InScope => {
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
                        self.record_computed_stats(
                            entry.target.clone(),
                            Some(TreeStats::default()),
                        );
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
    }
}

#[cfg(test)]
mod tests;
