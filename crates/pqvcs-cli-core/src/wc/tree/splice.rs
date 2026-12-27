//! Incremental tree splicing (`TreeCache::splice` / `TreeCache::splice_into`)
//! with inline bottom-up [`TreeStats`] budget enforcement and caching.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::rc::Rc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::wc::state::Entry;

use super::{tree_entry_to_entry, TreeBudget, TreeCache, TreePatch, TreeStats};

type PatchedEntry = (Entry, Option<TreeStats>);

enum BaseTree {
    Inherit,
    Empty,
    Override(ObjectId),
}

enum PatchNode {
    Replace(Option<Entry>),
    Dir {
        base: BaseTree,
        children: BTreeMap<Vec<u8>, PatchNode>,
    },
}

impl PatchNode {
    fn has_any_set(&self) -> bool {
        match self {
            Self::Replace(Some(_)) => true,
            Self::Replace(None) => false,
            Self::Dir { children, .. } => children.values().any(Self::has_any_set),
        }
    }
}

impl TreeCache<'_> {
    /// Applies `patches` incrementally onto `base_root`, enforcing [`TreeBudget`]
    /// inline via cached [`TreeStats`] aggregation and writing only modified
    /// ancestor [`Tree`] objects. Empty subdirectories created by removals are
    /// pruned.
    pub fn splice(
        &mut self,
        base_root: &ObjectId,
        patches: &[(Vec<u8>, TreePatch)],
    ) -> Result<ObjectId, CliError> {
        self.splice_impl(None, base_root, patches)
    }

    /// Like [`Self::splice`], writing newly created [`Tree`] objects into
    /// `write_store` (for example an [`pqvcs_kernel::store::FsStoreBatch`])
    /// while continuing to read existing ancestor trees and cached [`TreeStats`]
    /// through the cache.
    pub fn splice_into(
        &mut self,
        write_store: &dyn ObjectStore,
        base_root: &ObjectId,
        patches: &[(Vec<u8>, TreePatch)],
    ) -> Result<ObjectId, CliError> {
        self.splice_impl(Some(write_store), base_root, patches)
    }

    fn splice_impl(
        &mut self,
        write_store: Option<&dyn ObjectStore>,
        base_root: &ObjectId,
        patches: &[(Vec<u8>, TreePatch)],
    ) -> Result<ObjectId, CliError> {
        if patches.is_empty() {
            return Ok(base_root.clone());
        }
        let mut root_patch = PatchNode::Dir {
            base: BaseTree::Inherit,
            children: BTreeMap::new(),
        };
        for (path, patch) in patches {
            if path.is_empty() {
                match patch {
                    TreePatch::Remove => {
                        root_patch = PatchNode::Dir {
                            base: BaseTree::Empty,
                            children: BTreeMap::new(),
                        };
                    }
                    TreePatch::Set(entry) => {
                        root_patch = PatchNode::Dir {
                            base: BaseTree::Override(entry.target.clone()),
                            children: BTreeMap::new(),
                        };
                    }
                }
                continue;
            }
            self.insert_patch(&mut root_patch, path, patch)?;
        }
        let root_entry = TreeEntry {
            name: Vec::new(),
            kind: EntryKind::Directory,
            target: base_root.clone(),
        };
        match self.apply_patch(write_store, Some(&root_entry), &root_patch, 0, 0)? {
            Some((entry, stats)) => {
                if let Some(stats) = stats {
                    stats.check_at(0, 0)?;
                }
                Ok(entry.target)
            }
            None => {
                let empty = Tree::new(Vec::new())?;
                let id = write_store.unwrap_or(self.store).put(&empty.encode()?)?;
                self.trees.insert(id.clone(), Some(Rc::new(empty)));
                self.stats.insert(id.clone(), Some(TreeStats::default()));
                Ok(id)
            }
        }
    }

    fn insert_patch(
        &mut self,
        root: &mut PatchNode,
        path: &[u8],
        patch: &TreePatch,
    ) -> Result<(), CliError> {
        let mut cur = root;
        let mut parts = path.split(|&b| b == b'/').peekable();
        while let Some(comp) = parts.next() {
            let is_last = parts.peek().is_none();
            let PatchNode::Dir { children, .. } = cur else {
                return Ok(());
            };
            if is_last {
                let replacement = match patch {
                    TreePatch::Set(e) => PatchNode::Replace(Some(e.clone())),
                    TreePatch::Remove => PatchNode::Replace(None),
                };
                children.insert(comp.to_vec(), replacement);
                return Ok(());
            }
            let entry = children
                .entry(comp.to_vec())
                .or_insert_with(|| PatchNode::Dir {
                    base: BaseTree::Inherit,
                    children: BTreeMap::new(),
                });
            match entry {
                PatchNode::Dir { .. } => {
                    cur = entry;
                }
                PatchNode::Replace(None) => {
                    if matches!(patch, TreePatch::Remove) {
                        return Ok(());
                    }
                    *entry = PatchNode::Dir {
                        base: BaseTree::Empty,
                        children: BTreeMap::new(),
                    };
                    cur = entry;
                }
                PatchNode::Replace(Some(existing)) => {
                    let is_tree_dir = existing.kind == EntryKind::Directory
                        && self.try_load(&existing.target)?.is_some();
                    if is_tree_dir {
                        let target = existing.target.clone();
                        *entry = PatchNode::Dir {
                            base: BaseTree::Override(target),
                            children: BTreeMap::new(),
                        };
                        cur = entry;
                    } else if matches!(patch, TreePatch::Remove) {
                        return Ok(());
                    } else {
                        *entry = PatchNode::Dir {
                            base: BaseTree::Empty,
                            children: BTreeMap::new(),
                        };
                        cur = entry;
                    }
                }
            }
        }
        Ok(())
    }

    fn apply_patch(
        &mut self,
        write_store: Option<&dyn ObjectStore>,
        existing: Option<&TreeEntry>,
        node: &PatchNode,
        depth: usize,
        prefix_len: usize,
    ) -> Result<Option<PatchedEntry>, CliError> {
        match node {
            PatchNode::Replace(None) => Ok(None),
            PatchNode::Replace(Some(entry)) => {
                let child_stats = if entry.kind == EntryKind::Directory {
                    let stats = self.subtree_stats_lenient(&entry.target, depth)?;
                    if let Some(s) = stats {
                        s.check_at(depth, prefix_len)?;
                    }
                    stats
                } else {
                    None
                };
                Ok(Some((entry.clone(), child_stats)))
            }
            PatchNode::Dir { base, children } => {
                TreeBudget::default().check_depth(depth)?;
                let original_tree: Option<(ObjectId, Rc<Tree>)> = match base {
                    BaseTree::Empty => None,
                    BaseTree::Override(id) => Some((id.clone(), self.load(id)?)),
                    BaseTree::Inherit => match existing {
                        Some(e) if e.kind == EntryKind::Directory => {
                            if let Some(t) = self.try_load(&e.target)? {
                                Some((e.target.clone(), t))
                            } else if node.has_any_set() {
                                None
                            } else {
                                self.stats.insert(e.target.clone(), None);
                                return Ok(Some((tree_entry_to_entry(e), None)));
                            }
                        }
                        Some(e) => {
                            if node.has_any_set() {
                                None
                            } else {
                                return Ok(Some((tree_entry_to_entry(e), None)));
                            }
                        }
                        None => {
                            if node.has_any_set() {
                                None
                            } else {
                                return Ok(None);
                            }
                        }
                    },
                };

                let orig_entries: &[TreeEntry] =
                    original_tree.as_ref().map_or(&[][..], |(_, t)| t.entries());
                let child_depth = depth.saturating_add(1);
                let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
                let mut updates: Vec<(&[u8], Option<PatchedEntry>)> =
                    Vec::with_capacity(children.len());
                for (name, child_patch) in children {
                    let child_prefix_len = sep_prefix_len.saturating_add(name.len());
                    let child_existing = original_tree
                        .as_ref()
                        .and_then(|(_, orig_tree)| orig_tree.get(name));
                    let updated = self.apply_patch(
                        write_store,
                        child_existing,
                        child_patch,
                        child_depth,
                        child_prefix_len,
                    )?;
                    let changed = match (child_existing, &updated) {
                        (None, None) => false,
                        (Some(old), Some((new, _))) => {
                            old.kind != new.kind || old.target != new.target
                        }
                        _ => true,
                    };
                    if changed {
                        updates.push((name.as_slice(), updated));
                    }
                }

                if updates.is_empty() {
                    if let Some((orig_id, orig_tree)) = original_tree {
                        if orig_tree.entries().is_empty() && depth > 0 {
                            return Ok(None);
                        }
                        let stats = self
                            .subtree_stats_lenient(&orig_id, depth)?
                            .unwrap_or_default();
                        stats.check_at(depth, prefix_len)?;
                        return Ok(Some((
                            Entry {
                                kind: EntryKind::Directory,
                                target: orig_id,
                            },
                            Some(stats),
                        )));
                    }
                    if depth > 0 {
                        return Ok(None);
                    }
                }

                let mut out = Vec::with_capacity(orig_entries.len().saturating_add(updates.len()));
                let mut stats = TreeStats::default();
                let mut old_iter = orig_entries.iter().peekable();
                let mut update_iter = updates.into_iter().peekable();

                while let (Some(&old_entry), Some(&(patch_name, _))) =
                    (old_iter.peek(), update_iter.peek())
                {
                    match old_entry.name.as_slice().cmp(patch_name) {
                        Ordering::Less => {
                            old_iter.next();
                            let child_stats = if old_entry.kind == EntryKind::Directory {
                                self.subtree_stats_lenient(&old_entry.target, child_depth)?
                            } else {
                                None
                            };
                            stats.add_entry(old_entry.name.len(), child_stats)?;
                            out.push(old_entry.clone());
                        }
                        ord => {
                            if ord == Ordering::Equal {
                                old_iter.next();
                            }
                            if let Some((name, Some((entry, child_stats)))) = update_iter.next() {
                                stats.add_entry(name.len(), child_stats)?;
                                out.push(TreeEntry {
                                    name: name.to_vec(),
                                    kind: entry.kind,
                                    target: entry.target,
                                });
                            }
                        }
                    }
                }
                for old_entry in old_iter {
                    let child_stats = if old_entry.kind == EntryKind::Directory {
                        self.subtree_stats_lenient(&old_entry.target, child_depth)?
                    } else {
                        None
                    };
                    stats.add_entry(old_entry.name.len(), child_stats)?;
                    out.push(old_entry.clone());
                }
                for (name, updated) in update_iter {
                    if let Some((entry, child_stats)) = updated {
                        stats.add_entry(name.len(), child_stats)?;
                        out.push(TreeEntry {
                            name: name.to_vec(),
                            kind: entry.kind,
                            target: entry.target,
                        });
                    }
                }

                if out.is_empty() && depth > 0 {
                    return Ok(None);
                }

                stats.check_at(depth, prefix_len)?;
                let tree = Tree::new(out)?;
                let new_id = write_store.unwrap_or(self.store).put(&tree.encode()?)?;
                self.trees.insert(new_id.clone(), Some(Rc::new(tree)));
                self.stats.insert(new_id.clone(), Some(stats));
                Ok(Some((
                    Entry {
                        kind: EntryKind::Directory,
                        target: new_id,
                    },
                    Some(stats),
                )))
            }
        }
    }
}
