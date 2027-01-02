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

use super::patch::StatsDelta;
use super::stats_index::SubtreeConflictState;
use super::{tree_entry_to_entry, TreeBudget, TreeCache, TreePatch, TreeStats};

type PatchedEntry = (Entry, Option<TreeStats>, SubtreeConflictState);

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
    /// `write_store` (for example an [`pqvcs_kernel_store::FsStoreBatch`])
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
        if let PatchNode::Dir {
            base: BaseTree::Inherit,
            children,
        } = &root_patch
            && let Some(base_stats) = self.cached_root_stats(base_root)
            && let Some(orig_tree) = self.try_load(base_root)?
        {
            let base_clean = self.is_clean_subtree(base_root);
            let (entries, delta, changed, added_conflict) =
                self.apply_dir_children_delta(write_store, &orig_tree, children, 0, 0, base_clean)?;
            if !changed || entries == orig_tree.entries() {
                return Ok(base_root.clone());
            }
            let new_stats = delta.apply_to(base_stats)?;
            let tree = Tree::new(entries)?;
            let id = write_store.unwrap_or(self.store).put(&tree.encode()?)?;
            self.trees.insert(id.clone(), Some(Rc::new(tree)));
            new_stats.check_at(0, 0)?;
            let result_conflict = match added_conflict {
                SubtreeConflictState::Conflicted => SubtreeConflictState::Conflicted,
                SubtreeConflictState::Clean if base_clean => SubtreeConflictState::Clean,
                _ => SubtreeConflictState::Unknown,
            };
            self.record_stats_and_conflict(id.clone(), Some(new_stats), result_conflict);
            return Ok(id);
        }
        let root_entry = TreeEntry {
            name: Vec::new(),
            kind: EntryKind::Directory,
            target: base_root.clone(),
        };
        match self.apply_patch(write_store, Some(&root_entry), &root_patch, 0, 0)? {
            Some((entry, stats, _)) => {
                if let Some(stats) = stats {
                    stats.check_at(0, 0)?;
                }
                Ok(entry.target)
            }
            None => {
                let empty = Tree::new(Vec::new())?;
                let id = write_store.unwrap_or(self.store).put(&empty.encode()?)?;
                self.trees.insert(id.clone(), Some(Rc::new(empty)));
                self.record_clean_subtree(id.clone(), TreeStats::default());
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
                let conflict = match entry.kind {
                    EntryKind::Conflict => SubtreeConflictState::Conflicted,
                    EntryKind::Directory => {
                        self.conflict_state_of_dir(&entry.target, child_stats.is_some())
                    }
                    _ => SubtreeConflictState::Clean,
                };
                Ok(Some((entry.clone(), child_stats, conflict)))
            }
            PatchNode::Dir { base, children } => {
                self.apply_dir_full(write_store, existing, base, children, depth, prefix_len)
            }
        }
    }

    fn apply_dir_children_delta(
        &mut self,
        write_store: Option<&dyn ObjectStore>,
        orig_tree: &Tree,
        children: &BTreeMap<Vec<u8>, PatchNode>,
        depth: usize,
        prefix_len: usize,
        parent_clean: bool,
    ) -> Result<(Vec<TreeEntry>, StatsDelta, bool, SubtreeConflictState), CliError> {
        TreeBudget::default().check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        let mut out = Vec::with_capacity(orig_tree.entries().len().saturating_add(children.len()));
        let mut delta = StatsDelta::default();
        let mut changed = false;
        let mut added_conflict = SubtreeConflictState::Clean;
        let mut old_entries = orig_tree.entries().iter().peekable();
        let mut patch_entries = children.iter().peekable();

        while let (Some(&old_entry), Some(&(patch_name, child_patch))) =
            (old_entries.peek(), patch_entries.peek())
        {
            match old_entry.name.as_slice().cmp(patch_name.as_slice()) {
                Ordering::Less => {
                    old_entries.next();
                    out.push(old_entry.clone());
                }
                Ordering::Greater => {
                    patch_entries.next();
                    let child_prefix_len = sep_prefix_len.saturating_add(patch_name.len());
                    let (c_changed, c_conflict) = self.apply_patch_delta(
                        write_store,
                        patch_name,
                        None,
                        child_patch,
                        child_depth,
                        child_prefix_len,
                        parent_clean,
                        &mut delta,
                        &mut out,
                    )?;
                    changed |= c_changed;
                    added_conflict = added_conflict.combine(c_conflict);
                }
                Ordering::Equal => {
                    old_entries.next();
                    patch_entries.next();
                    let child_prefix_len = sep_prefix_len.saturating_add(patch_name.len());
                    let (c_changed, c_conflict) = self.apply_patch_delta(
                        write_store,
                        patch_name,
                        Some(old_entry),
                        child_patch,
                        child_depth,
                        child_prefix_len,
                        parent_clean,
                        &mut delta,
                        &mut out,
                    )?;
                    changed |= c_changed;
                    added_conflict = added_conflict.combine(c_conflict);
                }
            }
        }
        for old_entry in old_entries {
            out.push(old_entry.clone());
        }
        for (patch_name, child_patch) in patch_entries {
            let child_prefix_len = sep_prefix_len.saturating_add(patch_name.len());
            let (c_changed, c_conflict) = self.apply_patch_delta(
                write_store,
                patch_name,
                None,
                child_patch,
                child_depth,
                child_prefix_len,
                parent_clean,
                &mut delta,
                &mut out,
            )?;
            changed |= c_changed;
            added_conflict = added_conflict.combine(c_conflict);
        }
        Ok((out, delta, changed, added_conflict))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_patch_delta(
        &mut self,
        write_store: Option<&dyn ObjectStore>,
        name: &[u8],
        existing: Option<&TreeEntry>,
        node: &PatchNode,
        depth: usize,
        prefix_len: usize,
        parent_clean: bool,
        delta: &mut StatsDelta,
        out: &mut Vec<TreeEntry>,
    ) -> Result<(bool, SubtreeConflictState), CliError> {
        match node {
            PatchNode::Replace(None) => {
                if let Some(oe) = existing {
                    let old_child = if oe.kind == EntryKind::Directory {
                        self.subtree_stats_lenient(&oe.target, depth)?
                    } else {
                        None
                    };
                    delta.remove_entry(name.len(), old_child);
                    return Ok((true, SubtreeConflictState::Clean));
                }
                Ok((false, SubtreeConflictState::Clean))
            }
            PatchNode::Replace(Some(entry)) => {
                if let Some(oe) = existing
                    && oe.kind == entry.kind
                    && oe.target == entry.target
                {
                    out.push(oe.clone());
                    return Ok((false, SubtreeConflictState::Clean));
                }
                let new_child = if entry.kind == EntryKind::Directory {
                    let stats = self.subtree_stats_lenient(&entry.target, depth)?;
                    if let Some(s) = stats {
                        s.check_at(depth, prefix_len)?;
                    }
                    stats
                } else {
                    None
                };
                if let Some(oe) = existing {
                    if oe.kind == EntryKind::Directory || entry.kind == EntryKind::Directory {
                        let old_child = if oe.kind == EntryKind::Directory {
                            self.subtree_stats_lenient(&oe.target, depth)?
                        } else {
                            None
                        };
                        delta.remove_entry(name.len(), old_child);
                        delta.add_entry(name.len(), new_child);
                    }
                } else {
                    delta.add_entry(name.len(), new_child);
                }
                let entry_conflict = match entry.kind {
                    EntryKind::Conflict => SubtreeConflictState::Conflicted,
                    EntryKind::Directory => {
                        self.conflict_state_of_dir(&entry.target, new_child.is_some())
                    }
                    _ => SubtreeConflictState::Clean,
                };
                out.push(TreeEntry {
                    name: name.to_vec(),
                    kind: entry.kind,
                    target: entry.target.clone(),
                });
                Ok((true, entry_conflict))
            }
            PatchNode::Dir { base, children } => {
                TreeBudget::default().check_depth(depth)?;
                match base {
                    BaseTree::Inherit => match existing {
                        Some(oe) if oe.kind == EntryKind::Directory => {
                            if let Some(orig_tree) = self.try_load(&oe.target)? {
                                let sub_base_clean =
                                    parent_clean || self.is_clean_subtree(&oe.target);
                                let (sub_entries, sub_delta, sub_changed, sub_added) = self
                                    .apply_dir_children_delta(
                                        write_store,
                                        &orig_tree,
                                        children,
                                        depth,
                                        prefix_len,
                                        sub_base_clean,
                                    )?;
                                if !sub_changed {
                                    if orig_tree.entries().is_empty() {
                                        delta.remove_entry(name.len(), Some(TreeStats::default()));
                                        return Ok((true, SubtreeConflictState::Clean));
                                    }
                                    out.push(oe.clone());
                                    return Ok((false, SubtreeConflictState::Clean));
                                }
                                if sub_entries.is_empty() {
                                    delta.lift_child(name.len(), sub_delta, false, true);
                                    delta.remove_entry(name.len(), None);
                                    return Ok((true, SubtreeConflictState::Clean));
                                }
                                if sub_entries == orig_tree.entries() {
                                    out.push(oe.clone());
                                    return Ok((false, SubtreeConflictState::Clean));
                                }
                                delta.lift_child(name.len(), sub_delta, true, false);
                                let sub_tree = Tree::new(sub_entries)?;
                                let target =
                                    write_store.unwrap_or(self.store).put(&sub_tree.encode()?)?;
                                self.trees.insert(target.clone(), Some(Rc::new(sub_tree)));
                                let sub_stats = self
                                    .cached_root_stats(&oe.target)
                                    .and_then(|old_s| sub_delta.apply_to(old_s).ok());
                                let sub_conflict = match sub_added {
                                    SubtreeConflictState::Conflicted => {
                                        SubtreeConflictState::Conflicted
                                    }
                                    SubtreeConflictState::Clean if sub_base_clean => {
                                        SubtreeConflictState::Clean
                                    }
                                    _ => SubtreeConflictState::Unknown,
                                };
                                self.record_stats_and_conflict(
                                    target.clone(),
                                    sub_stats,
                                    sub_conflict,
                                );
                                out.push(TreeEntry {
                                    name: name.to_vec(),
                                    kind: EntryKind::Directory,
                                    target,
                                });
                                Ok((true, sub_added))
                            } else if node.has_any_set() {
                                let built = self.apply_dir_full(
                                    write_store,
                                    None,
                                    &BaseTree::Empty,
                                    children,
                                    depth,
                                    prefix_len,
                                )?;
                                delta.remove_entry(name.len(), None);
                                let mut c = SubtreeConflictState::Clean;
                                if let Some((new_entry, new_stats, new_conflict)) = built {
                                    delta.add_entry(name.len(), new_stats);
                                    c = new_conflict;
                                    out.push(TreeEntry {
                                        name: name.to_vec(),
                                        kind: new_entry.kind,
                                        target: new_entry.target,
                                    });
                                }
                                Ok((true, c))
                            } else {
                                self.stats.insert(oe.target.clone(), None);
                                out.push(oe.clone());
                                Ok((false, SubtreeConflictState::Clean))
                            }
                        }
                        Some(oe) => {
                            if node.has_any_set() {
                                let built = self.apply_dir_full(
                                    write_store,
                                    None,
                                    &BaseTree::Empty,
                                    children,
                                    depth,
                                    prefix_len,
                                )?;
                                delta.remove_entry(name.len(), None);
                                let mut c = SubtreeConflictState::Clean;
                                if let Some((new_entry, new_stats, new_conflict)) = built {
                                    delta.add_entry(name.len(), new_stats);
                                    c = new_conflict;
                                    out.push(TreeEntry {
                                        name: name.to_vec(),
                                        kind: new_entry.kind,
                                        target: new_entry.target,
                                    });
                                }
                                Ok((true, c))
                            } else {
                                out.push(oe.clone());
                                Ok((false, SubtreeConflictState::Clean))
                            }
                        }
                        None => {
                            if node.has_any_set() {
                                let built = self.apply_dir_full(
                                    write_store,
                                    None,
                                    &BaseTree::Empty,
                                    children,
                                    depth,
                                    prefix_len,
                                )?;
                                if let Some((new_entry, new_stats, new_conflict)) = built {
                                    delta.add_entry(name.len(), new_stats);
                                    out.push(TreeEntry {
                                        name: name.to_vec(),
                                        kind: new_entry.kind,
                                        target: new_entry.target,
                                    });
                                    return Ok((true, new_conflict));
                                }
                            }
                            Ok((false, SubtreeConflictState::Clean))
                        }
                    },
                    BaseTree::Empty | BaseTree::Override(_) => {
                        let built = self.apply_dir_full(
                            write_store,
                            None,
                            base,
                            children,
                            depth,
                            prefix_len,
                        )?;
                        if let (Some(oe), Some((new_entry, _, _))) = (existing, &built)
                            && oe.kind == new_entry.kind
                            && oe.target == new_entry.target
                        {
                            out.push(oe.clone());
                            return Ok((false, SubtreeConflictState::Clean));
                        }
                        if let Some(oe) = existing {
                            let old_child = if oe.kind == EntryKind::Directory {
                                self.subtree_stats_lenient(&oe.target, depth)?
                            } else {
                                None
                            };
                            delta.remove_entry(name.len(), old_child);
                        }
                        if let Some((new_entry, new_stats, new_conflict)) = built {
                            delta.add_entry(name.len(), new_stats);
                            out.push(TreeEntry {
                                name: name.to_vec(),
                                kind: new_entry.kind,
                                target: new_entry.target,
                            });
                            return Ok((true, new_conflict));
                        }
                        Ok((existing.is_some(), SubtreeConflictState::Clean))
                    }
                }
            }
        }
    }

    fn apply_dir_full(
        &mut self,
        write_store: Option<&dyn ObjectStore>,
        existing: Option<&TreeEntry>,
        base: &BaseTree,
        children: &BTreeMap<Vec<u8>, PatchNode>,
        depth: usize,
        prefix_len: usize,
    ) -> Result<Option<PatchedEntry>, CliError> {
        TreeBudget::default().check_depth(depth)?;
        let has_any_set = || children.values().any(PatchNode::has_any_set);
        let original_tree: Option<(ObjectId, Rc<Tree>)> = match base {
            BaseTree::Empty => None,
            BaseTree::Override(id) => Some((id.clone(), self.load(id)?)),
            BaseTree::Inherit => match existing {
                Some(e) if e.kind == EntryKind::Directory => {
                    if let Some(t) = self.try_load(&e.target)? {
                        Some((e.target.clone(), t))
                    } else if has_any_set() {
                        None
                    } else {
                        self.stats.insert(e.target.clone(), None);
                        return Ok(Some((
                            tree_entry_to_entry(e),
                            None,
                            SubtreeConflictState::Clean,
                        )));
                    }
                }
                Some(e) => {
                    if has_any_set() {
                        None
                    } else {
                        let conflict = if e.kind == EntryKind::Conflict {
                            SubtreeConflictState::Conflicted
                        } else {
                            SubtreeConflictState::Clean
                        };
                        return Ok(Some((tree_entry_to_entry(e), None, conflict)));
                    }
                }
                None => {
                    if has_any_set() {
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
        let mut updates: Vec<(&[u8], Option<PatchedEntry>)> = Vec::with_capacity(children.len());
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
                (Some(old), Some((new, _, _))) => old.kind != new.kind || old.target != new.target,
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
                let conflict = self.conflict_state_of_dir(&orig_id, true);
                return Ok(Some((
                    Entry {
                        kind: EntryKind::Directory,
                        target: orig_id,
                    },
                    Some(stats),
                    conflict,
                )));
            }
            if depth > 0 {
                return Ok(None);
            }
        }

        self.prefetch_uncached_stats_dirs(
            orig_entries
                .iter()
                .filter(|entry| {
                    entry.kind == EntryKind::Directory
                        && updates
                            .binary_search_by_key(&entry.name.as_slice(), |&(name, _)| name)
                            .is_err()
                })
                .map(|entry| &entry.target),
            child_depth,
        );

        let mut out = Vec::with_capacity(orig_entries.len().saturating_add(updates.len()));
        let mut stats = TreeStats::default();
        let mut conflict = SubtreeConflictState::Clean;
        let mut old_iter = orig_entries.iter().peekable();
        let mut update_iter = updates.into_iter().peekable();

        while let (Some(&old_entry), Some(&(patch_name, _))) = (old_iter.peek(), update_iter.peek())
        {
            match old_entry.name.as_slice().cmp(patch_name) {
                Ordering::Less => {
                    old_iter.next();
                    let child_stats = if old_entry.kind == EntryKind::Directory {
                        self.subtree_stats_lenient(&old_entry.target, child_depth)?
                    } else {
                        None
                    };
                    conflict = conflict.combine(match old_entry.kind {
                        EntryKind::Conflict => SubtreeConflictState::Conflicted,
                        EntryKind::Directory => {
                            self.conflict_state_of_dir(&old_entry.target, child_stats.is_some())
                        }
                        _ => SubtreeConflictState::Clean,
                    });
                    stats.add_entry(old_entry.name.len(), child_stats)?;
                    out.push(old_entry.clone());
                }
                ord => {
                    if ord == Ordering::Equal {
                        old_iter.next();
                    }
                    if let Some((name, Some((entry, child_stats, child_conflict)))) =
                        update_iter.next()
                    {
                        conflict = conflict.combine(child_conflict);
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
            conflict = conflict.combine(match old_entry.kind {
                EntryKind::Conflict => SubtreeConflictState::Conflicted,
                EntryKind::Directory => {
                    self.conflict_state_of_dir(&old_entry.target, child_stats.is_some())
                }
                _ => SubtreeConflictState::Clean,
            });
            stats.add_entry(old_entry.name.len(), child_stats)?;
            out.push(old_entry.clone());
        }
        for (name, updated) in update_iter {
            if let Some((entry, child_stats, child_conflict)) = updated {
                conflict = conflict.combine(child_conflict);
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
        self.record_stats_and_conflict(new_id.clone(), Some(stats), conflict);
        Ok(Some((
            Entry {
                kind: EntryKind::Directory,
                target: new_id,
            },
            Some(stats),
            conflict,
        )))
    }
}
