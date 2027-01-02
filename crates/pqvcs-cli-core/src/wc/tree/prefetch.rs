//! Batched object inspection and prefetching for [`TreeCache`].

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};
use std::rc::Rc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::{check_object, Blob, ObjectKind};
use pqvcs_kernel::{DecodeError, KernelError};

use super::{join, CachedObject, SubtreeConflictSummary, TreeBudget, TreeCache};
use crate::error::CliError;

/// Default bounded window size used by [`TreeCache::prefetch_objects`] and
/// [`TreeCache::prefetch_trees`] when batch-reading uncached objects through
/// [`pqvcs_kernel::store::ObjectStore::get_batch`].
const DEFAULT_PREFETCH_BATCH_SIZE: usize = 64;

/// Minimum `TreeCache::trees` capacity required before [`TreeCache::prefetch_trees`]
/// prefetches sibling directories, avoiding cache thrashing in tiny LRU caches
/// where a single child descent would evict prefetched siblings before DFS visits them.
const MIN_PREFETCH_TREE_CACHE_CAPACITY: usize = 8;

impl<'a> TreeCache<'a> {
    /// Returns whether `id` is already memoized as conflict-free with verified
    /// [`TreeStats`].
    pub fn is_clean_conflict_summary(&self, id: &ObjectId) -> bool {
        matches!(
            self.conflict_summaries.entries.get(id),
            Some((SubtreeConflictSummary::Clean(Some(_)), _))
        )
    }

    pub(super) fn is_clean_subtree(&mut self, id: &ObjectId) -> bool {
        matches!(
            self.conflict_summary(id),
            Some(SubtreeConflictSummary::Clean(_))
        )
    }

    pub(in crate::wc) fn peek_conflict_summary(
        &self,
        id: &ObjectId,
    ) -> Option<SubtreeConflictSummary> {
        self.conflict_summaries
            .entries
            .get(id)
            .map(|(summary, _)| *summary)
    }

    /// Returns whether `id` is already cached for [`Self::inspect_object`].
    pub fn is_inspected(&self, id: &ObjectId) -> bool {
        matches!(self.trees.entries.get(id), Some((Some(_), _)))
            || self.kinds.entries.contains_key(id)
    }

    /// Reads and validates an object once, returning either a cached [`Tree`]
    /// or its [`ObjectKind`] (`None` for an unknown record tag).
    pub fn inspect_object(&mut self, id: &ObjectId) -> Result<CachedObject, CliError> {
        if let Some(Some(tree)) = self.trees.get(id) {
            return Ok(CachedObject::Tree(Rc::clone(tree)));
        }
        if let Some(&kind) = self.kinds.get(id) {
            return Ok(CachedObject::Other(kind));
        }
        let bytes = self.store.get(id)?;
        self.cache_inspected_bytes(id, bytes)
    }

    /// Prefetches uncached child directory [`Tree`] objects in bounded windows
    /// of 64 through [`pqvcs_kernel::store::ObjectStore::get_batch`], decoding
    /// strictly into `self.trees` without populating `self.kinds` or `self.blobs`.
    ///
    /// Caps each call to at most half of `self.trees.max_entries` so prefetched
    /// children never evict active ancestor trees before DFS visits them.
    /// Non-tree-tagged payloads are cached as `None` to match [`Self::try_load`]
    /// and [`Self::load_if_tree`], while damaged tree-tagged payloads and failed
    /// batches are left uncached so per-entry DFS loads report errors in
    /// deterministic traversal order.
    pub fn prefetch_trees(&mut self, ids: &[&ObjectId]) {
        if self.trees.max_entries < MIN_PREFETCH_TREE_CACHE_CAPACITY || ids.len() < 2 {
            return;
        }
        let cap = self.trees.max_entries.checked_div(2).unwrap_or(0);
        if cap < 2 {
            return;
        }
        let mut uncached: Vec<&ObjectId> = Vec::with_capacity(ids.len().min(cap));
        let mut seen: HashSet<&ObjectId> = HashSet::with_capacity(ids.len().min(cap));
        for &id in ids {
            if uncached.len() >= cap {
                break;
            }
            if !self.trees.entries.contains_key(id) && seen.insert(id) {
                uncached.push(id);
            }
        }
        if uncached.len() < 2 {
            return;
        }
        for window in uncached.chunks(DEFAULT_PREFETCH_BATCH_SIZE) {
            let Ok(payloads) = self.store.get_batch(window) else {
                break;
            };
            if payloads.len() != window.len() {
                break;
            }
            for (&id, bytes) in window.iter().zip(payloads) {
                let is_tree_tag = bytes
                    .strip_prefix(Tree::TAG.name().as_bytes())
                    .is_some_and(|rest| rest.first() == Some(&0));
                if is_tree_tag {
                    if let Ok(tree) = Tree::decode(&bytes) {
                        self.trees.insert(id.clone(), Some(Rc::new(tree)));
                    }
                } else {
                    self.trees.insert(id.clone(), None);
                }
            }
        }
    }

    pub(super) fn prefetch_dir_entries(&mut self, entries: &[TreeEntry]) {
        let candidates: Vec<&ObjectId> = entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::Directory)
            .map(|entry| &entry.target)
            .collect();
        self.prefetch_trees(&candidates);
    }

    pub(super) fn prefetch_uncached_stats_dirs<'b>(
        &mut self,
        ids: impl IntoIterator<Item = &'b ObjectId>,
        child_depth: usize,
    ) {
        if TreeBudget::default().check_depth(child_depth).is_err() {
            return;
        }
        let candidates: Vec<&ObjectId> = ids
            .into_iter()
            .filter(|id| {
                !matches!(
                    self.stats.entries.get(*id),
                    Some((Some(s), _)) if !s.needs_exact_depth_at(child_depth)
                ) && !matches!(self.stats.entries.get(*id), Some((None, _)))
            })
            .collect();
        self.prefetch_trees(&candidates);
    }

    pub(super) fn prefetch_diff_trees(&mut self, old: &Tree, new: &Tree) {
        let mut candidates: Vec<&ObjectId> = Vec::new();
        let mut old_entries = old.entries().iter().peekable();
        let mut new_entries = new.entries().iter().peekable();
        while let (Some(&old_entry), Some(&new_entry)) = (old_entries.peek(), new_entries.peek()) {
            match old_entry.name.cmp(&new_entry.name) {
                Ordering::Less => {
                    old_entries.next();
                    if old_entry.kind == EntryKind::Directory {
                        candidates.push(&old_entry.target);
                    }
                }
                Ordering::Greater => {
                    new_entries.next();
                    if new_entry.kind == EntryKind::Directory {
                        candidates.push(&new_entry.target);
                    }
                }
                Ordering::Equal => {
                    old_entries.next();
                    new_entries.next();
                    if old_entry.kind == new_entry.kind && old_entry.target == new_entry.target {
                        continue;
                    }
                    if old_entry.kind == EntryKind::Directory {
                        candidates.push(&old_entry.target);
                    }
                    if new_entry.kind == EntryKind::Directory {
                        candidates.push(&new_entry.target);
                    }
                }
            }
        }
        for old_entry in old_entries {
            if old_entry.kind == EntryKind::Directory {
                candidates.push(&old_entry.target);
            }
        }
        for new_entry in new_entries {
            if new_entry.kind == EntryKind::Directory {
                candidates.push(&new_entry.target);
            }
        }
        self.prefetch_trees(&candidates);
    }

    pub(super) fn prefetch_dirs_not_excluded(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        excluded_prefixes: &BTreeSet<Vec<u8>>,
    ) {
        if excluded_prefixes.is_empty() {
            self.prefetch_dir_entries(tree.entries());
            return;
        }
        let candidates: Vec<&ObjectId> = tree
            .entries()
            .iter()
            .filter(|entry| {
                entry.kind == EntryKind::Directory
                    && !excluded_prefixes.contains(&join(prefix, &entry.name))
            })
            .map(|entry| &entry.target)
            .collect();
        self.prefetch_trees(&candidates);
    }

    /// Prefetches uncached object IDs in bounded windows through
    /// [`pqvcs_kernel::store::ObjectStore::get_batch`] and populates `trees`,
    /// `kinds`, and the budgeted `blobs` cache with the same decoding and
    /// budget rules as [`Self::inspect_object`].
    ///
    /// Prefetching is best-effort: if a batch read or individual object decode
    /// fails, the failing object is left uncached so subsequent per-entry
    /// [`Self::inspect_object`] calls report errors in deterministic traversal
    /// order.
    pub fn prefetch_objects(&mut self, ids: &[&ObjectId]) {
        let cap = self.trees.max_entries.min(self.kinds.max_entries);
        if cap == 0 || ids.is_empty() {
            return;
        }
        let mut uncached: Vec<&ObjectId> = Vec::with_capacity(ids.len().min(cap));
        let mut seen: HashSet<&ObjectId> = HashSet::with_capacity(ids.len().min(cap));
        for &id in ids {
            if uncached.len() >= cap {
                break;
            }
            if !self.is_inspected(id) && seen.insert(id) {
                uncached.push(id);
            }
        }
        if uncached.is_empty() {
            return;
        }
        for window in uncached.chunks(DEFAULT_PREFETCH_BATCH_SIZE) {
            let Ok(payloads) = self.store.get_batch(window) else {
                break;
            };
            if payloads.len() != window.len() {
                break;
            }
            for (&id, bytes) in window.iter().zip(payloads) {
                let _ = self.cache_inspected_bytes(id, bytes);
            }
        }
    }

    fn cache_inspected_bytes(
        &mut self,
        id: &ObjectId,
        bytes: Vec<u8>,
    ) -> Result<CachedObject, CliError> {
        let is_tree_tag = bytes
            .strip_prefix(Tree::TAG.name().as_bytes())
            .is_some_and(|rest| rest.first() == Some(&0));
        if is_tree_tag {
            let tree = Rc::new(Tree::decode(&bytes).map_err(KernelError::from)?);
            self.trees.insert(id.clone(), Some(Rc::clone(&tree)));
            return Ok(CachedObject::Tree(tree));
        }
        let kind = match check_object(&bytes) {
            Ok(k) => Some(k),
            Err(DecodeError::UnknownRecord { .. }) => None,
            Err(e) => return Err(KernelError::from(e).into()),
        };
        if kind == Some(ObjectKind::Blob) && !self.blobs.contains_key(id) {
            let header_len = Blob::TAG.name().len().saturating_add(5);
            let est_len = bytes.len().saturating_sub(header_len);
            if est_len <= self.max_blob_bytes
                && self.blob_bytes.saturating_add(est_len) <= self.blob_budget
                && let Ok(blob) = Blob::decode(&bytes)
            {
                let len = blob.content.len();
                if len <= self.max_blob_bytes
                    && self.blob_bytes.saturating_add(len) <= self.blob_budget
                {
                    self.blob_bytes = self.blob_bytes.saturating_add(len);
                    self.peak_blob_bytes = self.peak_blob_bytes.max(self.blob_bytes);
                    self.blobs.insert(id.clone(), Rc::from(blob.content));
                }
            }
        }
        self.trees.insert(id.clone(), None);
        self.kinds.insert(id.clone(), kind);
        Ok(CachedObject::Other(kind))
    }
}

#[cfg(test)]
mod tests;
