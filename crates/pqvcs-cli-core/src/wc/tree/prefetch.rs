//! Batched object inspection and prefetching for [`TreeCache`].

use std::collections::HashSet;
use std::rc::Rc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Tree;
use pqvcs_kernel::object::{check_object, Blob, ObjectKind};
use pqvcs_kernel::{DecodeError, KernelError};

use super::{CachedObject, TreeCache};
use crate::error::CliError;

/// Default bounded window size used by [`TreeCache::prefetch_objects`] when
/// batch-reading uncached objects through [`pqvcs_kernel::store::ObjectStore::get_batch`].
pub const DEFAULT_PREFETCH_BATCH_SIZE: usize = 64;

impl<'a> TreeCache<'a> {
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
