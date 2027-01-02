//! Lazy [`FsStoreBatch`] wrapper for checkout Step 4 rechecks.
//!
//! Forwards read-only [`ObjectStore`] calls directly to [`FsStore`] until an
//! object write or rescue actually occurs, avoiding the multi-collection
//! [`pqvcs_kernel_store::FsStoreBatch`] allocation on absent or already-stored
//! paths.

use std::cell::OnceCell;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::{FsStore, FsStoreBatch};

use super::dir_cache::probe::{note_recheck_batch_alloc, note_recheck_inspect};

/// Lightweight [`ObjectStore`] adapter that defers [`FsStore::batch`] creation
/// until the first write (or explicit rescue).
pub(super) struct LazyStoreBatch<'a> {
    store: &'a FsStore,
    batch: OnceCell<FsStoreBatch<'a>>,
}

impl<'a> LazyStoreBatch<'a> {
    pub(super) fn new(store: &'a FsStore) -> Self {
        note_recheck_inspect();
        Self {
            store,
            batch: OnceCell::new(),
        }
    }

    fn batch(&self) -> &FsStoreBatch<'a> {
        self.batch.get_or_init(|| {
            note_recheck_batch_alloc();
            self.store.batch()
        })
    }

    pub(super) fn into_inner(self) -> Option<FsStoreBatch<'a>> {
        self.batch.into_inner()
    }

    pub(super) fn into_or_create(self) -> FsStoreBatch<'a> {
        self.batch.into_inner().unwrap_or_else(|| {
            note_recheck_batch_alloc();
            self.store.batch()
        })
    }
}

impl ObjectStore for LazyStoreBatch<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.batch().put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        match self.batch.get() {
            Some(batch) => batch.get(id),
            None => self.store.get(id),
        }
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        match self.batch.get() {
            Some(batch) => batch.contains(id),
            None => self.store.contains(id),
        }
    }

    fn contains_batch(&self, ids: &[&ObjectId]) -> Result<Vec<bool>, KernelError> {
        match self.batch.get() {
            Some(batch) => batch.contains_batch(ids),
            None => self.store.contains_batch(ids),
        }
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        self.batch().put_batch(encoded)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        self.batch().put_prepared_batch(objects)
    }

    fn put_prepared_batch_reclaim(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
        self.batch().put_prepared_batch_reclaim(objects)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        match self.batch.get() {
            Some(batch) => batch.get_batch(ids),
            None => self.store.get_batch(ids),
        }
    }

    fn hint_expected_size(&self, expected_objects: u64, expected_bytes: u64) {
        self.batch()
            .hint_expected_size(expected_objects, expected_bytes);
    }

    fn get_batch_with_bytes(
        &self,
        ids: &[&ObjectId],
        total_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, KernelError> {
        match self.batch.get() {
            Some(batch) => batch.get_batch_with_bytes(ids, total_bytes),
            None => self.store.get_batch_with_bytes(ids, total_bytes),
        }
    }

    fn get_if_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        max_uncompressed_len_hint: Option<u64>,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        match self.batch.get() {
            Some(batch) => batch.get_if_prefix(id, prefix, max_uncompressed_len_hint),
            None => self
                .store
                .get_if_prefix(id, prefix, max_uncompressed_len_hint),
        }
    }
}
