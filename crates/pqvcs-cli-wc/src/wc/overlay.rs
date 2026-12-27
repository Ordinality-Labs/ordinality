//! In-memory object store overlay for ephemeral working-copy scans.
//!
//! Used by pre-mutation proof capture and read-only undo dry-runs so newly
//! scanned chunks, trees, changes, and views stay in memory without touching
//! `.ord/objects`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{FsStore, ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;

/// Maximum number of backing objects held in [`ScanOverlayStore`]'s read cache.
const READ_CACHE_MAX_ENTRIES: usize = 256;
/// Maximum encoded size of a single backing object cached in memory (256 KiB).
#[doc(hidden)]
pub const READ_CACHE_MAX_OBJECT_BYTES: usize = 256 * 1024;
/// Maximum total encoded bytes held in [`ScanOverlayStore`]'s read cache (4 MiB).
#[doc(hidden)]
pub const READ_CACHE_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct ReadCache {
    entries: HashMap<ObjectId, Vec<u8>>,
    total_bytes: usize,
}

impl ReadCache {
    fn get(&self, id: &ObjectId) -> Option<&[u8]> {
        self.entries.get(id).map(Vec::as_slice)
    }

    fn contains(&self, id: &ObjectId) -> bool {
        self.entries.contains_key(id)
    }

    fn insert(&mut self, id: ObjectId, bytes: Vec<u8>) {
        let len = bytes.len();
        if len > READ_CACHE_MAX_OBJECT_BYTES
            || self.entries.len() >= READ_CACHE_MAX_ENTRIES
            || self.entries.contains_key(&id)
        {
            return;
        }
        let Some(next_total) = self.total_bytes.checked_add(len) else {
            return;
        };
        if next_total > READ_CACHE_MAX_TOTAL_BYTES {
            return;
        }
        self.entries.insert(id, bytes);
        self.total_bytes = next_total;
    }
}

/// In-memory overlay over a backing [`ObjectStore`]. New objects written while
/// scanning are validated and held once in memory as [`PreparedObject`]s unless
/// [`Self::persist`], [`Self::persist_into`], or [`Self::persist_to_fs`] is
/// called; objects already present in the backing store are validated and
/// skipped without buffering, and existing repository objects are read through
/// the backing store with a bounded in-memory read cache for small objects.
pub struct ScanOverlayStore<'a> {
    backing: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    #[doc(hidden)]
    pub written: RefCell<HashMap<ObjectId, PreparedObject>>,
    read_cache: RefCell<ReadCache>,
}

impl<'a> ScanOverlayStore<'a> {
    /// Creates an empty overlay over the repository object store.
    pub fn new(backing: &'a dyn ObjectStore, alg: HashAlgorithm) -> Self {
        Self {
            backing,
            alg,
            written: RefCell::new(HashMap::new()),
            read_cache: RefCell::new(ReadCache::default()),
        }
    }

    #[doc(hidden)]
    pub fn read_cache_stats(&self) -> (usize, usize) {
        let cache = self.read_cache.borrow();
        (cache.entries.len(), cache.total_bytes)
    }

    /// Writes every newly buffered object captured in memory into `target` in a
    /// single [`ObjectStore::put_prepared_batch`] call.
    ///
    /// Objects already present in `self.backing` when passed to [`Self::put`]
    /// are validated without being buffered; callers passing a `target`
    /// distinct from `self.backing` receive only newly buffered objects.
    pub fn persist_into(&self, target: &dyn ObjectStore) -> Result<(), KernelError> {
        let objects: Vec<PreparedObject> = {
            let written = self.written.borrow();
            if written.is_empty() {
                return Ok(());
            }
            written.values().cloned().collect()
        };
        target.put_prepared_batch(objects)?;
        Ok(())
    }

    /// Writes every object captured in memory into `store` through a single
    /// [`FsStore::batch`] durability flush.
    pub fn persist_to_fs(&self, store: &FsStore) -> Result<(), KernelError> {
        let batch = store.batch();
        self.persist_into(&batch)?;
        batch.finish()
    }

    /// Writes every object captured in memory into the backing immutable store.
    pub fn persist(&self) -> Result<(), KernelError> {
        self.persist_into(self.backing)
    }

    /// Detaches the staged in-memory objects from the backing store reference
    /// so they can outlive a dropped repository lock and be persisted into a
    /// write batch later via [`DetachedOverlay::persist_into`].
    pub fn into_detached(self) -> DetachedOverlay {
        DetachedOverlay {
            written: self.written.into_inner(),
        }
    }
}

/// Owned staged objects extracted from a [`ScanOverlayStore`].
#[derive(Default)]
pub struct DetachedOverlay {
    written: HashMap<ObjectId, PreparedObject>,
}

impl DetachedOverlay {
    /// Writes every staged object into `target` in a single
    /// [`ObjectStore::put_prepared_batch`] call.
    pub fn persist_into(&self, target: &dyn ObjectStore) -> Result<(), KernelError> {
        if self.written.is_empty() {
            return Ok(());
        }
        let objects: Vec<PreparedObject> = self.written.values().cloned().collect();
        target.put_prepared_batch(objects)?;
        Ok(())
    }
}

impl fmt::Debug for DetachedOverlay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetachedOverlay")
            .field("written", &self.written.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ScanOverlayStore<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanOverlayStore")
            .field("alg", &self.alg)
            .field("written", &self.written.borrow().len())
            .field("read_cache", &self.read_cache.borrow().entries.len())
            .finish_non_exhaustive()
    }
}

impl ObjectStore for ScanOverlayStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let prepared = PreparedObject::prepare(self.alg, encoded.to_vec())?;
        let id = prepared.id().clone();
        if self.written.borrow().contains_key(&id) || self.read_cache.borrow().contains(&id) {
            return Ok(id);
        }
        if self.backing.contains(&id)? {
            return Ok(id);
        }
        self.written.borrow_mut().insert(id.clone(), prepared);
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        if let Some(prepared) = self.written.borrow().get(id) {
            return Ok(prepared.as_bytes().to_vec());
        }
        if let Some(bytes) = self.read_cache.borrow().get(id) {
            return Ok(bytes.to_vec());
        }
        let bytes = self.backing.get(id)?;
        if bytes.len() <= READ_CACHE_MAX_OBJECT_BYTES {
            self.read_cache
                .borrow_mut()
                .insert(id.clone(), bytes.clone());
        }
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.written.borrow().contains_key(id) || self.read_cache.borrow().contains(id) {
            return Ok(true);
        }
        self.backing.contains(id)
    }
}
