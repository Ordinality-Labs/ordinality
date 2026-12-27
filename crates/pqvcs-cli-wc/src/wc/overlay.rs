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
const READ_CACHE_MAX_OBJECT_BYTES: usize = 256 * 1024;
/// Maximum total encoded bytes held in [`ScanOverlayStore`]'s read cache (4 MiB).
const READ_CACHE_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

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
    written: RefCell<HashMap<ObjectId, PreparedObject>>,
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

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs;
    use std::path::PathBuf;

    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::ChangeId;
    use pqvcs_kernel::object::{Blob, Chunk};
    use pqvcs_kernel::store::MemoryStore;

    use super::*;

    struct TempStoreDir(PathBuf);

    impl TempStoreDir {
        fn new(label: &str) -> Self {
            let dir = pqvcs_cli_core::test_tmp::temp_root().join(format!(
                "pqvcs-overlay-{label}-{}",
                hex::encode(ChangeId::random().unwrap().0)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempStoreDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct BatchSpyStore {
        inner: MemoryStore,
        gets: Cell<usize>,
        single_puts: Cell<usize>,
        batch_puts: Cell<usize>,
        batch_items: Cell<usize>,
        prepared_batch_puts: Cell<usize>,
        prepared_batch_items: Cell<usize>,
    }

    impl BatchSpyStore {
        fn new(alg: HashAlgorithm) -> Self {
            Self {
                inner: MemoryStore::new(alg),
                gets: Cell::new(0),
                single_puts: Cell::new(0),
                batch_puts: Cell::new(0),
                batch_items: Cell::new(0),
                prepared_batch_puts: Cell::new(0),
                prepared_batch_items: Cell::new(0),
            }
        }
    }

    impl ObjectStore for BatchSpyStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.single_puts.set(self.single_puts.get() + 1);
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }

        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            self.batch_puts.set(self.batch_puts.get() + 1);
            self.batch_items.set(self.batch_items.get() + encoded.len());
            self.inner.put_batch(encoded)
        }

        fn put_prepared_batch(
            &self,
            objects: Vec<PreparedObject>,
        ) -> Result<Vec<ObjectId>, KernelError> {
            self.prepared_batch_puts
                .set(self.prepared_batch_puts.get() + 1);
            self.prepared_batch_items
                .set(self.prepared_batch_items.get() + objects.len());
            self.inner.put_prepared_batch(objects)
        }
    }

    fn encoded_blob(data: &[u8]) -> Vec<u8> {
        Blob {
            content: data.to_vec(),
        }
        .encode()
        .unwrap()
    }

    fn encoded_chunk(data: &[u8]) -> Vec<u8> {
        Chunk {
            content: data.to_vec(),
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn put_validates_object_bytes_and_stores_single_copy() {
        let backing = MemoryStore::new(HashAlgorithm::Sha384);
        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

        let err = overlay.put(b"not-a-valid-canonical-object").unwrap_err();
        assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");
        assert!(overlay.written.borrow().is_empty());

        let bytes = encoded_blob(b"hello overlay");
        let id1 = overlay.put(&bytes).unwrap();
        let id2 = overlay.put(&bytes).unwrap();
        assert_eq!(id1, id2);
        assert_eq!(overlay.written.borrow().len(), 1);
        assert_eq!(overlay.get(&id1).unwrap(), bytes);
        assert!(overlay.contains(&id1).unwrap());
        assert!(!backing.contains(&id1).unwrap());
    }

    #[test]
    fn reads_overlay_before_backing_on_get_and_contains() {
        let backing = MemoryStore::new(HashAlgorithm::Sha384);
        let backing_bytes = encoded_blob(b"already-persisted");
        let backing_id = backing.put(&backing_bytes).unwrap();

        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
        let overlay_bytes = encoded_chunk(b"ephemeral-overlay");
        let overlay_id = overlay.put(&overlay_bytes).unwrap();

        assert!(overlay.contains(&overlay_id).unwrap());
        assert_eq!(overlay.get(&overlay_id).unwrap(), overlay_bytes);
        assert!(overlay.contains(&backing_id).unwrap());
        assert_eq!(overlay.get(&backing_id).unwrap(), backing_bytes);

        let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded_blob(b"missing"));
        assert!(!overlay.contains(&missing_id).unwrap());
        assert!(matches!(
            overlay.get(&missing_id),
            Err(KernelError::NotFound(_))
        ));
    }

    #[test]
    fn put_skips_already_backed_objects_after_validating() {
        let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
        let existing_bytes = encoded_blob(b"already-in-backing");
        let existing_id = backing.put(&existing_bytes).unwrap();
        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

        // Corrupt bytes still fail fast even when overlay is empty.
        let err = overlay.put(b"corrupt-object").unwrap_err();
        assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");

        // Valid already-backed object returns its ID and leaves `written` empty.
        let got_id = overlay.put(&existing_bytes).unwrap();
        assert_eq!(got_id, existing_id);
        assert!(overlay.written.borrow().is_empty());
        assert!(overlay.contains(&existing_id).unwrap());
        assert_eq!(overlay.get(&existing_id).unwrap(), existing_bytes);

        // Persisting an empty overlay makes zero batch calls.
        let target = BatchSpyStore::new(HashAlgorithm::Sha384);
        overlay.persist_into(&target).unwrap();
        assert_eq!(target.single_puts.get(), 0);
        assert_eq!(target.batch_puts.get(), 0);
        assert_eq!(target.prepared_batch_puts.get(), 0);
    }

    #[test]
    fn persist_and_persist_into_forward_through_put_prepared_batch() {
        let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
        let id_a = overlay.put(&encoded_blob(b"obj-a")).unwrap();
        let id_b = overlay.put(&encoded_chunk(b"obj-b")).unwrap();

        let target = BatchSpyStore::new(HashAlgorithm::Sha384);
        overlay.persist_into(&target).unwrap();
        assert_eq!(target.single_puts.get(), 0);
        assert_eq!(target.batch_puts.get(), 0);
        assert_eq!(target.batch_items.get(), 0);
        assert_eq!(target.prepared_batch_puts.get(), 1);
        assert_eq!(target.prepared_batch_items.get(), 2);
        assert!(target.contains(&id_a).unwrap());
        assert!(target.contains(&id_b).unwrap());

        overlay.persist().unwrap();
        assert_eq!(backing.single_puts.get(), 0);
        assert_eq!(backing.batch_puts.get(), 0);
        assert_eq!(backing.batch_items.get(), 0);
        assert_eq!(backing.prepared_batch_puts.get(), 1);
        assert_eq!(backing.prepared_batch_items.get(), 2);
        assert!(backing.contains(&id_a).unwrap());
        assert!(backing.contains(&id_b).unwrap());
    }

    #[test]
    fn persist_to_fs_and_batch_persist_into_fs_store_durably() {
        let dir = TempStoreDir::new("fs-batch");
        let fs_store = FsStore::new(&dir.0, HashAlgorithm::Sha384);

        // Dropping an overlay without persisting creates nothing under objects/.
        {
            let ephemeral = ScanOverlayStore::new(&fs_store, HashAlgorithm::Sha384);
            let id = ephemeral.put(&encoded_blob(b"never-persisted")).unwrap();
            assert!(ephemeral.contains(&id).unwrap());
        }
        assert!(!dir.0.join("objects").exists());

        // persist_to_fs flushes all buffered objects via FsStore::batch().
        let overlay = ScanOverlayStore::new(&fs_store, HashAlgorithm::Sha384);
        let mut expected = Vec::new();
        for idx in 0..12u32 {
            let bytes = encoded_blob(format!("batch-object-{idx}").as_bytes());
            let id = overlay.put(&bytes).unwrap();
            expected.push((id, bytes));
        }
        overlay.persist_to_fs(&fs_store).unwrap();
        for (id, bytes) in &expected {
            assert!(fs_store.contains(id).unwrap());
            assert_eq!(&fs_store.get(id).unwrap(), bytes);
        }

        // persist_into(&batch) can share a single FsStoreBatch with extra objects.
        let overlay2 = ScanOverlayStore::new(&fs_store, HashAlgorithm::Sha384);
        let extra_a = encoded_chunk(b"shared-batch-a");
        let extra_b = encoded_chunk(b"shared-batch-b");
        let id_a = overlay2.put(&extra_a).unwrap();
        let batch = fs_store.batch();
        overlay2.persist_into(&batch).unwrap();
        let id_b = batch.put(&extra_b).unwrap();
        batch.finish().unwrap();

        assert_eq!(fs_store.get(&id_a).unwrap(), extra_a);
        assert_eq!(fs_store.get(&id_b).unwrap(), extra_b);

        // DetachedOverlay outlives the backing store reference and persists via put_prepared_batch.
        let detached_bytes = encoded_blob(b"detached-overlay-object");
        let (detached_id, detached) = {
            let ephemeral_backing = MemoryStore::new(HashAlgorithm::Sha384);
            let overlay3 = ScanOverlayStore::new(&ephemeral_backing, HashAlgorithm::Sha384);
            let id = overlay3.put(&detached_bytes).unwrap();
            (id, overlay3.into_detached())
        };
        let target = BatchSpyStore::new(HashAlgorithm::Sha384);
        detached.persist_into(&target).unwrap();
        assert_eq!(target.prepared_batch_puts.get(), 1);
        assert_eq!(target.batch_puts.get(), 0);
        assert_eq!(target.get(&detached_id).unwrap(), detached_bytes);
    }

    #[test]
    fn read_cache_hits_backing_once_bypasses_oversized_and_excludes_from_persist() {
        let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
        let small_bytes = encoded_blob(b"small-backing-object");
        let small_id = backing.put(&small_bytes).unwrap();
        let oversized_bytes = encoded_blob(&vec![b'x'; READ_CACHE_MAX_OBJECT_BYTES + 64]);
        let oversized_id = backing.put(&oversized_bytes).unwrap();

        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

        // Repeated reads of a small backing object hit backing only once.
        assert_eq!(overlay.get(&small_id).unwrap(), small_bytes);
        assert_eq!(overlay.get(&small_id).unwrap(), small_bytes);
        assert_eq!(overlay.get(&small_id).unwrap(), small_bytes);
        assert_eq!(backing.gets.get(), 1);
        assert!(overlay.contains(&small_id).unwrap());

        // Oversized blobs bypass the read cache and hit backing every time.
        assert_eq!(overlay.get(&oversized_id).unwrap(), oversized_bytes);
        assert_eq!(overlay.get(&oversized_id).unwrap(), oversized_bytes);
        assert_eq!(backing.gets.get(), 3);

        // Newly staged objects live in `written`; persisting writes only `written`.
        let staged_bytes = encoded_chunk(b"newly-staged-object");
        let staged_id = overlay.put(&staged_bytes).unwrap();
        let target = BatchSpyStore::new(HashAlgorithm::Sha384);
        overlay.persist_into(&target).unwrap();
        assert_eq!(target.prepared_batch_puts.get(), 1);
        assert_eq!(target.prepared_batch_items.get(), 1);
        assert!(target.contains(&staged_id).unwrap());
        assert!(!target.contains(&small_id).unwrap());
        assert!(!target.contains(&oversized_id).unwrap());

        // `into_detached` also exports only `written`, never read-cached entries.
        let detached = overlay.into_detached();
        let target2 = BatchSpyStore::new(HashAlgorithm::Sha384);
        detached.persist_into(&target2).unwrap();
        assert_eq!(target2.prepared_batch_items.get(), 1);
        assert!(target2.contains(&staged_id).unwrap());
        assert!(!target2.contains(&small_id).unwrap());
    }

    #[test]
    fn read_cache_enforces_total_byte_cap() {
        let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
        let payload_len = READ_CACHE_MAX_OBJECT_BYTES - 128;
        let max_objects = READ_CACHE_MAX_TOTAL_BYTES / READ_CACHE_MAX_OBJECT_BYTES;
        let mut ids = Vec::new();
        for idx in 0..(max_objects + 2) {
            let mut payload = vec![b'a'; payload_len];
            let tag = idx.to_le_bytes();
            payload[..tag.len()].copy_from_slice(&tag);
            let id = backing.put(&encoded_blob(&payload)).unwrap();
            ids.push(id);
        }

        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
        for id in &ids {
            let _ = overlay.get(id).unwrap();
        }
        let cache = overlay.read_cache.borrow();
        assert!(cache.total_bytes <= READ_CACHE_MAX_TOTAL_BYTES);
        assert!(cache.entries.len() < ids.len());
        drop(cache);

        // The last object did not fit in the read cache, so reading it again hits backing.
        let gets_before = backing.gets.get();
        let _ = overlay.get(ids.last().unwrap()).unwrap();
        assert_eq!(backing.gets.get(), gets_before + 1);
    }
}
