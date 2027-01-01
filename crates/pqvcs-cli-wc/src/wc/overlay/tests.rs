use std::cell::{Cell, RefCell};
use std::fs;
use std::path::PathBuf;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::object::{Blob, Chunk};
use pqvcs_kernel::store::{MemoryStore, ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;

use super::{
    ScanOverlayStore, StagedObject, READ_CACHE_MAX_OBJECT_BYTES, READ_CACHE_MAX_TOTAL_BYTES,
};

pub(super) struct TempStoreDir(pub(super) PathBuf);

impl TempStoreDir {
    pub(super) fn new(label: &str) -> Self {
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

pub(super) struct BatchSpyStore {
    inner: MemoryStore,
    pub(super) gets: Cell<usize>,
    pub(super) batch_gets: Cell<usize>,
    pub(super) batch_get_items: Cell<usize>,
    pub(super) single_contains: Cell<usize>,
    pub(super) batch_contains: Cell<usize>,
    pub(super) batch_contains_items: Cell<usize>,
    pub(super) single_puts: Cell<usize>,
    pub(super) batch_puts: Cell<usize>,
    pub(super) batch_items: Cell<usize>,
    pub(super) prepared_batch_puts: Cell<usize>,
    pub(super) prepared_batch_items: Cell<usize>,
    pub(super) hints: RefCell<Vec<(u64, u64)>>,
}

impl BatchSpyStore {
    pub(super) fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: MemoryStore::new(alg),
            gets: Cell::new(0),
            batch_gets: Cell::new(0),
            batch_get_items: Cell::new(0),
            single_contains: Cell::new(0),
            batch_contains: Cell::new(0),
            batch_contains_items: Cell::new(0),
            single_puts: Cell::new(0),
            batch_puts: Cell::new(0),
            batch_items: Cell::new(0),
            prepared_batch_puts: Cell::new(0),
            prepared_batch_items: Cell::new(0),
            hints: RefCell::new(Vec::new()),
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

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.batch_gets.set(self.batch_gets.get() + 1);
        self.batch_get_items
            .set(self.batch_get_items.get() + ids.len());
        self.inner.get_batch(ids)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.single_contains.set(self.single_contains.get() + 1);
        self.inner.contains(id)
    }

    fn contains_batch(&self, ids: &[&ObjectId]) -> Result<Vec<bool>, KernelError> {
        self.batch_contains.set(self.batch_contains.get() + 1);
        self.batch_contains_items
            .set(self.batch_contains_items.get() + ids.len());
        self.inner.contains_batch(ids)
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

    fn hint_expected_size(&self, expected_objects: u64, expected_bytes: u64) {
        self.hints
            .borrow_mut()
            .push((expected_objects, expected_bytes));
    }
}

pub(super) fn encoded_blob(data: &[u8]) -> Vec<u8> {
    Blob {
        content: data.to_vec(),
    }
    .encode()
    .unwrap()
}

pub(super) fn encoded_chunk(data: &[u8]) -> Vec<u8> {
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
    assert!(overlay.state.borrow().written.is_empty());

    let bytes = encoded_blob(b"hello overlay");
    let id1 = overlay.put(&bytes).unwrap();
    let id2 = overlay.put(&bytes).unwrap();
    assert_eq!(id1, id2);
    assert_eq!(overlay.state.borrow().written.len(), 1);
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
    assert!(overlay.state.borrow().written.is_empty());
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
fn spills_objects_past_memory_budget_serves_reads_persists_and_cleans_up() {
    let dir = TempStoreDir::new("spill");
    let fs_store = FsStore::new(&dir.0, HashAlgorithm::Sha384);

    // Small objects within budget never create a spill directory.
    let small = ScanOverlayStore::with_memory_budget(&fs_store, HashAlgorithm::Sha384, 4096);
    let small_bytes = encoded_blob(b"fits-in-memory");
    let small_id = small.put(&small_bytes).unwrap();
    assert!(small.state.borrow().spill_dir.is_none());
    assert_eq!(small.get(&small_id).unwrap(), small_bytes);
    drop(small);
    assert!(!dir.0.join("objects").exists());

    // Exceeding the memory budget lazily creates a private spill dir,
    // serves get/contains transparently, and removes the spill dir on drop.
    let spill_path_ephemeral = {
        let ephemeral = ScanOverlayStore::with_memory_budget(&fs_store, HashAlgorithm::Sha384, 256);
        let mut entries = Vec::new();
        for idx in 0..8u8 {
            let payload = vec![idx; 200];
            let encoded = encoded_chunk(&payload);
            let id = ephemeral.put(&encoded).unwrap();
            entries.push((id, encoded));
        }
        let spill_path = ephemeral
            .state
            .borrow()
            .spill_dir
            .as_ref()
            .expect("spill dir should be created once budget is exceeded")
            .path()
            .to_path_buf();
        assert!(spill_path.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&spill_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        for (id, encoded) in &entries {
            assert!(ephemeral.contains(id).unwrap());
            assert_eq!(&ephemeral.get(id).unwrap(), encoded);
        }
        spill_path
    };
    assert!(!spill_path_ephemeral.exists());
    assert!(!dir.0.join("objects").exists());

    // persist_to_fs persists both in-memory and spilled objects cleanly.
    let persist_overlay =
        ScanOverlayStore::with_memory_budget(&fs_store, HashAlgorithm::Sha384, 256);
    let mut persisted = Vec::new();
    for idx in 10..18u8 {
        let encoded = encoded_chunk(&[idx; 200]);
        let id = persist_overlay.put(&encoded).unwrap();
        persisted.push((id, encoded));
    }
    let persist_spill_path = persist_overlay
        .state
        .borrow()
        .spill_dir
        .as_ref()
        .expect("spill dir expected")
        .path()
        .to_path_buf();
    persist_overlay.persist_to_fs(&fs_store).unwrap();
    for (id, encoded) in &persisted {
        assert!(fs_store.contains(id).unwrap());
        assert_eq!(&fs_store.get(id).unwrap(), encoded);
    }
    drop(persist_overlay);
    assert!(!persist_spill_path.exists());

    // DetachedOverlay keeps the spill dir alive until dropped and persists
    // spilled objects via persist_into.
    let mut detached_entries = Vec::new();
    let (detached, detached_spill_path) = {
        let backing = MemoryStore::new(HashAlgorithm::Sha384);
        let overlay = ScanOverlayStore::with_memory_budget(&backing, HashAlgorithm::Sha384, 256);
        for idx in 20..28u8 {
            let encoded = encoded_chunk(&[idx; 200]);
            let id = overlay.put(&encoded).unwrap();
            detached_entries.push((id, encoded));
        }
        let spill_path = overlay
            .state
            .borrow()
            .spill_dir
            .as_ref()
            .expect("spill dir expected")
            .path()
            .to_path_buf();
        (overlay.into_detached(), spill_path)
    };
    assert!(detached_spill_path.is_dir());
    let target = BatchSpyStore::new(HashAlgorithm::Sha384);
    detached.persist_into(&target).unwrap();
    assert!(target.prepared_batch_puts.get() >= 1);
    assert_eq!(target.prepared_batch_items.get(), detached_entries.len());
    for (id, encoded) in &detached_entries {
        assert_eq!(&target.get(id).unwrap(), encoded);
    }
    drop(detached);
    assert!(!detached_spill_path.exists());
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

    // LRU eviction drops the oldest entry while keeping the newest entry cached.
    let gets_before = backing.gets.get();
    let _ = overlay.get(ids.last().unwrap()).unwrap();
    assert_eq!(backing.gets.get(), gets_before);
    let _ = overlay.get(&ids[0]).unwrap();
    assert_eq!(backing.gets.get(), gets_before + 1);
}

#[test]
fn get_batch_handles_empty_single_duplicates_precedence_and_cache_population() {
    let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
    let cached_bytes = encoded_blob(b"cached-backing");
    let cached_id = backing.put(&cached_bytes).unwrap();
    let miss_a_bytes = encoded_blob(b"backing-miss-a");
    let miss_a_id = backing.put(&miss_a_bytes).unwrap();
    let miss_b_bytes = encoded_blob(b"backing-miss-b");
    let miss_b_id = backing.put(&miss_b_bytes).unwrap();
    let oversized_bytes = encoded_blob(&vec![b'z'; READ_CACHE_MAX_OBJECT_BYTES + 64]);
    let oversized_id = backing.put(&oversized_bytes).unwrap();

    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
    let staged_bytes = encoded_chunk(b"staged-in-memory");
    let staged_id = overlay.put(&staged_bytes).unwrap();

    // Empty slice makes zero backing calls.
    assert!(overlay.get_batch(&[]).unwrap().is_empty());
    assert_eq!(backing.gets.get(), 0);
    assert_eq!(backing.batch_gets.get(), 0);

    // Single-item slice delegates to `self.get` and populates read_cache.
    assert_eq!(
        overlay.get_batch(&[&cached_id]).unwrap(),
        vec![cached_bytes.clone()]
    );
    assert_eq!(backing.gets.get(), 1);
    assert_eq!(backing.batch_gets.get(), 0);

    // Mixed batch with staged, cached, duplicate misses, and oversized miss:
    // only unique misses are forwarded in one `backing.get_batch` call.
    let requested = [
        &miss_b_id,
        &staged_id,
        &cached_id,
        &miss_a_id,
        &miss_b_id,
        &oversized_id,
        &staged_id,
    ];
    let got = overlay.get_batch(&requested).unwrap();
    assert_eq!(
        got,
        vec![
            miss_b_bytes.clone(),
            staged_bytes.clone(),
            cached_bytes.clone(),
            miss_a_bytes.clone(),
            miss_b_bytes.clone(),
            oversized_bytes.clone(),
            staged_bytes.clone(),
        ]
    );
    assert_eq!(backing.gets.get(), 1);
    assert_eq!(backing.batch_gets.get(), 1);
    assert_eq!(backing.batch_get_items.get(), 3);

    // Subsequent batch of now-cached misses makes zero backing calls.
    let got_again = overlay
        .get_batch(&[&miss_a_id, &miss_b_id, &cached_id])
        .unwrap();
    assert_eq!(got_again, vec![miss_a_bytes, miss_b_bytes, cached_bytes]);
    assert_eq!(backing.batch_gets.get(), 1);

    // Oversized object was not cached, so requesting it again hits backing.
    let got_oversized = overlay.get_batch(&[&oversized_id, &staged_id]).unwrap();
    assert_eq!(got_oversized, vec![oversized_bytes, staged_bytes]);
    assert_eq!(backing.batch_gets.get(), 2);
    assert_eq!(backing.batch_get_items.get(), 4);
}

#[test]
fn get_batch_reads_spilled_objects_and_verifies_integrity() {
    let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
    let backing_bytes = encoded_blob(b"from-backing");
    let backing_id = backing.put(&backing_bytes).unwrap();

    let overlay = ScanOverlayStore::with_memory_budget(&backing, HashAlgorithm::Sha384, 128);
    let in_mem_bytes = encoded_chunk(&[1u8; 64]);
    let in_mem_id = overlay.put(&in_mem_bytes).unwrap();
    let spilled_bytes = encoded_chunk(&[2u8; 200]);
    let spilled_id = overlay.put(&spilled_bytes).unwrap();

    assert!(overlay.state.borrow().spill_dir.is_some());
    let got = overlay
        .get_batch(&[&spilled_id, &backing_id, &in_mem_id])
        .unwrap();
    assert_eq!(got, vec![spilled_bytes, backing_bytes, in_mem_bytes]);
    assert_eq!(backing.batch_gets.get(), 1);
    assert_eq!(backing.batch_get_items.get(), 1);

    // Corrupting the spilled file on disk triggers KernelError::Integrity.
    let spilled_path = {
        let state = overlay.state.borrow();
        let Some(StagedObject::Spilled { seq, .. }) = state.written.get(&spilled_id) else {
            panic!("expected spilled object");
        };
        state.spill_dir.as_ref().unwrap().object_path(*seq)
    };
    fs::write(&spilled_path, b"corrupted-spilled-payload").unwrap();
    let err = overlay.get_batch(&[&in_mem_id, &spilled_id]).unwrap_err();
    assert!(matches!(err, KernelError::Integrity(_)), "got {err:?}");
}

#[test]
fn get_batch_propagates_backing_errors_without_caching_partial_results() {
    let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
    let present_bytes = encoded_blob(b"present-in-backing");
    let present_id = backing.put(&present_bytes).unwrap();
    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded_blob(b"not-present"));

    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
    let err = overlay.get_batch(&[&present_id, &missing_id]).unwrap_err();
    assert!(matches!(err, KernelError::NotFound(_)), "got {err:?}");
    assert!(overlay.read_cache.borrow().entries.is_empty());
    assert_eq!(backing.batch_gets.get(), 1);
    assert_eq!(backing.batch_get_items.get(), 2);
}

#[test]
fn put_batch_handles_empty_single_multi_duplicates_and_already_backed() {
    let backing = MemoryStore::new(HashAlgorithm::Sha384);
    let backed_bytes = encoded_blob(b"already-in-backing-store");
    let backed_id = backing.put(&backed_bytes).unwrap();

    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

    // Empty batch short-circuits cleanly.
    assert!(overlay.put_batch(&[]).unwrap().is_empty());
    assert!(overlay.state.borrow().written.is_empty());

    // Single-item batch short-circuits cleanly and stages once.
    let single_bytes = encoded_blob(b"single-batch-item");
    let single_ids = overlay.put_batch(&[single_bytes.as_slice()]).unwrap();
    assert_eq!(single_ids.len(), 1);
    assert_eq!(
        single_ids[0],
        ObjectId::of_encoded(HashAlgorithm::Sha384, &single_bytes)
    );
    assert_eq!(overlay.state.borrow().written.len(), 1);

    // Multi-item batch exceeding PARALLEL_MIN_BYTES (64 KiB) with duplicates
    // and an already-backed entry returns exact IDs in input order and only
    // stages newly seen unbacked objects once.
    let payload_a = encoded_chunk(&vec![0x11u8; 36 * 1024]);
    let payload_b = encoded_chunk(&vec![0x22u8; 36 * 1024]);
    let expected_a = ObjectId::of_encoded(HashAlgorithm::Sha384, &payload_a);
    let expected_b = ObjectId::of_encoded(HashAlgorithm::Sha384, &payload_b);

    let batch_refs = [
        payload_a.as_slice(),
        backed_bytes.as_slice(),
        payload_b.as_slice(),
        payload_a.as_slice(),
        single_bytes.as_slice(),
    ];
    let ids = overlay.put_batch(&batch_refs).unwrap();
    assert_eq!(
        ids,
        vec![
            expected_a.clone(),
            backed_id.clone(),
            expected_b.clone(),
            expected_a.clone(),
            single_ids[0].clone(),
        ]
    );

    // Only single_bytes, payload_a, and payload_b are staged; backed_bytes is not.
    {
        let state = overlay.state.borrow();
        assert_eq!(state.written.len(), 3);
        assert!(state.written.contains_key(&single_ids[0]));
        assert!(state.written.contains_key(&expected_a));
        assert!(state.written.contains_key(&expected_b));
        assert!(!state.written.contains_key(&backed_id));
    }
    assert_eq!(overlay.get(&expected_a).unwrap(), payload_a);
    assert_eq!(overlay.get(&expected_b).unwrap(), payload_b);
    assert_eq!(overlay.get(&backed_id).unwrap(), backed_bytes);
    assert!(!backing.contains(&expected_a).unwrap());
    assert!(!backing.contains(&expected_b).unwrap());
}

#[test]
fn put_batch_reports_lowest_indexed_invalid_item_without_partial_staging() {
    let backing = MemoryStore::new(HashAlgorithm::Sha384);
    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

    let valid_a = encoded_chunk(&vec![0x33u8; 40 * 1024]);
    let valid_b = encoded_chunk(&vec![0x44u8; 40 * 1024]);
    // Two distinct invalid inputs so we can verify the lowest-indexed error wins.
    let invalid_first: &[u8] = b"";
    let invalid_second: &[u8] = b"not-canonical-object-bytes";
    let expected_first_err = format!("{:?}", overlay.put(invalid_first).unwrap_err());
    let expected_second_err = format!("{:?}", overlay.put(invalid_second).unwrap_err());
    assert_ne!(expected_first_err, expected_second_err);

    let err = overlay
        .put_batch(&[
            valid_a.as_slice(),
            invalid_first,
            valid_b.as_slice(),
            invalid_second,
        ])
        .unwrap_err();
    assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");
    assert_eq!(format!("{err:?}"), expected_first_err);
    assert!(
        overlay.state.borrow().written.is_empty(),
        "failed put_batch must not stage any objects"
    );

    // Reverse order of the two invalid items to confirm index 1 still wins.
    let err2 = overlay
        .put_batch(&[
            valid_a.as_slice(),
            invalid_second,
            valid_b.as_slice(),
            invalid_first,
        ])
        .unwrap_err();
    assert!(matches!(err2, KernelError::Decode(_)), "got {err2:?}");
    assert_eq!(format!("{err2:?}"), expected_second_err);
    assert!(overlay.state.borrow().written.is_empty());
}

#[test]
fn put_batch_spills_past_budget_and_persist_hints_include_spilled_bytes() {
    let backing = MemoryStore::new(HashAlgorithm::Sha384);
    let backed_bytes = encoded_chunk(&vec![0x99u8; 256]);
    let backed_id = backing.put(&backed_bytes).unwrap();

    // Budget holds the first 1024-byte object in memory and forces subsequent
    // objects to spill to disk.
    let obj_mem = encoded_chunk(&vec![0x01u8; 512]);
    let obj_spill_1 = encoded_chunk(&vec![0x02u8; 36 * 1024]);
    let obj_spill_2 = encoded_chunk(&vec![0x03u8; 36 * 1024]);
    let budget = obj_mem.len() + 64;

    let overlay = ScanOverlayStore::with_memory_budget(&backing, HashAlgorithm::Sha384, budget);
    let ids = overlay
        .put_batch(&[
            obj_mem.as_slice(),
            backed_bytes.as_slice(),
            obj_spill_1.as_slice(),
            obj_spill_2.as_slice(),
            obj_spill_1.as_slice(),
        ])
        .unwrap();

    let id_mem = ObjectId::of_encoded(HashAlgorithm::Sha384, &obj_mem);
    let id_spill_1 = ObjectId::of_encoded(HashAlgorithm::Sha384, &obj_spill_1);
    let id_spill_2 = ObjectId::of_encoded(HashAlgorithm::Sha384, &obj_spill_2);
    assert_eq!(
        ids,
        vec![
            id_mem.clone(),
            backed_id.clone(),
            id_spill_1.clone(),
            id_spill_2.clone(),
            id_spill_1.clone(),
        ]
    );

    {
        let state = overlay.state.borrow();
        assert!(state.spill_dir.is_some());
        assert_eq!(state.written.len(), 3);
        assert!(matches!(
            state.written.get(&id_mem),
            Some(StagedObject::InMemory(_))
        ));
        assert!(matches!(
            state.written.get(&id_spill_1),
            Some(StagedObject::Spilled { len, .. }) if *len == obj_spill_1.len() as u64
        ));
        assert!(matches!(
            state.written.get(&id_spill_2),
            Some(StagedObject::Spilled { len, .. }) if *len == obj_spill_2.len() as u64
        ));
    }

    assert_eq!(overlay.get(&id_mem).unwrap(), obj_mem);
    assert_eq!(overlay.get(&id_spill_1).unwrap(), obj_spill_1);
    assert_eq!(overlay.get(&id_spill_2).unwrap(), obj_spill_2);

    let expected_total_bytes = (obj_mem.len() + obj_spill_1.len() + obj_spill_2.len()) as u64;

    // `ScanOverlayStore::persist_into` passes combined in-memory + spilled bytes.
    let target = BatchSpyStore::new(HashAlgorithm::Sha384);
    overlay.persist_into(&target).unwrap();
    assert_eq!(*target.hints.borrow(), vec![(3, expected_total_bytes)]);
    assert_eq!(target.get(&id_mem).unwrap(), obj_mem);
    assert_eq!(target.get(&id_spill_1).unwrap(), obj_spill_1);
    assert_eq!(target.get(&id_spill_2).unwrap(), obj_spill_2);

    // `DetachedOverlay::persist_into` also passes combined in-memory + spilled bytes.
    let spill_path = overlay
        .state
        .borrow()
        .spill_dir
        .as_ref()
        .unwrap()
        .path()
        .to_path_buf();
    let detached = overlay.into_detached();
    let detached_target = BatchSpyStore::new(HashAlgorithm::Sha384);
    detached.persist_into(&detached_target).unwrap();
    assert_eq!(
        *detached_target.hints.borrow(),
        vec![(3, expected_total_bytes)]
    );
    assert_eq!(detached_target.get(&id_mem).unwrap(), obj_mem);
    assert_eq!(detached_target.get(&id_spill_1).unwrap(), obj_spill_1);
    assert_eq!(detached_target.get(&id_spill_2).unwrap(), obj_spill_2);

    drop(detached);
    assert!(!spill_path.exists());
}
