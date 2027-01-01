use std::cell::Cell;
use std::io;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{MemoryStore, ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::{BatchPackConfig, FsStore};

use super::tests::{encoded_blob, encoded_chunk, BatchSpyStore, TempStoreDir};
use super::{
    ScanOverlayStore, KNOWN_BACKED_MAX_ENTRIES, READ_CACHE_MAX_ENTRIES,
    READ_CACHE_MAX_OBJECT_BYTES, READ_CACHE_MAX_TOTAL_BYTES,
};

struct FailingPersistStore {
    fail_on_call: usize,
    calls: Cell<usize>,
    inner: MemoryStore,
}

impl FailingPersistStore {
    fn new(alg: HashAlgorithm, fail_on_call: usize) -> Self {
        Self {
            fail_on_call,
            calls: Cell::new(0),
            inner: MemoryStore::new(alg),
        }
    }
}

impl ObjectStore for FailingPersistStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        let call = self.calls.get() + 1;
        self.calls.set(call);
        if call == self.fail_on_call {
            return Err(KernelError::Io(io::Error::other(
                "injected persist batch failure",
            )));
        }
        self.inner.put_prepared_batch(objects)
    }
}

#[test]
fn read_cache_lru_refreshes_recency_enforces_entry_cap_and_skips_eviction_on_oversized() {
    let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
    let payload_len = READ_CACHE_MAX_OBJECT_BYTES - 128;
    let max_objects = READ_CACHE_MAX_TOTAL_BYTES / READ_CACHE_MAX_OBJECT_BYTES;
    let mut ids = Vec::new();
    for idx in 0..=max_objects {
        let mut payload = vec![b'b'; payload_len];
        let tag = idx.to_le_bytes();
        payload[..tag.len()].copy_from_slice(&tag);
        ids.push(backing.put(&encoded_blob(&payload)).unwrap());
    }
    let oversized_bytes = encoded_blob(&vec![b'z'; READ_CACHE_MAX_OBJECT_BYTES + 64]);
    let oversized_id = backing.put(&oversized_bytes).unwrap();

    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
    // Fill to capacity with ids[0..max_objects].
    for id in &ids[..max_objects] {
        let _ = overlay.get(id).unwrap();
    }
    // Refresh recency of ids[0] so ids[1] becomes the least-recently-used entry.
    let gets_before = backing.gets.get();
    let _ = overlay.get(&ids[0]).unwrap();
    assert_eq!(backing.gets.get(), gets_before);

    // Oversized read must bypass the cache without evicting any existing entry.
    let _ = overlay.get(&oversized_id).unwrap();
    assert_eq!(backing.gets.get(), gets_before + 1);
    assert_eq!(overlay.read_cache.borrow().entries.len(), max_objects);

    // Reading ids[max_objects] evicts ids[1] (the LRU entry) and keeps ids[0] and ids[max_objects].
    let _ = overlay.get(&ids[max_objects]).unwrap();
    assert_eq!(backing.gets.get(), gets_before + 2);

    let gets_after_insert = backing.gets.get();
    let _ = overlay.get(&ids[0]).unwrap();
    let _ = overlay.get(&ids[max_objects]).unwrap();
    assert_eq!(backing.gets.get(), gets_after_insert);

    let _ = overlay.get(&ids[1]).unwrap();
    assert_eq!(backing.gets.get(), gets_after_insert + 1);

    // Entry-count cap evicts oldest small objects while keeping newest cached.
    let backing_small = BatchSpyStore::new(HashAlgorithm::Sha384);
    let mut small_ids = Vec::new();
    for idx in 0..(READ_CACHE_MAX_ENTRIES + 8) {
        let bytes = encoded_blob(format!("small-lru-{idx}").as_bytes());
        small_ids.push(backing_small.put(&bytes).unwrap());
    }
    let overlay_small = ScanOverlayStore::new(&backing_small, HashAlgorithm::Sha384);
    for id in &small_ids {
        let _ = overlay_small.get(id).unwrap();
    }
    assert_eq!(
        overlay_small.read_cache.borrow().entries.len(),
        READ_CACHE_MAX_ENTRIES
    );
    let small_gets_before = backing_small.gets.get();
    let _ = overlay_small.get(small_ids.last().unwrap()).unwrap();
    assert_eq!(backing_small.gets.get(), small_gets_before);
    let _ = overlay_small.get(&small_ids[0]).unwrap();
    assert_eq!(backing_small.gets.get(), small_gets_before + 1);
}

#[test]
fn fs_store_contains_batch_matches_contains_for_empty_single_and_multi() {
    let dir = TempStoreDir::new("fs-contains-batch");
    let fs_store = FsStore::new(&dir.0, HashAlgorithm::Sha384);

    let loose_a = encoded_blob(b"loose-a");
    let loose_b = encoded_chunk(b"loose-b");
    let id_a = fs_store.put(&loose_a).unwrap();
    let id_b = fs_store.put(&loose_b).unwrap();

    // Also stage a small direct-to-pack batch so both packed and loose hits are exercised.
    let packed_a = encoded_blob(b"packed-a");
    let packed_b = encoded_chunk(b"packed-b");
    let pack_batch = fs_store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 2,
        byte_threshold: 1,
    });
    let id_packed_a = pack_batch.put(&packed_a).unwrap();
    let id_packed_b = pack_batch.put(&packed_b).unwrap();
    pack_batch.finish().unwrap();

    let missing_a = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded_blob(b"missing-a"));
    let missing_b = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded_blob(b"missing-b"));

    // Empty slice.
    assert!(fs_store.contains_batch(&[]).unwrap().is_empty());

    // Single-element slices match `contains`.
    assert_eq!(fs_store.contains_batch(&[&id_a]).unwrap(), vec![true]);
    assert_eq!(
        fs_store.contains_batch(&[&id_packed_a]).unwrap(),
        vec![true]
    );
    assert_eq!(fs_store.contains_batch(&[&missing_a]).unwrap(), vec![false]);

    // Multi-element slice with loose, packed, duplicates, and misses matches `contains`.
    let query = [
        &id_a,
        &missing_a,
        &id_packed_a,
        &id_b,
        &id_a,
        &missing_b,
        &id_packed_b,
        &missing_a,
    ];
    let got = fs_store.contains_batch(&query).unwrap();
    let expected: Vec<bool> = query
        .iter()
        .map(|id| fs_store.contains(id).unwrap())
        .collect();
    assert_eq!(got, expected);
    assert_eq!(got, vec![true, false, true, true, true, false, true, false]);
}

#[test]
fn batch_staging_and_contains_batch_deduplicate_and_probe_backing_once() {
    let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
    let backed_a = encoded_blob(b"backed-a");
    let backed_b = encoded_blob(b"backed-b");
    let backed_c = encoded_blob(b"backed-c");
    let id_backed_a = backing.put(&backed_a).unwrap();
    let id_backed_b = backing.put(&backed_b).unwrap();
    let id_backed_c = backing.put(&backed_c).unwrap();

    let new_a = encoded_chunk(b"new-a");
    let new_b = encoded_chunk(b"new-b");
    let new_c = encoded_chunk(b"new-c");
    let id_new_a = ObjectId::of_encoded(HashAlgorithm::Sha384, &new_a);
    let id_new_b = ObjectId::of_encoded(HashAlgorithm::Sha384, &new_b);
    let id_new_c = ObjectId::of_encoded(HashAlgorithm::Sha384, &new_c);

    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

    // `put_batch` deduplicates candidates and calls `backing.contains_batch` once.
    let ids = overlay
        .put_batch(&[
            backed_a.as_slice(),
            new_a.as_slice(),
            backed_a.as_slice(),
            new_a.as_slice(),
            backed_b.as_slice(),
        ])
        .unwrap();
    assert_eq!(
        ids,
        vec![
            id_backed_a.clone(),
            id_new_a.clone(),
            id_backed_a.clone(),
            id_new_a.clone(),
            id_backed_b.clone(),
        ]
    );
    assert_eq!(backing.single_contains.get(), 0);
    assert_eq!(backing.batch_contains.get(), 1);
    assert_eq!(backing.batch_contains_items.get(), 3);
    assert_eq!(overlay.state.borrow().written.len(), 1);
    assert!(overlay.state.borrow().written.contains_key(&id_new_a));

    // `put_prepared_batch` skips already-staged and known-backed IDs, probing only new candidates.
    let prepared = vec![
        PreparedObject::prepare(HashAlgorithm::Sha384, backed_a.clone()).unwrap(),
        PreparedObject::prepare(HashAlgorithm::Sha384, new_a.clone()).unwrap(),
        PreparedObject::prepare(HashAlgorithm::Sha384, backed_c.clone()).unwrap(),
        PreparedObject::prepare(HashAlgorithm::Sha384, new_b.clone()).unwrap(),
        PreparedObject::prepare(HashAlgorithm::Sha384, backed_c.clone()).unwrap(),
        PreparedObject::prepare(HashAlgorithm::Sha384, new_b.clone()).unwrap(),
    ];
    let prepared_ids = overlay.put_prepared_batch(prepared).unwrap();
    assert_eq!(
        prepared_ids,
        vec![
            id_backed_a.clone(),
            id_new_a.clone(),
            id_backed_c.clone(),
            id_new_b.clone(),
            id_backed_c.clone(),
            id_new_b.clone(),
        ]
    );
    assert_eq!(backing.single_contains.get(), 0);
    assert_eq!(backing.batch_contains.get(), 2);
    // Only backed_c and new_b were uncached.
    assert_eq!(backing.batch_contains_items.get(), 5);
    assert_eq!(overlay.state.borrow().written.len(), 2);

    // `contains_batch` skips staged and known-backed IDs, probing only `id_new_c` once.
    let present = overlay
        .contains_batch(&[&id_backed_a, &id_new_a, &id_new_c, &id_backed_c, &id_new_c])
        .unwrap();
    assert_eq!(present, vec![true, true, false, true, false]);
    assert_eq!(backing.single_contains.get(), 0);
    assert_eq!(backing.batch_contains.get(), 3);
    assert_eq!(backing.batch_contains_items.get(), 6);

    // All-known batch makes zero backing calls.
    let cached_present = overlay
        .contains_batch(&[&id_backed_a, &id_backed_b, &id_new_a, &id_new_b])
        .unwrap();
    assert_eq!(cached_present, vec![true, true, true, true]);
    assert_eq!(backing.batch_contains.get(), 3);
}

#[test]
fn known_backed_tracking_is_bounded() {
    let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
    let total = KNOWN_BACKED_MAX_ENTRIES + 32;
    let mut ids = Vec::with_capacity(total);
    for idx in 0..total {
        let bytes = encoded_blob(format!("known-backed-{idx}").as_bytes());
        ids.push(backing.put(&bytes).unwrap());
    }

    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
    let refs: Vec<&ObjectId> = ids.iter().collect();
    let results = overlay.contains_batch(&refs).unwrap();
    assert_eq!(results.len(), total);
    assert!(results.iter().all(|&present| present));
    assert_eq!(
        overlay.known_backed.borrow().entries.len(),
        KNOWN_BACKED_MAX_ENTRIES
    );
}

#[test]
fn into_persist_into_handles_in_memory_spilled_and_error_cleanup() {
    let backing = MemoryStore::new(HashAlgorithm::Sha384);

    // In-memory-only ScanOverlayStore::into_persist_into moves objects without cloning.
    let overlay_mem = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
    let obj_a = encoded_blob(b"move-persist-a");
    let obj_b = encoded_chunk(b"move-persist-b");
    let id_a = overlay_mem.put(&obj_a).unwrap();
    let id_b = overlay_mem.put(&obj_b).unwrap();

    let target_mem = BatchSpyStore::new(HashAlgorithm::Sha384);
    overlay_mem.into_persist_into(&target_mem).unwrap();
    assert_eq!(target_mem.prepared_batch_puts.get(), 1);
    assert_eq!(target_mem.prepared_batch_items.get(), 2);
    assert_eq!(target_mem.get(&id_a).unwrap(), obj_a);
    assert_eq!(target_mem.get(&id_b).unwrap(), obj_b);

    // DetachedOverlay::into_persist_into persists both in-memory and spilled objects and removes SpillDir.
    let overlay_spill = ScanOverlayStore::with_memory_budget(&backing, HashAlgorithm::Sha384, 256);
    let mut expected = Vec::new();
    for idx in 0..6u8 {
        let bytes = encoded_chunk(&[idx; 200]);
        let id = overlay_spill.put(&bytes).unwrap();
        expected.push((id, bytes));
    }
    let spill_path = overlay_spill
        .state
        .borrow()
        .spill_dir
        .as_ref()
        .expect("spill dir expected")
        .path()
        .to_path_buf();
    assert!(spill_path.is_dir());

    let detached = overlay_spill.into_detached();
    let target_spill = BatchSpyStore::new(HashAlgorithm::Sha384);
    detached.into_persist_into(&target_spill).unwrap();
    assert!(!spill_path.exists());
    assert_eq!(target_spill.prepared_batch_items.get(), expected.len());
    for (id, bytes) in &expected {
        assert_eq!(&target_spill.get(id).unwrap(), bytes);
    }

    // Mid-stream failure on spilled batches still cleans up SpillDir on drop.
    let overlay_fail = ScanOverlayStore::with_memory_budget(&backing, HashAlgorithm::Sha384, 256);
    for idx in 10..16u8 {
        let bytes = encoded_chunk(&[idx; 200]);
        let _ = overlay_fail.put(&bytes).unwrap();
    }
    let fail_spill_path = overlay_fail
        .state
        .borrow()
        .spill_dir
        .as_ref()
        .expect("spill dir expected")
        .path()
        .to_path_buf();
    assert!(fail_spill_path.is_dir());

    let failing_target = FailingPersistStore::new(HashAlgorithm::Sha384, 1);
    let err = overlay_fail.into_persist_into(&failing_target).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "got {err:?}");
    assert!(
        !fail_spill_path.exists(),
        "spill directory must be cleaned up when into_persist_into fails"
    );
}

#[test]
#[ignore = "manual performance measurement for >256 objects and >4 MiB"]
fn overlay_lru_and_batch_contains_measurement() {
    use std::collections::HashMap;
    use std::time::Instant;

    let dir = TempStoreDir::new("overlay-bench");
    let fs_store = FsStore::new(&dir.0, HashAlgorithm::Sha384);

    // 320 objects x 16 KiB = ~5 MiB (> 256 entries and > 4 MiB).
    const TOTAL_OBJECTS: usize = 320;
    const PAYLOAD_BYTES: usize = 16 * 1024;
    let mut encoded_all = Vec::with_capacity(TOTAL_OBJECTS);
    let mut ids_all = Vec::with_capacity(TOTAL_OBJECTS);
    for idx in 0..TOTAL_OBJECTS {
        let mut payload = vec![(idx & 0xff) as u8; PAYLOAD_BYTES];
        payload[..8].copy_from_slice(&(idx as u64).to_le_bytes());
        let bytes = encoded_chunk(&payload);
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
        encoded_all.push(bytes);
        ids_all.push(id);
    }

    // Persist first 320 objects into FsStore for read benchmark, and first 160 for write-batch probe benchmark.
    let batch = fs_store.batch();
    let refs: Vec<&[u8]> = encoded_all.iter().map(Vec::as_slice).collect();
    batch.put_batch(&refs).unwrap();
    batch.finish().unwrap();

    // 1. Read benchmark: scan all 320 objects, then re-read hot tail (260..320) 4 times.
    // Baseline (non-evicting freeze-at-256/4MiB cache):
    let t_before_read = Instant::now();
    let mut old_cache: HashMap<ObjectId, Vec<u8>> = HashMap::new();
    let mut old_cache_bytes = 0usize;
    let mut before_gets = 0usize;
    let mut read_old = |id: &ObjectId| {
        if let Some(bytes) = old_cache.get(id) {
            return bytes.clone();
        }
        before_gets += 1;
        let bytes = fs_store.get(id).unwrap();
        if bytes.len() <= READ_CACHE_MAX_OBJECT_BYTES
            && old_cache.len() < READ_CACHE_MAX_ENTRIES
            && old_cache_bytes + bytes.len() <= READ_CACHE_MAX_TOTAL_BYTES
        {
            old_cache_bytes += bytes.len();
            old_cache.insert(id.clone(), bytes.clone());
        }
        bytes
    };
    for id in &ids_all {
        let _ = read_old(id);
    }
    for _ in 0..4 {
        for id in &ids_all[260..TOTAL_OBJECTS] {
            let _ = read_old(id);
        }
    }
    let before_read_ms = t_before_read.elapsed().as_secs_f64() * 1000.0;

    // After (LRU ReadCache in ScanOverlayStore):
    struct CountingFs<'a> {
        inner: &'a FsStore,
        gets: Cell<usize>,
        contains: Cell<usize>,
        contains_batch: Cell<usize>,
    }
    impl ObjectStore for CountingFs<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.contains.set(self.contains.get() + 1);
            self.inner.contains(id)
        }
        fn contains_batch(&self, ids: &[&ObjectId]) -> Result<Vec<bool>, KernelError> {
            self.contains_batch.set(self.contains_batch.get() + 1);
            self.inner.contains_batch(ids)
        }
    }

    let spy_fs = CountingFs {
        inner: &fs_store,
        gets: Cell::new(0),
        contains: Cell::new(0),
        contains_batch: Cell::new(0),
    };
    let overlay_read = ScanOverlayStore::new(&spy_fs, HashAlgorithm::Sha384);
    let t_after_read = Instant::now();
    for id in &ids_all {
        let _ = overlay_read.get(id).unwrap();
    }
    for _ in 0..4 {
        for id in &ids_all[260..TOTAL_OBJECTS] {
            let _ = overlay_read.get(id).unwrap();
        }
    }
    let after_read_ms = t_after_read.elapsed().as_secs_f64() * 1000.0;
    let after_gets = spy_fs.gets.get();

    // 2. Write-batch existence probe benchmark: 5 batches of 64 objects (half backed, half new).
    let mut mixed_payloads = Vec::with_capacity(TOTAL_OBJECTS);
    let mut mixed_ids = Vec::with_capacity(TOTAL_OBJECTS);
    for idx in 0..TOTAL_OBJECTS {
        if idx % 2 == 0 {
            mixed_payloads.push(encoded_all[idx].clone());
            mixed_ids.push(ids_all[idx].clone());
        } else {
            let mut payload = vec![0xeeu8; 4096];
            payload[..8].copy_from_slice(&(idx as u64).to_le_bytes());
            let bytes = encoded_chunk(&payload);
            mixed_ids.push(ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes));
            mixed_payloads.push(bytes);
        }
    }

    // Baseline: serial fs_store.contains per object across 5 batches.
    let t_before_contains = Instant::now();
    let mut before_contains = 0usize;
    for chunk in mixed_ids.chunks(64) {
        for id in chunk {
            let _ = fs_store.contains(id).unwrap();
            before_contains += 1;
        }
    }
    let before_contains_ms = t_before_contains.elapsed().as_secs_f64() * 1000.0;

    // After: ScanOverlayStore::put_batch using deduplicated backing.contains_batch.
    let spy_write = CountingFs {
        inner: &fs_store,
        gets: Cell::new(0),
        contains: Cell::new(0),
        contains_batch: Cell::new(0),
    };
    let overlay_write = ScanOverlayStore::new(&spy_write, HashAlgorithm::Sha384);
    let t_after_contains = Instant::now();
    for chunk in mixed_payloads.chunks(64) {
        let slice_refs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
        let _ = overlay_write.put_batch(&slice_refs).unwrap();
    }
    let after_contains_ms = t_after_contains.elapsed().as_secs_f64() * 1000.0;

    println!(
        "READ (>256 objs, ~5 MiB): before_gets={before_gets} ({before_read_ms:.2} ms) -> after_gets={after_gets} ({after_read_ms:.2} ms)"
    );
    println!(
        "CONTAINS (5x64 batches): before_serial_contains={before_contains} ({before_contains_ms:.2} ms) -> after_contains={}, after_contains_batch={} ({after_contains_ms:.2} ms)",
        spy_write.contains.get(),
        spy_write.contains_batch.get(),
    );
    assert!(after_gets < before_gets);
    assert_eq!(spy_write.contains.get(), 0);
    assert_eq!(spy_write.contains_batch.get(), 5);
}
