use std::cell::{Cell, RefCell};
use std::io::Read as _;

use super::{open_file, read_file_prefix, store_file, ChunkerParams, MAX_BATCH_CHUNKS};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

const MIB: usize = 1 << 20;

fn filler(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 48);
    let mut i: u64 = 0;
    while out.len() < len {
        out.extend(HashAlgorithm::Sha384.digest(&i.to_be_bytes()));
        i += 1;
    }
    out.truncate(len);
    out
}

fn manifest_of(store: &MemoryStore, id: &ObjectId) -> FileManifest {
    FileManifest::decode(&store.get(id).unwrap()).unwrap()
}

#[test]
fn file_reader_prefetches_bounded_batch_windows_while_prefix_reads_stay_lazy() {
    struct TrackingStore {
        inner: MemoryStore,
        get_ids: RefCell<Vec<ObjectId>>,
        batch_sizes: RefCell<Vec<usize>>,
        fetched_total: Cell<usize>,
    }

    impl TrackingStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(HashAlgorithm::Sha384),
                get_ids: RefCell::new(Vec::new()),
                batch_sizes: RefCell::new(Vec::new()),
                fetched_total: Cell::new(0),
            }
        }

        fn reset(&self) {
            self.get_ids.borrow_mut().clear();
            self.batch_sizes.borrow_mut().clear();
            self.fetched_total.set(0);
        }
    }

    impl ObjectStore for TrackingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.get_ids.borrow_mut().push(id.clone());
            self.fetched_total.set(self.fetched_total.get() + 1);
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.batch_sizes.borrow_mut().push(ids.len());
            self.fetched_total.set(self.fetched_total.get() + ids.len());
            self.inner.get_batch(ids)
        }
    }

    // Create a multi-chunk file with > MAX_BATCH_CHUNKS chunks so multiple windows are required.
    let params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };
    let data = filler(2 * MIB);
    let store = TrackingStore::new();
    let id = store_file(&store.inner, HashAlgorithm::Sha384, &data, &params).unwrap();
    let manifest = manifest_of(&store.inner, &id);
    assert!(
        manifest.chunks.len() > MAX_BATCH_CHUNKS + 1,
        "expected > {} chunks, got {}",
        MAX_BATCH_CHUNKS + 1,
        manifest.chunks.len()
    );

    // 1. Full FileReader stream via io::Read: chunk 0 via store.get, rest via bounded get_batch windows.
    store.reset();
    let mut reader = open_file(&store, &id).unwrap();
    let mut streamed = Vec::new();
    reader.read_to_end(&mut streamed).unwrap();
    assert_eq!(streamed, data);
    assert_eq!(
        store.get_ids.borrow().len(),
        2,
        "expected exactly 2 store.get calls (manifest + first chunk)"
    );
    let batch_sizes = store.batch_sizes.borrow().clone();
    assert!(
        batch_sizes.len() >= 2,
        "expected multiple get_batch windows, got {batch_sizes:?}"
    );
    assert!(batch_sizes
        .iter()
        .all(|&n| (1..=MAX_BATCH_CHUNKS).contains(&n)));
    assert_eq!(
        batch_sizes.iter().sum::<usize>() + 1,
        manifest.chunks.len(),
        "total fetched chunks should match manifest chunk count"
    );

    // 2. Full FileReader stream via next_chunk: identical bytes and batching behavior.
    store.reset();
    let mut reader = open_file(&store, &id).unwrap();
    let mut via_chunks = Vec::new();
    while let Some(chunk) = reader.next_chunk().unwrap() {
        via_chunks.extend_from_slice(chunk);
    }
    assert_eq!(via_chunks, data);
    assert_eq!(store.get_ids.borrow().len(), 2);
    assert!(store.batch_sizes.borrow().len() >= 2);

    // 3. Early-exit FileReader read (like binary sniffing first 8 KiB) fetches only manifest + chunk 0.
    store.reset();
    let mut reader = open_file(&store, &id).unwrap();
    let mut sniff = [0u8; 4_096];
    let n = reader.read(&mut sniff).unwrap();
    assert_eq!(&sniff[..n], &data[..n]);
    assert_eq!(store.get_ids.borrow().len(), 2);
    assert!(
        store.batch_sizes.borrow().is_empty(),
        "early-exit sniff must not trigger get_batch prefetch"
    );

    // 4. read_file_prefix within chunk 0: 2 gets, 0 get_batch calls.
    store.reset();
    let prefix0 = read_file_prefix(&store, &id, 4_096).unwrap();
    assert_eq!(prefix0, &data[..4_096]);
    assert_eq!(store.get_ids.borrow().len(), 2);
    assert!(store.batch_sizes.borrow().is_empty());

    // 5. read_file_prefix spanning into chunk 2 (3 chunks total): fetches only chunks 0..3, not trailing chunks.
    let first_two_len = (manifest.chunks[0].1 + manifest.chunks[1].1) as usize;
    let prefix_len = first_two_len + 128;
    store.reset();
    let prefix_multi = read_file_prefix(&store, &id, prefix_len).unwrap();
    assert_eq!(prefix_multi, &data[..prefix_len]);
    assert_eq!(
        store.fetched_total.get(),
        4, // manifest + chunk 0 + chunk 1 + chunk 2
        "multi-chunk read_file_prefix must not fetch chunks past the requested prefix"
    );

    // 6. read_file_length fetches only the manifest header and zero chunk payloads.
    store.reset();
    assert_eq!(
        pqvcs_kernel::chunk::read_file_length(&store, &id).unwrap(),
        u64::try_from(data.len()).unwrap()
    );
    assert_eq!(
        store.fetched_total.get(),
        1,
        "read_file_length must fetch only the manifest and no chunks"
    );
    assert!(store.batch_sizes.borrow().is_empty());

    // 7. read_file_length also works for small Blob objects.
    let small_id = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"small blob",
        &ChunkerParams::default(),
    )
    .unwrap();
    store.reset();
    assert_eq!(
        pqvcs_kernel::chunk::read_file_length(&store, &small_id).unwrap(),
        10
    );
    assert_eq!(store.fetched_total.get(), 1);
}

#[test]
fn open_file_from_encoded_handles_blob_manifest_and_invalid_objects() {
    struct CountingMemoryStore {
        inner: MemoryStore,
        gets: Cell<usize>,
    }

    impl ObjectStore for CountingMemoryStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get().saturating_add(1));
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = CountingMemoryStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        gets: Cell::new(0),
    };
    let params = ChunkerParams::default();

    // 1. Blob: open_file_from_encoded issues zero additional store.get() calls.
    let blob_payload = b"single-pass blob content";
    let blob_id = store_file(&store, HashAlgorithm::Sha384, blob_payload, &params).unwrap();
    let encoded_blob = store.get(&blob_id).unwrap();
    store.gets.set(0);
    let mut blob_reader =
        pqvcs_kernel::chunk::open_file_from_encoded(&store, &blob_id, encoded_blob).unwrap();
    assert_eq!(
        blob_reader.total_length(),
        u64::try_from(blob_payload.len()).unwrap()
    );
    let mut out = Vec::new();
    blob_reader.read_to_end(&mut out).unwrap();
    assert_eq!(out, blob_payload);
    assert_eq!(
        store.gets.get(),
        0,
        "open_file_from_encoded must not re-fetch a Blob from the store"
    );

    // 2. FileManifest: validates manifest and streams chunks without re-fetching manifest.
    let large_payload = filler(2 * MIB);
    let manifest_id = store_file(&store, HashAlgorithm::Sha384, &large_payload, &params).unwrap();
    let manifest = manifest_of(&store.inner, &manifest_id);
    let encoded_manifest = store.get(&manifest_id).unwrap();
    store.gets.set(0);
    let mut manifest_reader =
        pqvcs_kernel::chunk::open_file_from_encoded(&store, &manifest_id, encoded_manifest)
            .unwrap();
    assert_eq!(
        manifest_reader.total_length(),
        u64::try_from(large_payload.len()).unwrap()
    );
    let mut streamed = Vec::new();
    manifest_reader.read_to_end(&mut streamed).unwrap();
    assert_eq!(streamed, large_payload);
    assert_eq!(
        store.gets.get(),
        manifest.chunks.len(),
        "open_file_from_encoded must fetch only chunks, not re-fetch the manifest"
    );

    // 3. Non-file object (Tree) is rejected.
    let tree_bytes = pqvcs_kernel::history::Tree::new(Vec::new())
        .unwrap()
        .encode()
        .unwrap();
    let tree_id = store.put(&tree_bytes).unwrap();
    let err = match pqvcs_kernel::chunk::open_file_from_encoded(&store, &tree_id, tree_bytes) {
        Ok(_) => panic!("Tree must not open as a file"),
        Err(err) => err,
    };
    assert!(
        matches!(err, KernelError::InvalidParams(_)),
        "expected InvalidParams for Tree, got {err:?}"
    );

    // 4. Corrupt / invalid object bytes are rejected.
    let err = match pqvcs_kernel::chunk::open_file_from_encoded(
        &store,
        &blob_id,
        b"not a valid canonical object".to_vec(),
    ) {
        Ok(_) => panic!("invalid bytes must be rejected"),
        Err(err) => err,
    };
    assert!(
        matches!(err, KernelError::Decode(_)),
        "expected Decode error for invalid bytes, got {err:?}"
    );
}
