use super::tests::{filler, manifest_of, MIB};
use super::*;
use crate::store::MemoryStore;

#[test]
fn hash_chunk_matches_encode_chunk_object_id() {
    for payload in [
        Vec::new(),
        b"small chunk".to_vec(),
        filler(64 << 10),
        filler(256 << 10),
    ] {
        let encoded = encode_chunk(&payload).unwrap();
        for alg in HashAlgorithm::ALL {
            assert_eq!(
                hash_chunk(alg, &payload).unwrap(),
                ObjectId::of_encoded(alg, &encoded)
            );
        }
    }
}

#[test]
fn store_file_skips_encoding_and_writing_duplicate_chunks() {
    use std::cell::Cell;

    struct CountingPreparedStore {
        inner: MemoryStore,
        contains_calls: Cell<usize>,
        put_calls: Cell<usize>,
        put_prepared_batches: Cell<usize>,
        put_prepared_objects: Cell<usize>,
    }

    impl CountingPreparedStore {
        fn new(alg: HashAlgorithm) -> Self {
            Self {
                inner: MemoryStore::new(alg),
                contains_calls: Cell::new(0),
                put_calls: Cell::new(0),
                put_prepared_batches: Cell::new(0),
                put_prepared_objects: Cell::new(0),
            }
        }

        fn reset(&self) {
            self.contains_calls.set(0);
            self.put_calls.set(0);
            self.put_prepared_batches.set(0);
            self.put_prepared_objects.set(0);
        }
    }

    impl ObjectStore for CountingPreparedStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.put_calls.set(self.put_calls.get() + 1);
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.contains_calls.set(self.contains_calls.get() + 1);
            self.inner.contains(id)
        }

        fn put_prepared_batch(
            &self,
            objects: Vec<crate::store::PreparedObject>,
        ) -> Result<Vec<ObjectId>, KernelError> {
            self.put_prepared_batches
                .set(self.put_prepared_batches.get() + 1);
            self.put_prepared_objects
                .set(self.put_prepared_objects.get() + objects.len());
            self.inner.put_prepared_batch(objects)
        }
    }

    let store = CountingPreparedStore::new(HashAlgorithm::Sha384);
    let data = filler(2 * MIB);
    let params = ChunkerParams {
        min: 16 << 10,
        avg: 64 << 10,
        max: 256 << 10,
        normalization: 1,
    };

    let first_id = store_file(&store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let manifest = manifest_of(&store.inner, &first_id);
    assert!(manifest.chunks.len() > 1);
    assert_eq!(store.put_prepared_objects.get(), manifest.chunks.len());
    assert_eq!(store.put_calls.get(), 1, "only manifest uses put");

    // Re-storing the exact same file hits store.contains() for every chunk and
    // skips encoding and put_prepared_batch completely.
    store.reset();
    let second_id = store_file(&store, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(second_id, first_id);
    assert_eq!(store.contains_calls.get(), manifest.chunks.len());
    assert_eq!(store.put_prepared_batches.get(), 0);
    assert_eq!(store.put_prepared_objects.get(), 0);
    assert_eq!(store.put_calls.get(), 1, "only manifest uses put");
    assert_eq!(read_file(&store, &second_id).unwrap(), data);

    // Intra-window duplicate chunks are encoded and written only once.
    let intra_store = CountingPreparedStore::new(HashAlgorithm::Sha384);
    let repeated_chunk = filler(32 << 10);
    let unique_chunk = vec![0xA5u8; 32 << 10];
    let items: Vec<(&[u8], u64)> = vec![
        (&repeated_chunk, repeated_chunk.len() as u64),
        (&unique_chunk, unique_chunk.len() as u64),
        (&repeated_chunk, repeated_chunk.len() as u64),
        (&repeated_chunk, repeated_chunk.len() as u64),
    ];
    let chunks = run_pipelined_chunks(
        &intra_store,
        HashAlgorithm::Sha384,
        items.into_iter().map(Ok),
        2,
        |_, content| hash_chunk(HashAlgorithm::Sha384, content),
    )
    .unwrap();
    assert_eq!(chunks.len(), 4);
    assert_eq!(chunks[0].0, chunks[2].0);
    assert_eq!(chunks[0].0, chunks[3].0);
    assert_ne!(chunks[0].0, chunks[1].0);
    assert_eq!(
        intra_store.put_prepared_objects.get(),
        2,
        "only the 2 distinct chunks should be encoded and written"
    );
}
