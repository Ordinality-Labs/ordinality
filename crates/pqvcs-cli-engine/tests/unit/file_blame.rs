use std::cell::Cell;

use pqvcs_cli_engine::commands::file_blame::BlobCache;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

#[test]
fn blob_cache_evicts_lru_within_byte_budget_and_supports_two_active_handles() {
    struct CountingStore {
        inner: MemoryStore,
        gets: Cell<usize>,
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = CountingStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        gets: Cell::new(0),
    };
    let params = ChunkerParams::default();
    let a_id = store_file(&store, HashAlgorithm::Sha384, &[b'a'; 64], &params).unwrap();
    let b_id = store_file(&store, HashAlgorithm::Sha384, &[b'b'; 64], &params).unwrap();
    let c_id = store_file(&store, HashAlgorithm::Sha384, &[b'c'; 64], &params).unwrap();

    // Budget fits two 64-byte blobs (128 bytes total).
    let mut cache = BlobCache::new(128);
    let a = cache.get_or_load(&store, &a_id).unwrap();
    let b = cache.get_or_load(&store, &b_id).unwrap();
    assert_eq!(a.len(), 64);
    assert_eq!(b.len(), 64);
    assert_eq!(cache.cached_bytes(), 128);
    assert_eq!(store.gets.get(), 2);

    // Refresh `a` so `b` is least recently used.
    let _ = cache.get_or_load(&store, &a_id).unwrap();
    assert_eq!(store.gets.get(), 2);

    // Loading `c` evicts `b` while keeping `a` cached; caller still holds `b`.
    let c = cache.get_or_load(&store, &c_id).unwrap();
    assert_eq!(c.len(), 64);
    assert_eq!(b[0], b'b');
    assert_eq!(cache.cached_bytes(), 128);
    assert_eq!(store.gets.get(), 3);

    // `a` is a hit; `b` was evicted so reloading it hits the store.
    let _ = cache.get_or_load(&store, &a_id).unwrap();
    assert_eq!(store.gets.get(), 3);
    let _ = cache.get_or_load(&store, &b_id).unwrap();
    assert_eq!(store.gets.get(), 4);

    // Even when two blobs each exceed the budget, the caller can hold both Rc handles simultaneously.
    let mut tiny_cache = BlobCache::new(32);
    let h1 = tiny_cache.get_or_load(&store, &a_id).unwrap();
    let h2 = tiny_cache.get_or_load(&store, &b_id).unwrap();
    assert_eq!(h1[0], b'a');
    assert_eq!(h2[0], b'b');
    assert_eq!(tiny_cache.cached_entry_count(), 1);
    assert_eq!(tiny_cache.cached_bytes(), 64);
}
