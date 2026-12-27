//! Pure-Rust, zero-panic byte-budgeted LRU blob cache for `blame_dag`.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;

/// Default byte budget for cached historical blobs during `blame_dag`.
pub const BLAME_BLOB_CACHE_BUDGET_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
struct CachedBlob {
    bytes: Rc<Vec<u8>>,
    last_used: u64,
}

/// Pure-Rust, zero-panic byte-budgeted LRU blob cache for `blame_dag`.
///
/// Returns `Rc<Vec<u8>>` handles so a caller can hold both a child blob and a
/// parent blob simultaneously during a diff even if their combined size
/// exceeds `budget_bytes`.
#[derive(Debug)]
pub struct BlobCache {
    budget_bytes: usize,
    total_bytes: usize,
    tick: u64,
    entries: HashMap<ObjectId, CachedBlob>,
    order: VecDeque<(ObjectId, u64)>,
}

impl BlobCache {
    /// Creates an empty cache with the given byte budget.
    pub fn new(budget_bytes: usize) -> Self {
        Self {
            budget_bytes,
            total_bytes: 0,
            tick: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// Inserts a pre-loaded blob into the cache, evicting LRU entries if needed.
    pub fn insert(&mut self, id: ObjectId, bytes: Rc<Vec<u8>>) {
        if let Some(entry) = self.entries.get_mut(&id) {
            let tick = self.tick.wrapping_add(1);
            self.tick = tick;
            entry.last_used = tick;
            self.order.push_back((id, tick));
            self.compact_order_if_needed();
            return;
        }
        let len = bytes.len();
        self.evict_for(len);
        let tick = self.next_tick();
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.order.push_back((id.clone(), tick));
        self.entries.insert(
            id,
            CachedBlob {
                bytes,
                last_used: tick,
            },
        );
        self.compact_order_if_needed();
    }

    /// Returns a cached blob or loads it from `store`, updating LRU recency.
    pub fn get_or_load(
        &mut self,
        store: &dyn ObjectStore,
        id: &ObjectId,
    ) -> Result<Rc<Vec<u8>>, CliError> {
        if let Some(entry) = self.entries.get_mut(id) {
            let bytes = Rc::clone(&entry.bytes);
            let tick = self.tick.wrapping_add(1);
            self.tick = tick;
            entry.last_used = tick;
            self.order.push_back((id.clone(), tick));
            self.compact_order_if_needed();
            return Ok(bytes);
        }

        let bytes = Rc::new(read_file(store, id)?);
        let len = bytes.len();
        self.evict_for(len);
        let tick = self.next_tick();
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.order.push_back((id.clone(), tick));
        self.entries.insert(
            id.clone(),
            CachedBlob {
                bytes: Rc::clone(&bytes),
                last_used: tick,
            },
        );
        self.compact_order_if_needed();
        Ok(bytes)
    }

    fn evict_for(&mut self, incoming_len: usize) {
        while !self.entries.is_empty()
            && self.total_bytes.saturating_add(incoming_len) > self.budget_bytes
        {
            if !self.evict_one() {
                break;
            }
        }
    }

    fn evict_one(&mut self) -> bool {
        while let Some((cand_id, cand_tick)) = self.order.pop_front() {
            if self
                .entries
                .get(&cand_id)
                .is_some_and(|entry| entry.last_used == cand_tick)
                && let Some(removed) = self.entries.remove(&cand_id)
            {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
                return true;
            }
        }
        if let Some(oldest_id) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(k, _)| k.clone())
            && let Some(removed) = self.entries.remove(&oldest_id)
        {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
            return true;
        }
        false
    }

    fn compact_order_if_needed(&mut self) {
        let threshold = self.entries.len().saturating_mul(4).max(64);
        if self.order.len() <= threshold {
            return;
        }
        let mut live: Vec<(u64, ObjectId)> = self
            .entries
            .iter()
            .map(|(id, entry)| (entry.last_used, id.clone()))
            .collect();
        live.sort_unstable_by_key(|(last_used, _)| *last_used);
        self.order.clear();
        for (last_used, id) in live {
            self.order.push_back((id, last_used));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;
    use pqvcs_kernel::KernelError;

    use super::*;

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
        assert_eq!(cache.total_bytes, 128);
        assert_eq!(store.gets.get(), 2);

        // Refresh `a` so `b` is least recently used.
        let _ = cache.get_or_load(&store, &a_id).unwrap();
        assert_eq!(store.gets.get(), 2);

        // Loading `c` evicts `b` while keeping `a` cached; caller still holds `b`.
        let c = cache.get_or_load(&store, &c_id).unwrap();
        assert_eq!(c.len(), 64);
        assert_eq!(b[0], b'b');
        assert_eq!(cache.total_bytes, 128);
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
        assert_eq!(tiny_cache.entries.len(), 1);
        assert_eq!(tiny_cache.total_bytes, 64);
    }
}
