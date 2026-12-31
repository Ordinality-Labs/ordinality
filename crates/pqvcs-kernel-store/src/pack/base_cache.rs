//! Bounded LRU cache of recently reconstructed delta base payloads, keyed by
//! `(pack_id, offset)`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// Default total memory cap for cached reconstructed delta bases (16 MiB).
pub(crate) const DEFAULT_DELTA_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of a single cached base payload (4 MiB).
const MAX_CACHED_BASE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
struct LruNode {
    key: (u64, u64),
    bytes: Arc<Vec<u8>>,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug)]
struct DeltaBaseCacheInner {
    index: HashMap<(u64, u64), usize>,
    nodes: Vec<Option<LruNode>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    total_bytes: usize,
}

impl DeltaBaseCacheInner {
    fn unlink(&mut self, slot: usize) {
        let Some(node) = self.nodes.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        let prev = node.prev.take();
        let next = node.next.take();

        if let Some(p) = prev {
            if let Some(p_node) = self.nodes.get_mut(p).and_then(Option::as_mut) {
                p_node.next = next;
            }
        } else {
            self.head = next;
        }

        if let Some(n) = next {
            if let Some(n_node) = self.nodes.get_mut(n).and_then(Option::as_mut) {
                n_node.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn push_front(&mut self, slot: usize) {
        let old_head = self.head;
        let Some(node) = self.nodes.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        node.prev = None;
        node.next = old_head;

        if let Some(h) = old_head {
            if let Some(h_node) = self.nodes.get_mut(h).and_then(Option::as_mut) {
                h_node.prev = Some(slot);
            }
        } else {
            self.tail = Some(slot);
        }
        self.head = Some(slot);
    }

    fn move_to_front(&mut self, slot: usize) {
        if self.head == Some(slot) {
            return;
        }
        self.unlink(slot);
        self.push_front(slot);
    }

    fn allocate_slot(&mut self, node: LruNode) -> usize {
        if let Some(slot) = self.free_slots.pop()
            && let Some(entry) = self.nodes.get_mut(slot)
        {
            *entry = Some(node);
            return slot;
        }
        let slot = self.nodes.len();
        self.nodes.push(Some(node));
        slot
    }

    fn remove_slot(&mut self, slot: usize) -> Option<Arc<Vec<u8>>> {
        self.unlink(slot);
        let node = self.nodes.get_mut(slot).and_then(Option::take)?;
        self.index.remove(&node.key);
        self.total_bytes = self.total_bytes.saturating_sub(node.bytes.len());
        self.free_slots.push(slot);
        Some(node.bytes)
    }
}

/// Thread-safe bounded LRU cache of reconstructed delta base payloads.
#[derive(Debug)]
pub(crate) struct DeltaBaseCache {
    max_bytes: usize,
    inner: Mutex<DeltaBaseCacheInner>,
}

impl DeltaBaseCache {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            inner: Mutex::new(DeltaBaseCacheInner {
                index: HashMap::new(),
                nodes: Vec::new(),
                free_slots: Vec::new(),
                head: None,
                tail: None,
                total_bytes: 0,
            }),
        }
    }

    pub(crate) fn get(&self, pack_id: u64, offset: u64) -> Option<Arc<Vec<u8>>> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = *inner.index.get(&(pack_id, offset))?;
        inner.move_to_front(slot);
        inner
            .nodes
            .get(slot)
            .and_then(Option::as_ref)
            .map(|node| Arc::clone(&node.bytes))
    }

    pub(crate) fn insert(&self, pack_id: u64, offset: u64, bytes: Arc<Vec<u8>>) {
        let len = bytes.len();
        if self.max_bytes == 0 || len > self.max_bytes || len > MAX_CACHED_BASE_BYTES {
            return;
        }
        let mut evicted: Vec<Arc<Vec<u8>>> = Vec::new();
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.index.contains_key(&(pack_id, offset)) {
                drop(inner);
                return;
            }
            while inner.total_bytes.saturating_add(len) > self.max_bytes {
                let Some(victim_slot) = inner.tail else {
                    break;
                };
                if let Some(removed) = inner.remove_slot(victim_slot) {
                    evicted.push(removed);
                } else {
                    break;
                }
            }
            let slot = inner.allocate_slot(LruNode {
                key: (pack_id, offset),
                bytes,
                prev: None,
                next: None,
            });
            inner.push_front(slot);
            inner.index.insert((pack_id, offset), slot);
            inner.total_bytes = inner.total_bytes.saturating_add(len);
        }
        // Drop evicted payloads after releasing the mutex so deallocation
        // never stalls concurrent readers.
        drop(evicted);
    }

    pub(crate) fn evict_pack(&self, pack_id: u64) {
        let mut evicted: Vec<Arc<Vec<u8>>> = Vec::new();
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let slots: Vec<usize> = inner
                .index
                .iter()
                .filter_map(|(&(pid, _), &slot)| (pid == pack_id).then_some(slot))
                .collect();
            for slot in slots {
                if let Some(removed) = inner.remove_slot(slot) {
                    evicted.push(removed);
                }
            }
        }
        drop(evicted);
    }

    pub(crate) fn clear(&self) {
        let old_nodes = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.index.clear();
            inner.free_slots.clear();
            inner.head = None;
            inner.tail = None;
            inner.total_bytes = 0;
            std::mem::take(&mut inner.nodes)
        };
        drop(old_nodes);
    }

    #[cfg(debug_assertions)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total_bytes
    }

    #[cfg(debug_assertions)]
    pub(crate) fn entry_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .index
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::{Arc, DeltaBaseCache, PoisonError, MAX_CACHED_BASE_BYTES};
    use std::collections::HashSet;

    impl DeltaBaseCache {
        fn assert_invariants(&self) {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(
                inner.total_bytes <= self.max_bytes,
                "total_bytes {} exceeded max_bytes {}",
                inner.total_bytes,
                self.max_bytes
            );

            // Walk head -> tail and verify links, counts, and byte totals.
            let mut forward = Vec::new();
            let mut seen = HashSet::new();
            let mut cur = inner.head;
            let mut prev = None;
            let mut sum_bytes = 0usize;
            while let Some(slot) = cur {
                assert!(seen.insert(slot), "cycle detected at slot {slot}");
                let node = inner.nodes[slot]
                    .as_ref()
                    .expect("active slot missing node");
                assert_eq!(node.prev, prev, "broken prev pointer at slot {slot}");
                assert_eq!(inner.index.get(&node.key), Some(&slot));
                sum_bytes += node.bytes.len();
                forward.push(slot);
                prev = Some(slot);
                cur = node.next;
            }
            assert_eq!(prev, inner.tail, "tail mismatch");
            assert_eq!(forward.len(), inner.index.len(), "index len mismatch");
            assert_eq!(sum_bytes, inner.total_bytes, "total_bytes mismatch");

            // Walk tail -> head and verify exact reverse order.
            let mut backward = Vec::new();
            let mut cur = inner.tail;
            while let Some(slot) = cur {
                let node = inner.nodes[slot]
                    .as_ref()
                    .expect("active slot missing node");
                backward.push(slot);
                cur = node.prev;
            }
            backward.reverse();
            assert_eq!(forward, backward, "forward/backward list mismatch");

            // Verify free_slots are disjoint from active slots and point to None.
            let mut free_seen = HashSet::new();
            for &slot in &inner.free_slots {
                assert!(free_seen.insert(slot), "duplicate free slot {slot}");
                assert!(!seen.contains(&slot), "free slot {slot} is active");
                assert!(inner.nodes[slot].is_none(), "free slot {slot} is Some");
            }
            assert_eq!(
                seen.len() + free_seen.len(),
                inner.nodes.len(),
                "slot accounting mismatch"
            );
        }
    }

    #[test]
    fn exact_lru_eviction_order() {
        let cache = DeltaBaseCache::new(300);
        cache.insert(1, 10, Arc::new(vec![1u8; 100]));
        cache.insert(1, 20, Arc::new(vec![2u8; 100]));
        cache.insert(1, 30, Arc::new(vec![3u8; 100]));
        cache.assert_invariants();

        // Promote (1, 10) to MRU; LRU order from MRU -> LRU is now 10, 30, 20.
        assert_eq!(cache.get(1, 10).unwrap().as_slice(), &[1u8; 100]);
        cache.assert_invariants();

        // Inserting (1, 40) must evict (1, 20), keeping 10, 30, 40.
        cache.insert(1, 40, Arc::new(vec![4u8; 100]));
        cache.assert_invariants();
        assert!(cache.get(1, 20).is_none());
        assert!(cache.get(1, 10).is_some());
        assert!(cache.get(1, 30).is_some());
        assert!(cache.get(1, 40).is_some());

        // Now MRU -> LRU is 40, 30, 10; inserting a 200-byte entry must evict 10 and 30.
        cache.insert(1, 50, Arc::new(vec![5u8; 200]));
        cache.assert_invariants();
        assert!(cache.get(1, 10).is_none());
        assert!(cache.get(1, 30).is_none());
        assert!(cache.get(1, 40).is_some());
        assert!(cache.get(1, 50).is_some());
        assert_eq!(cache.total_bytes(), 300);
        assert_eq!(cache.entry_count(), 2);
    }

    #[test]
    fn evict_pack_preserves_list_integrity_for_head_tail_middle_and_sole_entry() {
        let cache = DeltaBaseCache::new(1024);

        // Sole entry eviction
        cache.insert(1, 1, Arc::new(vec![1u8; 64]));
        cache.evict_pack(1);
        cache.assert_invariants();
        assert_eq!(cache.entry_count(), 0);
        assert_eq!(cache.total_bytes(), 0);

        // Build list MRU -> LRU: (4, 1) -> (3, 1) -> (2, 1) -> (1, 1)
        cache.insert(1, 1, Arc::new(vec![1u8; 64])); // tail
        cache.insert(2, 1, Arc::new(vec![2u8; 64])); // middle
        cache.insert(3, 1, Arc::new(vec![3u8; 64])); // middle
        cache.insert(4, 1, Arc::new(vec![4u8; 64])); // head
        cache.assert_invariants();

        // Evict head (pack 4)
        cache.evict_pack(4);
        cache.assert_invariants();
        assert!(cache.get(4, 1).is_none());

        // Evict tail (pack 1)
        cache.evict_pack(1);
        cache.assert_invariants();
        assert!(cache.get(1, 1).is_none());

        // Evict middle (pack 2) while (3, 1) remains as sole entry
        cache.evict_pack(2);
        cache.assert_invariants();
        assert!(cache.get(2, 1).is_none());
        assert_eq!(cache.entry_count(), 1);
        assert_eq!(cache.total_bytes(), 64);
        assert!(cache.get(3, 1).is_some());

        // Re-insert into recycled free slots and verify eviction order
        cache.insert(5, 1, Arc::new(vec![5u8; 512]));
        cache.insert(6, 1, Arc::new(vec![6u8; 512]));
        cache.assert_invariants();
        assert!(cache.get(3, 1).is_none());
        assert_eq!(cache.total_bytes(), 1024);
        assert_eq!(cache.entry_count(), 2);

        // Clear resets everything cleanly
        cache.clear();
        cache.assert_invariants();
        assert_eq!(cache.entry_count(), 0);
        assert_eq!(cache.total_bytes(), 0);
    }

    #[test]
    fn mixed_small_and_large_inserts_maintain_exact_byte_accounting() {
        let cap = 4 * 1024 * 1024;
        let cache = DeltaBaseCache::new(cap);

        // Insert 1024 entries of 1 KiB (1 MiB total)
        for i in 0..1024u64 {
            cache.insert(1, i, Arc::new(vec![0xAA; 1024]));
        }
        cache.assert_invariants();
        assert_eq!(cache.total_bytes(), 1024 * 1024);
        assert_eq!(cache.entry_count(), 1024);

        // Insert two 2 MiB entries -> must evict 1 MiB of 1 KiB entries from tail
        cache.insert(2, 1, Arc::new(vec![0xBB; 2 * 1024 * 1024]));
        cache.assert_invariants();
        assert_eq!(cache.total_bytes(), 3 * 1024 * 1024);

        cache.insert(2, 2, Arc::new(vec![0xCC; 2 * 1024 * 1024]));
        cache.assert_invariants();
        assert_eq!(cache.total_bytes(), 4 * 1024 * 1024);
        assert_eq!(cache.entry_count(), 2);
        assert!(cache.get(1, 0).is_none());
        assert!(cache.get(2, 1).is_some());
        assert!(cache.get(2, 2).is_some());

        // Duplicate key insert is a no-op
        cache.insert(2, 1, Arc::new(vec![0xDD; 2 * 1024 * 1024]));
        cache.assert_invariants();
        assert_eq!(cache.entry_count(), 2);

        // Oversized (> MAX_CACHED_BASE_BYTES) insert is ignored without evicting
        cache.insert(3, 1, Arc::new(vec![0xEE; MAX_CACHED_BASE_BYTES + 1]));
        cache.assert_invariants();
        assert_eq!(cache.entry_count(), 2);
        assert_eq!(cache.total_bytes(), 4 * 1024 * 1024);
    }

    #[test]
    fn concurrent_get_insert_and_evict_pack_preserve_invariants() {
        let cache = Arc::new(DeltaBaseCache::new(64 * 1024));
        std::thread::scope(|scope| {
            for t in 0..8u64 {
                let cache = Arc::clone(&cache);
                scope.spawn(move || {
                    for i in 0..200u64 {
                        let pack_id = (t + i) % 4;
                        let offset = i % 32;
                        let size = if i % 7 == 0 { 8192 } else { 1024 };
                        cache.insert(
                            pack_id,
                            offset,
                            Arc::new(vec![u8::try_from(pack_id).unwrap(); size]),
                        );
                        if let Some(v) = cache.get(pack_id, offset) {
                            assert!(v.len() == 1024 || v.len() == 8192);
                        }
                        if i % 25 == 0 {
                            cache.evict_pack((pack_id + 1) % 4);
                        }
                    }
                });
            }
        });
        cache.assert_invariants();
    }
}
