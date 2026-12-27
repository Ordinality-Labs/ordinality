//! Bounded LRU cache of recently reconstructed delta base payloads, keyed by
//! `(pack_id, offset)`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// Default total memory cap for cached reconstructed delta bases (16 MiB).
pub(crate) const DEFAULT_DELTA_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of a single cached base payload (4 MiB).
#[doc(hidden)]
pub const MAX_CACHED_BASE_BYTES: usize = 4 * 1024 * 1024;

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
#[doc(hidden)]
pub struct DeltaBaseCache {
    max_bytes: usize,
    inner: Mutex<DeltaBaseCacheInner>,
}

impl DeltaBaseCache {
    #[doc(hidden)]
    pub fn new(max_bytes: usize) -> Self {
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

    #[doc(hidden)]
    pub fn get(&self, pack_id: u64, offset: u64) -> Option<Arc<Vec<u8>>> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = *inner.index.get(&(pack_id, offset))?;
        inner.move_to_front(slot);
        inner
            .nodes
            .get(slot)
            .and_then(Option::as_ref)
            .map(|node| Arc::clone(&node.bytes))
    }

    #[doc(hidden)]
    pub fn insert(&self, pack_id: u64, offset: u64, bytes: Arc<Vec<u8>>) {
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

    #[doc(hidden)]
    pub fn evict_pack(&self, pack_id: u64) {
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

    #[doc(hidden)]
    pub fn clear(&self) {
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
    #[doc(hidden)]
    pub fn total_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total_bytes
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn entry_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .index
            .len()
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    #[allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]
    pub fn assert_invariants(&self) {
        use std::collections::HashSet;
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(
            inner.total_bytes <= self.max_bytes,
            "total_bytes {} exceeded max_bytes {}",
            inner.total_bytes,
            self.max_bytes
        );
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
