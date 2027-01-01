use std::collections::{HashMap, HashSet, VecDeque};

use pqvcs_kernel::hash::ObjectId;

/// Maximum number of backing objects held in [`super::ScanOverlayStore`]'s read cache.
pub(super) const READ_CACHE_MAX_ENTRIES: usize = 256;
/// Maximum encoded size of a single backing object cached in memory (256 KiB).
pub(super) const READ_CACHE_MAX_OBJECT_BYTES: usize = 256 * 1024;
/// Maximum total encoded bytes held in [`super::ScanOverlayStore`]'s read cache (4 MiB).
pub(super) const READ_CACHE_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of confirmed-backed [`ObjectId`]s remembered to skip repeat
/// backing existence probes across write batches.
pub(super) const KNOWN_BACKED_MAX_ENTRIES: usize = 4096;

/// Pure-Rust, zero-panic amortized-O(1) entry- and byte-capped LRU read cache.
#[derive(Default)]
pub(super) struct ReadCache {
    tick: u64,
    pub(super) entries: HashMap<ObjectId, (Vec<u8>, u64)>,
    order: VecDeque<(ObjectId, u64)>,
    pub(super) total_bytes: usize,
    pub(super) budget_exhausted: bool,
}

impl ReadCache {
    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    pub(super) fn get(&mut self, id: &ObjectId) -> Option<&[u8]> {
        if self.entries.contains_key(id) {
            let tick = self.next_tick();
            if let Some((_, last_used)) = self.entries.get_mut(id) {
                *last_used = tick;
                self.order.push_back((id.clone(), tick));
                self.compact_order_if_needed();
            }
            self.entries.get(id).map(|(bytes, _)| bytes.as_slice())
        } else {
            None
        }
    }

    pub(super) fn contains(&self, id: &ObjectId) -> bool {
        self.entries.contains_key(id)
    }

    pub(super) fn should_insert(&self, id: &ObjectId, len: usize) -> bool {
        len <= READ_CACHE_MAX_OBJECT_BYTES && !self.entries.contains_key(id)
    }

    pub(super) fn insert(&mut self, id: ObjectId, bytes: Vec<u8>) {
        let len = bytes.len();
        if len > READ_CACHE_MAX_OBJECT_BYTES
            || len > READ_CACHE_MAX_TOTAL_BYTES
            || READ_CACHE_MAX_ENTRIES == 0
        {
            return;
        }
        let tick = self.next_tick();
        if let Some((_, last_used)) = self.entries.get_mut(&id) {
            *last_used = tick;
            self.order.push_back((id, tick));
            self.compact_order_if_needed();
            return;
        }
        while self.entries.len() >= READ_CACHE_MAX_ENTRIES
            || self.total_bytes.saturating_add(len) > READ_CACHE_MAX_TOTAL_BYTES
        {
            self.budget_exhausted = true;
            if !self.evict_one() {
                break;
            }
        }
        let Some(next_total) = self.total_bytes.checked_add(len) else {
            self.budget_exhausted = true;
            return;
        };
        if next_total > READ_CACHE_MAX_TOTAL_BYTES || self.entries.len() >= READ_CACHE_MAX_ENTRIES {
            self.budget_exhausted = true;
            return;
        }
        self.order.push_back((id.clone(), tick));
        self.entries.insert(id, (bytes, tick));
        self.total_bytes = next_total;
        if self.entries.len() >= READ_CACHE_MAX_ENTRIES
            || self.total_bytes >= READ_CACHE_MAX_TOTAL_BYTES
        {
            self.budget_exhausted = true;
        }
        self.compact_order_if_needed();
    }

    fn evict_one(&mut self) -> bool {
        while let Some((cand_id, cand_tick)) = self.order.pop_front() {
            if self
                .entries
                .get(&cand_id)
                .is_some_and(|(_, last_used)| *last_used == cand_tick)
                && let Some((bytes, _)) = self.entries.remove(&cand_id)
            {
                self.total_bytes = self.total_bytes.saturating_sub(bytes.len());
                return true;
            }
        }
        if let Some(oldest_id) = self
            .entries
            .iter()
            .min_by_key(|(_, (_, last_used))| *last_used)
            .map(|(k, _)| k.clone())
            && let Some((bytes, _)) = self.entries.remove(&oldest_id)
        {
            self.total_bytes = self.total_bytes.saturating_sub(bytes.len());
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
            .map(|(id, (_, last_used))| (*last_used, id.clone()))
            .collect();
        live.sort_unstable_by_key(|(last_used, _)| *last_used);
        self.order.clear();
        for (last_used, id) in live {
            self.order.push_back((id, last_used));
        }
    }
}

/// Bounded FIFO set of [`ObjectId`]s confirmed present in the backing store.
#[derive(Default)]
pub(super) struct KnownBackedSet {
    pub(super) entries: HashSet<ObjectId>,
    order: VecDeque<ObjectId>,
}

impl KnownBackedSet {
    pub(super) fn contains(&self, id: &ObjectId) -> bool {
        self.entries.contains(id)
    }

    pub(super) fn insert(&mut self, id: ObjectId) {
        if self.entries.contains(&id) || KNOWN_BACKED_MAX_ENTRIES == 0 {
            return;
        }
        while self.entries.len() >= KNOWN_BACKED_MAX_ENTRIES {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            } else {
                break;
            }
        }
        self.order.push_back(id.clone());
        self.entries.insert(id);
    }
}
