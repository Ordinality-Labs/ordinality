//! Bounded LRU cache for decoded Git packfile delta bases and intermediate
//! objects, implemented solely with standard library collections.

use std::collections::{BTreeMap, HashMap, VecDeque};

use pqvcs_kernel::git::GitObjectType;

/// Default maximum number of `(pack_idx, offset) -> GitObjectType` entries
/// retained in [`TypeCache`].
pub(super) const DEFAULT_TYPE_CACHE_MAX_ENTRIES: usize = 65_536;

/// Default maximum number of decoded entries retained in [`DeltaBaseCache`].
pub(super) const DEFAULT_DELTA_CACHE_MAX_ENTRIES: usize = 256;

/// Default maximum total uncompressed bytes retained in [`DeltaBaseCache`]
/// (32 MiB).
pub(super) const DEFAULT_DELTA_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Default maximum uncompressed size of a single cached entry (4 MiB), so a
/// single large blob cannot evict the working set of smaller delta bases.
pub(super) const DEFAULT_DELTA_CACHE_MAX_ENTRY_BYTES: usize = 4 * 1024 * 1024;

/// Cache key identifying a packfile entry by `(pack_idx, byte_offset)`.
pub(super) type DeltaCacheKey = (usize, u64);

#[derive(Debug)]
struct CacheEntry {
    kind: GitObjectType,
    body: Vec<u8>,
    last_used: u64,
}

/// Bounded LRU cache keyed by `(pack_idx, offset)`, capped by entry count,
/// total uncompressed bytes, and per-entry uncompressed bytes.
#[derive(Debug)]
pub(super) struct DeltaBaseCache {
    entries: HashMap<DeltaCacheKey, CacheEntry>,
    lru_order: BTreeMap<u64, DeltaCacheKey>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
    clock: u64,
}

impl Default for DeltaBaseCache {
    fn default() -> Self {
        Self::new(
            DEFAULT_DELTA_CACHE_MAX_ENTRIES,
            DEFAULT_DELTA_CACHE_MAX_BYTES,
            DEFAULT_DELTA_CACHE_MAX_ENTRY_BYTES,
        )
    }
}

impl DeltaBaseCache {
    /// Creates an empty cache with the given entry, total-byte, and per-entry
    /// byte limits.
    pub(super) fn new(max_entries: usize, max_bytes: usize, max_entry_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
            total_bytes: 0,
            max_entries,
            max_bytes,
            max_entry_bytes,
            clock: 0,
        }
    }

    /// Updates cache limits and evicts any entries that violate the new bounds.
    pub(super) fn set_limits(
        &mut self,
        max_entries: usize,
        max_bytes: usize,
        max_entry_bytes: usize,
    ) {
        self.max_entries = max_entries;
        self.max_bytes = max_bytes;
        self.max_entry_bytes = max_entry_bytes;

        if max_entries == 0 || max_bytes == 0 || max_entry_bytes == 0 {
            self.clear();
            return;
        }

        let effective_entry_cap = max_entry_bytes.min(max_bytes);
        let oversized_keys: Vec<DeltaCacheKey> = self
            .entries
            .iter()
            .filter_map(|(&key, entry)| (entry.body.len() > effective_entry_cap).then_some(key))
            .collect();
        for key in oversized_keys {
            self.remove(&key);
        }

        while self.entries.len() > self.max_entries || self.total_bytes > self.max_bytes {
            if !self.evict_lru() {
                break;
            }
        }
    }

    /// Returns whether an entry of `len` uncompressed bytes is eligible for
    /// insertion under the current limits.
    pub(super) fn can_fit(&self, len: usize) -> bool {
        self.max_entries > 0
            && self.max_bytes > 0
            && len <= self.max_entry_bytes
            && len <= self.max_bytes
    }

    /// Returns the number of cached entries.
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns the total uncompressed bytes currently cached.
    pub(super) fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the object type of `key` without modifying LRU recency.
    pub(super) fn peek_kind(&self, key: DeltaCacheKey) -> Option<GitObjectType> {
        self.entries.get(&key).map(|entry| entry.kind)
    }

    /// Looks up `key`, marking it most-recently-used on hit.
    pub(super) fn get(&mut self, key: DeltaCacheKey) -> Option<(GitObjectType, &[u8])> {
        if !self.entries.contains_key(&key) {
            return None;
        }
        let tick = self.next_tick();
        let entry = self.entries.get_mut(&key)?;
        self.lru_order.remove(&entry.last_used);
        entry.last_used = tick;
        self.lru_order.insert(tick, key);
        Some((entry.kind, entry.body.as_slice()))
    }

    /// Inserts `(kind, body)` for `key` if it fits within the per-entry and
    /// total cache budgets, evicting least-recently-used entries as needed.
    pub(super) fn insert(&mut self, key: DeltaCacheKey, kind: GitObjectType, body: Vec<u8>) {
        let body_len = body.len();
        if !self.can_fit(body_len) {
            return;
        }

        // Remove any prior version of this key first so accounting stays exact.
        self.remove(&key);

        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(body_len) > self.max_bytes
        {
            if !self.evict_lru() {
                break;
            }
        }

        // Guard against any invariant drift before inserting.
        if self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(body_len) > self.max_bytes
        {
            return;
        }

        let tick = self.next_tick();
        self.entries.insert(
            key,
            CacheEntry {
                kind,
                body,
                last_used: tick,
            },
        );
        self.lru_order.insert(tick, key);
        self.total_bytes = self.total_bytes.saturating_add(body_len);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.lru_order.clear();
        self.total_bytes = 0;
        self.clock = 0;
    }

    fn remove(&mut self, key: &DeltaCacheKey) {
        if let Some(old) = self.entries.remove(key) {
            self.lru_order.remove(&old.last_used);
            self.total_bytes = self.total_bytes.saturating_sub(old.body.len());
        }
    }

    fn evict_lru(&mut self) -> bool {
        let Some((_, oldest_key)) = self.lru_order.pop_first() else {
            return false;
        };
        if let Some(old) = self.entries.remove(&oldest_key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.body.len());
        }
        true
    }

    fn next_tick(&mut self) -> u64 {
        if let Some(next) = self.clock.checked_add(1) {
            self.clock = next;
            next
        } else {
            // Practically unreachable (u64::MAX accesses), but handle safely
            // without arithmetic overflow.
            self.clear();
            self.clock = 1;
            1
        }
    }
}

/// Bounded FIFO cache mapping packfile `(pack_idx, offset)` entries to their
/// resolved [`GitObjectType`], preventing unbounded memory growth on large
/// repositories during long export sessions.
#[derive(Debug)]
pub(super) struct TypeCache {
    entries: HashMap<DeltaCacheKey, GitObjectType>,
    order: VecDeque<DeltaCacheKey>,
    max_entries: usize,
}

impl Default for TypeCache {
    fn default() -> Self {
        Self::new(DEFAULT_TYPE_CACHE_MAX_ENTRIES)
    }
}

impl TypeCache {
    pub(super) fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries,
        }
    }

    pub(super) fn get(&self, key: DeltaCacheKey) -> Option<GitObjectType> {
        self.entries.get(&key).copied()
    }

    pub(super) fn insert(&mut self, key: DeltaCacheKey, kind: GitObjectType) {
        if self.max_entries == 0 || self.entries.contains_key(&key) {
            return;
        }
        while self.entries.len() >= self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        if self.entries.len() >= self.max_entries {
            return;
        }
        self.entries.insert(key, kind);
        self.order.push_back(key);
    }
}
