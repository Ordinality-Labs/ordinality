//! Bounded delta candidate window with O(1) amortized FIFO global eviction.

use std::collections::{HashMap, VecDeque};

use super::delta::{DeltaIndex, PREFILTER_MIN_ANCHOR_HITS};
use super::{
    COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW, COMP_OFS_DELTA_ZSTD, MAX_DELTA_CHAIN_DEPTH,
    OFS_DELTA_HEADER_LEN, OFS_DELTA_LZ4_HEADER_LEN,
};
use crate::zstd_codec;

/// Compression codec used for delta payloads inside a packfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeltaCodec {
    Lz4,
    Zstd,
}

/// Maximum number of candidate base objects retained per `(domain_tag, size_bucket)` window.
pub(super) const DELTA_WINDOW_SIZE: usize = 16;
/// Maximum total bytes of raw candidate payloads and delta index tables retained across all delta windows (16 MiB).
pub(super) const MAX_WINDOW_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum single object size eligible for delta encoding / window retention (2 MiB).
pub(super) const MAX_DELTA_OBJECT_LEN: usize = 2 * 1024 * 1024;
/// Maximum number of top-scoring window candidates passed to full delta encoding.
const DELTA_ENCODE_SHORTLIST: usize = 2;
/// Maximum canonical domain tag prefix bytes inspected when bucketing objects.
const MAX_TAG_PREFIX_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct WindowKey {
    pub(super) tag: Vec<u8>,
    pub(super) size_bucket: u8,
}

struct WindowEntry {
    offset: u64,
    depth: usize,
    raw: Vec<u8>,
    index: DeltaIndex,
    seq: u64,
}

impl WindowEntry {
    fn retained_bytes(&self) -> usize {
        self.raw.len().saturating_add(self.index.memory_bytes())
    }
}

struct BucketSlot {
    key: WindowKey,
    entries: VecDeque<WindowEntry>,
}

pub(super) struct SelectedDelta {
    pub(super) rel_offset: u64,
    pub(super) depth: usize,
    pub(super) comp: u8,
    pub(super) raw_delta_len: usize,
    pub(super) body: Vec<u8>,
}

pub(super) struct DeltaWindow {
    key_to_id: HashMap<WindowKey, usize>,
    buckets: Vec<Option<BucketSlot>>,
    free_ids: Vec<usize>,
    /// Global FIFO queue of `(seq, bucket_id)` entries for O(1) amortized eviction.
    eviction_queue: VecDeque<(u64, usize)>,
    total_bytes: usize,
    max_total_bytes: usize,
    next_seq: u64,
}

impl DeltaWindow {
    pub(super) fn new() -> Self {
        Self::with_max_total_bytes(MAX_WINDOW_TOTAL_BYTES)
    }

    pub(super) fn with_max_total_bytes(max_total_bytes: usize) -> Self {
        Self {
            key_to_id: HashMap::new(),
            buckets: Vec::new(),
            free_ids: Vec::new(),
            eviction_queue: VecDeque::new(),
            total_bytes: 0,
            max_total_bytes,
            next_seq: 0,
        }
    }

    #[cfg(any(test, debug_assertions))]
    pub(super) fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[cfg(any(test, debug_assertions))]
    pub(super) fn is_empty(&self) -> bool {
        self.key_to_id.is_empty()
    }

    #[cfg(any(test, debug_assertions))]
    pub(super) fn retained_count(&self) -> usize {
        self.buckets
            .iter()
            .filter_map(Option::as_ref)
            .map(|slot| slot.entries.len())
            .sum()
    }

    #[cfg(any(test, debug_assertions))]
    pub(super) fn computed_bytes(&self) -> usize {
        self.buckets
            .iter()
            .filter_map(Option::as_ref)
            .flat_map(|slot| slot.entries.iter())
            .map(WindowEntry::retained_bytes)
            .sum()
    }

    #[cfg(debug_assertions)]
    pub(super) fn active_bucket_count(&self) -> usize {
        self.key_to_id.len()
    }

    #[cfg(debug_assertions)]
    pub(super) fn retained_offsets_by_seq(&self) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = self
            .buckets
            .iter()
            .filter_map(Option::as_ref)
            .flat_map(|slot| slot.entries.iter())
            .map(|entry| (entry.seq, entry.offset))
            .collect();
        out.sort_unstable_by_key(|&(seq, _)| seq);
        out
    }

    pub(super) fn find_best_delta(
        &self,
        key: &WindowKey,
        target: &[u8],
        entry_offset: u64,
        best_non_delta_len: usize,
        delta_codec: DeltaCodec,
    ) -> Option<SelectedDelta> {
        let &bucket_id = self.key_to_id.get(key)?;
        let bucket = self.buckets.get(bucket_id)?.as_ref()?;
        if best_non_delta_len <= OFS_DELTA_HEADER_LEN {
            return None;
        }
        // Allow raw deltas up to 1.25x `best_non_delta_len` (capped at `target.len()`)
        // so compressible literal runs can still win after deferred compression while
        // low-similarity candidates abort early.
        let max_raw_delta = target
            .len()
            .min(best_non_delta_len.saturating_add(best_non_delta_len.checked_div(4).unwrap_or(0)));
        let payload_start = domain_payload_start(target);

        // Score eligible bucket candidates newest-to-oldest, then encode only the
        // top-scoring shortlist (stable sort preserves newest-to-oldest tie-breaking).
        let mut scored: Vec<(usize, u64, &WindowEntry)> = Vec::with_capacity(bucket.entries.len());
        for cand in bucket.entries.iter().rev() {
            if cand.depth >= MAX_DELTA_CHAIN_DEPTH {
                continue;
            }
            let Some(rel_offset) = entry_offset.checked_sub(cand.offset) else {
                continue;
            };
            if rel_offset == 0 {
                continue;
            }
            // Limit search to bases within 4x size ratio.
            if cand.raw.len().saturating_mul(4) < target.len()
                || target.len().saturating_mul(4) < cand.raw.len()
            {
                continue;
            }
            let score = cand
                .index
                .anchor_match_count(&cand.raw, target, payload_start);
            if score < PREFILTER_MIN_ANCHOR_HITS {
                continue;
            }
            scored.push((score, rel_offset, cand));
        }

        if scored.is_empty() {
            return None;
        }
        scored.sort_by_key(|a| std::cmp::Reverse(a.0));
        scored.truncate(DELTA_ENCODE_SHORTLIST);

        let mut best_raw: Option<(u64, usize, Vec<u8>)> = None;
        for &(_, rel_offset, cand) in &scored {
            let current_limit = best_raw.as_ref().map_or(max_raw_delta, |(_, _, prev)| {
                prev.len().saturating_sub(1).min(max_raw_delta)
            });
            if current_limit == 0 {
                break;
            }
            let Some(delta) = cand
                .index
                .encode_prefiltered(&cand.raw, target, current_limit)
            else {
                continue;
            };
            best_raw = Some((rel_offset, cand.depth.saturating_add(1), delta));
        }

        let (rel_offset, depth, delta) = best_raw?;
        let raw_delta_len = delta.len();
        let raw_stored = OFS_DELTA_HEADER_LEN.saturating_add(raw_delta_len);
        let (comp, body, effective_len) = match delta_codec {
            DeltaCodec::Lz4 if raw_delta_len >= 32 => {
                let compressed = lz4_flex::block::compress(&delta);
                let lz4_stored = OFS_DELTA_LZ4_HEADER_LEN.saturating_add(compressed.len());
                if lz4_stored < raw_stored {
                    (COMP_OFS_DELTA_LZ4, compressed, lz4_stored)
                } else {
                    (COMP_OFS_DELTA_RAW, delta, raw_stored)
                }
            }
            DeltaCodec::Zstd if raw_delta_len >= 24 => {
                if let Ok(compressed) = zstd_codec::compress_pack(&delta) {
                    let zstd_stored = OFS_DELTA_LZ4_HEADER_LEN.saturating_add(compressed.len());
                    if zstd_stored < raw_stored {
                        (COMP_OFS_DELTA_ZSTD, compressed, zstd_stored)
                    } else {
                        (COMP_OFS_DELTA_RAW, delta, raw_stored)
                    }
                } else {
                    (COMP_OFS_DELTA_RAW, delta, raw_stored)
                }
            }
            _ => (COMP_OFS_DELTA_RAW, delta, raw_stored),
        };

        if effective_len < best_non_delta_len {
            Some(SelectedDelta {
                rel_offset,
                depth,
                comp,
                raw_delta_len,
                body,
            })
        } else {
            None
        }
    }

    pub(super) fn insert(&mut self, key: WindowKey, offset: u64, depth: usize, raw: Vec<u8>) {
        let len = raw.len();
        if len > MAX_DELTA_OBJECT_LEN || len > self.max_total_bytes {
            return;
        }
        // Only insert entries that can still serve as delta bases.
        if depth >= MAX_DELTA_CHAIN_DEPTH {
            return;
        }
        let index = DeltaIndex::new(&raw);
        self.insert_indexed(key, offset, depth, raw, index);
    }

    fn insert_indexed(
        &mut self,
        key: WindowKey,
        offset: u64,
        depth: usize,
        raw: Vec<u8>,
        index: DeltaIndex,
    ) {
        let len = raw.len();
        if len > MAX_DELTA_OBJECT_LEN || len > self.max_total_bytes {
            return;
        }
        // Only insert entries that can still serve as delta bases.
        if depth >= MAX_DELTA_CHAIN_DEPTH {
            return;
        }

        let entry_bytes = len.saturating_add(index.memory_bytes());
        if entry_bytes > self.max_total_bytes {
            return;
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        let entry = WindowEntry {
            offset,
            depth,
            raw,
            index,
            seq,
        };

        let bucket_id = self.get_or_create_bucket(key);
        let mut popped_per_bucket = false;
        if let Some(Some(slot)) = self.buckets.get_mut(bucket_id) {
            if slot.entries.len() >= DELTA_WINDOW_SIZE
                && let Some(evicted) = slot.entries.pop_front()
            {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.retained_bytes());
                popped_per_bucket = true;
            }
            slot.entries.push_back(entry);
            self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
            self.eviction_queue.push_back((seq, bucket_id));
        }
        if popped_per_bucket {
            self.prune_stale_front();
        }

        while self.total_bytes > self.max_total_bytes {
            let Some((queued_seq, evict_id)) = self.eviction_queue.pop_front() else {
                break;
            };
            let remove_bucket = if let Some(Some(slot)) = self.buckets.get_mut(evict_id) {
                if slot.entries.front().is_some_and(|e| e.seq == queued_seq) {
                    if let Some(evicted) = slot.entries.pop_front() {
                        self.total_bytes =
                            self.total_bytes.saturating_sub(evicted.retained_bytes());
                    }
                    slot.entries.is_empty()
                } else {
                    false
                }
            } else {
                false
            };
            if remove_bucket
                && let Some(slot_opt) = self.buckets.get_mut(evict_id)
                && let Some(removed) = slot_opt.take()
            {
                self.key_to_id.remove(&removed.key);
                self.free_ids.push(evict_id);
            }
        }
    }

    fn get_or_create_bucket(&mut self, key: WindowKey) -> usize {
        if let Some(&id) = self.key_to_id.get(&key) {
            return id;
        }
        let id = if let Some(reused) = self.free_ids.pop() {
            reused
        } else {
            let next_id = self.buckets.len();
            self.buckets.push(None);
            next_id
        };
        self.key_to_id.insert(key.clone(), id);
        if let Some(slot) = self.buckets.get_mut(id) {
            *slot = Some(BucketSlot {
                key,
                entries: VecDeque::new(),
            });
        }
        id
    }

    fn prune_stale_front(&mut self) {
        while let Some(&(queued_seq, evict_id)) = self.eviction_queue.front() {
            let is_live = self
                .buckets
                .get(evict_id)
                .and_then(Option::as_ref)
                .and_then(|slot| slot.entries.front())
                .is_some_and(|e| e.seq == queued_seq);
            if is_live {
                break;
            }
            self.eviction_queue.pop_front();
        }
    }
}

pub(super) fn extract_domain_tag(raw: &[u8]) -> &[u8] {
    let probe_len = raw.len().min(MAX_TAG_PREFIX_LEN);
    let prefix = raw.get(..probe_len).unwrap_or(&[]);
    match prefix.iter().position(|&b| b == 0) {
        Some(nul_pos) => prefix.get(..nul_pos).unwrap_or(&[]),
        None => &[],
    }
}

/// Returns the byte offset where payload data begins after a canonical
/// `<domain_tag>\0<4-byte-prefix>` header, or `0` when `raw` has no leading
/// domain tag.
pub(super) fn domain_payload_start(raw: &[u8]) -> usize {
    let tag = extract_domain_tag(raw);
    if tag.is_empty() {
        0
    } else {
        // Skip the domain tag, NUL terminator, and leading 4-byte big-endian
        // length/count prefix shared by same-bucket canonical objects.
        tag.len().saturating_add(5).min(raw.len())
    }
}

pub(super) fn size_bucket(len: usize) -> u8 {
    let bits = usize::BITS.saturating_sub(len.leading_zeros());
    u8::try_from(bits).unwrap_or(u8::MAX)
}

/// Test-only probe wrapping [`DeltaWindow`] for `unit_core` verification of O(1)
/// FIFO eviction order, stale-queue skipping, and memory accounting.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub struct DeltaWindowProbe(DeltaWindow);

#[cfg(debug_assertions)]
impl std::fmt::Debug for DeltaWindowProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeltaWindowProbe")
            .field("total_bytes", &self.0.total_bytes())
            .field("active_buckets", &self.0.active_bucket_count())
            .field("retained_count", &self.0.retained_count())
            .finish()
    }
}

#[cfg(debug_assertions)]
#[doc(hidden)]
impl Default for DeltaWindowProbe {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(debug_assertions)]
#[doc(hidden)]
impl DeltaWindowProbe {
    /// Creates a probe with the default `MAX_WINDOW_TOTAL_BYTES` (16 MiB) cap.
    pub fn new() -> Self {
        Self(DeltaWindow::new())
    }

    /// Creates a probe with an explicit maximum retained byte cap.
    pub fn with_max_total_bytes(max_total_bytes: usize) -> Self {
        Self(DeltaWindow::with_max_total_bytes(max_total_bytes))
    }

    /// Returns the memory bytes allocated by `DeltaIndex::new(raw)`.
    pub fn delta_index_memory_bytes(raw: &[u8]) -> usize {
        DeltaIndex::new(raw).memory_bytes()
    }

    /// Inserts an object into the window under `(tag, size_bucket(raw.len()))`.
    pub fn insert(&mut self, tag: Vec<u8>, offset: u64, depth: usize, raw: Vec<u8>) {
        let key = WindowKey {
            tag,
            size_bucket: size_bucket(raw.len()),
        };
        self.0.insert(key, offset, depth, raw);
    }

    /// Returns the tracked total retained bytes (`raw.len() + index.memory_bytes()`).
    pub fn total_bytes(&self) -> usize {
        self.0.total_bytes()
    }

    /// Recomputes total retained bytes by summing all currently retained entries.
    pub fn computed_bytes(&self) -> usize {
        self.0.computed_bytes()
    }

    /// Returns the number of currently retained entries across all buckets.
    pub fn retained_count(&self) -> usize {
        self.0.retained_count()
    }

    /// Returns the number of non-empty active buckets.
    pub fn active_bucket_count(&self) -> usize {
        self.0.active_bucket_count()
    }

    /// Returns `true` when no buckets are retained.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns `(seq, offset)` pairs for all retained entries ordered by `seq`.
    pub fn retained_offsets_by_seq(&self) -> Vec<(u64, u64)> {
        self.0.retained_offsets_by_seq()
    }
}
