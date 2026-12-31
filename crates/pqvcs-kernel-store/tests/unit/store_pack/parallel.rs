use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::time::{Duration, Instant};

use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel_store::pack::{
    get_from_packs, write_pack_stream, write_pack_stream_with_workers, DeltaWindowProbe,
};

const MAX_WINDOW_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const DELTA_WINDOW_SIZE: usize = 16;

fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - out.len()).min(bytes.len());
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

type RefBucketKey = (Vec<u8>, u8);
type RefEntry = (u64, u64, usize);

/// Reference O(B) BTreeMap-scan eviction model matching the pre-optimization
/// `DeltaWindow::insert` semantics for exact parity verification.
struct ReferenceWindowModel {
    buckets: BTreeMap<RefBucketKey, VecDeque<RefEntry>>,
    total_bytes: usize,
    max_total_bytes: usize,
    next_seq: u64,
}

impl ReferenceWindowModel {
    fn new(max_total_bytes: usize) -> Self {
        Self {
            buckets: BTreeMap::new(),
            total_bytes: 0,
            max_total_bytes,
            next_seq: 0,
        }
    }

    fn size_bucket(len: usize) -> u8 {
        let bits = usize::BITS.saturating_sub(len.leading_zeros());
        u8::try_from(bits).unwrap_or(u8::MAX)
    }

    fn insert(&mut self, tag: Vec<u8>, offset: u64, raw_len: usize, index_bytes: usize) {
        let entry_bytes = raw_len.saturating_add(index_bytes);
        if entry_bytes > self.max_total_bytes {
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let key = (tag, Self::size_bucket(raw_len));
        let bucket = self.buckets.entry(key).or_default();
        if bucket.len() >= DELTA_WINDOW_SIZE
            && let Some((_, _, evicted_bytes)) = bucket.pop_front()
        {
            self.total_bytes = self.total_bytes.saturating_sub(evicted_bytes);
        }
        bucket.push_back((seq, offset, entry_bytes));
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);

        while self.total_bytes > self.max_total_bytes {
            let oldest_key = self
                .buckets
                .iter()
                .filter_map(|(k, q)| q.front().map(|&(s, _, _)| (s, k.clone())))
                .min_by_key(|(s, _)| *s)
                .map(|(_, k)| k);
            let Some(evict_k) = oldest_key else {
                break;
            };
            if let Some(q) = self.buckets.get_mut(&evict_k) {
                if let Some((_, _, evicted_bytes)) = q.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted_bytes);
                }
                if q.is_empty() {
                    self.buckets.remove(&evict_k);
                }
            }
        }
    }

    fn retained_offsets_by_seq(&self) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = self
            .buckets
            .values()
            .flat_map(|q| q.iter().map(|&(seq, offset, _)| (seq, offset)))
            .collect();
        out.sort_unstable_by_key(|&(seq, _)| seq);
        out
    }
}

#[test]
fn delta_window_fifo_eviction_matches_reference_order_and_accounting() {
    // Part 1: Singleton distinct-bucket inserts skip DeltaIndex construction
    // (retaining only raw_len bytes), then lookups lazily materialize indexes
    // and enforce MAX_WINDOW_TOTAL_BYTES eviction.
    let mut window = DeltaWindowProbe::new();
    let mut reference = ReferenceWindowModel::new(MAX_WINDOW_TOTAL_BYTES);
    let raw_len = 65_536usize;
    let sample = pseudo_random_bytes(0x7777, raw_len);
    let index_bytes = DeltaWindowProbe::delta_index_memory_bytes(&sample);
    assert!(index_bytes > raw_len);

    for i in 0..64u64 {
        let tag = format!("tag-{i:02}").into_bytes();
        let offset = 1_000 + i * 1_000;
        window.insert(tag.clone(), offset, 0, sample.clone());
        reference.insert(tag, offset, raw_len, 0);

        assert!(
            window.total_bytes() <= MAX_WINDOW_TOTAL_BYTES,
            "window exceeded cap at entry {i}: total_bytes={}",
            window.total_bytes()
        );
        assert_eq!(window.indexed_count(), 0);
        assert_eq!(window.total_bytes(), window.computed_bytes());
        assert_eq!(window.total_bytes(), reference.total_bytes);
        assert_eq!(window.active_bucket_count(), reference.buckets.len());
        assert_eq!(
            window.retained_offsets_by_seq(),
            reference.retained_offsets_by_seq()
        );
    }

    assert_eq!(window.retained_count(), 64);
    assert_eq!(window.indexed_count(), 0);

    // Lookups lazily build DeltaIndex tables and trigger FIFO eviction under cap.
    let mut probe = sample.clone();
    probe[128] ^= 0x55;
    for i in 0..64u64 {
        let tag = format!("tag-{i:02}").into_bytes();
        let _ = window.lookup_zstd(tag, &probe, 100_000 + i);
        assert!(
            window.total_bytes() <= MAX_WINDOW_TOTAL_BYTES,
            "window exceeded cap after lazy lookup {i}: total_bytes={}",
            window.total_bytes()
        );
        assert_eq!(window.total_bytes(), window.computed_bytes());
    }
    assert!(window.indexed_count() > 0);
    assert!(window.retained_count() < 64);
    assert!(window.retained_count() > 0);

    // Oversized entry exceeding tight cap must not retain an oversized index on lookup,
    // and raw > cap must be skipped cleanly on insert.
    let tight_cap = raw_len + index_bytes - 1;
    let mut tight_window = DeltaWindowProbe::with_max_total_bytes(tight_cap);
    tight_window.insert(b"oversized".to_vec(), 1_000, 0, sample.clone());
    assert_eq!(tight_window.total_bytes(), raw_len);
    assert!(!tight_window.lookup_zstd(b"oversized".to_vec(), &probe, 2_000));
    assert_eq!(tight_window.indexed_count(), 0);

    let mut raw_oversized = DeltaWindowProbe::with_max_total_bytes(raw_len - 1);
    raw_oversized.insert(b"oversized".to_vec(), 1_000, 0, sample.clone());
    assert_eq!(raw_oversized.total_bytes(), 0);
    assert!(raw_oversized.is_empty());

    // Part 2: Per-bucket DELTA_WINDOW_SIZE (16) evictions interleaved with global cap
    // evictions, verifying stale queue entries are skipped in O(1) and empty buckets are removed.
    let small_len = 4_096usize;
    let small_sample = pseudo_random_bytes(0x9999, small_len);
    let per_entry = small_len;
    // Cap allows 20 entries globally while hot bucket overflows DELTA_WINDOW_SIZE (16).
    let mixed_cap = per_entry * 20;
    let mut mixed = DeltaWindowProbe::with_max_total_bytes(mixed_cap);
    let mut mixed_ref = ReferenceWindowModel::new(mixed_cap);

    // Push 24 entries into "hot" (8 per-bucket evictions leaving stale FIFO entries),
    // then push 30 distinct-bucket entries to evict all remaining "hot" entries and recycle slots.
    for i in 0..24u64 {
        let tag = b"hot".to_vec();
        let offset = 10_000 + i * 100;
        mixed.insert(tag.clone(), offset, 0, small_sample.clone());
        mixed_ref.insert(tag, offset, small_len, 0);
        assert_eq!(mixed.total_bytes(), mixed.computed_bytes());
        assert_eq!(mixed.total_bytes(), mixed_ref.total_bytes);
        assert_eq!(
            mixed.retained_offsets_by_seq(),
            mixed_ref.retained_offsets_by_seq()
        );
    }
    for i in 0..30u64 {
        let tag = format!("cold-{i:02}").into_bytes();
        let offset = 50_000 + i * 100;
        mixed.insert(tag.clone(), offset, 0, small_sample.clone());
        mixed_ref.insert(tag, offset, small_len, 0);
        assert_eq!(mixed.total_bytes(), mixed.computed_bytes());
        assert_eq!(mixed.total_bytes(), mixed_ref.total_bytes);
        assert_eq!(mixed.active_bucket_count(), mixed_ref.buckets.len());
        assert_eq!(
            mixed.retained_offsets_by_seq(),
            mixed_ref.retained_offsets_by_seq()
        );
    }
}

#[test]
fn parallel_write_pack_stream_matches_single_threaded_byte_for_byte() {
    let dir_single = TestDir::new("pack-parity-single");
    let dir_parallel = TestDir::new("pack-parity-parallel");
    let packs_single = dir_single.path().join("packs");
    let packs_parallel = dir_parallel.path().join("packs");

    let mut ids = Vec::new();
    let mut payloads: HashMap<ObjectId, Vec<u8>> = HashMap::new();

    // Build 120 diverse objects across multiple buckets:
    // - 24 delta-similar blobs in one bucket (exceeds DELTA_WINDOW_SIZE=16)
    // - 32 compressible blobs
    // - 32 pseudo-random incompressible blobs
    // - 32 distinct-tag 64 KiB objects to exercise DeltaWindow eviction
    let base_blob = pseudo_random_bytes(0x1357, 8_192);
    for i in 0..24usize {
        let mut content = base_blob.clone();
        let pos = 512 + i * 32;
        content[pos..pos + 16].fill(u8::try_from(i).unwrap_or(0));
        let encoded = Blob { content }.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        ids.push(id.clone());
        payloads.insert(id, encoded);
    }
    for i in 0..32usize {
        let content = format!("compressible-object-{i:03}-")
            .repeat(200)
            .into_bytes();
        let encoded = Blob { content }.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        ids.push(id.clone());
        payloads.insert(id, encoded);
    }
    for i in 0..32u64 {
        let content = pseudo_random_bytes(0x4000 + i, 4_096 + usize::try_from(i).unwrap_or(0) * 64);
        let encoded = Blob { content }.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        ids.push(id.clone());
        payloads.insert(id, encoded);
    }
    for i in 0..32u64 {
        let mut raw = format!("custom-tag-{i:02}\0").into_bytes();
        raw.extend_from_slice(&pseudo_random_bytes(0x8000 + i, 65_536));
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &raw);
        ids.push(id.clone());
        payloads.insert(id, raw);
    }

    let mut load_order_single = Vec::new();
    let sum_single = write_pack_stream_with_workers(
        &packs_single,
        HashAlgorithm::Sha384,
        ids.clone(),
        |id| {
            load_order_single.push(id.clone());
            Ok(payloads.get(id).unwrap().clone())
        },
        1,
    )
    .unwrap();

    let mut load_order_parallel = Vec::new();
    let sum_parallel = write_pack_stream_with_workers(
        &packs_parallel,
        HashAlgorithm::Sha384,
        ids.clone(),
        |id| {
            load_order_parallel.push(id.clone());
            Ok(payloads.get(id).unwrap().clone())
        },
        4,
    )
    .unwrap();

    assert_eq!(load_order_single, ids);
    assert_eq!(load_order_parallel, ids);
    assert_eq!(
        sum_single.pack_path.file_name(),
        sum_parallel.pack_path.file_name()
    );
    assert_eq!(
        sum_single.idx_path.file_name(),
        sum_parallel.idx_path.file_name()
    );
    assert_eq!(sum_single.object_count, sum_parallel.object_count);
    assert_eq!(
        sum_single.uncompressed_bytes,
        sum_parallel.uncompressed_bytes
    );
    assert_eq!(sum_single.pack_bytes, sum_parallel.pack_bytes);
    assert_eq!(sum_single.idx_bytes, sum_parallel.idx_bytes);

    assert_eq!(
        fs::read(&sum_single.pack_path).unwrap(),
        fs::read(&sum_parallel.pack_path).unwrap(),
        "parallel .pack bytes diverged from single-threaded output"
    );
    assert_eq!(
        fs::read(&sum_single.idx_path).unwrap(),
        fs::read(&sum_parallel.idx_path).unwrap(),
        "parallel .idx bytes diverged from single-threaded output"
    );

    for (id, expected) in &payloads {
        assert_eq!(
            get_from_packs(&packs_parallel, id).unwrap(),
            Some(expected.clone())
        );
    }
}

#[test]
fn parallel_write_pack_stream_mid_stream_error_aborts_cleanly_without_temp_files() {
    let dir = TestDir::new("pack-parallel-mid-err");
    let packs = dir.path().join("packs");

    let mut ids = Vec::new();
    let mut payloads: HashMap<ObjectId, Vec<u8>> = HashMap::new();
    for i in 0..128u64 {
        let encoded = Blob {
            content: pseudo_random_bytes(0xBEEF + i, 4_096),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        ids.push(id.clone());
        payloads.insert(id, encoded);
    }

    let fail_at = 47usize;
    let fail_id = ids[fail_at].clone();
    let mut calls = 0usize;
    let start = Instant::now();
    let err = write_pack_stream_with_workers(
        &packs,
        HashAlgorithm::Sha384,
        ids,
        |id| {
            let current = calls;
            calls += 1;
            if current == fail_at {
                Err(KernelError::Integrity(id.clone()))
            } else {
                Ok(payloads.get(id).unwrap().clone())
            }
        },
        4,
    )
    .unwrap_err();

    assert!(
        start.elapsed() < Duration::from_secs(10),
        "parallel error shutdown took unexpectedly long"
    );
    assert!(
        matches!(err, KernelError::Integrity(ref got) if *got == fail_id),
        "unexpected error: {err:?}"
    );
    assert_eq!(calls, fail_at + 1);

    let leftover: Vec<_> = fs::read_dir(&packs)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        leftover.is_empty(),
        "expected no leftover temporary or pack files after parallel error: {leftover:?}"
    );
}

#[test]
fn auto_write_pack_stream_matches_single_threaded_across_parallel_threshold() {
    let dir_single = TestDir::new("pack-auto-parity-single");
    let dir_auto = TestDir::new("pack-auto-parity-auto");
    let packs_single = dir_single.path().join("packs");
    let packs_auto = dir_auto.path().join("packs");

    let mut ids = Vec::new();
    let mut payloads: HashMap<ObjectId, Vec<u8>> = HashMap::new();

    // 120 x 32 KiB (~3.75 MiB total) so automatic `write_pack_stream` starts
    // inline and transitions mid-stream to parallel workers after 2 MiB.
    let base = pseudo_random_bytes(0xCAFE, 32_768);
    for i in 0..120usize {
        let mut content = base.clone();
        let pos = (i % 64) * 256;
        content[pos..pos + 32].fill(u8::try_from(i % 251).unwrap_or(0));
        let encoded = Blob { content }.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        ids.push(id.clone());
        payloads.insert(id, encoded);
    }

    let mut load_order_single = Vec::new();
    let sum_single = write_pack_stream_with_workers(
        &packs_single,
        HashAlgorithm::Sha384,
        ids.clone(),
        |id| {
            load_order_single.push(id.clone());
            Ok(payloads.get(id).unwrap().clone())
        },
        1,
    )
    .unwrap();

    let mut load_order_auto = Vec::new();
    let sum_auto = write_pack_stream(&packs_auto, HashAlgorithm::Sha384, ids.clone(), |id| {
        load_order_auto.push(id.clone());
        Ok(payloads.get(id).unwrap().clone())
    })
    .unwrap();

    assert_eq!(load_order_single, ids);
    assert_eq!(load_order_auto, ids);
    assert_eq!(
        fs::read(&sum_single.pack_path).unwrap(),
        fs::read(&sum_auto.pack_path).unwrap(),
        "auto .pack bytes diverged from single-threaded output"
    );
    assert_eq!(
        fs::read(&sum_single.idx_path).unwrap(),
        fs::read(&sum_auto.idx_path).unwrap(),
        "auto .idx bytes diverged from single-threaded output"
    );
}

#[test]
fn small_580kib_pack_and_consolidation_match_single_threaded_deterministically() {
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel_store::FsStore;

    let dir_single = TestDir::new("pack-580k-single");
    let dir_auto = TestDir::new("pack-580k-auto");
    let dir_w4 = TestDir::new("pack-580k-w4");
    let dir_store = TestDir::new("pack-580k-consolidate");

    // 128 objects x ~4.5 KiB (~580 KiB) across 8 distinct buckets with delta-similar variants.
    let mut ids = Vec::with_capacity(128);
    let mut payloads: HashMap<ObjectId, Vec<u8>> = HashMap::with_capacity(128);
    let templates: Vec<Vec<u8>> = (0..8u64)
        .map(|b| {
            let mut raw = format!("bucket-{b:02}\0").into_bytes();
            raw.extend_from_slice(&pseudo_random_bytes(0x5000 + b, 4_600));
            raw
        })
        .collect();

    for i in 0..128usize {
        let mut raw = templates[i % templates.len()].clone();
        let edit_off = 64 + (i * 23) % 4_000;
        let patch = format!("patch-{i:04}");
        raw[edit_off..edit_off + patch.len()].copy_from_slice(patch.as_bytes());
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &raw);
        ids.push(id.clone());
        payloads.insert(id, raw);
    }

    let sum_single = write_pack_stream_with_workers(
        &dir_single.path().join("packs"),
        HashAlgorithm::Sha384,
        ids.clone(),
        |id| Ok(payloads.get(id).unwrap().clone()),
        1,
    )
    .unwrap();
    let sum_w4 = write_pack_stream_with_workers(
        &dir_w4.path().join("packs"),
        HashAlgorithm::Sha384,
        ids.clone(),
        |id| Ok(payloads.get(id).unwrap().clone()),
        4,
    )
    .unwrap();
    let sum_auto = write_pack_stream(
        &dir_auto.path().join("packs"),
        HashAlgorithm::Sha384,
        ids.clone(),
        |id| Ok(payloads.get(id).unwrap().clone()),
    )
    .unwrap();

    let single_bytes = fs::read(&sum_single.pack_path).unwrap();
    assert_eq!(single_bytes, fs::read(&sum_w4.pack_path).unwrap());
    assert_eq!(single_bytes, fs::read(&sum_auto.pack_path).unwrap());
    assert_eq!(
        fs::read(&sum_single.idx_path).unwrap(),
        fs::read(&sum_auto.idx_path).unwrap()
    );

    // Also exercise 4-pack consolidation via FsStore::pack_prepared_objects + consolidate_packs.
    let store = FsStore::new(dir_store.path(), HashAlgorithm::Sha384);
    let mut store_ids = Vec::with_capacity(128);
    let mut store_payloads: HashMap<ObjectId, Vec<u8>> = HashMap::with_capacity(128);
    let base_blob = pseudo_random_bytes(0x7070, 4_600);
    for i in 0..128usize {
        let mut content = base_blob.clone();
        let pos = 128 + (i * 19) % 4_000;
        content[pos..pos + 8].copy_from_slice(&(i as u64).to_le_bytes());
        let encoded = Blob { content }.encode().unwrap();
        let id = store.put(&encoded).unwrap();
        store_ids.push(id.clone());
        store_payloads.insert(id, encoded);
    }
    for chunk in store_ids.chunks(32) {
        store.pack_prepared_objects(Vec::new(), chunk).unwrap();
    }
    store.remove_loose_objects(&store_ids).unwrap();
    assert_eq!(store.list_packs().unwrap().len(), 4);

    let consolidated = store.consolidate_packs(Vec::new(), &store_ids).unwrap();
    assert_eq!(consolidated.packs_removed, 4);
    assert_eq!(consolidated.pack.object_count, 128);
    assert_eq!(store.list_packs().unwrap().len(), 1);
    for (id, expected) in &store_payloads {
        assert_eq!(store.get(id).unwrap(), *expected);
    }
}
