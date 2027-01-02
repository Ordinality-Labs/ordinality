use std::fs;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::MemoryStore;

use crate::ops::test_support::TestDir;
use crate::wc::tree::stats_journal::{encode_record, TREE_STATS_CACHE_JOURNAL_FILE};
use crate::wc::tree::stats_v4::{
    LOCAL_STATS_HYDRATION_THRESHOLD, STATS_INDEX_MAGIC_V3, STATS_INDEX_MAGIC_V4, V4_BLOCK_RECORDS,
    V4_HEADER_LEN,
};
use crate::wc::tree::{
    ConflictState, TreeCache, TreeStats, TreeStatsIndex, TreeStatsRecord, TREE_STATS_CACHE_FILE,
};

fn make_sha384_id(n: u32) -> ObjectId {
    let mut digest = [0u8; 48];
    if let Some(prefix) = digest.get_mut(..4) {
        prefix.copy_from_slice(&n.to_be_bytes());
    }
    ObjectId::from_digest(HashAlgorithm::Sha384, &digest).unwrap()
}

fn make_sha512_id(n: u32) -> ObjectId {
    let mut digest = [0u8; 64];
    if let Some(prefix) = digest.get_mut(..4) {
        prefix.copy_from_slice(&n.to_be_bytes());
    }
    ObjectId::from_digest(HashAlgorithm::Sha512, &digest).unwrap()
}

fn make_stats(entries: usize, depth: usize, exact: bool) -> TreeStats {
    TreeStats::from_verified_parts_with_exact(entries, entries.saturating_mul(12), depth, exact)
        .unwrap()
}

#[test]
fn lazy_attachment_does_not_open_files_until_in_memory_miss() {
    let dir = TestDir::new();
    let cache_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut idx = TreeStatsIndex::new(64);
    idx.insert_with_conflict(
        make_sha384_id(1),
        make_stats(10, 2, true),
        ConflictState::Clean,
    );
    idx.insert_with_conflict(
        make_sha384_id(2),
        make_stats(20, 3, true),
        ConflictState::Conflicted,
    );
    idx.save_to(&dir.0);

    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&cache_path);
    assert!(
        cache.local_stats.as_ref().is_some_and(|s| s.is_unopened()),
        "load_local_stats_from must attach lazily without opening the file"
    );

    // Pre-seeded in-memory hits must not open the on-disk cache.
    cache.seed_clean_subtree(make_sha384_id(99), make_stats(99, 1, true));
    assert_eq!(
        cache.cached_root_stats(&make_sha384_id(99)),
        Some(make_stats(99, 1, true))
    );
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_sha384_id(99)),
        Some(make_stats(99, 1, true))
    );
    assert!(
        cache.local_stats.as_ref().is_some_and(|s| s.is_unopened()),
        "in-memory cache hits must not trigger disk I/O"
    );

    // First miss opens the v4 index and performs one point lookup.
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_sha384_id(1)),
        Some(make_stats(10, 2, true))
    );
    assert!(cache.local_stats.as_ref().is_some_and(|s| !s.is_unopened()));
    assert_eq!(
        cache.local_stats.as_ref().map(|s| s.disk_lookups()),
        Some(1)
    );
    assert!(cache.take_dirty_records().is_empty());

    // Repeated lookup of the same key hits in-memory without extra disk probes.
    assert_eq!(
        cache.cached_root_stats(&make_sha384_id(1)),
        Some(make_stats(10, 2, true))
    );
    assert_eq!(
        cache.local_stats.as_ref().map(|s| s.disk_lookups()),
        Some(1)
    );
}

#[test]
fn v4_sorted_encoding_supports_mixed_algorithms_and_point_lookups() {
    let dir = TestDir::new();
    let cache_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut idx = TreeStatsIndex::new(512);
    // Insert in reverse order to verify v4 sorts by digest while preserving LRU ranks.
    for i in (0..150u32).rev() {
        idx.insert_with_conflict(
            make_sha384_id(i),
            make_stats(i as usize + 1, 2, true),
            if i % 3 == 0 {
                ConflictState::Conflicted
            } else {
                ConflictState::Clean
            },
        );
    }
    for i in (0..80u32).rev() {
        idx.insert_with_conflict(
            make_sha512_id(i),
            make_stats(i as usize + 500, 4, false),
            ConflictState::Unknown,
        );
    }
    idx.save_to(&dir.0);

    let raw = fs::read(&cache_path).unwrap();
    assert_eq!(&raw[..8], STATS_INDEX_MAGIC_V4);

    // Point lookups across both SHA-384 and SHA-512 sections (spanning multiple blocks).
    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&cache_path);
    for i in [0u32, 63, 64, 127, 149] {
        let id = make_sha384_id(i);
        assert_eq!(
            cache.cached_root_stats(&id),
            Some(make_stats(i as usize + 1, 2, true))
        );
        if i % 3 == 0 {
            assert!(cache.is_conflicted_subtree(&id));
        } else {
            assert_eq!(
                cache.cached_clean_subtree_stats(&id),
                Some(make_stats(i as usize + 1, 2, true))
            );
        }
    }
    for i in [0u32, 63, 64, 79] {
        let id = make_sha512_id(i);
        assert_eq!(
            cache.cached_root_stats(&id),
            Some(make_stats(i as usize + 500, 4, false))
        );
        assert_eq!(cache.cached_clean_subtree_stats(&id), None);
        assert!(!cache.is_conflicted_subtree(&id));
    }
    assert_eq!(cache.cached_root_stats(&make_sha384_id(999)), None);
    assert_eq!(cache.cached_root_stats(&make_sha512_id(999)), None);

    // Full load preserves exact count and values.
    let mut full = TreeStatsIndex::load_from(&cache_path, 512);
    assert_eq!(full.len(), 230);
    assert_eq!(
        full.get(&make_sha384_id(149)),
        Some(make_stats(150, 2, true))
    );
    assert_eq!(
        full.get(&make_sha512_id(79)),
        Some(make_stats(579, 4, false))
    );
}

#[test]
fn v4_corrupt_block_crc_degrades_only_corrupted_block_to_miss() {
    let dir = TestDir::new();
    let cache_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // Create 3 full blocks (192 SHA-384 entries, block_records = 64).
    let count = V4_BLOCK_RECORDS * 3;
    let mut idx = TreeStatsIndex::new(512);
    for i in 0..count {
        idx.insert_with_conflict(
            make_sha384_id(i),
            make_stats(i as usize + 1, 2, true),
            ConflictState::Clean,
        );
    }
    idx.save_to(&dir.0);

    // Flip a byte inside block 0 (records 0..64), leaving blocks 1 and 2 intact.
    let mut bytes = fs::read(&cache_path).unwrap();
    bytes[V4_HEADER_LEN + 10] ^= 0xFF;
    fs::write(&cache_path, &bytes).unwrap();

    // Full load rejects the file due to block 0 CRC mismatch.
    assert!(TreeStatsIndex::load_from(&cache_path, 512).is_empty());

    // Point lookups: block 0 degrades cleanly to None, while block 2 still serves hits!
    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&cache_path);
    assert_eq!(cache.cached_root_stats(&make_sha384_id(5)), None);
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_sha384_id(V4_BLOCK_RECORDS * 2 + 10)),
        Some(make_stats(
            (V4_BLOCK_RECORDS * 2 + 10) as usize + 1,
            2,
            true
        ))
    );
}

#[test]
fn legacy_v3_file_degrades_on_point_lookup_hydrates_after_threshold_and_migrates_to_v4() {
    let dir = TestDir::new();
    let cache_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // Construct a valid legacy v3 (ORDTST\x00\x03) file manually.
    let mut v3_bytes = Vec::new();
    v3_bytes.extend_from_slice(STATS_INDEX_MAGIC_V3);
    v3_bytes.extend_from_slice(&2u32.to_le_bytes());
    encode_record(
        &mut v3_bytes,
        &make_sha384_id(1),
        TreeStatsRecord {
            stats: make_stats(11, 2, true),
            conflict: ConflictState::Clean,
        },
    )
    .unwrap();
    encode_record(
        &mut v3_bytes,
        &make_sha384_id(2),
        TreeStatsRecord {
            stats: make_stats(22, 3, true),
            conflict: ConflictState::Conflicted,
        },
    )
    .unwrap();
    let crc = pqvcs_kernel::crc32c(&v3_bytes);
    v3_bytes.extend_from_slice(&crc.to_le_bytes());
    fs::write(&cache_path, &v3_bytes).unwrap();

    // 1. Point lookup on legacy v3 returns miss without reading the full file.
    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&cache_path);
    assert_eq!(cache.cached_root_stats(&make_sha384_id(1)), None);
    assert_eq!(
        cache.local_stats.as_ref().map(|s| s.disk_lookups()),
        Some(1)
    );

    // 2. Exceeding LOCAL_STATS_HYDRATION_THRESHOLD hydrates the legacy v3 file into memory.
    for miss_idx in 100..u32::try_from(100 + LOCAL_STATS_HYDRATION_THRESHOLD).unwrap() {
        let _ = cache.cached_root_stats(&make_sha384_id(miss_idx));
    }
    assert!(cache.local_stats.as_ref().is_some_and(|s| s.is_exhausted()));
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_sha384_id(1)),
        Some(make_stats(11, 2, true))
    );
    assert!(cache.is_conflicted_subtree(&make_sha384_id(2)));

    // 3. Next persist_records_to compacts and upgrades v3 to v4, preserving all entries.
    TreeStatsIndex::persist_records_to(
        &dir.0,
        &[(
            make_sha384_id(3),
            TreeStatsRecord {
                stats: make_stats(33, 4, true),
                conflict: ConflictState::Clean,
            },
        )],
    );
    let upgraded = fs::read(&cache_path).unwrap();
    assert_eq!(
        &upgraded[..8],
        STATS_INDEX_MAGIC_V4,
        "compaction must upgrade legacy v3 cache to v4"
    );
    assert!(!dir.0.join(TREE_STATS_CACHE_JOURNAL_FILE).exists());

    let mut fresh = TreeCache::new(&store);
    fresh.load_local_stats_from(&cache_path);
    assert_eq!(
        fresh.cached_clean_subtree_stats(&make_sha384_id(1)),
        Some(make_stats(11, 2, true))
    );
    assert!(fresh.is_conflicted_subtree(&make_sha384_id(2)));
    assert_eq!(
        fresh.cached_clean_subtree_stats(&make_sha384_id(3)),
        Some(make_stats(33, 4, true))
    );
}

#[test]
fn journal_takes_precedence_and_merges_with_v4_base_records() {
    let dir = TestDir::new();
    let cache_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut base = TreeStatsIndex::new(64);
    base.insert_with_conflict(
        make_sha384_id(1),
        make_stats(10, 5, false),
        ConflictState::Clean,
    );
    base.insert_with_conflict(
        make_sha384_id(2),
        make_stats(20, 2, true),
        ConflictState::Unknown,
    );
    base.save_to(&dir.0);

    // Journal tightens id(1) depth while passing Unknown conflict (must preserve Clean from base),
    // and marks id(2) Conflicted with exact depth (must override without base lookup).
    TreeStatsIndex::persist_records_to(
        &dir.0,
        &[
            (
                make_sha384_id(1),
                TreeStatsRecord {
                    stats: make_stats(10, 2, true),
                    conflict: ConflictState::Unknown,
                },
            ),
            (
                make_sha384_id(2),
                TreeStatsRecord {
                    stats: make_stats(20, 2, true),
                    conflict: ConflictState::Conflicted,
                },
            ),
        ],
    );
    assert!(dir.0.join(TREE_STATS_CACHE_JOURNAL_FILE).is_file());

    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&cache_path);

    // id(2) has exact depth + Conflicted in journal: resolved with 0 base disk lookups!
    assert!(cache.is_conflicted_subtree(&make_sha384_id(2)));
    assert_eq!(
        cache.local_stats.as_ref().map(|s| s.disk_lookups()),
        Some(0)
    );

    // id(1) merges journal's exact depth with base's Clean conflict state.
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_sha384_id(1)),
        Some(make_stats(10, 2, true))
    );
    assert_eq!(
        cache.local_stats.as_ref().map(|s| s.disk_lookups()),
        Some(1)
    );
}

#[test]
fn hydration_after_threshold_loads_remaining_entries_into_memory() {
    let dir = TestDir::new();
    let cache_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let total = 200u32;
    let mut idx = TreeStatsIndex::new(512);
    for i in 0..total {
        idx.insert_with_conflict(
            make_sha384_id(i),
            make_stats(i as usize + 1, 2, true),
            ConflictState::Clean,
        );
    }
    idx.save_to(&dir.0);

    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&cache_path);

    // Perform exactly LOCAL_STATS_HYDRATION_THRESHOLD distinct point lookups: not yet hydrated.
    for i in 0..u32::try_from(LOCAL_STATS_HYDRATION_THRESHOLD).unwrap() {
        assert_eq!(
            cache.cached_clean_subtree_stats(&make_sha384_id(i)),
            Some(make_stats(i as usize + 1, 2, true))
        );
    }
    assert!(
        cache
            .local_stats
            .as_ref()
            .is_some_and(|s| !s.is_exhausted()),
        "cache should stay in point-lookup mode up to the hydration threshold"
    );

    // One more miss crosses LOCAL_STATS_HYDRATION_THRESHOLD and hydrates the full base into memory.
    let trigger = u32::try_from(LOCAL_STATS_HYDRATION_THRESHOLD).unwrap();
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_sha384_id(trigger)),
        Some(make_stats(trigger as usize + 1, 2, true))
    );
    assert!(
        cache.local_stats.as_ref().is_some_and(|s| s.is_exhausted()),
        "exceeding hydration threshold must hydrate and transition to Exhausted"
    );

    // Delete the file on disk: all remaining entries must now be served from memory in O(1)!
    fs::remove_file(&cache_path).unwrap();
    for i in (trigger + 1)..total {
        assert_eq!(
            cache.cached_clean_subtree_stats(&make_sha384_id(i)),
            Some(make_stats(i as usize + 1, 2, true))
        );
    }
}
