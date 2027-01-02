use std::fs;

use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::MemoryStore;

use crate::ops::test_support::TestDir;
use crate::repo::Repo;
use crate::wc::tree::stats_journal::{
    STATS_JOURNAL_MAX_BYTES, STATS_JOURNAL_MAX_FRAMES, TREE_STATS_CACHE_JOURNAL_FILE,
};
use crate::wc::tree::{
    ConflictState, TreeCache, TreeStats, TreeStatsIndex, TreeStatsRecord, TREE_STATS_CACHE_FILE,
};

pub(super) fn make_id(n: u32) -> ObjectId {
    let mut digest = [0u8; 48];
    if let Some(prefix) = digest.get_mut(..4) {
        prefix.copy_from_slice(&n.to_le_bytes());
    }
    ObjectId::from_digest(HashAlgorithm::Sha384, &digest).unwrap()
}

pub(super) fn make_stats(entries: usize, depth: usize, exact: bool) -> TreeStats {
    TreeStats::from_verified_parts_with_exact(entries, entries.saturating_mul(16), depth, exact)
        .unwrap()
}

pub(super) fn record_from_cache(
    store: &MemoryStore,
    entries: &[(ObjectId, TreeStats, ConflictState)],
) -> Vec<(ObjectId, TreeStatsRecord)> {
    let mut cache = TreeCache::new(store);
    for (id, stats, conflict) in entries {
        match conflict {
            ConflictState::Clean => cache.record_clean_subtree(id.clone(), *stats),
            ConflictState::Conflicted => {
                cache.record_computed_stats(id.clone(), Some(*stats));
                cache.record_conflicted_subtree(id.clone());
            }
            ConflictState::Unknown => cache.record_computed_stats(id.clone(), Some(*stats)),
        }
    }
    cache.take_dirty_records()
}

#[test]
fn small_persist_on_full_cache_appends_small_journal_without_rewriting_base() {
    const FULL_CACHE_ENTRIES: usize = 65_536;

    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let base_path = TreeStatsIndex::path(&repo);
    let journal_path = repo.dir().join(TREE_STATS_CACHE_JOURNAL_FILE);

    let mut base = TreeStatsIndex::new(FULL_CACHE_ENTRIES);
    for i in 0..u32::try_from(FULL_CACHE_ENTRIES).unwrap() {
        base.insert_with_conflict(
            make_id(i),
            make_stats(usize::try_from(i).unwrap(), 3, true),
            ConflictState::Clean,
        );
    }
    base.save(&repo);
    assert!(base_path.is_file());
    assert!(!journal_path.exists());

    let base_len_before = fs::metadata(&base_path).unwrap().len();
    let base_mtime_before = fs::metadata(&base_path).unwrap().modified().unwrap();
    let base_crc_before = pqvcs_kernel::crc32c(&fs::read(&base_path).unwrap());

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let delta1 = record_from_cache(
        &store,
        &[
            (
                make_id(100_001),
                make_stats(42, 2, true),
                ConflictState::Clean,
            ),
            (
                make_id(100_002),
                make_stats(43, 4, false),
                ConflictState::Unknown,
            ),
            (
                make_id(100_003),
                make_stats(44, 5, true),
                ConflictState::Conflicted,
            ),
        ],
    );
    TreeStatsIndex::persist_records(&repo, &delta1);

    // Base snapshot must remain completely untouched; journal must be < 1 KiB.
    assert!(journal_path.is_file());
    let journal_len_1 = fs::metadata(&journal_path).unwrap().len();
    assert!(
        journal_len_1 < 1024,
        "expected small delta journal < 1 KiB, got {journal_len_1} bytes"
    );
    assert_eq!(fs::metadata(&base_path).unwrap().len(), base_len_before);
    assert_eq!(
        fs::metadata(&base_path).unwrap().modified().unwrap(),
        base_mtime_before
    );
    assert_eq!(
        pqvcs_kernel::crc32c(&fs::read(&base_path).unwrap()),
        base_crc_before
    );

    // Second small persist appends a second frame without touching base.
    let delta2 = record_from_cache(
        &store,
        &[(
            make_id(100_004),
            make_stats(45, 2, true),
            ConflictState::Clean,
        )],
    );
    TreeStatsIndex::persist_records(&repo, &delta2);
    let journal_len_2 = fs::metadata(&journal_path).unwrap().len();
    assert!(journal_len_2 > journal_len_1 && journal_len_2 < 1024);
    assert_eq!(
        pqvcs_kernel::crc32c(&fs::read(&base_path).unwrap()),
        base_crc_before
    );

    // Both TreeStatsIndex::load and TreeCache::load_local_stats observe all entries.
    let mut loaded_index = TreeStatsIndex::load(&repo);
    assert_eq!(loaded_index.len(), FULL_CACHE_ENTRIES);
    assert_eq!(
        loaded_index.get(&make_id(100_001)),
        Some(make_stats(42, 2, true))
    );
    assert_eq!(
        loaded_index.get_conflict_state(&make_id(100_001)),
        Some(ConflictState::Clean)
    );
    assert_eq!(
        loaded_index.get(&make_id(100_002)),
        Some(make_stats(43, 4, false))
    );
    assert_eq!(
        loaded_index.get(&make_id(100_003)),
        Some(make_stats(44, 5, true))
    );
    assert_eq!(
        loaded_index.get_conflict_state(&make_id(100_003)),
        Some(ConflictState::Conflicted)
    );
    assert_eq!(
        loaded_index.get(&make_id(100_004)),
        Some(make_stats(45, 2, true))
    );
    // The 4 oldest base entries (0..4) were evicted by the 4 new journal entries.
    assert_eq!(loaded_index.get(&make_id(0)), None);
    assert_eq!(loaded_index.get(&make_id(3)), None);
    assert_eq!(loaded_index.get(&make_id(4)), Some(make_stats(4, 3, true)));

    let mut cache = TreeCache::new(&store);
    cache.load_local_stats(&repo);
    assert!(cache.take_dirty_records().is_empty());
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_id(100_001)),
        Some(make_stats(42, 2, true))
    );
    assert_eq!(
        cache.cached_root_stats(&make_id(100_002)),
        Some(make_stats(43, 4, false))
    );
    assert!(cache.is_conflicted_subtree(&make_id(100_003)));
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_id(100_004)),
        Some(make_stats(45, 2, true))
    );
    // Lazy point lookup serves valid base entries without hydrating all 65,536
    // records into memory (full-index LRU eviction is verified on `loaded_index` above).
    assert_eq!(
        cache.cached_root_stats(&make_id(0)),
        Some(make_stats(0, 3, true))
    );
    assert_eq!(
        cache.cached_root_stats(&make_id(4)),
        Some(make_stats(4, 3, true))
    );
}

#[test]
fn journal_replay_matches_full_atomic_rewrite_for_merges_conflicts_and_lru_order() {
    let dir_journal = TestDir::new();
    let dir_atomic = TestDir::new();
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // Seed identical base snapshots with 4 entries.
    let mut base = TreeStatsIndex::new(16);
    base.insert_with_conflict(make_id(1), make_stats(10, 2, true), ConflictState::Clean);
    base.insert_with_conflict(make_id(2), make_stats(20, 6, false), ConflictState::Clean);
    base.insert_with_conflict(make_id(3), make_stats(30, 3, true), ConflictState::Unknown);
    base.insert_with_conflict(
        make_id(4),
        make_stats(40, 4, true),
        ConflictState::Conflicted,
    );
    base.save_to(&dir_journal.0);
    base.save_to(&dir_atomic.0);

    let mut atomic_index = base;

    let steps: Vec<Vec<(ObjectId, TreeStats, ConflictState)>> = vec![
        // Step 1: refresh id(1) with upper-bound depth & Unknown conflict -> must keep exact depth & Clean, and bump LRU recency.
        vec![(make_id(1), make_stats(10, 9, false), ConflictState::Unknown)],
        // Step 2: tighten id(2) from upper-bound to exact depth with Unknown conflict -> must tighten depth & keep Clean.
        vec![(make_id(2), make_stats(20, 3, true), ConflictState::Unknown)],
        // Step 3: mark id(3) Clean and add new id(5).
        vec![
            (make_id(3), make_stats(30, 3, true), ConflictState::Clean),
            (make_id(5), make_stats(50, 5, false), ConflictState::Unknown),
        ],
    ];

    for step in &steps {
        let recs = record_from_cache(&store, step);
        TreeStatsIndex::persist_records_to(&dir_journal.0, &recs);
        for (id, stats, conflict) in step {
            atomic_index.insert_with_conflict(id.clone(), *stats, *conflict);
        }
        atomic_index.save_to(&dir_atomic.0);
    }

    assert!(dir_journal.0.join(TREE_STATS_CACHE_JOURNAL_FILE).is_file());
    assert!(!dir_atomic.0.join(TREE_STATS_CACHE_JOURNAL_FILE).exists());

    // Compare full load (cap=16) and exact LRU eviction order (cap=5 + 2 new inserts).
    let mut j_idx = TreeStatsIndex::load_from(&dir_journal.0.join(TREE_STATS_CACHE_FILE), 5);
    let mut a_idx = TreeStatsIndex::load_from(&dir_atomic.0.join(TREE_STATS_CACHE_FILE), 5);
    assert_eq!(j_idx.len(), a_idx.len());
    for id_num in 1..=5u32 {
        let id = make_id(id_num);
        assert_eq!(
            j_idx.get(&id),
            a_idx.get(&id),
            "stats mismatch for id({id_num})"
        );
        assert_eq!(
            j_idx.get_conflict_state(&id),
            a_idx.get_conflict_state(&id),
            "conflict mismatch for id({id_num})"
        );
    }

    // Re-load fresh without touching LRU via `get` and verify inserting 2 new keys
    // evicts the exact same oldest entries (`id(4)` then `id(1)`) in both.
    let mut j_lru = TreeStatsIndex::load_from(&dir_journal.0.join(TREE_STATS_CACHE_FILE), 5);
    let mut a_lru = TreeStatsIndex::load_from(&dir_atomic.0.join(TREE_STATS_CACHE_FILE), 5);
    for extra in [6u32, 7u32] {
        j_lru.insert(make_id(extra), make_stats(extra as usize * 10, 2, true));
        a_lru.insert(make_id(extra), make_stats(extra as usize * 10, 2, true));
    }
    for id_num in 1..=7u32 {
        let id = make_id(id_num);
        assert_eq!(
            j_lru.get(&id),
            a_lru.get(&id),
            "post-eviction LRU mismatch for id({id_num})"
        );
        assert_eq!(
            j_lru.get_conflict_state(&id),
            a_lru.get_conflict_state(&id),
            "post-eviction conflict mismatch for id({id_num})"
        );
    }
    assert_eq!(
        j_lru.get(&make_id(4)),
        None,
        "id(4) should be evicted first"
    );
    assert_eq!(
        j_lru.get(&make_id(1)),
        None,
        "id(1) should be evicted second"
    );
    assert!(j_lru.get(&make_id(2)).is_some());

    // Compare TreeCache::load_local_stats_from against full atomic rewrite (values + LRU order).
    let mut j_cache = TreeCache::with_max_entries(&store, 5);
    j_cache.load_local_stats_from(&dir_journal.0.join(TREE_STATS_CACHE_FILE));
    let mut a_cache = TreeCache::with_max_entries(&store, 5);
    a_cache.load_local_stats_from(&dir_atomic.0.join(TREE_STATS_CACHE_FILE));
    for extra in [6u32, 7u32] {
        j_cache.seed_stats(make_id(extra), make_stats(extra as usize * 10, 2, true));
        a_cache.seed_stats(make_id(extra), make_stats(extra as usize * 10, 2, true));
    }
    for id_num in 1..=7u32 {
        let id = make_id(id_num);
        assert_eq!(
            j_cache.cached_root_stats(&id),
            a_cache.cached_root_stats(&id),
            "TreeCache stats mismatch for id({id_num})"
        );
        assert_eq!(
            j_cache.cached_clean_subtree_stats(&id),
            a_cache.cached_clean_subtree_stats(&id),
            "TreeCache clean mismatch for id({id_num})"
        );
        assert_eq!(
            j_cache.is_conflicted_subtree(&id),
            a_cache.is_conflicted_subtree(&id),
            "TreeCache conflicted mismatch for id({id_num})"
        );
    }
}

#[test]
fn truncated_or_corrupted_journal_tail_preserves_prior_frames_and_compacts_on_next_write() {
    let dir = TestDir::new();
    let base_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let journal_path = dir.0.join(TREE_STATS_CACHE_JOURNAL_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut base = TreeStatsIndex::new(64);
    base.insert_with_conflict(make_id(1), make_stats(10, 2, true), ConflictState::Clean);
    base.save_to(&dir.0);

    for n in 2..=4u32 {
        let recs = record_from_cache(
            &store,
            &[(
                make_id(n),
                make_stats(n as usize * 10, 2, true),
                ConflictState::Clean,
            )],
        );
        TreeStatsIndex::persist_records_to(&dir.0, &recs);
    }
    let intact_journal = fs::read(&journal_path).unwrap();

    // 1. Truncate last frame by 5 bytes: base + frames 2 and 3 survive, frame 4 is dropped.
    fs::write(&journal_path, &intact_journal[..intact_journal.len() - 5]).unwrap();
    let mut loaded = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(loaded.get(&make_id(1)), Some(make_stats(10, 2, true)));
    assert_eq!(loaded.get(&make_id(2)), Some(make_stats(20, 2, true)));
    assert_eq!(loaded.get(&make_id(3)), Some(make_stats(30, 2, true)));
    assert_eq!(loaded.get(&make_id(4)), None);

    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&base_path);
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_id(3)),
        Some(make_stats(30, 2, true))
    );
    assert_eq!(cache.cached_root_stats(&make_id(4)), None);

    // 2. Flip a byte in the last frame: base + frames 2 and 3 survive, frame 4 is dropped.
    let mut corrupted = intact_journal;
    if let Some(last) = corrupted.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(&journal_path, &corrupted).unwrap();
    let mut loaded2 = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(loaded2.get(&make_id(1)), Some(make_stats(10, 2, true)));
    assert_eq!(loaded2.get(&make_id(2)), Some(make_stats(20, 2, true)));
    assert_eq!(loaded2.get(&make_id(3)), Some(make_stats(30, 2, true)));
    assert_eq!(loaded2.get(&make_id(4)), None);

    // 3. Next persist triggers compaction, removing the damaged journal and keeping 1, 2, 3, and 5.
    let recs5 = record_from_cache(
        &store,
        &[(make_id(5), make_stats(50, 2, true), ConflictState::Clean)],
    );
    TreeStatsIndex::persist_records_to(&dir.0, &recs5);
    assert!(
        !journal_path.exists(),
        "next write after corrupt tail must compact and remove journal"
    );
    let mut compacted = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(compacted.get(&make_id(1)), Some(make_stats(10, 2, true)));
    assert_eq!(compacted.get(&make_id(2)), Some(make_stats(20, 2, true)));
    assert_eq!(compacted.get(&make_id(3)), Some(make_stats(30, 2, true)));
    assert_eq!(compacted.get(&make_id(4)), None);
    assert_eq!(compacted.get(&make_id(5)), Some(make_stats(50, 2, true)));
}

#[test]
fn replacing_or_deleting_base_invalidates_stale_journal() {
    let dir = TestDir::new();
    let base_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let journal_path = dir.0.join(TREE_STATS_CACHE_JOURNAL_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut base_a = TreeStatsIndex::new(64);
    base_a.insert(make_id(1), make_stats(10, 2, true));
    base_a.save_to(&dir.0);

    let stale_recs = record_from_cache(
        &store,
        &[(make_id(99), make_stats(990, 2, true), ConflictState::Clean)],
    );
    TreeStatsIndex::persist_records_to(&dir.0, &stale_recs);
    let saved_journal = fs::read(&journal_path).unwrap();

    // 1. Replace base with a different snapshot B and put the old journal back beside it.
    let mut base_b = TreeStatsIndex::new(64);
    base_b.insert(make_id(2), make_stats(20, 2, true));
    base_b.save_to(&dir.0);
    fs::write(&journal_path, &saved_journal).unwrap();

    let mut loaded = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(loaded.get(&make_id(2)), Some(make_stats(20, 2, true)));
    assert_eq!(
        loaded.get(&make_id(99)),
        None,
        "stale journal bound to superseded base must not be applied"
    );

    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&base_path);
    assert_eq!(
        cache.cached_root_stats(&make_id(2)),
        Some(make_stats(20, 2, true))
    );
    assert_eq!(cache.cached_root_stats(&make_id(99)), None);

    // Next write detects mismatched journal header and compacts cleanly.
    let fresh_recs = record_from_cache(
        &store,
        &[(make_id(3), make_stats(30, 2, true), ConflictState::Clean)],
    );
    TreeStatsIndex::persist_records_to(&dir.0, &fresh_recs);
    assert!(!journal_path.exists());
    let mut after_compact = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(
        after_compact.get(&make_id(2)),
        Some(make_stats(20, 2, true))
    );
    assert_eq!(
        after_compact.get(&make_id(3)),
        Some(make_stats(30, 2, true))
    );
    assert_eq!(after_compact.get(&make_id(99)), None);

    // 2. Deleting base leaves an orphaned journal that is ignored on load and cleaned up on write.
    fs::write(&journal_path, &saved_journal).unwrap();
    fs::remove_file(&base_path).unwrap();
    assert!(TreeStatsIndex::load_from(&base_path, 64).is_empty());

    TreeStatsIndex::persist_records_to(&dir.0, &fresh_recs);
    assert!(base_path.is_file());
    assert!(!journal_path.exists());
    let mut rebuilt = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt.get(&make_id(3)), Some(make_stats(30, 2, true)));
}

#[test]
fn journal_compacts_at_frame_count_and_byte_size_thresholds() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // 1. Frame-count compaction threshold.
    let dir_frames = TestDir::new();
    let base_path = dir_frames.0.join(TREE_STATS_CACHE_FILE);
    let journal_path = dir_frames.0.join(TREE_STATS_CACHE_JOURNAL_FILE);
    let mut base = TreeStatsIndex::new(512);
    base.insert(make_id(0), make_stats(1, 1, true));
    base.save_to(&dir_frames.0);
    let base_bytes_before = fs::read(&base_path).unwrap();

    for i in 1..=u32::try_from(STATS_JOURNAL_MAX_FRAMES).unwrap() {
        let recs = record_from_cache(
            &store,
            &[(
                make_id(i),
                make_stats(i as usize, 2, true),
                ConflictState::Clean,
            )],
        );
        TreeStatsIndex::persist_records_to(&dir_frames.0, &recs);
    }
    assert!(
        journal_path.is_file(),
        "journal should remain active up to STATS_JOURNAL_MAX_FRAMES"
    );
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes_before);

    // One more frame crosses STATS_JOURNAL_MAX_FRAMES and triggers atomic compaction.
    let overflow_id = u32::try_from(STATS_JOURNAL_MAX_FRAMES + 1).unwrap();
    let overflow_recs = record_from_cache(
        &store,
        &[(
            make_id(overflow_id),
            make_stats(overflow_id as usize, 2, true),
            ConflictState::Clean,
        )],
    );
    TreeStatsIndex::persist_records_to(&dir_frames.0, &overflow_recs);
    assert!(
        !journal_path.exists(),
        "crossing frame limit must compact and remove journal"
    );
    let mut loaded = TreeStatsIndex::load_from(&base_path, 512);
    assert_eq!(loaded.len(), STATS_JOURNAL_MAX_FRAMES + 2);
    assert_eq!(
        loaded.get(&make_id(overflow_id)),
        Some(make_stats(overflow_id as usize, 2, true))
    );

    // 2. Byte-size compaction threshold.
    let dir_bytes = TestDir::new();
    let bytes_base_path = dir_bytes.0.join(TREE_STATS_CACHE_FILE);
    let bytes_journal_path = dir_bytes.0.join(TREE_STATS_CACHE_JOURNAL_FILE);
    base.save_to(&dir_bytes.0);

    // Each SHA-384 record is 71 bytes; > STATS_JOURNAL_MAX_BYTES / 71 records forces immediate compaction.
    let large_count = usize::try_from(STATS_JOURNAL_MAX_BYTES / 71).unwrap() + 16;
    let large_batch: Vec<(ObjectId, TreeStats, ConflictState)> = (1..=u32::try_from(large_count)
        .unwrap())
        .map(|i| {
            (
                make_id(i),
                make_stats(i as usize, 2, true),
                ConflictState::Unknown,
            )
        })
        .collect();
    let recs = record_from_cache(&store, &large_batch);
    TreeStatsIndex::persist_records_to(&dir_bytes.0, &recs);
    assert!(
        !bytes_journal_path.exists(),
        "batch exceeding STATS_JOURNAL_MAX_BYTES must compact directly into base"
    );
    let loaded_large = TreeStatsIndex::load_from(&bytes_base_path, 65_536);
    assert_eq!(loaded_large.len(), large_count + 1);
}

#[test]
#[ignore = "manual benchmark for 65,536-entry persist and load latency"]
fn bench_tree_stats_65536() {
    use std::time::Instant;

    const N: usize = 65_536;
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let mut index = TreeStatsIndex::new(N);
    for i in 0..u32::try_from(N).unwrap() {
        index.insert(make_id(i), make_stats(usize::try_from(i).unwrap(), 4, true));
    }
    index.save(&repo);

    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // Measure persist_records (3 dirty records) across 10 iterations.
    let mut persist_us = Vec::new();
    for iter in 0..10u32 {
        let mut c = TreeCache::new(&store);
        for k in 0..3u32 {
            c.record_clean_subtree(
                make_id(2_000_000 + iter * 10 + k),
                make_stats(100 + k as usize, 4, true),
            );
        }
        let recs = c.take_dirty_records();
        let t0 = Instant::now();
        TreeStatsIndex::persist_records(&repo, &recs);
        persist_us.push(t0.elapsed().as_micros());
    }
    persist_us.sort_unstable();

    // Measure load_local_stats on the 65,536-entry cache (+ 10 journal frames).
    let mut load_us = Vec::new();
    for _ in 0..10 {
        let mut cache = TreeCache::new(&store);
        let t0 = Instant::now();
        cache.load_local_stats(&repo);
        load_us.push(t0.elapsed().as_micros());
        assert!(cache.cached_root_stats(&make_id(65_535)).is_some());
    }
    load_us.sort_unstable();

    println!(
        "BENCH persist_records (3 dirty, N=65536): median={} us, min={} us, all={:?}",
        persist_us[persist_us.len() / 2],
        persist_us[0],
        persist_us
    );
    println!(
        "BENCH load_local_stats (N=65536): median={} us, min={} us, all={:?}",
        load_us[load_us.len() / 2],
        load_us[0],
        load_us
    );
}
