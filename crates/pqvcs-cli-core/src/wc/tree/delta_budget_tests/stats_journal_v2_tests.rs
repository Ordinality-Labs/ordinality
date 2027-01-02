use std::fs;

use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::MemoryStore;

use super::stats_journal_tests::{make_id, make_stats, record_from_cache};
use crate::ops::test_support::TestDir;
use crate::wc::tree::stats_journal::{
    encode_frame, encode_header, probe_base_snapshot, BaseSnapshotMeta, JournalHeader,
    STATS_JOURNAL_HEADER_LEN, TREE_STATS_CACHE_JOURNAL_FILE,
};
use crate::wc::tree::{ConflictState, TreeCache, TreeStatsIndex, TREE_STATS_CACHE_FILE};

#[test]
fn v2_header_mismatch_corrupt_header_and_legacy_v1_compact_cleanly() {
    let dir = TestDir::new();
    let base_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let journal_path = dir.0.join(TREE_STATS_CACHE_JOURNAL_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut base = TreeStatsIndex::new(64);
    base.insert_with_conflict(make_id(1), make_stats(10, 2, true), ConflictState::Clean);
    base.save_to(&dir.0);
    let base_meta = probe_base_snapshot(&base_path).unwrap();

    // Append 2 delta frames and verify v2 header magic and fields.
    for n in 2..=3u32 {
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
    let intact = fs::read(&journal_path).unwrap();
    assert_eq!(&intact[..8], b"ORDTSJ\x00\x02");
    assert_eq!(u32::from_le_bytes(intact[20..24].try_into().unwrap()), 2);
    assert_eq!(
        u64::from_le_bytes(intact[24..32].try_into().unwrap()),
        intact.len() as u64
    );

    // 1. Corrupt header CRC32C -> load degrades to base, next write compacts.
    let mut bad_crc = intact.clone();
    bad_crc[36] ^= 0xFF;
    fs::write(&journal_path, &bad_crc).unwrap();
    let mut loaded = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(loaded.get(&make_id(1)), Some(make_stats(10, 2, true)));
    assert_eq!(loaded.get(&make_id(2)), None);
    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&base_path);
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_id(1)),
        Some(make_stats(10, 2, true))
    );
    assert_eq!(cache.cached_root_stats(&make_id(2)), None);

    let recs4 = record_from_cache(
        &store,
        &[(make_id(4), make_stats(40, 2, true), ConflictState::Clean)],
    );
    TreeStatsIndex::persist_records_to(&dir.0, &recs4);
    assert!(!journal_path.exists());
    let mut after_bad_crc = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(
        after_bad_crc.get(&make_id(4)),
        Some(make_stats(40, 2, true))
    );

    // 2. Valid header CRC32C but mismatched base_crc32c -> ignored on load, compacts on write.
    let base_meta_2 = probe_base_snapshot(&base_path).unwrap();
    let frame5 = encode_frame(&record_from_cache(
        &store,
        &[(make_id(5), make_stats(50, 2, true), ConflictState::Clean)],
    ))
    .unwrap();
    let mismatched_hdr = encode_header(JournalHeader {
        base: BaseSnapshotMeta {
            len: base_meta_2.len,
            crc32c: base_meta_2.crc32c ^ 0xDEAD_BEEF,
        },
        frame_count: 1,
        valid_end_offset: (STATS_JOURNAL_HEADER_LEN + frame5.len()) as u64,
        last_frame_len: u32::try_from(frame5.len()).unwrap(),
    });
    let mut mismatched = mismatched_hdr.to_vec();
    mismatched.extend_from_slice(&frame5);
    fs::write(&journal_path, &mismatched).unwrap();

    let mut loaded_mismatch = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(loaded_mismatch.get(&make_id(5)), None);
    let recs6 = record_from_cache(
        &store,
        &[(make_id(6), make_stats(60, 2, true), ConflictState::Clean)],
    );
    TreeStatsIndex::persist_records_to(&dir.0, &recs6);
    assert!(!journal_path.exists());
    let mut after_mismatch = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(
        after_mismatch.get(&make_id(6)),
        Some(make_stats(60, 2, true))
    );
    assert_eq!(after_mismatch.get(&make_id(5)), None);

    // 3. Legacy v1 journal (b"ORDTSJ\x00\x01") compacts cleanly on first write.
    let base_meta_3 = probe_base_snapshot(&base_path).unwrap();
    assert_ne!(base_meta_3, base_meta);
    let mut v1_hdr = [0u8; 24];
    v1_hdr[..8].copy_from_slice(b"ORDTSJ\x00\x01");
    v1_hdr[8..16].copy_from_slice(&base_meta_3.len.to_le_bytes());
    v1_hdr[16..20].copy_from_slice(&base_meta_3.crc32c.to_le_bytes());
    let v1_crc = pqvcs_kernel::crc32c(&v1_hdr[..20]);
    v1_hdr[20..24].copy_from_slice(&v1_crc.to_le_bytes());
    let mut v1_journal = v1_hdr.to_vec();
    v1_journal.extend_from_slice(&frame5);
    fs::write(&journal_path, &v1_journal).unwrap();

    let recs7 = record_from_cache(
        &store,
        &[(make_id(7), make_stats(70, 2, true), ConflictState::Clean)],
    );
    TreeStatsIndex::persist_records_to(&dir.0, &recs7);
    assert!(
        !journal_path.exists(),
        "legacy v1 journal must compact and be removed on first write"
    );
    let mut after_v1 = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(after_v1.get(&make_id(1)), Some(make_stats(10, 2, true)));
    assert_eq!(after_v1.get(&make_id(6)), Some(make_stats(60, 2, true)));
    assert_eq!(after_v1.get(&make_id(7)), Some(make_stats(70, 2, true)));
}

#[test]
fn v2_offset_and_last_frame_len_mismatch_trigger_compaction() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // 1. valid_end_offset mismatch with valid header CRC32C -> triggers compaction.
    let dir1 = TestDir::new();
    let base_path_1 = dir1.0.join(TREE_STATS_CACHE_FILE);
    let journal_path_1 = dir1.0.join(TREE_STATS_CACHE_JOURNAL_FILE);
    let mut base = TreeStatsIndex::new(64);
    base.insert_with_conflict(make_id(1), make_stats(10, 2, true), ConflictState::Clean);
    base.save_to(&dir1.0);
    let base_meta_1 = probe_base_snapshot(&base_path_1).unwrap();

    for n in 2..=3u32 {
        let recs = record_from_cache(
            &store,
            &[(
                make_id(n),
                make_stats(n as usize * 10, 2, true),
                ConflictState::Clean,
            )],
        );
        TreeStatsIndex::persist_records_to(&dir1.0, &recs);
    }
    let mut bytes = fs::read(&journal_path_1).unwrap();
    let last_frame_len = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    let bad_offset_hdr = encode_header(JournalHeader {
        base: base_meta_1,
        frame_count: 2,
        valid_end_offset: (bytes.len() as u64) - 4,
        last_frame_len,
    });
    bytes[..40].copy_from_slice(&bad_offset_hdr);
    fs::write(&journal_path_1, &bytes).unwrap();

    let recs4 = record_from_cache(
        &store,
        &[(make_id(4), make_stats(40, 2, true), ConflictState::Clean)],
    );
    TreeStatsIndex::persist_records_to(&dir1.0, &recs4);
    assert!(
        !journal_path_1.exists(),
        "valid_end_offset mismatch must trigger compaction"
    );
    let mut loaded1 = TreeStatsIndex::load_from(&base_path_1, 64);
    for n in 1..=4u32 {
        assert_eq!(
            loaded1.get(&make_id(n)),
            Some(make_stats(n as usize * 10, 2, true))
        );
    }

    // 2. last_frame_len mismatch with valid header CRC32C and valid_end_offset -> triggers compaction.
    let dir2 = TestDir::new();
    let base_path_2 = dir2.0.join(TREE_STATS_CACHE_FILE);
    let journal_path_2 = dir2.0.join(TREE_STATS_CACHE_JOURNAL_FILE);
    base.save_to(&dir2.0);
    let base_meta_2 = probe_base_snapshot(&base_path_2).unwrap();

    for n in 2..=3u32 {
        let recs = record_from_cache(
            &store,
            &[(
                make_id(n),
                make_stats(n as usize * 10, 2, true),
                ConflictState::Clean,
            )],
        );
        TreeStatsIndex::persist_records_to(&dir2.0, &recs);
    }
    let mut bytes2 = fs::read(&journal_path_2).unwrap();
    let bad_last_len_hdr = encode_header(JournalHeader {
        base: base_meta_2,
        frame_count: 2,
        valid_end_offset: bytes2.len() as u64,
        last_frame_len: last_frame_len.saturating_sub(2),
    });
    bytes2[..40].copy_from_slice(&bad_last_len_hdr);
    fs::write(&journal_path_2, &bytes2).unwrap();

    TreeStatsIndex::persist_records_to(&dir2.0, &recs4);
    assert!(
        !journal_path_2.exists(),
        "last_frame_len mismatch must fail tail CRC verification and trigger compaction"
    );
    let mut loaded2 = TreeStatsIndex::load_from(&base_path_2, 64);
    for n in 1..=4u32 {
        assert_eq!(
            loaded2.get(&make_id(n)),
            Some(make_stats(n as usize * 10, 2, true))
        );
    }
}

#[test]
fn crash_before_header_update_preserves_appended_frame_and_compacts_on_next_write() {
    let dir = TestDir::new();
    let base_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let journal_path = dir.0.join(TREE_STATS_CACHE_JOURNAL_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut base = TreeStatsIndex::new(64);
    base.insert_with_conflict(make_id(1), make_stats(10, 2, true), ConflictState::Clean);
    base.save_to(&dir.0);

    // Append frame 1 and capture the pre-frame-2 header.
    let recs2 = record_from_cache(
        &store,
        &[(make_id(2), make_stats(20, 2, true), ConflictState::Clean)],
    );
    TreeStatsIndex::persist_records_to(&dir.0, &recs2);
    let hdr_after_frame_1 = fs::read(&journal_path).unwrap()[..40].to_vec();

    // Append frame 2, then restore the pre-frame-2 header to simulate a crash
    // between frame append and in-place header update.
    let recs3 = record_from_cache(
        &store,
        &[(
            make_id(3),
            make_stats(30, 3, true),
            ConflictState::Conflicted,
        )],
    );
    TreeStatsIndex::persist_records_to(&dir.0, &recs3);
    let mut crashed = fs::read(&journal_path).unwrap();
    crashed[..40].copy_from_slice(&hdr_after_frame_1);
    fs::write(&journal_path, &crashed).unwrap();

    // Both TreeStatsIndex::load_from and TreeCache::load_local_stats_from must
    // replay frame 2 even though the v2 header still reflects frame_count == 1.
    let mut loaded = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(loaded.get(&make_id(1)), Some(make_stats(10, 2, true)));
    assert_eq!(loaded.get(&make_id(2)), Some(make_stats(20, 2, true)));
    assert_eq!(loaded.get(&make_id(3)), Some(make_stats(30, 3, true)));
    assert_eq!(
        loaded.get_conflict_state(&make_id(3)),
        Some(ConflictState::Conflicted)
    );

    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&base_path);
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_id(2)),
        Some(make_stats(20, 2, true))
    );
    assert_eq!(
        cache.cached_root_stats(&make_id(3)),
        Some(make_stats(30, 3, true))
    );
    assert!(cache.is_conflicted_subtree(&make_id(3)));

    // Next write detects valid_end_offset != file_len, compacts cleanly, and preserves 1, 2, 3, 4.
    let recs4 = record_from_cache(
        &store,
        &[(make_id(4), make_stats(40, 2, true), ConflictState::Clean)],
    );
    TreeStatsIndex::persist_records_to(&dir.0, &recs4);
    assert!(
        !journal_path.exists(),
        "crash-before-header-update state must compact on next persist"
    );
    let mut compacted = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(compacted.get(&make_id(1)), Some(make_stats(10, 2, true)));
    assert_eq!(compacted.get(&make_id(2)), Some(make_stats(20, 2, true)));
    assert_eq!(compacted.get(&make_id(3)), Some(make_stats(30, 3, true)));
    assert_eq!(
        compacted.get_conflict_state(&make_id(3)),
        Some(ConflictState::Conflicted)
    );
    assert_eq!(compacted.get(&make_id(4)), Some(make_stats(40, 2, true)));
}

#[test]
fn single_pass_base_decode_rolls_back_on_corrupt_record() {
    let dir = TestDir::new();
    let base_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut base = TreeStatsIndex::new(64);
    base.insert_with_conflict(make_id(1), make_stats(10, 2, true), ConflictState::Clean);
    base.insert_with_conflict(make_id(2), make_stats(20, 3, true), ConflictState::Clean);
    base.save_to(&dir.0);

    // Corrupt the conflict tag (last byte before trailing CRC32C) of record 2
    // and recompute the file CRC32C so CRC32C and magic pass while record 2 fails decoding.
    let mut bytes = fs::read(&base_path).unwrap();
    let body_len = bytes.len() - 4;
    bytes[body_len - 1] = 0x7F;
    let new_crc = pqvcs_kernel::crc32c(&bytes[..body_len]);
    bytes[body_len..].copy_from_slice(&new_crc.to_le_bytes());
    fs::write(&base_path, &bytes).unwrap();

    // TreeStatsIndex::load_from must discard record 1 and return an empty index.
    let loaded = TreeStatsIndex::load_from(&base_path, 64);
    assert!(loaded.is_empty());

    // Empty TreeCache must remain empty (no partial leak of record 1).
    let mut empty_cache = TreeCache::new(&store);
    empty_cache.load_local_stats_from(&base_path);
    assert_eq!(empty_cache.cached_root_stats(&make_id(1)), None);
    assert_eq!(empty_cache.cached_clean_subtree_stats(&make_id(1)), None);

    // Pre-seeded TreeCache must preserve existing entries and roll back record 1.
    let mut seeded_cache = TreeCache::new(&store);
    seeded_cache.seed_clean_subtree(make_id(999), make_stats(99, 1, true));
    seeded_cache.load_local_stats_from(&base_path);
    assert_eq!(
        seeded_cache.cached_clean_subtree_stats(&make_id(999)),
        Some(make_stats(99, 1, true))
    );
    assert_eq!(seeded_cache.cached_root_stats(&make_id(1)), None);
}

#[test]
fn replay_journal_frame_with_trailing_bytes_or_corrupt_record_is_atomic() {
    let dir = TestDir::new();
    let base_path = dir.0.join(TREE_STATS_CACHE_FILE);
    let journal_path = dir.0.join(TREE_STATS_CACHE_JOURNAL_FILE);
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut base = TreeStatsIndex::new(64);
    base.insert_with_conflict(make_id(1), make_stats(10, 2, true), ConflictState::Clean);
    base.save_to(&dir.0);
    let base_meta = probe_base_snapshot(&base_path).unwrap();

    let frame1 = encode_frame(&record_from_cache(
        &store,
        &[(make_id(2), make_stats(20, 2, true), ConflictState::Clean)],
    ))
    .unwrap();

    // Build frame 2 with 2 records, then corrupt record 2's conflict tag and re-sign frame CRC32C.
    let mut bad_record_frame = encode_frame(&record_from_cache(
        &store,
        &[
            (make_id(3), make_stats(30, 2, true), ConflictState::Clean),
            (make_id(4), make_stats(40, 2, true), ConflictState::Clean),
        ],
    ))
    .unwrap();
    let body_len = bad_record_frame.len() - 4;
    bad_record_frame[body_len - 1] = 0x7F;
    let crc = pqvcs_kernel::crc32c(&bad_record_frame[..body_len]);
    bad_record_frame[body_len..].copy_from_slice(&crc.to_le_bytes());

    let total_len = STATS_JOURNAL_HEADER_LEN + frame1.len() + bad_record_frame.len();
    let hdr = encode_header(JournalHeader {
        base: base_meta,
        frame_count: 2,
        valid_end_offset: total_len as u64,
        last_frame_len: u32::try_from(bad_record_frame.len()).unwrap(),
    });
    let mut journal = hdr.to_vec();
    journal.extend_from_slice(&frame1);
    journal.extend_from_slice(&bad_record_frame);
    fs::write(&journal_path, &journal).unwrap();

    let mut loaded = TreeStatsIndex::load_from(&base_path, 64);
    assert_eq!(loaded.get(&make_id(1)), Some(make_stats(10, 2, true)));
    assert_eq!(loaded.get(&make_id(2)), Some(make_stats(20, 2, true)));
    assert_eq!(
        loaded.get(&make_id(3)),
        None,
        "record 1 of a malformed frame must not be partially applied"
    );
    assert_eq!(loaded.get(&make_id(4)), None);

    // Also verify a frame with trailing bytes after its declared count is rejected atomically.
    let mut trailing_frame = encode_frame(&record_from_cache(
        &store,
        &[(make_id(5), make_stats(50, 2, true), ConflictState::Clean)],
    ))
    .unwrap();
    let old_body_len = trailing_frame.len() - 4;
    let mut payload_plus_extra = trailing_frame[4..old_body_len].to_vec();
    payload_plus_extra.push(0xAA);
    let new_payload_len = u32::try_from(payload_plus_extra.len()).unwrap();
    trailing_frame.clear();
    trailing_frame.extend_from_slice(&new_payload_len.to_le_bytes());
    trailing_frame.extend_from_slice(&payload_plus_extra);
    let trailing_crc = pqvcs_kernel::crc32c(&trailing_frame);
    trailing_frame.extend_from_slice(&trailing_crc.to_le_bytes());

    let total_len_2 = STATS_JOURNAL_HEADER_LEN + frame1.len() + trailing_frame.len();
    let hdr2 = encode_header(JournalHeader {
        base: base_meta,
        frame_count: 2,
        valid_end_offset: total_len_2 as u64,
        last_frame_len: u32::try_from(trailing_frame.len()).unwrap(),
    });
    let mut journal2 = hdr2.to_vec();
    journal2.extend_from_slice(&frame1);
    journal2.extend_from_slice(&trailing_frame);
    fs::write(&journal_path, &journal2).unwrap();

    let mut cache = TreeCache::new(&store);
    cache.load_local_stats_from(&base_path);
    assert_eq!(
        cache.cached_clean_subtree_stats(&make_id(2)),
        Some(make_stats(20, 2, true))
    );
    assert_eq!(
        cache.cached_root_stats(&make_id(5)),
        None,
        "frame with trailing bytes must not emit its decoded records"
    );
}
