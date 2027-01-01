use std::fs;

use crate::test_dir::TestDir;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::pack;
use pqvcs_kernel_store::FsStore;

fn make_blob(content: &[u8]) -> (ObjectId, Vec<u8>) {
    let encoded = Blob {
        content: content.to_vec(),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
    (id, encoded)
}

#[test]
fn fs_store_contains_and_snapshot_misses_probe_merged_index_once_and_discover_external_pack() {
    let dir = TestDir::new("pack-cache-miss-probes-fs");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Populate two packs and remove loose files so pack cache is warm and non-empty.
    for p in 0..2usize {
        let mut pack_ids = Vec::new();
        for i in 0..8usize {
            let (_, bytes) = make_blob(format!("seed-pack-{p}-obj-{i}").as_bytes());
            pack_ids.push(store.put(&bytes).unwrap());
        }
        store.pack_objects(&pack_ids).unwrap();
        store.remove_loose_objects(&pack_ids).unwrap();
    }

    let snapshot = store.pack_index_snapshot().unwrap();
    let cache = store.pack_cache();

    let missing_count: usize = 32;
    let missing_ids: Vec<ObjectId> = (0..missing_count)
        .map(|i| make_blob(format!("unchanged-miss-{i}").as_bytes()).0)
        .collect();

    // 1. Direct `FsStore::contains` misses perform exactly 1 merged-index probe per miss
    //    (down from 4) when `objects/packs/` metadata is unchanged.
    let merged_before = cache.merged_probe_count();
    let dir_before = cache.dir_stat_count();
    let loose_before = store.loose_probe_count();
    for id in &missing_ids {
        assert!(!store.contains(id).unwrap());
    }
    assert_eq!(
        cache.merged_probe_count().saturating_sub(merged_before),
        missing_count
    );
    assert_eq!(
        cache.dir_stat_count().saturating_sub(dir_before),
        missing_count
    );
    assert_eq!(
        store.loose_probe_count().saturating_sub(loose_before),
        missing_count
    );

    // 2. `FsStore::contains_with_snapshot` misses against a fresh snapshot also perform
    //    exactly 1 merged-index probe per miss.
    let merged_before = cache.merged_probe_count();
    let dir_before = cache.dir_stat_count();
    for id in &missing_ids {
        assert!(!store.contains_with_snapshot(id, &snapshot).unwrap());
    }
    assert_eq!(
        cache.merged_probe_count().saturating_sub(merged_before),
        missing_count
    );
    assert_eq!(
        cache.dir_stat_count().saturating_sub(dir_before),
        missing_count
    );

    // 3. `PackCache::contains` misses also perform exactly 1 merged-index probe per miss.
    let merged_before = cache.merged_probe_count();
    let dir_before = cache.dir_stat_count();
    for id in &missing_ids {
        assert!(!cache.contains(id).unwrap());
    }
    assert_eq!(
        cache.merged_probe_count().saturating_sub(merged_before),
        missing_count
    );
    assert_eq!(
        cache.dir_stat_count().saturating_sub(dir_before),
        missing_count
    );

    // 4. External pack publication is still discovered immediately on the next `contains`
    //    and `contains_with_snapshot` calls.
    let (ext_id1, ext_b1) = make_blob(b"external-pack-discovery-1");
    let (ext_id2, ext_b2) = make_blob(b"external-pack-discovery-2");
    pack::write_pack(
        &store.packs_dir(),
        HashAlgorithm::Sha384,
        vec![(ext_id1.clone(), ext_b1), (ext_id2.clone(), ext_b2)],
    )
    .unwrap();

    assert!(store.contains(&ext_id1).unwrap());
    assert!(store.contains_with_snapshot(&ext_id2, &snapshot).unwrap());
}

#[test]
fn fs_store_batch_contains_reuses_pack_snapshot_and_shard_dir_caches() {
    let dir = TestDir::new("pack-cache-miss-probes-batch");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Write a pack directly without creating loose shard directories so all loose
    // shard directories start absent.
    let (packed_id, packed_bytes) = make_blob(b"batch-contains-packed-obj");
    pack::write_pack(
        &store.packs_dir(),
        HashAlgorithm::Sha384,
        vec![(packed_id.clone(), packed_bytes)],
    )
    .unwrap();

    // Put one loose object so one shard directory exists on disk.
    let (loose_id, loose_bytes) = make_blob(b"batch-contains-loose-obj");
    store.put(&loose_bytes).unwrap();
    let loose_shard = store.object_path(&loose_id).parent().unwrap().to_path_buf();

    // Warm the pack cache once.
    let _ = store.pack_index_snapshot().unwrap();
    let cache = store.pack_cache();

    // Collect 64 missing IDs whose shard directories do not exist on disk.
    let mut missing_ids = Vec::new();
    let mut idx = 0usize;
    while missing_ids.len() < 64 {
        let (candidate, _) = make_blob(format!("batch-missing-candidate-{idx}").as_bytes());
        idx = idx.saturating_add(1);
        let candidate_path = store.object_path(&candidate);
        let shard = candidate_path.parent().unwrap();
        if shard != loose_shard {
            missing_ids.push(candidate);
        }
    }

    // Batch 1: N misses trigger at most 1 dir stat total (lazy pack_snapshot init)
    // and 0 loose-file `try_exists()` probes.
    let batch = store.batch();
    let dir_before = cache.dir_stat_count();
    let loose_before = store.loose_probe_count();
    let merged_before = cache.merged_probe_count();
    for id in &missing_ids {
        assert!(!batch.contains(id).unwrap());
    }
    // Repeat the same missing IDs: all shard dirs are now cached in `missing_dirs`.
    for id in &missing_ids {
        assert!(!batch.contains(id).unwrap());
    }
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 1);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 0);
    assert_eq!(
        cache.merged_probe_count().saturating_sub(merged_before),
        missing_ids.len().saturating_mul(2)
    );

    // Packed hit reuses cached `pack_snapshot` with 0 additional dir stats and 0 loose probes.
    let dir_before = cache.dir_stat_count();
    let loose_before = store.loose_probe_count();
    assert!(batch.contains(&packed_id).unwrap());
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 0);

    // Loose hit probes the loose file once with 0 additional dir stats.
    let dir_before = cache.dir_stat_count();
    let loose_before = store.loose_probe_count();
    assert!(batch.contains(&loose_id).unwrap());
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 1);

    // Staged object hit returns true with 0 dir stats, 0 loose probes, and 0 merged probes.
    let (staged_id, staged_bytes) = make_blob(b"batch-contains-staged-obj");
    batch.put(&staged_bytes).unwrap();
    let dir_before = cache.dir_stat_count();
    let loose_before = store.loose_probe_count();
    let merged_before = cache.merged_probe_count();
    assert!(batch.contains(&staged_id).unwrap());
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 0);
    assert_eq!(cache.merged_probe_count().saturating_sub(merged_before), 0);
    batch.finish().unwrap();

    // Batch 2: streaming a multi-megabyte new file through `store_file` on `FsStoreBatch`
    // performs only 1 pack dir stat for the entire batch.
    let mut payload = vec![0u8; 4 << 20];
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    for chunk in payload.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let bytes = state.to_le_bytes();
        let n = chunk.len().min(bytes.len());
        chunk[..n].copy_from_slice(&bytes[..n]);
    }

    let ingest_batch = store.batch();
    let dir_before = cache.dir_stat_count();
    store_file(
        &ingest_batch,
        HashAlgorithm::Sha384,
        &payload,
        &ChunkerParams::default(),
    )
    .unwrap();
    ingest_batch.finish().unwrap();
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 1);
}

#[test]
fn corrupt_pack_index_error_propagates_across_contains_paths() {
    let dir = TestDir::new("pack-cache-miss-probes-corrupt");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let (id, bytes) = make_blob(b"corrupt-pack-contains-target");
    let summary = pack::write_pack(
        &store.packs_dir(),
        HashAlgorithm::Sha384,
        vec![(id.clone(), bytes)],
    )
    .unwrap();

    let mut idx = fs::read(&summary.idx_path).unwrap();
    idx[17] ^= 0x01;
    fs::write(&summary.idx_path, &idx).unwrap();

    assert!(matches!(
        store.contains(&id),
        Err(KernelError::PackIndex { ref path, ref reason })
            if *path == summary.idx_path && !reason.is_empty()
    ));

    let batch = store.batch();
    assert!(matches!(
        batch.contains(&id),
        Err(KernelError::PackIndex { ref path, ref reason })
            if *path == summary.idx_path && !reason.is_empty()
    ));
}
