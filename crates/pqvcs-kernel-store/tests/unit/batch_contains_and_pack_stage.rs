use std::fs;

use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{ObjectStore, PreparedObject};
use pqvcs_kernel_store::{pack, BatchPackConfig, FsStore};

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
fn fs_store_batch_contains_batch_matches_contains_across_all_object_states() {
    let dir = TestDir::new("batch-contains-batch-parity");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // 1. Published packed object in FsStore (without loose shard dir).
    let (pub_packed_id, pub_packed_bytes) = make_blob(b"published-packed-obj");
    pack::write_pack(
        &store.packs_dir(),
        HashAlgorithm::Sha384,
        vec![(pub_packed_id.clone(), pub_packed_bytes)],
    )
    .unwrap();

    // 2. Existing loose file in FsStore.
    let (loose_id, loose_bytes) = make_blob(b"existing-loose-obj");
    store.put(&loose_bytes).unwrap();

    // 3. Corrupt loose file in FsStore (will be repaired via loose staging in batch).
    let (repaired_loose_id, repaired_loose_bytes) = make_blob(b"repaired-loose-staged-obj");
    store.put(&repaired_loose_bytes).unwrap();
    let corrupt_path = store.object_path(&repaired_loose_id);
    fs::write(&corrupt_path, b"corrupt-loose-payload").unwrap();

    // Start a batch with low pack threshold so we can exercise both in-memory
    // staged objects, loose staged files, and active StreamingPackWriter objects.
    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 4,
        byte_threshold: 1024,
    });

    // Empty and single-item fast paths.
    assert!(batch.contains_batch(&[]).unwrap().is_empty());
    assert_eq!(batch.contains_batch(&[&pub_packed_id]).unwrap(), vec![true]);

    // Stage one in-memory object before promotion.
    let (mem_id, mem_bytes) = make_blob(b"in-memory-staged-obj");
    batch.put(&mem_bytes).unwrap();

    // Stage a batch of objects that promotes to StreamingPackWriter while also
    // repairing the corrupt loose object (which goes to `staged_paths`).
    let mut batch_packed_ids = Vec::new();
    let mut batch_packed_slices: Vec<Vec<u8>> = vec![repaired_loose_bytes.clone()];
    for i in 0..8usize {
        let (id, bytes) = make_blob(format!("active-pack-writer-obj-{i}").as_bytes());
        batch_packed_ids.push(id);
        batch_packed_slices.push(bytes);
    }
    let slice_refs: Vec<&[u8]> = batch_packed_slices.iter().map(Vec::as_slice).collect();
    batch.put_batch(&slice_refs).unwrap();

    // Stage one more object post-promotion (lands in `pack_pending`).
    let (pending_id, pending_bytes) = make_blob(b"post-promotion-pack-pending-obj");
    batch.put(&pending_bytes).unwrap();

    // Build a > 16-item mixed query (above PARALLEL_INLINE_THRESHOLD) with
    // duplicates and missing objects.
    let mut query_ids: Vec<ObjectId> = vec![
        pub_packed_id.clone(),
        loose_id.clone(),
        repaired_loose_id.clone(),
        mem_id.clone(),
        pending_id.clone(),
        pub_packed_id.clone(), // duplicate
    ];
    query_ids.extend(batch_packed_ids.iter().cloned());
    for i in 0..40usize {
        let (missing_id, _) = make_blob(format!("missing-batch-probe-{i}").as_bytes());
        query_ids.push(missing_id);
    }
    let query_refs: Vec<&ObjectId> = query_ids.iter().collect();

    let batch_results = batch.contains_batch(&query_refs).unwrap();
    let single_results: Vec<bool> = query_refs
        .iter()
        .map(|id| batch.contains(id).unwrap())
        .collect();
    assert_eq!(
        batch_results, single_results,
        "FsStoreBatch::contains_batch must match FsStoreBatch::contains across all states"
    );

    // Repeat the same batch query: pack_snapshot and missing_dirs caches are
    // now populated, so 0 additional pack dir stats occur.
    let cache = store.pack_cache();
    let dir_stats_before = cache.dir_stat_count();
    let repeat_results = batch.contains_batch(&query_refs).unwrap();
    assert_eq!(repeat_results, single_results);
    assert_eq!(
        cache.dir_stat_count().saturating_sub(dir_stats_before),
        0,
        "repeat contains_batch must reuse cached pack_snapshot"
    );

    batch.finish().unwrap();

    // Verify all staged objects are readable after commit.
    assert_eq!(store.get(&repaired_loose_id).unwrap(), repaired_loose_bytes);
    assert_eq!(store.get(&mem_id).unwrap(), mem_bytes);
    assert_eq!(store.get(&pending_id).unwrap(), pending_bytes);
    for id in &batch_packed_ids {
        assert!(store.contains(id).unwrap());
    }
}

#[test]
fn stage_direct_pack_iter_repairs_corrupt_loose_and_skips_valid_loose_and_packed() {
    let dir = TestDir::new("stage-direct-pack-repair-and-skip");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Valid loose objects on disk.
    let (valid_loose_1, valid_loose_1_bytes) = make_blob(b"valid-loose-1");
    let (valid_loose_2, valid_loose_2_bytes) = make_blob(b"valid-loose-2");
    store.put(&valid_loose_1_bytes).unwrap();
    store.put(&valid_loose_2_bytes).unwrap();

    // Corrupt loose objects on disk (must be repaired via loose staging, not hidden in pack).
    let (corrupt_1, corrupt_1_bytes) = make_blob(b"corrupt-loose-repair-1");
    let (corrupt_2, corrupt_2_bytes) = make_blob(b"corrupt-loose-repair-2");
    store.put(&corrupt_1_bytes).unwrap();
    store.put(&corrupt_2_bytes).unwrap();
    fs::write(store.object_path(&corrupt_1), b"corrupt-bytes-1").unwrap();
    fs::write(store.object_path(&corrupt_2), b"corrupt-bytes-2").unwrap();

    // Valid packed objects in store (no loose file).
    let (packed_1, packed_1_bytes) = make_blob(b"already-packed-1");
    let (packed_2, packed_2_bytes) = make_blob(b"already-packed-2");
    pack::write_pack(
        &store.packs_dir(),
        HashAlgorithm::Sha384,
        vec![
            (packed_1.clone(), packed_1_bytes.clone()),
            (packed_2.clone(), packed_2_bytes.clone()),
        ],
    )
    .unwrap();

    // Brand-new objects (> 16 total items so `try_map_parallel` runs across workers).
    let mut new_objs = Vec::new();
    for i in 0..24usize {
        new_objs.push(make_blob(format!("direct-pack-new-obj-{i}").as_bytes()));
    }

    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 4,
        byte_threshold: 1024,
    });

    // Mix valid loose, corrupt loose, valid packed, duplicates, and new objects
    // through `put_prepared_batch` (which hits `stage_direct_pack_payloads`).
    let mut prepared = vec![
        PreparedObject::new_validated(valid_loose_1.clone(), valid_loose_1_bytes.clone()),
        PreparedObject::new_validated(corrupt_1.clone(), corrupt_1_bytes.clone()),
        PreparedObject::new_validated(packed_1.clone(), packed_1_bytes.clone()),
        PreparedObject::new_validated(corrupt_1.clone(), corrupt_1_bytes.clone()), // duplicate
        PreparedObject::new_validated(valid_loose_2.clone(), valid_loose_2_bytes.clone()),
        PreparedObject::new_validated(corrupt_2.clone(), corrupt_2_bytes.clone()),
        PreparedObject::new_validated(packed_2.clone(), packed_2_bytes.clone()),
    ];
    for (id, bytes) in &new_objs {
        prepared.push(PreparedObject::new_validated(id.clone(), bytes.clone()));
    }

    let returned_ids = batch.put_prepared_batch(prepared).unwrap();
    assert_eq!(returned_ids.len(), 7 + new_objs.len());
    batch.finish().unwrap();

    // Both corrupt loose files must be repaired on disk and readable.
    assert_eq!(store.get(&corrupt_1).unwrap(), corrupt_1_bytes);
    assert_eq!(store.get(&corrupt_2).unwrap(), corrupt_2_bytes);
    assert!(
        store.object_path(&corrupt_1).exists(),
        "repaired loose file 1 must remain as valid loose file on disk"
    );
    assert!(
        store.object_path(&corrupt_2).exists(),
        "repaired loose file 2 must remain as valid loose file on disk"
    );

    // Valid loose and packed objects remain intact and readable.
    assert_eq!(store.get(&valid_loose_1).unwrap(), valid_loose_1_bytes);
    assert_eq!(store.get(&valid_loose_2).unwrap(), valid_loose_2_bytes);
    assert_eq!(store.get(&packed_1).unwrap(), packed_1_bytes);
    assert_eq!(store.get(&packed_2).unwrap(), packed_2_bytes);

    // New objects were written into the direct packfile (no loose files created).
    for (id, bytes) in &new_objs {
        assert_eq!(store.get(id).unwrap(), *bytes);
        assert!(
            !store.object_path(id).exists(),
            "new objects should be packed directly without creating loose files"
        );
    }
}
