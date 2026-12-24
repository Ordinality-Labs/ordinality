use super::*;
use crate::store::test_dir::TestDir;

fn encoded_blob(payload: &[u8]) -> Vec<u8> {
    use crate::encoding::Canonical;
    crate::object::Blob {
        content: payload.to_vec(),
    }
    .encode()
    .unwrap()
}

#[test]
fn get_batch_shares_one_pack_snapshot_and_discovers_external_pack_on_miss() {
    let dir = TestDir::new("fs-get-batch-shared-snapshot");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let pack_count = 4usize;
    let mut all_ids = Vec::new();
    let mut all_bytes = Vec::new();
    for p in 0..pack_count {
        let mut pack_ids = Vec::new();
        for i in 0..5 {
            let bytes = encoded_blob(format!("shared-snap-p{p}-i{i}").as_bytes());
            let id = store.put(&bytes).unwrap();
            pack_ids.push(id.clone());
            all_ids.push(id);
            all_bytes.push(bytes);
        }
        store.pack_objects(&pack_ids).unwrap();
        store.remove_loose_objects(&pack_ids).unwrap();
    }

    // Warm the pack cache once.
    let id_refs: Vec<&ObjectId> = all_ids.iter().collect();
    assert_eq!(store.get_batch(&id_refs).unwrap(), all_bytes);

    // FsStore::get_batch captures 1 snapshot and stats only packs_dir + P .idx files (1 + P).
    store.pack_cache().reset_metadata_stats();
    assert_eq!(store.get_batch(&id_refs).unwrap(), all_bytes);
    assert_eq!(store.pack_cache().snapshot_call_count(), 1);
    assert_eq!(
        store.pack_cache().metadata_stat_paths().len(),
        1 + pack_count,
        "FsStore::get_batch should execute 1 + P metadata stats per batch"
    );
    assert_eq!(store.pack_cache().metadata_stats_while_read_locked(), 0);

    // FsStoreBatch::get_batch with a mix of staged, loose, and packed objects also
    // captures 1 snapshot and executes 1 + P metadata stats.
    let loose_bytes = encoded_blob(b"batch-mixed-loose");
    let loose_id = store.put(&loose_bytes).unwrap();
    let batch = store.batch();
    let staged_bytes = encoded_blob(b"batch-mixed-staged");
    let staged_id = batch.put(&staged_bytes).unwrap();

    let mut mixed_ids: Vec<&ObjectId> = all_ids.iter().collect();
    mixed_ids.push(&loose_id);
    mixed_ids.push(&staged_id);
    let mut mixed_expected = all_bytes.clone();
    mixed_expected.push(loose_bytes);
    mixed_expected.push(staged_bytes);

    store.pack_cache().reset_metadata_stats();
    assert_eq!(batch.get_batch(&mixed_ids).unwrap(), mixed_expected);
    assert_eq!(store.pack_cache().snapshot_call_count(), 1);
    assert_eq!(
        store.pack_cache().metadata_stat_paths().len(),
        1 + pack_count,
        "FsStoreBatch::get_batch should execute 1 + P metadata stats per batch"
    );
    assert_eq!(store.pack_cache().metadata_stats_while_read_locked(), 0);

    // Stale snapshot miss still discovers an externally published pack via PackCache::get fallback.
    let stale_snapshot = store.pack_index_snapshot().unwrap();
    let external = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let ext_bytes = encoded_blob(b"externally-published-after-snapshot");
    let ext_id = external.put(&ext_bytes).unwrap();
    external
        .pack_objects(std::slice::from_ref(&ext_id))
        .unwrap();
    external
        .remove_loose_objects(std::slice::from_ref(&ext_id))
        .unwrap();

    assert!(stale_snapshot.lookup(&ext_id).unwrap().is_none());
    assert_eq!(
        store.get_with_snapshot(&ext_id, &stale_snapshot).unwrap(),
        ext_bytes
    );

    // Both FsStore::get_batch and FsStoreBatch::get_batch also read the externally published object.
    let mut with_ext_ids: Vec<&ObjectId> = all_ids.iter().collect();
    with_ext_ids.push(&ext_id);
    let mut with_ext_expected = all_bytes.clone();
    with_ext_expected.push(ext_bytes);
    assert_eq!(store.get_batch(&with_ext_ids).unwrap(), with_ext_expected);
    assert_eq!(batch.get_batch(&with_ext_ids).unwrap(), with_ext_expected);
}
