use super::*;
use crate::test_dir::TestDir;

fn encoded_blob(payload: &[u8]) -> Vec<u8> {
    use pqvcs_kernel::encoding::Canonical;
    pqvcs_kernel::object::Blob {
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

    // FsStore::get_batch captures 1 snapshot, stats only packs_dir (1 dir stat, 0 .idx stats),
    // and executes 0 loose probes for packed objects.
    let cache = store.pack_cache();
    let dir_before = cache.dir_stat_count();
    let idx_before = cache.index_stat_count();
    let total_before = cache.metadata_stat_count();
    let loose_before = store.loose_probe_count();
    assert_eq!(store.get_batch(&id_refs).unwrap(), all_bytes);
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 1);
    assert_eq!(cache.index_stat_count().saturating_sub(idx_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 1);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 0);

    // FsStoreBatch::get_batch with a mix of staged, loose, and packed objects also
    // captures 1 snapshot, executes 1 dir stat and 0 .idx stats, and probes loose storage
    // only for the 1 loose object (0 loose probes for packed or staged objects).
    let loose_bytes = encoded_blob(b"batch-mixed-loose");
    let loose_id = store.put(&loose_bytes).unwrap();
    let batch = store.batch();
    let staged_bytes = encoded_blob(b"batch-mixed-staged");
    let staged_id = batch.put(&staged_bytes).unwrap();

    let mut mixed_ids: Vec<&ObjectId> = all_ids.iter().collect();
    mixed_ids.push(&loose_id);
    mixed_ids.push(&staged_id);
    let mut mixed_expected = all_bytes.clone();
    mixed_expected.push(loose_bytes.clone());
    mixed_expected.push(staged_bytes.clone());

    let dir_before = cache.dir_stat_count();
    let idx_before = cache.index_stat_count();
    let total_before = cache.metadata_stat_count();
    let loose_before = store.loose_probe_count();
    assert_eq!(batch.get_batch(&mixed_ids).unwrap(), mixed_expected);
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 1);
    assert_eq!(cache.index_stat_count().saturating_sub(idx_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 1);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 1);

    // Small mixed batch exercises the inline PackReadSnapshot path in FsStoreBatch::get_batch.
    let small_ids = vec![&all_ids[0], &loose_id, &staged_id];
    let small_expected = vec![all_bytes[0].clone(), loose_bytes, staged_bytes];
    let dir_before = cache.dir_stat_count();
    let loose_before = store.loose_probe_count();
    assert_eq!(batch.get_batch(&small_ids).unwrap(), small_expected);
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 1);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 1);

    // Stale snapshot miss probes the loose path at most once before discovering
    // an externally published pack via PackCache::get fallback.
    let stale_snapshot = cache.read_snapshot().unwrap();
    let external = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let ext_bytes = encoded_blob(b"externally-published-after-snapshot");
    let ext_id = external.put(&ext_bytes).unwrap();
    external
        .pack_objects(std::slice::from_ref(&ext_id))
        .unwrap();
    external
        .remove_loose_objects(std::slice::from_ref(&ext_id))
        .unwrap();

    assert!(stale_snapshot.get(&ext_id).unwrap().is_none());
    let loose_before = store.loose_probe_count();
    assert_eq!(
        store.get_with_snapshot(&ext_id, &stale_snapshot).unwrap(),
        ext_bytes
    );
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 1);

    // Both FsStore::get_batch and FsStoreBatch::get_batch also read the externally published object.
    let mut with_ext_ids: Vec<&ObjectId> = all_ids.iter().collect();
    with_ext_ids.push(&ext_id);
    let mut with_ext_expected = all_bytes.clone();
    with_ext_expected.push(ext_bytes);
    assert_eq!(store.get_batch(&with_ext_ids).unwrap(), with_ext_expected);
    assert_eq!(batch.get_batch(&with_ext_ids).unwrap(), with_ext_expected);
}

#[test]
fn get_with_snapshot_checks_pack_snapshot_before_loose_path() {
    let dir = TestDir::new("fs-get-with-snapshot-pack-first");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let packed_a = encoded_blob(b"pack-first-a");
    let packed_b = encoded_blob(b"pack-first-b");
    let id_a = store.put(&packed_a).unwrap();
    let id_b = store.put(&packed_b).unwrap();
    store.pack_objects(&[id_a.clone(), id_b.clone()]).unwrap();
    store
        .remove_loose_objects(&[id_a.clone(), id_b.clone()])
        .unwrap();

    // Corrupt the loose object path by placing a directory where the loose file
    // would live. If snapshot lookups probed loose paths first, reading would fail
    // with an I/O error instead of returning the verified packed bytes.
    let loose_a = store.object_path(&id_a);
    std::fs::create_dir_all(&loose_a).unwrap();

    let snapshot = store.pack_cache().read_snapshot().unwrap();
    assert_eq!(store.get_with_snapshot(&id_a, &snapshot).unwrap(), packed_a);
    assert_eq!(
        store.get_batch(&[&id_a, &id_b]).unwrap(),
        vec![packed_a.clone(), packed_b.clone()]
    );

    // A loose object absent from the snapshot still falls back cleanly to loose reads.
    let loose_only = encoded_blob(b"loose-fallback-after-snapshot");
    let loose_id = store.put(&loose_only).unwrap();
    assert!(snapshot.get(&loose_id).unwrap().is_none());
    assert_eq!(
        store.get_with_snapshot(&loose_id, &snapshot).unwrap(),
        loose_only
    );
}

#[test]
fn warm_fs_store_get_serves_packed_and_loose_objects_with_zero_dir_stats() {
    let dir = TestDir::new("fs-warm-get-zero-dir-stats");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Unpacked repository: loose reads perform zero pack dir stats or metadata stats.
    let unpacked_bytes = encoded_blob(b"unpacked-loose-object");
    let unpacked_id = store.put(&unpacked_bytes).unwrap();
    let cache = store.pack_cache();
    let dir_before = cache.dir_stat_count();
    let total_before = cache.metadata_stat_count();
    assert_eq!(store.get(&unpacked_id).unwrap(), unpacked_bytes);
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 0);

    // Pack two objects and remove their loose copies, keeping a third object loose.
    let p1 = encoded_blob(b"warm-packed-1");
    let p2 = encoded_blob(b"warm-packed-2");
    let id1 = store.put(&p1).unwrap();
    let id2 = store.put(&p2).unwrap();
    store.pack_objects(&[id1.clone(), id2.clone()]).unwrap();
    store
        .remove_loose_objects(&[id1.clone(), id2.clone()])
        .unwrap();

    // Warm the pack cache once.
    assert_eq!(store.get(&id1).unwrap(), p1);

    // Warm packed reads perform zero dir stats, zero metadata stats, and zero loose probes.
    let dir_before = cache.dir_stat_count();
    let total_before = cache.metadata_stat_count();
    let rescans_before = cache.dir_rescan_count();
    let loose_before = store.loose_probe_count();
    assert_eq!(store.get(&id1).unwrap(), p1);
    assert_eq!(store.get(&id2).unwrap(), p2);
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 0);
    assert_eq!(cache.dir_rescan_count().saturating_sub(rescans_before), 0);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 0);

    // Mixed loose + packed reads perform zero dir stats and zero pack rescans,
    // probing loose storage only for the loose object.
    let dir_before = cache.dir_stat_count();
    let total_before = cache.metadata_stat_count();
    let rescans_before = cache.dir_rescan_count();
    let loose_before = store.loose_probe_count();
    assert_eq!(store.get(&unpacked_id).unwrap(), unpacked_bytes);
    assert_eq!(store.get(&id2).unwrap(), p2);
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 0);
    assert_eq!(cache.dir_rescan_count().saturating_sub(rescans_before), 0);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 1);
}

#[test]
fn fs_store_get_recovers_when_external_process_consolidates_and_unlinks_pack() {
    let dir = TestDir::new("fs-get-external-pack-unlink");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(b"external-consolidate-keep");
    let b2 = encoded_blob(b"external-consolidate-drop");
    let id1 = store.put(&b1).unwrap();
    let id2 = store.put(&b2).unwrap();
    let initial_pack = store.pack_objects(&[id1.clone(), id2.clone()]).unwrap();
    store
        .remove_loose_objects(&[id1.clone(), id2.clone()])
        .unwrap();

    // Warm the index via snapshot without opening the `.pack` handle.
    assert!(store.pack_index_snapshot().unwrap().contains(&id1).unwrap());
    assert_eq!(store.pack_cache().open_handle_count(), 0);

    // External process publishes a replacement pack containing only `id1` and
    // unlinks the old `.idx` and `.pack` files.
    let external = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let _replacement = external
        .pack_prepared_objects(Vec::new(), std::slice::from_ref(&id1))
        .unwrap();
    fs::remove_file(&initial_pack.idx_path).unwrap();
    fs::remove_file(&initial_pack.pack_path).unwrap();

    // `FsStore::get(&id1)` hits the stale cached index, catches NotFound on the
    // unlinked `.pack`, refreshes once, and serves `b1` from the replacement pack.
    assert_eq!(store.get(&id1).unwrap(), b1);
    // `id2` is no longer present in packs or loose storage.
    assert!(matches!(
        store.get(&id2),
        Err(KernelError::NotFound(ref missing)) if *missing == id2
    ));
}

#[test]
fn warm_fs_store_contains_and_snapshot_avoid_pack_dir_stats_for_loose_and_recover_external_repack()
{
    let dir = TestDir::new("fs-contains-zero-dir-stats-and-repack");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Unpacked repository: loose contains performs zero pack dir stats.
    let loose_bytes = encoded_blob(b"contains-unpacked-loose");
    let loose_id = store.put(&loose_bytes).unwrap();
    let cache = store.pack_cache();
    let dir_before = cache.dir_stat_count();
    let total_before = cache.metadata_stat_count();
    let loose_before = store.loose_probe_count();
    assert!(store.contains(&loose_id).unwrap());
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 0);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 1);

    // Pack two objects and remove their loose copies, keeping `loose_id` loose.
    let p1 = encoded_blob(b"contains-packed-1");
    let p2 = encoded_blob(b"contains-packed-2");
    let id1 = store.put(&p1).unwrap();
    let id2 = store.put(&p2).unwrap();
    store.pack_objects(&[id1.clone(), id2.clone()]).unwrap();
    store
        .remove_loose_objects(&[id1.clone(), id2.clone()])
        .unwrap();

    // Warm the pack cache once via snapshot.
    let snapshot = store.pack_index_snapshot().unwrap();

    // Warm FsStore::contains: 0 dir stats and 0 loose probes for packed objects;
    // 0 dir stats and 1 loose probe for loose objects.
    let dir_before = cache.dir_stat_count();
    let total_before = cache.metadata_stat_count();
    let rescans_before = cache.dir_rescan_count();
    let loose_before = store.loose_probe_count();
    assert!(store.contains(&id1).unwrap());
    assert!(store.contains(&id2).unwrap());
    assert!(store.contains(&loose_id).unwrap());
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 0);
    assert_eq!(cache.dir_rescan_count().saturating_sub(rescans_before), 0);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 1);

    // FsStore::contains_with_snapshot: 0 dir stats for both packed hits and loose objects.
    let dir_before = cache.dir_stat_count();
    let total_before = cache.metadata_stat_count();
    let rescans_before = cache.dir_rescan_count();
    let loose_before = store.loose_probe_count();
    assert!(store.contains_with_snapshot(&id1, &snapshot).unwrap());
    assert!(store.contains_with_snapshot(&loose_id, &snapshot).unwrap());
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 0);
    assert_eq!(cache.dir_rescan_count().saturating_sub(rescans_before), 0);
    assert_eq!(store.loose_probe_count().saturating_sub(loose_before), 1);

    // Concurrent external repack + loose unlink: both `contains_with_snapshot`
    // (with the stale snapshot) and `contains` recover via `pack_contains` fallback.
    let external = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let ext1_id = external
        .put(&encoded_blob(b"externally-repacked-for-snapshot"))
        .unwrap();
    external
        .pack_objects(std::slice::from_ref(&ext1_id))
        .unwrap();
    external
        .remove_loose_objects(std::slice::from_ref(&ext1_id))
        .unwrap();
    assert!(!snapshot.contains(&ext1_id).unwrap());
    assert!(store.contains_with_snapshot(&ext1_id, &snapshot).unwrap());

    let ext2_id = external
        .put(&encoded_blob(b"externally-repacked-for-contains"))
        .unwrap();
    external
        .pack_objects(std::slice::from_ref(&ext2_id))
        .unwrap();
    external
        .remove_loose_objects(std::slice::from_ref(&ext2_id))
        .unwrap();
    assert!(store.contains(&ext2_id).unwrap());

    // Missing object returns false for both methods.
    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"definitely-absent-object");
    assert!(!store.contains(&missing_id).unwrap());
    assert!(!store
        .contains_with_snapshot(&missing_id, &snapshot)
        .unwrap());
}
