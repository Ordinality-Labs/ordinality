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
fn batch_contains_and_staging_reuse_single_pack_snapshot() {
    use pqvcs_kernel::store::PreparedObject;

    let dir = TestDir::new("fs-batch-contains-pack-snapshot");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let mut packed_ids = Vec::new();
    let mut packed_bytes = Vec::new();
    for p in 0..2usize {
        let mut ids = Vec::new();
        for i in 0..6usize {
            let bytes = encoded_blob(format!("batch-snap-pack-{p}-{i}").as_bytes());
            let id = store.put(&bytes).unwrap();
            ids.push(id.clone());
            packed_ids.push(id);
            packed_bytes.push(bytes);
        }
        store.pack_objects(&ids).unwrap();
        store.remove_loose_objects(&ids).unwrap();
    }

    let loose_bytes = encoded_blob(b"batch-snap-existing-loose");
    let loose_id = store.put(&loose_bytes).unwrap();

    // Warm the pack cache once.
    assert!(store.contains(&packed_ids[0]).unwrap());

    let cache = store.pack_cache();
    let batch = store.batch();
    let staged_bytes = encoded_blob(b"batch-snap-staged");
    let staged_id = batch.put(&staged_bytes).unwrap();

    // Checking loose or staged objects does not need any extra packs_dir stat once cached;
    // the first packed/missing check populates BatchState.pack_snapshot and subsequent
    // contains, put_batch, and put_prepared_batch calls reuse it with zero extra dir stats.
    let dir_before = cache.dir_stat_count();
    let idx_before = cache.index_stat_count();
    let total_before = cache.metadata_stat_count();

    assert!(batch.contains(&staged_id).unwrap());
    assert!(batch.contains(&loose_id).unwrap());
    for id in &packed_ids {
        assert!(batch.contains(id).unwrap());
    }
    for i in 0..10usize {
        let missing = encoded_blob(format!("batch-snap-missing-{i}").as_bytes());
        let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &missing);
        assert!(!batch.contains(&missing_id).unwrap());
    }

    // Batch staging already has pack_snapshot populated (0 additional dir stats).
    let fresh_batch: Vec<Vec<u8>> = (0..12usize)
        .map(|i| encoded_blob(format!("batch-snap-fresh-put-{i}").as_bytes()))
        .collect();
    let mut put_refs: Vec<&[u8]> = fresh_batch.iter().map(Vec::as_slice).collect();
    put_refs.push(&packed_bytes[0]);
    put_refs.push(&loose_bytes);
    let _ = batch.put_batch(&put_refs).unwrap();

    let mut prepared: Vec<PreparedObject> = (0..12usize)
        .map(|i| {
            let bytes = encoded_blob(format!("batch-snap-fresh-prep-{i}").as_bytes());
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
            PreparedObject::new_validated(id, bytes)
        })
        .collect();
    prepared.push(PreparedObject::new_validated(
        packed_ids[1].clone(),
        packed_bytes[1].clone(),
    ));
    let _ = batch.put_prepared_batch(prepared).unwrap();

    // `batch.put(&staged_bytes)` already populated `pack_snapshot` before `dir_before`,
    // so all subsequent `contains`, `put_batch`, and `put_prepared_batch` calls do 0 dir stats.
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(cache.index_stat_count().saturating_sub(idx_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 0);
    batch.finish().unwrap();

    // Fresh batch where `contains` runs first populates `pack_snapshot` in exactly 1 dir stat.
    let batch2 = store.batch();
    let dir_before = cache.dir_stat_count();
    let idx_before = cache.index_stat_count();
    for id in &packed_ids {
        assert!(batch2.contains(id).unwrap());
    }
    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded_blob(b"still-missing"));
    assert!(!batch2.contains(&missing_id).unwrap());
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 1);
    assert_eq!(cache.index_stat_count().saturating_sub(idx_before), 0);
    batch2.finish().unwrap();

    // Fresh batch where parallel `put_prepared_batch` runs first preloads `pack_snapshot`
    // once before spawning workers (exactly 1 dir stat across all workers + later contains).
    let batch3 = store.batch();
    let dir_before = cache.dir_stat_count();
    let idx_before = cache.index_stat_count();
    let parallel_prep: Vec<PreparedObject> = (0..16usize)
        .map(|i| {
            let bytes = encoded_blob(format!("batch-snap-parallel-preload-{i}").as_bytes());
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
            PreparedObject::new_validated(id, bytes)
        })
        .collect();
    let _ = batch3.put_prepared_batch(parallel_prep).unwrap();
    for id in &packed_ids {
        assert!(batch3.contains(id).unwrap());
    }
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 1);
    assert_eq!(cache.index_stat_count().saturating_sub(idx_before), 0);
    batch3.finish().unwrap();

    for id in &packed_ids {
        assert!(!store.object_path(id).exists());
    }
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
