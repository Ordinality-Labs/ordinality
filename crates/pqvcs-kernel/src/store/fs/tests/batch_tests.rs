use super::*;

fn prepared_blob(alg: HashAlgorithm, payload: &[u8]) -> PreparedObject {
    let bytes = encoded_blob(payload);
    let id = ObjectId::of_encoded(alg, &bytes);
    PreparedObject::new_validated(id, bytes)
}

#[test]
fn fs_store_put_batch_and_put_prepared_batch_deduplicate_and_preserve_order() {
    let dir = TestDir::new("fs-store-batch-dedup");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Pre-populate one loose object and corrupt it on disk to verify it is never overwritten.
    let existing_loose = encoded_blob(b"existing-loose-obj");
    let existing_loose_id = store.put(&existing_loose).unwrap();
    let existing_loose_path = store.object_path(&existing_loose_id);
    let mut corrupt = existing_loose.clone();
    *corrupt.last_mut().unwrap() ^= 0x01;
    fs::write(&existing_loose_path, &corrupt).unwrap();

    // Pre-populate one packed object with its loose copy removed.
    let existing_packed = encoded_blob(b"existing-packed-obj");
    let existing_packed_id = store.put(&existing_packed).unwrap();
    store
        .pack_objects(std::slice::from_ref(&existing_packed_id))
        .unwrap();
    store
        .remove_loose_objects(std::slice::from_ref(&existing_packed_id))
        .unwrap();

    // Empty batches return empty Vec.
    assert!(store.put_batch(&[]).unwrap().is_empty());
    assert!(store.put_prepared_batch(Vec::new()).unwrap().is_empty());

    // Single-object put_batch fast path.
    let single = encoded_blob(b"single-put-batch");
    let single_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &single);
    assert_eq!(
        store.put_batch(&[single.as_slice()]).unwrap(),
        vec![single_id.clone()]
    );
    assert_eq!(store.get(&single_id).unwrap(), single);

    // Multi-object put_batch with intra-batch duplicates, existing loose, and packed objects.
    let fresh_a = encoded_blob(b"put-batch-fresh-a");
    let fresh_b = encoded_blob(b"put-batch-fresh-b");
    let id_a = ObjectId::of_encoded(HashAlgorithm::Sha384, &fresh_a);
    let id_b = ObjectId::of_encoded(HashAlgorithm::Sha384, &fresh_b);
    let batch_ids = store
        .put_batch(&[
            fresh_a.as_slice(),
            existing_loose.as_slice(),
            fresh_b.as_slice(),
            fresh_a.as_slice(),
            existing_packed.as_slice(),
        ])
        .unwrap();
    assert_eq!(
        batch_ids,
        vec![
            id_a.clone(),
            existing_loose_id.clone(),
            id_b.clone(),
            id_a.clone(),
            existing_packed_id.clone(),
        ]
    );
    assert_eq!(store.get(&id_a).unwrap(), fresh_a);
    assert_eq!(store.get(&id_b).unwrap(), fresh_b);
    assert_eq!(fs::read(&existing_loose_path).unwrap(), corrupt);
    assert!(!store.object_path(&existing_packed_id).exists());
    assert_no_temp_files(dir.path());

    // Multi-object put_prepared_batch with intra-batch duplicates, existing loose, and packed.
    let prep_c = prepared_blob(HashAlgorithm::Sha384, b"put-prepared-fresh-c");
    let prep_d = prepared_blob(HashAlgorithm::Sha384, b"put-prepared-fresh-d");
    let id_c = prep_c.id().clone();
    let id_d = prep_d.id().clone();
    let bytes_c = prep_c.as_bytes().to_vec();
    let bytes_d = prep_d.as_bytes().to_vec();
    let prep_ids = store
        .put_prepared_batch(vec![
            prep_c.clone(),
            PreparedObject::new_validated(existing_loose_id.clone(), existing_loose.clone()),
            prep_d,
            prep_c,
            PreparedObject::new_validated(existing_packed_id.clone(), existing_packed.clone()),
        ])
        .unwrap();
    assert_eq!(
        prep_ids,
        vec![
            id_c.clone(),
            existing_loose_id,
            id_d.clone(),
            id_c.clone(),
            existing_packed_id.clone(),
        ]
    );
    assert_eq!(store.get(&id_c).unwrap(), bytes_c);
    assert_eq!(store.get(&id_d).unwrap(), bytes_d);
    assert_eq!(fs::read(&existing_loose_path).unwrap(), corrupt);
    assert!(!store.object_path(&existing_packed_id).exists());
    assert_no_temp_files(dir.path());
}

#[test]
fn fs_store_put_batch_and_put_prepared_batch_reject_invalid_inputs_cleanly() {
    let dir = TestDir::new("fs-store-batch-errors");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Invalid encoded bytes in put_batch fail before writing any object or temp file.
    let valid = encoded_blob(b"valid-before-invalid");
    let valid_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &valid);
    let err = store
        .put_batch(&[valid.as_slice(), b"not-a-valid-object"])
        .unwrap_err();
    assert!(matches!(err, KernelError::Decode(_)), "{err:?}");
    assert!(!store.contains(&valid_id).unwrap());
    assert_no_temp_files(dir.path());

    // Hash algorithm mismatch in put_prepared_batch fails before writing any object or temp file.
    let wrong_alg = prepared_blob(HashAlgorithm::Sha512, b"wrong-alg-obj");
    let ok_obj = prepared_blob(HashAlgorithm::Sha384, b"ok-before-wrong-alg");
    let ok_id = ok_obj.id().clone();
    let err = store
        .put_prepared_batch(vec![ok_obj, wrong_alg])
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidParams(_)), "{err:?}");
    assert!(!store.contains(&ok_id).unwrap());
    assert_no_temp_files(dir.path());
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_put_batch_sync_counts_across_small_and_large_batches() {
    let dir = TestDir::new("fs-store-put-batch-syncs");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Empty batch performs zero syncs.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert!(store.put_batch(&[]).unwrap().is_empty());
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Single-object fast path delegates to FsStore::put (write_atomically).
    let single = encoded_blob(b"fs-put-batch-single");
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let single_ids = store.put_batch(&[single.as_slice()]).unwrap();
    assert_eq!(single_ids.len(), 1);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(!synced::take().is_empty());

    // Small batches (2..LINUX_SYNCFS_THRESHOLD) use per-file sync_data + targeted
    // sync_dir and zero syncfs calls.
    let small_end = LINUX_SYNCFS_THRESHOLD;
    for count in 2..small_end {
        let objects: Vec<Vec<u8>> = (0..count)
            .map(|i| encoded_blob(format!("fs-put-batch-small-{count}-{i}").as_bytes()))
            .collect();
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let mut expected_shards = HashSet::new();
        let mut expected_parents = HashSet::new();
        for bytes in &objects {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, bytes);
            let shard = store.object_path(&id).parent().unwrap().to_path_buf();
            if !shard.exists() {
                record_missing_parents(&shard, &mut expected_parents).unwrap();
            }
            expected_shards.insert(shard);
        }

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_batch(&refs).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 0, "count={count}");
        assert_eq!(sync_data_hook::take_count(), count, "count={count}");
        assert_eq!(
            synced::take().len(),
            expected_shards.len() + expected_parents.len(),
            "count={count}"
        );
        assert_no_temp_files(dir.path());
        for (id, bytes) in ids.iter().zip(objects.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Large batches (>= LINUX_SYNCFS_THRESHOLD) use exactly 2 syncfs barriers
    // and zero sync_data / sync_dir calls.
    let mut large_objects = Vec::new();
    for count in [LINUX_SYNCFS_THRESHOLD, LINUX_SYNCFS_THRESHOLD + 6] {
        let objects: Vec<Vec<u8>> = (0..count)
            .map(|i| encoded_blob(format!("fs-put-batch-large-{count}-{i}").as_bytes()))
            .collect();
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_batch(&refs).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 2, "count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "count={count}");
        assert!(synced::take().is_empty(), "count={count}");
        assert_no_temp_files(dir.path());
        for (id, bytes) in ids.iter().zip(objects.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
        if large_objects.is_empty() {
            large_objects = objects;
        }
    }

    // Re-putting already-existing objects skips all sync calls.
    let existing_refs: Vec<&[u8]> = large_objects.iter().map(Vec::as_slice).collect();
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let ids = store.put_batch(&existing_refs).unwrap();
    assert_eq!(ids.len(), large_objects.len());
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Re-putting already-packed objects skips all sync calls and creates no loose files.
    store.pack_objects(&ids).unwrap();
    store.remove_loose_objects(&ids).unwrap();
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert_eq!(store.put_batch(&existing_refs).unwrap(), ids);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    for id in &ids {
        assert!(!store.object_path(id).exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_put_prepared_batch_sync_counts_across_small_and_large_batches() {
    let dir = TestDir::new("fs-store-put-prepared-batch-syncs");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Empty batch performs zero syncs.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert!(store.put_prepared_batch(Vec::new()).unwrap().is_empty());
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Small batches (1..LINUX_SYNCFS_THRESHOLD) use per-file sync_data + targeted
    // sync_dir and zero syncfs calls.
    for count in 1..LINUX_SYNCFS_THRESHOLD {
        let prepared: Vec<PreparedObject> = (0..count)
            .map(|i| {
                prepared_blob(
                    HashAlgorithm::Sha384,
                    format!("fs-put-prepared-small-{count}-{i}").as_bytes(),
                )
            })
            .collect();
        let expected: Vec<(ObjectId, Vec<u8>)> = prepared
            .iter()
            .map(|o| (o.id().clone(), o.as_bytes().to_vec()))
            .collect();
        let mut expected_shards = HashSet::new();
        let mut expected_parents = HashSet::new();
        for (id, _) in &expected {
            let shard = store.object_path(id).parent().unwrap().to_path_buf();
            if !shard.exists() {
                record_missing_parents(&shard, &mut expected_parents).unwrap();
            }
            expected_shards.insert(shard);
        }

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_prepared_batch(prepared).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 0, "count={count}");
        assert_eq!(sync_data_hook::take_count(), count, "count={count}");
        assert_eq!(
            synced::take().len(),
            expected_shards.len() + expected_parents.len(),
            "count={count}"
        );
        assert_no_temp_files(dir.path());
        for (id, (expected_id, bytes)) in ids.iter().zip(expected.iter()) {
            assert_eq!(id, expected_id);
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Large batches (>= LINUX_SYNCFS_THRESHOLD) use exactly 2 syncfs barriers
    // and zero sync_data / sync_dir calls.
    let mut large_prepared = Vec::new();
    for count in [LINUX_SYNCFS_THRESHOLD, LINUX_SYNCFS_THRESHOLD + 6] {
        let prepared: Vec<PreparedObject> = (0..count)
            .map(|i| {
                prepared_blob(
                    HashAlgorithm::Sha384,
                    format!("fs-put-prepared-large-{count}-{i}").as_bytes(),
                )
            })
            .collect();
        let expected: Vec<(ObjectId, Vec<u8>)> = prepared
            .iter()
            .map(|o| (o.id().clone(), o.as_bytes().to_vec()))
            .collect();
        if large_prepared.is_empty() {
            large_prepared = prepared.clone();
        }

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_prepared_batch(prepared).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 2, "count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "count={count}");
        assert!(synced::take().is_empty(), "count={count}");
        assert_no_temp_files(dir.path());
        for (id, (expected_id, bytes)) in ids.iter().zip(expected.iter()) {
            assert_eq!(id, expected_id);
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Re-putting already-existing objects skips all sync calls.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let ids = store.put_prepared_batch(large_prepared.clone()).unwrap();
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Re-putting already-packed objects skips all sync calls and creates no loose files.
    store.pack_objects(&ids).unwrap();
    store.remove_loose_objects(&ids).unwrap();
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert_eq!(store.put_prepared_batch(large_prepared).unwrap(), ids);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    for id in &ids {
        assert!(!store.object_path(id).exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_batch_writes_clean_up_temp_files_on_sync_failures() {
    let dir = TestDir::new("fs-store-batch-sync-failures");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Small put_batch: injected sync_data failure cleans up all temp files.
    let small_count = (LINUX_SYNCFS_THRESHOLD - 1).max(1);
    let small_objs: Vec<Vec<u8>> = (0..small_count)
        .map(|i| encoded_blob(format!("small-put-batch-err-{i}").as_bytes()))
        .collect();
    let small_ids: Vec<ObjectId> = small_objs
        .iter()
        .map(|b| ObjectId::of_encoded(HashAlgorithm::Sha384, b))
        .collect();
    let small_refs: Vec<&[u8]> = small_objs.iter().map(Vec::as_slice).collect();
    syncfs_hook::reset();
    sync_data_hook::fail_on_call(small_count - 1);
    let err = if small_refs.len() == 1 {
        let batch = store.batch();
        batch.put(small_refs[0]).unwrap();
        batch.finish().unwrap_err()
    } else {
        store.put_batch(&small_refs).unwrap_err()
    };
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), small_count);
    assert_no_temp_files(dir.path());
    for id in &small_ids {
        assert!(!store.contains(id).unwrap());
    }

    // Large put_batch: injected Phase 1 syncfs failure cleans up all temp files.
    let large_objs: Vec<Vec<u8>> = (0..LINUX_SYNCFS_THRESHOLD + 2)
        .map(|i| encoded_blob(format!("large-put-batch-err-{i}").as_bytes()))
        .collect();
    let large_ids: Vec<ObjectId> = large_objs
        .iter()
        .map(|b| ObjectId::of_encoded(HashAlgorithm::Sha384, b))
        .collect();
    let large_refs: Vec<&[u8]> = large_objs.iter().map(Vec::as_slice).collect();
    sync_data_hook::reset();
    syncfs_hook::fail_on_call(0);
    let err = store.put_batch(&large_refs).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert_no_temp_files(dir.path());
    for id in &large_ids {
        assert!(!store.contains(id).unwrap());
    }

    // Small put_prepared_batch: injected sync_data failure cleans up all temp files.
    let small_prep: Vec<PreparedObject> = (0..small_count)
        .map(|i| {
            prepared_blob(
                HashAlgorithm::Sha384,
                format!("small-prep-batch-err-{i}").as_bytes(),
            )
        })
        .collect();
    let small_prep_ids: Vec<ObjectId> = small_prep.iter().map(|o| o.id().clone()).collect();
    syncfs_hook::reset();
    sync_data_hook::fail_on_call(0);
    let err = store.put_prepared_batch(small_prep).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 0);
    let sync_data_calls = sync_data_hook::take_count();
    assert!(
        (1..=small_prep_ids.len()).contains(&sync_data_calls),
        "expected between 1 and {} sync_data calls, got {sync_data_calls}",
        small_prep_ids.len()
    );
    assert_no_temp_files(dir.path());
    for id in &small_prep_ids {
        assert!(!store.contains(id).unwrap());
    }

    // Large put_prepared_batch: injected Phase 1 syncfs failure cleans up all temp files.
    let large_prep: Vec<PreparedObject> = (0..LINUX_SYNCFS_THRESHOLD + 2)
        .map(|i| {
            prepared_blob(
                HashAlgorithm::Sha384,
                format!("large-prep-batch-err-{i}").as_bytes(),
            )
        })
        .collect();
    let large_prep_ids: Vec<ObjectId> = large_prep.iter().map(|o| o.id().clone()).collect();
    sync_data_hook::reset();
    syncfs_hook::fail_on_call(0);
    let err = store.put_prepared_batch(large_prep).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert_no_temp_files(dir.path());
    for id in &large_prep_ids {
        assert!(!store.contains(id).unwrap());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_small_rename_failure_cleans_every_unrenamed_temp_file() {
    let small_len = LINUX_SYNCFS_THRESHOLD - 1;
    let mut failing_indices = vec![0];
    if small_len > 1 {
        failing_indices.push(1);
        failing_indices.push(small_len / 2);
        failing_indices.push(small_len - 1);
    }
    failing_indices.sort_unstable();
    failing_indices.dedup();
    for failing in failing_indices {
        let dir = TestDir::new(&format!("fs-batch-small-rename-failure-{failing}"));
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();
        let mut objects = Vec::new();
        for i in 0..(LINUX_SYNCFS_THRESHOLD - 1) {
            let encoded = encoded_blob(format!("small-rename-failure-{i}").as_bytes());
            let id = batch.put(&encoded).unwrap();
            objects.push((id, encoded));
        }

        fs::create_dir(store.object_path(&objects[failing].0)).unwrap();
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let err = batch.finish().unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), objects.len());
        assert!(synced::take().is_empty());
        assert_no_temp_files(dir.path());

        for (i, (id, encoded)) in objects.iter().enumerate() {
            let path = store.object_path(id);
            if i < failing {
                assert_eq!(fs::read(&path).unwrap(), *encoded);
            } else if i == failing {
                assert!(path.is_dir(), "{} is not the blocking dir", path.display());
            } else {
                assert!(
                    !path.exists(),
                    "{} was renamed after the failure",
                    path.display()
                );
            }
        }
    }
}
