use std::fs;

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{ObjectStore, PreparedObject};
use pqvcs_kernel_store::{pack, BatchPackConfig, FsStore};

use super::{assert_no_temp_files, encoded_blob};
use crate::test_dir::TestDir;

fn count_pack_files_with_ext(store: &FsStore, ext: &str) -> usize {
    let Ok(entries) = fs::read_dir(store.packs_dir()) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some(ext))
        .count()
}

#[test]
fn direct_pack_small_batch_stays_loose_and_large_batch_promotes_by_count() {
    let dir = TestDir::new("direct-pack-count-threshold");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Below threshold: stages loose files without creating any packfile.
    let small_cfg = BatchPackConfig {
        object_threshold: 8,
        byte_threshold: 0,
    };
    let small_batch = store.batch_with_pack_config(small_cfg);
    let mut small_ids = Vec::new();
    for i in 0..5usize {
        let bytes = encoded_blob(format!("small-loose-{i:04}").as_bytes());
        let id = small_batch.put(&bytes).unwrap();
        assert!(small_batch.contains(&id).unwrap());
        assert_eq!(small_batch.get(&id).unwrap(), bytes);
        small_ids.push((id, bytes));
    }
    small_batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 0);
    assert_eq!(store.list_loose_objects().unwrap().len(), 5);
    for (id, bytes) in &small_ids {
        assert!(store.object_path(id).is_file());
        assert_eq!(&store.get(id).unwrap(), bytes);
    }

    // Above threshold via incremental puts: migrates earlier loose temp files
    // into the packfile and leaves zero new loose files on disk.
    let dir2 = TestDir::new("direct-pack-count-promote");
    let store2 = FsStore::new(dir2.path(), HashAlgorithm::Sha384);
    let batch = store2.batch_with_pack_config(BatchPackConfig {
        object_threshold: 6,
        byte_threshold: 0,
    });
    let mut all = Vec::new();
    for i in 0..24usize {
        // Similar compressible payloads exercise delta compression in StreamingPackWriter.
        let payload = format!(
            "direct-pack-delta-family-prefix-{:02}-{}",
            i / 4,
            "x".repeat(256)
        );
        let bytes = encoded_blob(payload.as_bytes());
        let id = batch.put(&bytes).unwrap();
        all.push((id, bytes));
    }

    // Read-your-writes before finish() via get, contains, and get_batch.
    for (id, bytes) in &all {
        assert!(batch.contains(id).unwrap());
        assert_eq!(&batch.get(id).unwrap(), bytes);
    }
    let id_refs: Vec<&ObjectId> = all.iter().map(|(id, _)| id).collect();
    let got_batch = batch.get_batch(&id_refs).unwrap();
    for ((_, expected), actual) in all.iter().zip(got_batch.iter()) {
        assert_eq!(actual, expected);
    }

    // Nothing published to store yet before finish().
    assert_eq!(count_pack_files_with_ext(&store2, "idx"), 0);

    batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store2, "idx"), 1);
    assert_eq!(count_pack_files_with_ext(&store2, "pack"), 1);
    assert_eq!(store2.list_loose_objects().unwrap().len(), 0);
    assert_no_temp_files(dir2.path());

    for (id, bytes) in &all {
        assert!(store2.contains(id).unwrap());
        assert_eq!(&store2.get(id).unwrap(), bytes);
    }
}

#[test]
fn direct_pack_promotes_by_byte_threshold_and_supports_put_batch_and_prepared_batch() {
    let dir = TestDir::new("direct-pack-byte-threshold");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 0,
        byte_threshold: 4096,
    });

    // put_batch crosses byte_threshold on the first call (zero loose temp files created).
    let payloads: Vec<Vec<u8>> = (0..12usize)
        .map(|i| encoded_blob(format!("byte-threshold-obj-{i:02}-{}", "a".repeat(512)).as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let batch_ids = batch.put_batch(&refs).unwrap();
    assert_eq!(batch_ids.len(), payloads.len());

    // put_prepared_batch_reclaim also streams directly into the same packfile.
    let prepared: Vec<PreparedObject> = (0..10usize)
        .map(|i| {
            let bytes = encoded_blob(format!("prepared-obj-{i:02}-{}", "b".repeat(512)).as_bytes());
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
            PreparedObject::new_validated(id, bytes)
        })
        .collect();
    let expected_prepared: Vec<(ObjectId, Vec<u8>)> = prepared
        .iter()
        .map(|p| (p.id().clone(), p.as_bytes().to_vec()))
        .collect();
    let (prep_ids, reclaimed) = batch.put_prepared_batch_reclaim(prepared).unwrap();
    assert_eq!(prep_ids.len(), expected_prepared.len());
    assert_eq!(reclaimed.len(), expected_prepared.len());

    // Read-your-writes across both sets before finish().
    let mut all_refs: Vec<&ObjectId> = batch_ids.iter().collect();
    all_refs.extend(prep_ids.iter());
    let read_before = batch.get_batch(&all_refs).unwrap();
    for (idx, bytes) in payloads.iter().enumerate() {
        assert_eq!(&read_before[idx], bytes);
    }
    for (idx, (_, bytes)) in expected_prepared.iter().enumerate() {
        assert_eq!(&read_before[payloads.len() + idx], bytes);
    }

    batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
    assert_eq!(store.list_loose_objects().unwrap().len(), 0);
    assert_no_temp_files(dir.path());

    for (id, bytes) in batch_ids.iter().zip(payloads.iter()) {
        assert_eq!(&store.get(id).unwrap(), bytes);
    }
    for (id, bytes) in &expected_prepared {
        assert_eq!(&store.get(id).unwrap(), bytes);
    }
}

#[test]
fn direct_pack_disabled_forces_loose_and_put_loose_preserves_warrants() {
    let dir = TestDir::new("direct-pack-disabled-and-put-loose");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // 1. BatchPackConfig::DISABLED keeps all objects loose.
    let loose_batch = store.batch_with_pack_config(BatchPackConfig::DISABLED);
    for i in 0..16usize {
        let bytes = encoded_blob(format!("forced-loose-{i:02}").as_bytes());
        loose_batch.put(&bytes).unwrap();
    }
    loose_batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 0);
    assert_eq!(store.list_loose_objects().unwrap().len(), 16);

    // 2. put_loose before AND after promotion keeps preserved objects loose on disk
    //    while packing the remaining bulk objects.
    let dir2 = TestDir::new("direct-pack-preserve-loose");
    let store2 = FsStore::new(dir2.path(), HashAlgorithm::Sha384);
    let batch = store2.batch_with_pack_config(BatchPackConfig {
        object_threshold: 4,
        byte_threshold: 0,
    });

    let warrant_before = encoded_blob(b"warrant-staged-before-promotion");
    let warrant_before_id = batch.put_loose(&warrant_before).unwrap();

    let mut bulk = Vec::new();
    for i in 0..12usize {
        let bytes = encoded_blob(format!("bulk-item-{i:02}").as_bytes());
        let id = batch.put(&bytes).unwrap();
        bulk.push((id, bytes));
    }

    let warrant_after = encoded_blob(b"warrant-staged-after-promotion");
    let warrant_after_id = batch.put_loose(&warrant_after).unwrap();

    // Mixed read-your-writes (loose + packed) via get, contains, get_batch.
    assert!(batch.contains(&warrant_before_id).unwrap());
    assert!(batch.contains(&warrant_after_id).unwrap());
    assert_eq!(batch.get(&warrant_before_id).unwrap(), warrant_before);
    assert_eq!(batch.get(&warrant_after_id).unwrap(), warrant_after);
    let mixed_ids = vec![
        &warrant_before_id,
        &bulk[0].0,
        &bulk[11].0,
        &warrant_after_id,
    ];
    let mixed_got = batch.get_batch(&mixed_ids).unwrap();
    assert_eq!(mixed_got[0], warrant_before);
    assert_eq!(mixed_got[1], bulk[0].1);
    assert_eq!(mixed_got[2], bulk[11].1);
    assert_eq!(mixed_got[3], warrant_after);

    batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store2, "idx"), 1);
    assert!(store2.object_path(&warrant_before_id).is_file());
    assert!(store2.object_path(&warrant_after_id).is_file());
    assert_eq!(store2.list_loose_objects().unwrap().len(), 2);
    assert_no_temp_files(dir2.path());

    assert_eq!(store2.get(&warrant_before_id).unwrap(), warrant_before);
    assert_eq!(store2.get(&warrant_after_id).unwrap(), warrant_after);
    for (id, bytes) in &bulk {
        assert!(!store2.object_path(id).exists());
        assert_eq!(&store2.get(id).unwrap(), bytes);
    }
}

#[test]
fn direct_pack_drop_and_injected_idx_failure_leave_zero_published_idx_and_clean_temps() {
    // 1. Dropping a promoted batch without finish() deletes its temp packfile.
    let dir = TestDir::new("direct-pack-drop");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    {
        let batch = store.batch_with_pack_config(BatchPackConfig {
            object_threshold: 4,
            byte_threshold: 0,
        });
        for i in 0..10usize {
            let bytes = encoded_blob(format!("dropped-pack-{i:02}").as_bytes());
            batch.put(&bytes).unwrap();
        }
        // Dropped without finish().
    }
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 0);
    assert_eq!(count_pack_files_with_ext(&store, "pack"), 0);
    assert_eq!(store.list_loose_objects().unwrap().len(), 0);
    assert_no_temp_files(dir.path());

    // 2. Simulated failure before `.idx` publication leaves zero `.idx` files and
    //    cleans up remaining loose temp files cleanly.
    let dir2 = TestDir::new("direct-pack-fail-before-idx");
    let store2 = FsStore::new(dir2.path(), HashAlgorithm::Sha384);
    let batch = store2.batch_with_pack_config(BatchPackConfig {
        object_threshold: 4,
        byte_threshold: 0,
    });
    let warrant = encoded_blob(b"warrant-cleaned-on-pack-publish-err");
    let warrant_id = batch.put_loose(&warrant).unwrap();
    let mut bulk_ids = Vec::new();
    for i in 0..10usize {
        let bytes = encoded_blob(format!("fail-idx-{i:02}").as_bytes());
        bulk_ids.push(batch.put(&bytes).unwrap());
    }

    pack::publish_hook::fail_before_idx();
    let err = batch
        .finish()
        .expect_err("simulated crash before .idx must fail finish()");
    assert!(matches!(err, KernelError::Io(_)));
    assert_eq!(count_pack_files_with_ext(&store2, "idx"), 0);
    assert!(!store2.contains(&warrant_id).unwrap());
    for id in &bulk_ids {
        assert!(!store2.contains(id).unwrap());
    }
    assert_no_temp_files(dir2.path());
}

#[test]
fn direct_pack_repairs_corrupt_loose_object_on_disk() {
    let dir = TestDir::new("direct-pack-corrupt-loose-repair");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let target_bytes = encoded_blob(b"corrupt-loose-repair-target");
    let target_id = store.put(&target_bytes).unwrap();
    let target_path = store.object_path(&target_id);
    let mut corrupt = target_bytes.clone();
    *corrupt.last_mut().unwrap() ^= 0xFF;
    fs::write(&target_path, &corrupt).unwrap();

    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 2,
        byte_threshold: 0,
    });
    let mut payloads: Vec<Vec<u8>> = (0..6usize)
        .map(|i| encoded_blob(format!("repair-bulk-{i:02}").as_bytes()))
        .collect();
    payloads.push(target_bytes.clone());
    let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    batch.put_batch(&refs).unwrap();
    batch.finish().unwrap();

    assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
    assert_eq!(store.get(&target_id).unwrap(), target_bytes);
    assert!(target_path.is_file());
    assert_no_temp_files(dir.path());
}

#[cfg(target_os = "linux")]
#[test]
fn direct_pack_works_with_same_mount_publish_and_phase1_publish() {
    for phase1 in [false, true] {
        let dir = TestDir::new(if phase1 {
            "direct-pack-phase1-publish"
        } else {
            "direct-pack-same-mount-publish"
        });
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch_with_pack_config(BatchPackConfig {
            object_threshold: 4,
            byte_threshold: 0,
        });

        let mut bulk = Vec::new();
        for i in 0..10usize {
            let bytes = encoded_blob(format!("same-mount-{phase1}-{i:02}").as_bytes());
            let id = batch.put(&bytes).unwrap();
            bulk.push((id, bytes));
        }
        let preserved = encoded_blob(format!("same-mount-preserved-{phase1}").as_bytes());
        let preserved_id = batch.put_loose(&preserved).unwrap();

        let mut extra_called = false;
        let used_syncfs = if phase1 {
            batch
                .finish_phase1_with_same_mount_publish::<KernelError, _>(true, || {
                    extra_called = true;
                    Ok(())
                })
                .unwrap()
        } else {
            batch
                .finish_with_same_mount_publish::<KernelError, _>(true, || {
                    extra_called = true;
                    Ok(())
                })
                .unwrap()
        };
        assert!(used_syncfs);
        assert!(extra_called);
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        assert!(store.object_path(&preserved_id).is_file());
        assert_eq!(store.get(&preserved_id).unwrap(), preserved);
        for (id, bytes) in &bulk {
            assert!(!store.object_path(id).exists());
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }
}

#[test]
fn direct_pack_parallel_migration_large_batch_preserves_read_your_writes_and_cleans_dirs() {
    let dir = TestDir::new("direct-pack-parallel-migration");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Stage enough objects (> 64 KiB total) before threshold so ensure_pack_writer
    // exercises parallel loose read/decode (try_map_parallel_with_bytes) and
    // parallel pack compression (prepare_slice_parallel) with deduplicated dir cleanup.
    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 40,
        byte_threshold: 0,
    });
    let mut items = Vec::new();
    for i in 0..64usize {
        let payload = format!(
            "parallel-migration-object-{i:04}-{}",
            "p".repeat(2048 + (i % 7) * 256)
        );
        let bytes = encoded_blob(payload.as_bytes());
        let id = batch.put(&bytes).unwrap();
        // Verify read-your-writes before, at, and after the promotion boundary.
        assert!(batch.contains(&id).unwrap());
        assert_eq!(batch.get(&id).unwrap(), bytes);
        items.push((id, bytes));
    }

    // All non-preserved loose files must have been migrated out of state.staged.
    assert_eq!(batch.staged_counts(), (0, 0));

    let id_refs: Vec<&ObjectId> = items.iter().map(|(id, _)| id).collect();
    let got = batch.get_batch(&id_refs).unwrap();
    for ((_, expected), actual) in items.iter().zip(got.iter()) {
        assert_eq!(actual, expected);
    }

    batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
    assert_eq!(count_pack_files_with_ext(&store, "pack"), 1);
    assert_eq!(store.list_loose_objects().unwrap().len(), 0);
    assert_no_temp_files(dir.path());

    for (id, bytes) in &items {
        assert_eq!(&store.get(id).unwrap(), bytes);
    }
}

#[test]
fn direct_pack_parallel_migration_error_aborts_pack_and_cleans_remaining_temps() {
    let dir = TestDir::new("direct-pack-migration-error-cleanup");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 20,
        byte_threshold: 0,
    });
    let preserved = encoded_blob(b"preserved-loose-survives-migration-error-check");
    let preserved_id = batch.put_loose(&preserved).unwrap();

    // Stage 19 non-preserved objects (one below the threshold).
    for i in 0..19usize {
        let payload = format!("migrate-err-{i:02}-{}", "m".repeat(4096));
        let bytes = encoded_blob(payload.as_bytes());
        batch.put(&bytes).unwrap();
    }

    // Delete one staged non-preserved loose temp file so parallel migration fails.
    {
        let preserved_target = store.object_path(&preserved_id);
        let mut state = batch.state.lock().unwrap();
        let victim = state
            .staged
            .iter_mut()
            .find(|item| item.target != preserved_target)
            .expect("non-preserved staged write");
        drop(victim.file.take());
        fs::remove_file(&victim.temp).unwrap();
    }

    // The 20th non-preserved put crosses the threshold and triggers migration.
    let trigger = encoded_blob(b"trigger-migration-failure");
    let err = batch
        .put(&trigger)
        .expect_err("missing staged temp file must fail promotion migration");
    assert!(matches!(err, KernelError::Io(_)));

    // Preserved loose write remains staged; all drained non-preserved entries
    // and the aborted temporary packfile must be cleaned up.
    assert_eq!(batch.staged_counts(), (1, 1));
    assert_eq!(batch.get(&preserved_id).unwrap(), preserved);
    assert_eq!(count_pack_files_with_ext(&store, "pack"), 0);
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 0);

    // Finish publishes the preserved loose object and leaves zero temp files.
    batch.finish().unwrap();
    assert!(store.object_path(&preserved_id).is_file());
    assert_eq!(store.get(&preserved_id).unwrap(), preserved);
    assert_eq!(store.list_loose_objects().unwrap().len(), 1);
    assert_no_temp_files(dir.path());
}

#[test]
fn direct_pack_upfront_hint_activates_on_first_write_and_respects_disabled_and_put_loose() {
    // 1. Hint above object threshold enters pack mode on the very first put()
    //    without staging any temporary loose files.
    let dir = TestDir::new("direct-pack-hint-object-threshold");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 256,
        byte_threshold: 0,
    });
    batch.hint_expected_size(500, 0);

    let first = encoded_blob(b"hinted-first-object");
    let first_id = batch.put(&first).unwrap();
    assert_eq!(batch.staged_counts(), (0, 0));
    assert_eq!(batch.get(&first_id).unwrap(), first);

    let preserved = encoded_blob(b"hinted-preserved-loose");
    let preserved_id = batch.put_loose(&preserved).unwrap();
    assert_eq!(batch.staged_counts(), (1, 1));

    batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
    assert!(!store.object_path(&first_id).exists());
    assert!(store.object_path(&preserved_id).is_file());
    assert_eq!(store.get(&first_id).unwrap(), first);
    assert_eq!(store.get(&preserved_id).unwrap(), preserved);
    assert_no_temp_files(dir.path());

    // 2. Hint above byte threshold enters pack mode on the first put_batch().
    let dir2 = TestDir::new("direct-pack-hint-byte-threshold");
    let store2 = FsStore::new(dir2.path(), HashAlgorithm::Sha384);
    let batch2 = store2.batch_with_pack_config(BatchPackConfig {
        object_threshold: 0,
        byte_threshold: 1024 * 1024,
    });
    batch2.hint_expected_size(0, 2 * 1024 * 1024);

    let small_a = encoded_blob(b"byte-hint-a");
    let small_b = encoded_blob(b"byte-hint-b");
    let ids2 = batch2.put_batch(&[&small_a, &small_b]).unwrap();
    assert_eq!(batch2.staged_counts(), (0, 0));
    batch2.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store2, "idx"), 1);
    assert_eq!(store2.list_loose_objects().unwrap().len(), 0);
    assert_eq!(store2.get(&ids2[0]).unwrap(), small_a);
    assert_eq!(store2.get(&ids2[1]).unwrap(), small_b);

    // 3. Hint below threshold does NOT promote prematurely.
    let dir3 = TestDir::new("direct-pack-hint-below-threshold");
    let store3 = FsStore::new(dir3.path(), HashAlgorithm::Sha384);
    let batch3 = store3.batch_with_pack_config(BatchPackConfig {
        object_threshold: 256,
        byte_threshold: 1024 * 1024,
    });
    batch3.hint_expected_size(10, 4096);
    let stay_loose = encoded_blob(b"hint-below-threshold-stays-loose");
    let stay_loose_id = batch3.put(&stay_loose).unwrap();
    assert_eq!(batch3.staged_counts(), (1, 1));
    batch3.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store3, "idx"), 0);
    assert!(store3.object_path(&stay_loose_id).is_file());

    // 4. BatchPackConfig::DISABLED ignores upfront hints completely.
    let dir4 = TestDir::new("direct-pack-hint-disabled-precedence");
    let store4 = FsStore::new(dir4.path(), HashAlgorithm::Sha384);
    let batch4 = store4.batch_with_pack_config(BatchPackConfig::DISABLED);
    batch4.hint_expected_size(10_000, 100 * 1024 * 1024);
    let disabled_obj = encoded_blob(b"disabled-ignores-hint");
    let disabled_id = batch4.put(&disabled_obj).unwrap();
    assert_eq!(batch4.staged_counts(), (1, 1));
    batch4.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store4, "idx"), 0);
    assert!(store4.object_path(&disabled_id).is_file());
    assert_eq!(store4.get(&disabled_id).unwrap(), disabled_obj);
}

#[cfg(target_os = "linux")]
#[test]
fn direct_pack_coalesces_syncfs_barriers_across_all_linux_completion_methods() {
    use pqvcs_kernel_store::fs::{sync_data_hook, synced, syncfs_hook};

    // 1. finish() on a 300-object promoted batch: 2 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-finish");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        let mut ids = Vec::with_capacity(300);
        for i in 0..300usize {
            let bytes = encoded_blob(format!("finish-300-{i:04}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        batch.finish().unwrap();

        assert_eq!(syncfs_hook::take_count(), 2);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        assert_eq!(store.list_loose_objects().unwrap().len(), 0);
        for (id, bytes) in &ids {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }

    // 2. finish_with_same_mount_publish() on a 300-object promoted batch: 2 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-same-mount");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        let mut ids = Vec::with_capacity(300);
        for i in 0..300usize {
            let bytes = encoded_blob(format!("same-mount-300-{i:04}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        let mut extra_called = false;
        let used_syncfs = batch
            .finish_with_same_mount_publish::<KernelError, _>(true, || {
                extra_called = true;
                Ok(())
            })
            .unwrap();

        assert!(used_syncfs);
        assert!(extra_called);
        assert_eq!(syncfs_hook::take_count(), 2);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        for (id, bytes) in &ids {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }

    // 3. finish_phase1_with_same_mount_publish() on a 300-object promoted batch: 1 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-phase1");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        let mut ids = Vec::with_capacity(300);
        for i in 0..300usize {
            let bytes = encoded_blob(format!("phase1-300-{i:04}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        let mut extra_called = false;
        let used_syncfs = batch
            .finish_phase1_with_same_mount_publish::<KernelError, _>(true, || {
                extra_called = true;
                Ok(())
            })
            .unwrap();

        assert!(used_syncfs);
        assert!(extra_called);
        assert_eq!(syncfs_hook::take_count(), 1);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        for (id, bytes) in &ids {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }

    // 4. publish_without_sync() on a 300-object promoted batch: 1 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-publish-without-sync-300");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        let mut ids = Vec::with_capacity(300);
        for i in 0..300usize {
            let bytes = encoded_blob(format!("pws-300-{i:04}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        let published = batch.publish_without_sync().unwrap();
        published.mark_synced();

        assert_eq!(syncfs_hook::take_count(), 1);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        for (id, bytes) in &ids {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }

    // 5. publish_without_sync() on a 250-object loose batch: 0 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-publish-without-sync-250");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        for i in 0..250usize {
            let bytes = encoded_blob(format!("pws-250-{i:04}").as_bytes());
            batch.put(&bytes).unwrap();
        }
        let published = batch.publish_without_sync().unwrap();
        published.mark_synced();

        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 0);
        assert_eq!(store.list_loose_objects().unwrap().len(), 250);
        assert_no_temp_files(dir.path());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn direct_pack_syncfs_enosys_and_eperm_fallback_across_all_linux_completion_methods() {
    use pqvcs_kernel_store::fs::{sync_data_hook, synced, syncfs_hook};

    let errnos = [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ];

    for errno in errnos {
        // 1. finish() fallback on Phase 1 ENOSYS/EPERM
        {
            let dir = TestDir::new(&format!("direct-pack-fallback-finish-{errno}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch_with_pack_config(BatchPackConfig {
                object_threshold: 4,
                byte_threshold: 0,
            });
            let loose = encoded_blob(format!("fallback-finish-loose-{errno}").as_bytes());
            let loose_id = batch.put_loose(&loose).unwrap();
            let mut bulk = Vec::new();
            for i in 0..8usize {
                let bytes = encoded_blob(format!("fallback-finish-{errno}-{i:02}").as_bytes());
                bulk.push((batch.put(&bytes).unwrap(), bytes));
            }

            syncfs_hook::fail_on_call_errno(0, errno);
            sync_data_hook::reset();
            let _ = synced::take();

            batch.finish().unwrap();

            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
            // .pack + preserved loose object
            assert!(sync_data_hook::take_count() >= 2, "errno={errno}");
            let synced_dirs = synced::take();
            assert!(
                synced_dirs.contains(&store.packs_dir()),
                "packs_dir must be synced on fallback, errno={errno}"
            );
            assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
            assert_eq!(store.get(&loose_id).unwrap(), loose);
            for (id, bytes) in &bulk {
                assert_eq!(&store.get(id).unwrap(), bytes);
            }
            assert_no_temp_files(dir.path());
        }

        // 2. finish_with_same_mount_publish() fallback on Phase 1 ENOSYS/EPERM
        {
            let dir = TestDir::new(&format!("direct-pack-fallback-same-mount-{errno}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch_with_pack_config(BatchPackConfig {
                object_threshold: 4,
                byte_threshold: 0,
            });
            let loose = encoded_blob(format!("fallback-sm-loose-{errno}").as_bytes());
            let loose_id = batch.put_loose(&loose).unwrap();
            let mut bulk = Vec::new();
            for i in 0..8usize {
                let bytes = encoded_blob(format!("fallback-sm-{errno}-{i:02}").as_bytes());
                bulk.push((batch.put(&bytes).unwrap(), bytes));
            }

            syncfs_hook::fail_on_call_errno(0, errno);
            sync_data_hook::reset();
            let _ = synced::take();

            let mut extra_called = false;
            let used_syncfs = batch
                .finish_with_same_mount_publish::<KernelError, _>(true, || {
                    extra_called = true;
                    Ok(())
                })
                .unwrap();

            assert!(!used_syncfs, "errno={errno}");
            assert!(extra_called, "errno={errno}");
            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
            assert!(sync_data_hook::take_count() >= 2, "errno={errno}");
            assert!(synced::take().contains(&store.packs_dir()));
            assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
            assert_eq!(store.get(&loose_id).unwrap(), loose);
            for (id, bytes) in &bulk {
                assert_eq!(&store.get(id).unwrap(), bytes);
            }
            assert_no_temp_files(dir.path());
        }

        // 3. finish_phase1_with_same_mount_publish() fallback on Phase 1 ENOSYS/EPERM
        {
            let dir = TestDir::new(&format!("direct-pack-fallback-phase1-{errno}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch_with_pack_config(BatchPackConfig {
                object_threshold: 4,
                byte_threshold: 0,
            });
            let loose = encoded_blob(format!("fallback-p1-loose-{errno}").as_bytes());
            let loose_id = batch.put_loose(&loose).unwrap();
            let mut bulk = Vec::new();
            for i in 0..8usize {
                let bytes = encoded_blob(format!("fallback-p1-{errno}-{i:02}").as_bytes());
                bulk.push((batch.put(&bytes).unwrap(), bytes));
            }

            syncfs_hook::fail_on_call_errno(0, errno);
            sync_data_hook::reset();
            let _ = synced::take();

            let mut extra_called = false;
            let used_syncfs = batch
                .finish_phase1_with_same_mount_publish::<KernelError, _>(true, || {
                    extra_called = true;
                    Ok(())
                })
                .unwrap();

            assert!(!used_syncfs, "errno={errno}");
            assert!(!extra_called, "publish_extra must not run on ENOSYS/EPERM");
            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
            assert!(sync_data_hook::take_count() >= 2, "errno={errno}");
            assert!(synced::take().contains(&store.packs_dir()));
            assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
            assert_eq!(store.get(&loose_id).unwrap(), loose);
            for (id, bytes) in &bulk {
                assert_eq!(&store.get(id).unwrap(), bytes);
            }
            assert_no_temp_files(dir.path());
        }

        // 4a. publish_without_sync() when Phase 1 syncfs returns ENOSYS/EPERM
        {
            let dir = TestDir::new(&format!("direct-pack-fallback-pws-p1-{errno}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch_with_pack_config(BatchPackConfig {
                object_threshold: 4,
                byte_threshold: 0,
            });
            let loose = encoded_blob(format!("fallback-pws-loose-{errno}").as_bytes());
            let loose_id = batch.put_loose(&loose).unwrap();
            let mut bulk = Vec::new();
            for i in 0..8usize {
                let bytes = encoded_blob(format!("fallback-pws-{errno}-{i:02}").as_bytes());
                bulk.push((batch.put(&bytes).unwrap(), bytes));
            }

            syncfs_hook::fail_on_call_errno(0, errno);
            sync_data_hook::reset();
            let _ = synced::take();

            let published = batch.publish_without_sync().unwrap();
            published.sync_targeted().unwrap();

            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
            assert!(sync_data_hook::take_count() >= 2, "errno={errno}");
            assert!(synced::take().contains(&store.packs_dir()));
            assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
            assert_eq!(store.get(&loose_id).unwrap(), loose);
            for (id, bytes) in &bulk {
                assert_eq!(&store.get(id).unwrap(), bytes);
            }
            assert_no_temp_files(dir.path());
        }
    }

    // 4b. publish_without_sync() Phase 1 syncfs succeeds, then caller falls back
    //     to PublishedLooseBatch::sync_targeted() -> flushes deferred .idx and packs_dir.
    {
        let dir = TestDir::new("direct-pack-fallback-pws-deferred-idx");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch_with_pack_config(BatchPackConfig {
            object_threshold: 4,
            byte_threshold: 0,
        });
        let loose = encoded_blob(b"deferred-idx-loose");
        let loose_id = batch.put_loose(&loose).unwrap();
        let mut bulk = Vec::new();
        for i in 0..8usize {
            let bytes = encoded_blob(format!("deferred-idx-{i:02}").as_bytes());
            bulk.push((batch.put(&bytes).unwrap(), bytes));
        }

        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let published = batch.publish_without_sync().unwrap();
        assert_eq!(syncfs_hook::take_count(), 1);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());

        published.sync_targeted().unwrap();
        // Both deferred .idx and preserved loose object must be synced.
        assert_eq!(sync_data_hook::take_count(), 2);
        assert!(synced::take().contains(&store.packs_dir()));
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        assert_eq!(store.get(&loose_id).unwrap(), loose);
        for (id, bytes) in &bulk {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn direct_pack_fail_before_idx_across_all_linux_completion_methods() {
    for mode in ["publish_without_sync", "same_mount", "phase1"] {
        let dir = TestDir::new(&format!("direct-pack-fail-before-idx-{mode}"));
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch_with_pack_config(BatchPackConfig {
            object_threshold: 4,
            byte_threshold: 0,
        });
        let warrant = encoded_blob(format!("warrant-{mode}").as_bytes());
        let warrant_id = batch.put_loose(&warrant).unwrap();
        let mut bulk_ids = Vec::new();
        for i in 0..8usize {
            let bytes = encoded_blob(format!("fail-idx-{mode}-{i:02}").as_bytes());
            bulk_ids.push(batch.put(&bytes).unwrap());
        }

        pack::publish_hook::fail_before_idx();
        let mut extra_called = false;
        let err: KernelError = match mode {
            "publish_without_sync" => batch.publish_without_sync().unwrap_err(),
            "same_mount" => batch
                .finish_with_same_mount_publish::<KernelError, _>(true, || {
                    extra_called = true;
                    Ok(())
                })
                .unwrap_err(),
            "phase1" => batch
                .finish_phase1_with_same_mount_publish::<KernelError, _>(true, || {
                    extra_called = true;
                    Ok(())
                })
                .unwrap_err(),
            _ => unreachable!(),
        };

        assert!(matches!(err, KernelError::Io(_)), "mode={mode}");
        assert!(!extra_called, "publish_extra must not run, mode={mode}");
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 0, "mode={mode}");
        assert!(!store.contains(&warrant_id).unwrap(), "mode={mode}");
        for id in &bulk_ids {
            assert!(!store.contains(id).unwrap(), "mode={mode}");
        }
        assert_no_temp_files(dir.path());
    }
}
