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

#[cfg(target_os = "linux")]
#[test]
fn direct_pack_works_with_two_phase_same_mount_publish() {
    for promoted in [false, true] {
        let dir = TestDir::new(if promoted {
            "direct-pack-two-phase-promoted"
        } else {
            "direct-pack-two-phase-unpromoted"
        });
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = if promoted {
            store.batch_with_pack_config(BatchPackConfig {
                object_threshold: 4,
                byte_threshold: 0,
            })
        } else {
            store.batch()
        };

        let mut bulk = Vec::new();
        let count = if promoted { 10 } else { 5 };
        for i in 0..count {
            let bytes = encoded_blob(format!("two-phase-{promoted}-{i:02}").as_bytes());
            let id = batch.put(&bytes).unwrap();
            bulk.push((id, bytes));
        }

        let mut phase1_called = false;
        let mut phase2_called = false;
        let used_syncfs = batch
            .finish_two_phase_with_same_mount_publish::<KernelError, _, _>(
                true,
                || {
                    phase1_called = true;
                    Ok(())
                },
                true,
                || {
                    phase2_called = true;
                    Ok(())
                },
            )
            .unwrap();
        assert!(used_syncfs);
        assert!(phase1_called);
        assert!(phase2_called);
        assert_eq!(
            count_pack_files_with_ext(&store, "idx"),
            usize::from(promoted)
        );
        for (id, bytes) in &bulk {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }
}

#[test]
fn direct_pack_default_writes_zero_loose_temp_files_before_promotion() {
    let dir = TestDir::new("direct-pack-zero-loose-temps");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();

    let mut all = Vec::with_capacity(300);
    // Stage 255 objects (just below DEFAULT_DIRECT_PACK_OBJECT_THRESHOLD = 256).
    for i in 0..255usize {
        let bytes = encoded_blob(format!("mem-buffered-{i:04}-{}", "p".repeat(128)).as_bytes());
        let id = batch.put(&bytes).unwrap();
        all.push((id, bytes));
    }

    // Zero loose temp files or shard directories should exist on disk before promotion.
    assert!(store.list_temp_files().unwrap().is_empty());
    assert!(store.list_loose_objects().unwrap().is_empty());
    assert_eq!(batch.staged_counts(), (0, 0));

    // Read-your-writes must serve all 255 buffered objects directly from memory.
    for (id, bytes) in &all {
        assert!(batch.contains(id).unwrap());
        assert_eq!(&batch.get(id).unwrap(), bytes);
    }

    // Object 256 triggers parallel promotion directly to packfile; objects 257..300
    // exercise post-promotion incremental buffering.
    for i in 255..300usize {
        let bytes = encoded_blob(format!("post-promote-{i:04}-{}", "q".repeat(128)).as_bytes());
        let id = batch.put(&bytes).unwrap();
        all.push((id, bytes));
    }

    // Read-your-writes across promoted packed entries AND post-promotion buffered entries.
    let id_refs: Vec<&ObjectId> = all.iter().map(|(id, _)| id).collect();
    let got = batch.get_batch(&id_refs).unwrap();
    for ((_, expected), actual) in all.iter().zip(got.iter()) {
        assert_eq!(actual, expected);
    }
    // Still zero loose temp files on disk (only the temporary pack file in objects/packs/).
    assert_eq!(batch.staged_counts(), (0, 0));

    batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
    assert_eq!(count_pack_files_with_ext(&store, "pack"), 1);
    assert!(store.list_loose_objects().unwrap().is_empty());
    assert_no_temp_files(dir.path());
    for (id, bytes) in &all {
        assert_eq!(&store.get(id).unwrap(), bytes);
    }
}

#[test]
fn direct_pack_custom_config_caps_in_memory_buffer_at_32_mib_and_spills_safely() {
    let dir = TestDir::new("direct-pack-mem-cap-spill");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    // Custom config with byte_threshold disabled and high object_threshold:
    // the 32 MiB hard in-memory cap must spill excess objects to loose temp files
    // instead of growing memory unboundedly.
    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 100,
        byte_threshold: 0,
    });

    let mut all = Vec::new();
    // 9 x 4 MiB = 36 MiB > 32 MiB cap -> first 7-8 buffered in memory, remainder spilled.
    for i in 0..9u8 {
        let mut payload = vec![i; 4 * 1024 * 1024];
        payload[0] = i;
        let bytes = encoded_blob(&payload);
        let id = batch.put(&bytes).unwrap();
        all.push((id, bytes));
    }
    let (staged_disk, _) = batch.staged_counts();
    assert!(
        staged_disk >= 1,
        "expected excess payloads above 32 MiB cap to spill to loose temp files"
    );

    // Read-your-writes works seamlessly across both in-memory and spilled entries.
    for (id, bytes) in &all {
        assert!(batch.contains(id).unwrap());
        assert_eq!(&batch.get(id).unwrap(), bytes);
    }

    batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 0);
    assert_eq!(store.list_loose_objects().unwrap().len(), all.len());
    assert_no_temp_files(dir.path());
    for (id, bytes) in &all {
        assert_eq!(&store.get(id).unwrap(), bytes);
    }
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
