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
        // Only 1 loose object is staged (< LINUX_SYNCFS_THRESHOLD), so
        // finish_with_same_mount_publish uses targeted sync and skips
        // publish_extra, whereas finish_phase1_with_same_mount_publish always
        // executes Phase 1 syncfs and invokes publish_extra.
        assert_eq!(used_syncfs, phase1);
        assert_eq!(extra_called, phase1);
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
