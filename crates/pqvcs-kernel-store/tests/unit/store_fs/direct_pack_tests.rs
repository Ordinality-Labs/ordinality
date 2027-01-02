use std::fs;

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{ObjectStore, PreparedObject};
use pqvcs_kernel_store::{pack, BatchPackConfig, FsStore};

use super::{assert_no_temp_files, encoded_blob};
use crate::test_dir::TestDir;

pub(super) fn count_pack_files_with_ext(store: &FsStore, ext: &str) -> usize {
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
    // Fresh compressible objects <= 2 MiB transfer ownership directly into DeltaWindow.
    assert!(
        reclaimed.is_empty(),
        "expected fresh compressible objects to move into DeltaWindow without copying"
    );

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
fn direct_pack_works_with_phase1_publish() {
    let dir = TestDir::new("direct-pack-phase1-publish");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 4,
        byte_threshold: 0,
    });

    let mut bulk = Vec::new();
    for i in 0..10usize {
        let bytes = encoded_blob(format!("phase1-{i:02}").as_bytes());
        let id = batch.put(&bytes).unwrap();
        bulk.push((id, bytes));
    }
    let preserved = encoded_blob(b"phase1-preserved");
    let preserved_id = batch.put_loose(&preserved).unwrap();

    let mut extra_called = false;
    let used_syncfs = batch
        .finish_phase1_with_same_mount_publish::<KernelError, _>(true, || {
            extra_called = true;
            Ok(())
        })
        .unwrap();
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

#[test]
fn direct_pack_parallel_sharded_delta_chains_are_deterministic_and_compressed() {
    fn build_dataset() -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for family in 0..8usize {
            let mut state = 0x1234_5678_u64.wrapping_add(family as u64);
            let len = 4_096 + (family % 4) * 4_096;
            let mut base = Vec::with_capacity(len);
            while base.len() < len {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                base.extend_from_slice(&state.to_le_bytes());
            }
            base.truncate(len);
            for rev in 0..16usize {
                let mut payload = base.clone();
                let pos = (rev * 193) % (len - 64);
                payload[pos..pos + 32].fill((rev as u8).wrapping_add(11));
                out.push(encoded_blob(&payload));
            }
        }
        out
    }

    let dataset = build_dataset();
    let total_raw: u64 = dataset.iter().map(|b| b.len() as u64).sum();

    let run_once = |label: &str| {
        let dir = TestDir::new(label);
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch_with_pack_config(BatchPackConfig {
            object_threshold: 32,
            byte_threshold: 0,
        });
        let prepared: Vec<PreparedObject> = dataset
            .iter()
            .map(|bytes| {
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, bytes);
                PreparedObject::new_validated(id, bytes.clone())
            })
            .collect();
        let ids = batch.put_prepared_batch(prepared).unwrap();
        batch.finish().unwrap();

        assert_eq!(count_pack_files_with_ext(&store, "pack"), 1);
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        assert_no_temp_files(dir.path());
        for (id, expected) in ids.iter().zip(dataset.iter()) {
            assert_eq!(&store.get(id).unwrap(), expected);
        }

        let mut pack_bytes = Vec::new();
        let mut idx_bytes = Vec::new();
        for entry in fs::read_dir(store.packs_dir()).unwrap().flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("pack") {
                pack_bytes = fs::read(&path).unwrap();
            } else if path.extension().and_then(|s| s.to_str()) == Some("idx") {
                idx_bytes = fs::read(&path).unwrap();
            }
        }
        (pack_bytes, idx_bytes)
    };

    let (pack_a, idx_a) = run_once("direct-pack-det-a");
    let (pack_b, idx_b) = run_once("direct-pack-det-b");
    assert_eq!(pack_a, pack_b, "pack bytes must be deterministic");
    assert_eq!(idx_a, idx_b, "idx bytes must be deterministic");
    assert!(
        (pack_a.len() as u64) < total_raw / 2,
        "expected delta compression across sharded families: pack={} raw={}",
        pack_a.len(),
        total_raw
    );
}

#[test]
fn direct_pack_concurrent_puts_and_read_your_writes_gets() {
    use std::sync::{Arc, Mutex};

    let dir = TestDir::new("direct-pack-concurrent-rw");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch_with_pack_config(BatchPackConfig {
        object_threshold: 32,
        byte_threshold: 0,
    });
    type WrittenEntries = Arc<Mutex<Vec<(ObjectId, Vec<u8>)>>>;
    let written: WrittenEntries = Arc::new(Mutex::new(Vec::new()));

    std::thread::scope(|scope| {
        // Two writer threads concurrently pushing batches and incremental puts.
        for worker in 0..2usize {
            let batch_ref = &batch;
            let written_ref = Arc::clone(&written);
            scope.spawn(move || {
                for round in 0..4usize {
                    let mut prepared = Vec::with_capacity(48);
                    let mut pairs = Vec::with_capacity(48);
                    for i in 0..48usize {
                        let payload = format!(
                            "concurrent-w{worker}-r{round}-i{i:03}-{}",
                            "z".repeat(2048 + (i % 4) * 512)
                        );
                        let bytes = encoded_blob(payload.as_bytes());
                        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
                        pairs.push((id.clone(), bytes.clone()));
                        prepared.push(PreparedObject::new_validated(id, bytes));
                    }
                    batch_ref.put_prepared_batch(prepared).unwrap();
                    written_ref.lock().unwrap().extend(pairs);
                }
            });
        }

        // Reader thread continuously exercising read-your-writes get/contains while encoding runs.
        let batch_ref = &batch;
        let written_ref = Arc::clone(&written);
        scope.spawn(move || {
            for _ in 0..64usize {
                let snapshot: Vec<(ObjectId, Vec<u8>)> = {
                    let guard = written_ref.lock().unwrap();
                    guard.iter().rev().take(8).cloned().collect()
                };
                for (id, expected) in snapshot {
                    assert!(batch_ref.contains(&id).unwrap());
                    assert_eq!(batch_ref.get(&id).unwrap(), expected);
                }
                std::thread::yield_now();
            }
        });
    });

    let all = written.lock().unwrap().clone();
    assert_eq!(all.len(), 2 * 4 * 48);
    for (id, expected) in &all {
        assert_eq!(&batch.get(id).unwrap(), expected);
    }

    batch.finish().unwrap();
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
    assert_no_temp_files(dir.path());
    for (id, expected) in &all {
        assert_eq!(&store.get(id).unwrap(), expected);
    }
}

#[test]
fn direct_pack_duplicate_ids_and_drop_cleanup() {
    let dir = TestDir::new("direct-pack-dups-and-drop");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let cfg = BatchPackConfig {
        object_threshold: 16,
        byte_threshold: 0,
    };

    // 1. Dropped unfinished batch after parallel chunk encoding leaves zero packs or temps.
    {
        let aborted = store.batch_with_pack_config(cfg);
        let prepared: Vec<PreparedObject> = (0..40usize)
            .map(|i| {
                let bytes =
                    encoded_blob(format!("abort-obj-{i:03}-{}", "a".repeat(2048)).as_bytes());
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
                PreparedObject::new_validated(id, bytes)
            })
            .collect();
        aborted.put_prepared_batch(prepared).unwrap();
        drop(aborted);
    }
    assert_eq!(count_pack_files_with_ext(&store, "pack"), 0);
    assert_eq!(count_pack_files_with_ext(&store, "idx"), 0);
    assert_no_temp_files(dir.path());

    // 2. Duplicate IDs within a chunk and across put/put_batch/put_prepared_batch.
    let batch = store.batch_with_pack_config(cfg);
    let unique: Vec<(ObjectId, Vec<u8>)> = (0..32usize)
        .map(|i| {
            let bytes =
                encoded_blob(format!("dup-family-{}-{}", i / 4, "m".repeat(4096)).as_bytes());
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
            (id, bytes)
        })
        .collect();
    let mut with_dups: Vec<PreparedObject> = Vec::new();
    for (id, bytes) in &unique {
        with_dups.push(PreparedObject::new_validated(id.clone(), bytes.clone()));
    }
    for (id, bytes) in unique.iter().take(10) {
        with_dups.push(PreparedObject::new_validated(id.clone(), bytes.clone()));
    }
    batch.put_prepared_batch(with_dups).unwrap();
    let dup_refs: Vec<&[u8]> = unique.iter().map(|(_, b)| b.as_slice()).collect();
    batch.put_batch(&dup_refs).unwrap();
    batch.finish().unwrap();

    assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
    assert_no_temp_files(dir.path());
    for (id, expected) in &unique {
        assert_eq!(&store.get(id).unwrap(), expected);
    }
}

#[test]
fn direct_pack_reclaim_handles_duplicates_oversized_and_window_eviction() {
    let make_prepared = |bytes: Vec<u8>| {
        PreparedObject::new_validated(ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes), bytes)
    };
    let assert_cleared = |bufs: &[Vec<u8>]| {
        assert!(bufs.iter().all(|b| b.is_empty() && b.capacity() > 0));
    };

    let oversized_comp = encoded_blob(&vec![b'C'; 2 * 1024 * 1024 + 4096]);
    let mut prng = 0x9e37_79b9_7f4a_7c15_u64;
    let mut raw_incomp = vec![0u8; 2 * 1024 * 1024 + 4096];
    for chunk in raw_incomp.chunks_mut(8) {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
        chunk.copy_from_slice(&prng.to_le_bytes()[..chunk.len()]);
    }
    let oversized_incomp = encoded_blob(&raw_incomp);
    let fresh_small: Vec<Vec<u8>> = (0..48usize)
        .map(|i| {
            let mut payload = vec![b'a'.wrapping_add((i % 26) as u8); 512 * 1024];
            payload[..8].copy_from_slice(&(i as u64).to_be_bytes());
            encoded_blob(&payload)
        })
        .collect();
    let cfg = BatchPackConfig {
        object_threshold: 1,
        byte_threshold: 0,
    };

    let run = |label: &str, use_reclaim: bool| {
        let dir = TestDir::new(label);
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch_with_pack_config(cfg);
        let mut expected: Vec<(ObjectId, Vec<u8>)> = Vec::new();

        let put = |items: Vec<PreparedObject>| -> (Vec<ObjectId>, usize) {
            if use_reclaim {
                let (ids, reclaimed) = batch.put_prepared_batch_reclaim(items).unwrap();
                assert_cleared(&reclaimed);
                (ids, reclaimed.len())
            } else {
                (batch.put_prepared_batch(items).unwrap(), 0)
            }
        };

        // 1. Oversized (> 2 MiB) compressible + incompressible + in-call duplicate: immediate reclaim.
        let (ids1, r1) = put(vec![
            make_prepared(oversized_comp.clone()),
            make_prepared(oversized_incomp.clone()),
            make_prepared(oversized_comp.clone()),
        ]);
        assert!(!use_reclaim || r1 == 3);
        expected.extend([
            (ids1[0].clone(), oversized_comp.clone()),
            (ids1[1].clone(), oversized_incomp.clone()),
        ]);

        // 2. Already-packed duplicate: immediate reclaim.
        let (_, r2) = put(vec![make_prepared(oversized_comp.clone())]);
        assert!(!use_reclaim || r2 == 1);

        // 3. Exceed 16 MiB MAX_WINDOW_TOTAL_BYTES (48 x 512 KiB = 24 MiB): steady-state eviction reclaim.
        let mut evicted_reclaimed = 0usize;
        for chunk in fresh_small.chunks(16) {
            let (ids, r) = put(chunk.iter().cloned().map(&make_prepared).collect());
            evicted_reclaimed += r;
            expected.extend(ids.into_iter().zip(chunk.iter().cloned()));
        }
        assert!(!use_reclaim || evicted_reclaimed > 0);
        for (id, bytes) in &expected {
            assert!(batch.contains(id).unwrap() && &batch.get(id).unwrap() == bytes);
        }
        batch.finish().unwrap();
        assert_eq!(
            (
                count_pack_files_with_ext(&store, "pack"),
                count_pack_files_with_ext(&store, "idx")
            ),
            (1, 1)
        );
        assert_no_temp_files(dir.path());
        for (id, bytes) in &expected {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        let mut pack_and_idx = (Vec::new(), Vec::new());
        for entry in fs::read_dir(store.packs_dir()).unwrap().flatten() {
            match entry.path().extension().and_then(|s| s.to_str()) {
                Some("pack") => pack_and_idx.0 = fs::read(entry.path()).unwrap(),
                Some("idx") => pack_and_idx.1 = fs::read(entry.path()).unwrap(),
                _ => {}
            }
        }
        pack_and_idx
    };

    assert_eq!(
        run("direct-pack-reclaim-yes", true),
        run("direct-pack-reclaim-no", false)
    );
}
