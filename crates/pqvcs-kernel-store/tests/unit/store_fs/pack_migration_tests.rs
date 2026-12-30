use std::fs;

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::{BatchPackConfig, FsStore};

use super::direct_pack_tests::count_pack_files_with_ext;
use super::{assert_no_temp_files, encoded_blob};
use crate::test_dir::TestDir;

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

    // Stage 19 non-preserved objects (one below the threshold), large enough
    // that the in-memory cap spills some of them to loose temp files.
    for i in 0..19usize {
        let payload = format!("migrate-err-{i:02}-{}", "m".repeat(2 * 1024 * 1024));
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
    assert_eq!(batch3.staged_counts(), (0, 0));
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
