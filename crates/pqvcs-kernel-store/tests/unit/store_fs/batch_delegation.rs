#![cfg(test)]

use super::*;
use pqvcs_kernel::store::PreparedObject;

fn make_prepared(alg: HashAlgorithm, bytes: Vec<u8>) -> PreparedObject {
    let id = ObjectId::of_encoded(alg, &bytes);
    PreparedObject::new_validated(id, bytes)
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_put_batch_linux_sync_counts_at_zero_small_and_threshold_plus() {
    let dir = TestDir::new("fs-put-batch-linux-sync-counts");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects_dir = dir.path().join("objects");
    let alg_dir = objects_dir.join("sha384");

    // Count 0 (empty input): zero syncfs, zero sync_data, zero sync_dir.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert!(store.put_batch(&[]).unwrap().is_empty());
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    assert!(!objects_dir.exists());

    // Single-item fast path delegates to FsStore::put (write_atomically:
    // zero syncfs, zero batch sync_data_hook, targeted sync_dir).
    let single = encoded_blob(b"put-batch-single-fast-path");
    let single_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &single);
    let single_shard = store
        .object_path(&single_id)
        .parent()
        .unwrap()
        .to_path_buf();
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert_eq!(
        store.put_batch(&[single.as_slice()]).unwrap(),
        vec![single_id.clone()]
    );
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert_eq!(
        synced::take(),
        vec![
            dir.path().to_path_buf(),
            objects_dir.clone(),
            alg_dir.clone(),
            single_shard,
        ]
    );
    assert_no_temp_files(dir.path());

    // Multi-item batch with 1 missing object (paired with an already-existing
    // object) routes through FsStoreBatch with 1 sync_data, 0 syncfs, and
    // deduplicated sync_dir.
    let one_new = encoded_blob(b"put-batch-one-missing-multi");
    let one_new_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &one_new);
    let one_new_shard = store
        .object_path(&one_new_id)
        .parent()
        .unwrap()
        .to_path_buf();
    let mut expected_parents = HashSet::new();
    if !one_new_shard.exists() {
        record_missing_parents(&one_new_shard, &mut expected_parents).unwrap();
    }
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let got_ids = store
        .put_batch(&[single.as_slice(), one_new.as_slice()])
        .unwrap();
    assert_eq!(got_ids, vec![single_id.clone(), one_new_id.clone()]);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 1);
    let synced_dirs = synced::take();
    assert_eq!(synced_dirs.len(), 1 + expected_parents.len());
    assert_eq!(synced_dirs[0], one_new_shard);
    assert_no_temp_files(dir.path());

    // Small batches below LINUX_SYNCFS_THRESHOLD use per-file sync_data +
    // deduplicated sync_dir and zero syncfs calls.
    let small_end = LINUX_SYNCFS_THRESHOLD;
    for count in 2..small_end {
        let payloads: Vec<Vec<u8>> = (0..count)
            .map(|i| encoded_blob(format!("put-batch-small-{count}-{i}").as_bytes()))
            .collect();
        let mut expected_shards = HashSet::new();
        let mut expected_parents = HashSet::new();
        let mut expected_ids = Vec::with_capacity(count);
        for bytes in &payloads {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, bytes);
            let shard = store.object_path(&id).parent().unwrap().to_path_buf();
            if !shard.exists() {
                record_missing_parents(&shard, &mut expected_parents).unwrap();
            }
            expected_shards.insert(shard);
            expected_ids.push(id);
        }

        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_batch(&refs).unwrap();
        assert_eq!(ids, expected_ids, "count={count}");
        assert_eq!(syncfs_hook::take_count(), 0, "count={count}");
        assert_eq!(sync_data_hook::take_count(), count, "count={count}");

        let synced_dirs = synced::take();
        assert_eq!(
            synced_dirs.len(),
            expected_shards.len() + expected_parents.len(),
            "count={count}: {synced_dirs:?}"
        );
        let actual_shards: HashSet<PathBuf> = synced_dirs[..expected_shards.len()]
            .iter()
            .cloned()
            .collect();
        assert_eq!(actual_shards, expected_shards, "count={count}");
        assert_no_temp_files(dir.path());
        for (id, bytes) in ids.iter().zip(payloads.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Batches at or above LINUX_SYNCFS_THRESHOLD execute exactly 2 syncfs
    // barriers and zero sync_data / sync_dir calls.
    for count in [
        LINUX_SYNCFS_THRESHOLD,
        LINUX_SYNCFS_THRESHOLD + 2,
        LINUX_SYNCFS_THRESHOLD + 8,
    ] {
        let payloads: Vec<Vec<u8>> = (0..count)
            .map(|i| encoded_blob(format!("put-batch-large-{count}-{i}").as_bytes()))
            .collect();
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_batch(&refs).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 1, "count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "count={count}");
        assert!(synced::take().is_empty(), "count={count}");
        assert_no_temp_files(dir.path());
        for (id, bytes) in ids.iter().zip(payloads.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }

        // Re-putting already-loose objects performs zero disk syncs.
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        assert_eq!(store.put_batch(&refs).unwrap(), ids);
        assert_eq!(syncfs_hook::take_count(), 0, "existing count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "existing count={count}");
        assert!(synced::take().is_empty(), "existing count={count}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_put_prepared_batch_linux_sync_counts_at_zero_small_and_threshold_plus() {
    let dir = TestDir::new("fs-put-prepared-batch-linux-sync-counts");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects_dir = dir.path().join("objects");

    // Count 0 (empty input): zero syncfs, zero sync_data, zero sync_dir.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert!(store.put_prepared_batch(Vec::new()).unwrap().is_empty());
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    assert!(!objects_dir.exists());

    // Small batches (1, 2, 3 missing objects) use per-file sync_data +
    // deduplicated sync_dir and zero syncfs calls.
    for count in 1..LINUX_SYNCFS_THRESHOLD {
        let payloads: Vec<Vec<u8>> = (0..count)
            .map(|i| encoded_blob(format!("put-prepared-small-{count}-{i}").as_bytes()))
            .collect();
        let mut expected_shards = HashSet::new();
        let mut expected_parents = HashSet::new();
        let mut prepared = Vec::with_capacity(count);
        let mut expected_ids = Vec::with_capacity(count);
        for bytes in &payloads {
            let obj = make_prepared(HashAlgorithm::Sha384, bytes.clone());
            let id = obj.id().clone();
            let shard = store.object_path(&id).parent().unwrap().to_path_buf();
            if !shard.exists() {
                record_missing_parents(&shard, &mut expected_parents).unwrap();
            }
            expected_shards.insert(shard);
            expected_ids.push(id);
            prepared.push(obj);
        }

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_prepared_batch(prepared).unwrap();
        assert_eq!(ids, expected_ids, "count={count}");
        assert_eq!(syncfs_hook::take_count(), 0, "count={count}");
        assert_eq!(sync_data_hook::take_count(), count, "count={count}");

        let synced_dirs = synced::take();
        assert_eq!(
            synced_dirs.len(),
            expected_shards.len() + expected_parents.len(),
            "count={count}: {synced_dirs:?}"
        );
        let actual_shards: HashSet<PathBuf> = synced_dirs[..expected_shards.len()]
            .iter()
            .cloned()
            .collect();
        assert_eq!(actual_shards, expected_shards, "count={count}");
        assert_no_temp_files(dir.path());
        for (id, bytes) in ids.iter().zip(payloads.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Batches at or above LINUX_SYNCFS_THRESHOLD execute exactly 2 syncfs
    // barriers and zero sync_data / sync_dir calls.
    for count in [
        LINUX_SYNCFS_THRESHOLD,
        LINUX_SYNCFS_THRESHOLD + 2,
        LINUX_SYNCFS_THRESHOLD + 8,
    ] {
        let payloads: Vec<Vec<u8>> = (0..count)
            .map(|i| encoded_blob(format!("put-prepared-large-{count}-{i}").as_bytes()))
            .collect();
        let prepared: Vec<PreparedObject> = payloads
            .iter()
            .cloned()
            .map(|b| make_prepared(HashAlgorithm::Sha384, b))
            .collect();

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_prepared_batch(prepared).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 1, "count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "count={count}");
        assert!(synced::take().is_empty(), "count={count}");
        assert_no_temp_files(dir.path());
        for (id, bytes) in ids.iter().zip(payloads.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }

        // Re-putting already-loose objects performs zero disk syncs.
        let repeat: Vec<PreparedObject> = payloads
            .iter()
            .cloned()
            .map(|b| make_prepared(HashAlgorithm::Sha384, b))
            .collect();
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        assert_eq!(store.put_prepared_batch(repeat).unwrap(), ids);
        assert_eq!(syncfs_hook::take_count(), 0, "existing count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "existing count={count}");
        assert!(synced::take().is_empty(), "existing count={count}");
    }
}

#[test]
fn fs_store_batch_writes_preserve_order_with_duplicates_and_skip_packed_objects() {
    let dir = TestDir::new("fs-batch-order-dups-packed");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b0 = encoded_blob(b"dup-order-0");
    let b1 = encoded_blob(b"dup-order-1");
    let b2 = encoded_blob(b"dup-order-2");
    let b3 = encoded_blob(b"dup-order-3");
    let expected = vec![
        ObjectId::of_encoded(HashAlgorithm::Sha384, &b0),
        ObjectId::of_encoded(HashAlgorithm::Sha384, &b1),
        ObjectId::of_encoded(HashAlgorithm::Sha384, &b0),
        ObjectId::of_encoded(HashAlgorithm::Sha384, &b2),
        ObjectId::of_encoded(HashAlgorithm::Sha384, &b1),
        ObjectId::of_encoded(HashAlgorithm::Sha384, &b3),
    ];

    let ids = store
        .put_batch(&[
            b0.as_slice(),
            b1.as_slice(),
            b0.as_slice(),
            b2.as_slice(),
            b1.as_slice(),
            b3.as_slice(),
        ])
        .unwrap();
    assert_eq!(ids, expected);
    assert_no_temp_files(dir.path());

    // Pack all 4 unique objects and remove loose copies.
    let unique = vec![
        expected[0].clone(),
        expected[1].clone(),
        expected[3].clone(),
        expected[5].clone(),
    ];
    store.pack_objects(&unique).unwrap();
    store.remove_loose_objects(&unique).unwrap();
    assert!(store.list_loose_objects().unwrap().is_empty());

    // Re-putting packed objects through both put_batch and put_prepared_batch
    // skips staging, performs zero disk syncs, and reuses the pack index cache.
    #[cfg(target_os = "linux")]
    {
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
    }
    let ids_again = store
        .put_batch(&[b0.as_slice(), b1.as_slice(), b2.as_slice(), b3.as_slice()])
        .unwrap();
    assert_eq!(ids_again, unique);
    assert!(store.list_loose_objects().unwrap().is_empty());
    assert_eq!(store.pack_cache().index_load_count(), 1);
    #[cfg(target_os = "linux")]
    {
        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
    }

    let prepared = vec![
        make_prepared(HashAlgorithm::Sha384, b3.clone()),
        make_prepared(HashAlgorithm::Sha384, b0.clone()),
        make_prepared(HashAlgorithm::Sha384, b3.clone()),
        make_prepared(HashAlgorithm::Sha384, b2.clone()),
    ];
    let expected_prepared = vec![
        expected[5].clone(),
        expected[0].clone(),
        expected[5].clone(),
        expected[3].clone(),
    ];
    #[cfg(target_os = "linux")]
    {
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
    }
    assert_eq!(
        store.put_prepared_batch(prepared).unwrap(),
        expected_prepared
    );
    assert!(store.list_loose_objects().unwrap().is_empty());
    assert_eq!(store.pack_cache().index_load_count(), 1);
    #[cfg(target_os = "linux")]
    {
        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
    }
}

#[test]
fn fs_store_batch_writes_validate_before_staging_and_preserve_error_parity() {
    let dir = TestDir::new("fs-batch-error-parity");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let valid = encoded_blob(b"valid-before-invalid");
    let valid_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &valid);

    // Invalid object in put_batch fails before staging any file.
    let err = store
        .put_batch(&[valid.as_slice(), b"not-a-valid-object"])
        .unwrap_err();
    assert!(matches!(err, KernelError::Decode(_)), "{err:?}");
    assert!(!store.contains(&valid_id).unwrap());
    assert!(!dir.path().join("objects").exists());
    assert_no_temp_files(dir.path());

    // Mismatched hash algorithm in put_prepared_batch fails before staging.
    let good_prepared = make_prepared(HashAlgorithm::Sha384, valid.clone());
    let wrong_alg = make_prepared(HashAlgorithm::Sha512, encoded_blob(b"wrong-alg"));
    let err = store
        .put_prepared_batch(vec![good_prepared, wrong_alg])
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidParams(_)), "{err:?}");
    assert!(!store.contains(&valid_id).unwrap());
    assert!(!dir.path().join("objects").exists());
    assert_no_temp_files(dir.path());

    // Oversized payload fails before staging for both put_batch and put_prepared_batch.
    let oversized_len = usize::try_from(MAX_OBJECT_LEN).unwrap() + 1;
    let oversized = vec![0u8; oversized_len];
    let err = store
        .put_batch(&[valid.as_slice(), oversized.as_slice()])
        .unwrap_err();
    assert!(
        matches!(err, KernelError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData),
        "{err:?}"
    );
    assert!(!store.contains(&valid_id).unwrap());
    assert!(!dir.path().join("objects").exists());
    assert_no_temp_files(dir.path());

    let oversized_prepared =
        PreparedObject::new_validated(ObjectId::of_encoded(HashAlgorithm::Sha384, b"x"), oversized);
    let err = store
        .put_prepared_batch(vec![
            make_prepared(HashAlgorithm::Sha384, valid),
            oversized_prepared,
        ])
        .unwrap_err();
    assert!(
        matches!(err, KernelError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData),
        "{err:?}"
    );
    assert!(!store.contains(&valid_id).unwrap());
    assert!(!dir.path().join("objects").exists());
    assert_no_temp_files(dir.path());
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_batch_writes_sync_failures_return_io_error_and_leave_no_temp_files() {
    // Small batch sync_data failure on put_batch.
    let dir_small = TestDir::new("fs-put-batch-small-sync-fail");
    let store_small = FsStore::new(dir_small.path(), HashAlgorithm::Sha384);
    let small_blobs: Vec<Vec<u8>> = (0..(LINUX_SYNCFS_THRESHOLD - 1))
        .map(|i| encoded_blob(format!("put-batch-sync-data-fail-{i}").as_bytes()))
        .collect();
    let small_refs: Vec<&[u8]> = small_blobs.iter().map(Vec::as_slice).collect();
    let small_ids: Vec<ObjectId> = small_blobs
        .iter()
        .map(|b| ObjectId::of_encoded(HashAlgorithm::Sha384, b))
        .collect();

    synced::take();
    syncfs_hook::reset();
    let fail_idx = small_blobs.len().saturating_sub(1);
    sync_data_hook::fail_on_call(fail_idx);
    let err = if small_refs.len() == 1 {
        let batch = store_small.batch();
        batch.put(small_refs[0]).unwrap();
        batch.finish().unwrap_err()
    } else {
        store_small.put_batch(&small_refs).unwrap_err()
    };
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 0);
    let sync_data_calls = sync_data_hook::take_count();
    assert!(
        (1..=small_blobs.len()).contains(&sync_data_calls),
        "expected between 1 and {} sync_data calls, got {sync_data_calls}",
        small_blobs.len()
    );
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir_small.path());
    for id in &small_ids {
        assert!(!store_small.contains(id).unwrap());
    }

    // Large batch syncfs failure on put_batch.
    let dir_large = TestDir::new("fs-put-batch-large-syncfs-fail");
    let store_large = FsStore::new(dir_large.path(), HashAlgorithm::Sha384);
    let large_blobs: Vec<Vec<u8>> = (0..LINUX_SYNCFS_THRESHOLD + 1)
        .map(|i| encoded_blob(format!("put-batch-syncfs-fail-{i}").as_bytes()))
        .collect();
    let large_refs: Vec<&[u8]> = large_blobs.iter().map(Vec::as_slice).collect();

    synced::take();
    sync_data_hook::reset();
    syncfs_hook::fail_on_call(0);
    let err = store_large.put_batch(&large_refs).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir_large.path());

    // Large batch syncfs failure on put_prepared_batch.
    let dir_prep = TestDir::new("fs-put-prepared-batch-syncfs-fail");
    let store_prep = FsStore::new(dir_prep.path(), HashAlgorithm::Sha384);
    let prep_objs: Vec<PreparedObject> = (0..LINUX_SYNCFS_THRESHOLD + 1)
        .map(|i| {
            make_prepared(
                HashAlgorithm::Sha384,
                encoded_blob(format!("put-prepared-syncfs-fail-{i}").as_bytes()),
            )
        })
        .collect();

    synced::take();
    sync_data_hook::reset();
    syncfs_hook::fail_on_call(0);
    let err = store_prep.put_prepared_batch(prep_objs).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir_prep.path());
}

fn deterministic_file_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut data = vec![0u8; len];
    let mut state = seed.wrapping_add(1).wrapping_mul(0x517c_c1b7_2722_0a95);
    for chunk in data.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let bytes = state.to_le_bytes();
        let n = chunk.len().min(bytes.len());
        chunk[..n].copy_from_slice(&bytes[..n]);
    }
    data
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_direct_chunked_file_writes_commit_with_single_syncfs_barrier() {
    use pqvcs_kernel::chunk::{store_file, store_file_reader, ChunkerParams};
    use pqvcs_kernel::store::MemoryStore;
    use std::io;

    // 10 MiB (> 8 MiB PREPARED_WINDOW_MAX_BYTES) spans multiple prepared windows.
    let data = deterministic_file_bytes(10 << 20, 42);
    let params = ChunkerParams::default();

    let ref_store = MemoryStore::new(HashAlgorithm::Sha384);
    let expected_id = store_file(&ref_store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let expected_manifest = ref_store.get(&expected_id).unwrap();

    // 1. Direct store_file on FsStore: 1 syncfs, 0 sync_data, 0 sync_dir.
    let dir_slice = TestDir::new("fs-direct-store-file-syncfs");
    let store_slice = FsStore::new(dir_slice.path(), HashAlgorithm::Sha384);
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();

    let slice_id = store_file(&store_slice, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(slice_id, expected_id);
    assert_eq!(store_slice.get(&slice_id).unwrap(), expected_manifest);
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir_slice.path());

    // 2. Direct store_file_reader on FsStore: 1 syncfs, 0 sync_data, 0 sync_dir.
    let dir_reader = TestDir::new("fs-direct-store-file-reader-syncfs");
    let store_reader = FsStore::new(dir_reader.path(), HashAlgorithm::Sha384);
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();

    let (reader_id, reader_len) = store_file_reader(
        &store_reader,
        HashAlgorithm::Sha384,
        io::Cursor::new(&data),
        &params,
    )
    .unwrap();
    assert_eq!(reader_id, expected_id);
    assert_eq!(reader_len, data.len() as u64);
    assert_eq!(store_reader.get(&reader_id).unwrap(), expected_manifest);
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir_reader.path());

    // 3. Multi-file writes inside an outer FsStoreBatch defer durability until batch.finish().
    let data2 = deterministic_file_bytes(2 << 20, 99);
    let dir_outer = TestDir::new("fs-outer-batch-multi-file-syncfs");
    let store_outer = FsStore::new(dir_outer.path(), HashAlgorithm::Sha384);
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();

    let outer = store_outer.batch();
    let id1 = store_file(&outer, HashAlgorithm::Sha384, &data, &params).unwrap();
    let (id2, len2) = store_file_reader(
        &outer,
        HashAlgorithm::Sha384,
        io::Cursor::new(&data2),
        &params,
    )
    .unwrap();
    assert_eq!(id1, expected_id);
    assert_eq!(len2, data2.len() as u64);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    outer.finish().unwrap();
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir_outer.path());
    assert_eq!(store_outer.get(&id1).unwrap(), expected_manifest);
    assert!(store_outer.contains(&id2).unwrap());
}

#[test]
fn fs_store_file_scoped_write_batch_cleans_up_temp_files_on_mid_file_read_error() {
    use pqvcs_kernel::chunk::{store_file_reader, ChunkerParams};
    use std::io;

    struct FailAfterBytes<'a> {
        data: &'a [u8],
        pos: usize,
        fail_at: usize,
    }

    impl io::Read for FailAfterBytes<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.fail_at {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "synthetic mid-file read failure",
                ));
            }
            let remaining = self.fail_at - self.pos;
            let n = buf.len().min(remaining).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    // 10 MiB input with failure after 9 MiB (past the first 8 MiB window flush).
    let data = deterministic_file_bytes(10 << 20, 77);
    let params = ChunkerParams::default();
    let dir = TestDir::new("fs-file-batch-mid-read-error");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let mut reader = FailAfterBytes {
        data: &data,
        pos: 0,
        fail_at: 9 << 20,
    };
    let err = store_file_reader(&store, HashAlgorithm::Sha384, &mut reader, &params).unwrap_err();
    assert!(
        matches!(err, KernelError::Io(ref e) if e.kind() == io::ErrorKind::BrokenPipe),
        "expected BrokenPipe error, got {err:?}"
    );
    assert_no_temp_files(dir.path());

    // Collect any published object paths under `objects/sha384/<shard>/`.
    let mut published = Vec::new();
    let alg_dir = dir.path().join("objects").join("sha384");
    if alg_dir.exists() {
        for shard in fs::read_dir(&alg_dir).unwrap() {
            let shard_path = shard.unwrap().path();
            if shard_path.is_dir() {
                let shard_name = shard_path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                for entry in fs::read_dir(&shard_path).unwrap() {
                    let path = entry.unwrap().path();
                    let file_name = path.file_name().unwrap().to_string_lossy().into_owned();
                    published.push((shard_name.clone(), file_name, path));
                }
            }
        }
    }

    // On Linux, FsStoreBatch defers all publishes until finish(), so dropping
    // an uncommitted file-scoped batch leaves zero published objects. On
    // non-Linux platforms, FsStoreBatch flushes every BATCH_CHUNK_SIZE (64)
    // staged objects to bound open file descriptors, so earlier content-
    // addressed Chunk blobs may already be published, while uncommitted temp
    // files are removed on drop and no FileManifest is ever published.
    #[cfg(target_os = "linux")]
    assert!(
        published.is_empty(),
        "expected no published objects after mid-file error, found {published:?}"
    );
    for (shard_name, file_name, path) in &published {
        let id = ObjectId::parse(&format!("sha384:{shard_name}{file_name}"))
            .unwrap_or_else(|e| panic!("unexpected file {path:?}: {e}"));
        let bytes = store.get(&id).unwrap();
        assert_eq!(
            pqvcs_kernel::object::check_object(&bytes).unwrap(),
            pqvcs_kernel::object::ObjectKind::Chunk,
            "expected only Chunk objects (never a FileManifest) after mid-file error"
        );
    }

    // A chunked file (> CHUNK_THRESHOLD) that fails before BATCH_CHUNK_SIZE
    // chunks are staged publishes zero objects on all platforms.
    let small_data = deterministic_file_bytes(2 << 20, 78);
    let small_dir = TestDir::new("fs-file-batch-mid-read-error-small");
    let small_store = FsStore::new(small_dir.path(), HashAlgorithm::Sha384);
    let mut small_reader = FailAfterBytes {
        data: &small_data,
        pos: 0,
        fail_at: 1_200_000,
    };
    let small_err = store_file_reader(
        &small_store,
        HashAlgorithm::Sha384,
        &mut small_reader,
        &params,
    )
    .unwrap_err();
    assert!(
        matches!(small_err, KernelError::Io(ref e) if e.kind() == io::ErrorKind::BrokenPipe),
        "expected BrokenPipe error, got {small_err:?}"
    );
    assert_no_temp_files(small_dir.path());
    let small_alg_dir = small_dir.path().join("objects").join("sha384");
    if small_alg_dir.exists() {
        for shard in fs::read_dir(&small_alg_dir).unwrap() {
            let shard_path = shard.unwrap().path();
            if shard_path.is_dir() {
                let entries: Vec<_> = fs::read_dir(&shard_path)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .collect();
                assert!(
                    entries.is_empty(),
                    "expected no published objects after small mid-file error, found {entries:?}"
                );
            }
        }
    }
}
