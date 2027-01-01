use super::*;
use pqvcs_kernel_store::LooseObjectStats;

#[test]
fn loose_counter_tracks_put_batch_finish_and_remove_without_extra_syncs() {
    let dir = TestDir::new("loose-counter-ops");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Absent by default; writing before seeding does not synthesize a bogus count from 0.
    assert_eq!(store.read_loose_counter(), None);
    let pre_seed = encoded_blob(b"before-seed");
    let pre_id = store.put(&pre_seed).unwrap();
    assert_eq!(store.read_loose_counter(), None);

    // Seed from exact on-disk state.
    let pre_len = u64::try_from(pre_seed.len()).unwrap();
    store.write_loose_counter(LooseObjectStats {
        count: 1,
        bytes: pre_len,
    });
    assert_eq!(
        store.read_loose_counter(),
        Some(LooseObjectStats {
            count: 1,
            bytes: pre_len,
        })
    );

    // `FsStore::put` increments once for a new object and not for duplicates.
    let b1 = encoded_blob(b"single-put-payload");
    let b1_len = u64::try_from(b1.len()).unwrap();
    let id1 = store.put(&b1).unwrap();
    let id1_dup = store.put(&b1).unwrap();
    assert_eq!(id1, id1_dup);
    assert_eq!(
        store.read_loose_counter(),
        Some(LooseObjectStats {
            count: 2,
            bytes: pre_len + b1_len,
        })
    );

    // `FsStoreBatch::finish` updates the counter for newly published objects (both
    // single-object targeted path and multi-object syncfs path on Linux) without
    // adding any extra `sync_dir` calls for the counter file.
    let b2 = encoded_blob(b"batch-single");
    let b2_len = u64::try_from(b2.len()).unwrap();
    synced::take();
    let batch_one = store.batch();
    let id2 = batch_one.put(&b2).unwrap();
    batch_one.finish().unwrap();
    assert!(
        !synced::take().contains(&dir.path().to_path_buf()),
        "advisory counter write must not fsync store root"
    );
    assert_eq!(
        store.read_loose_counter(),
        Some(LooseObjectStats {
            count: 3,
            bytes: pre_len + b1_len + b2_len,
        })
    );

    let b3 = encoded_blob(b"batch-multi-a");
    let b4 = encoded_blob(b"batch-multi-bb");
    let b3_len = u64::try_from(b3.len()).unwrap();
    let b4_len = u64::try_from(b4.len()).unwrap();
    let batch_multi = store.batch();
    let id3 = batch_multi.put(&b3).unwrap();
    let id4 = batch_multi.put(&b4).unwrap();
    // Duplicate of an already-stored object should not be counted again.
    let _ = batch_multi.put(&b1).unwrap();
    batch_multi.finish().unwrap();

    let expected_total_bytes = pre_len + b1_len + b2_len + b3_len + b4_len;
    assert_eq!(
        store.read_loose_counter(),
        Some(LooseObjectStats {
            count: 5,
            bytes: expected_total_bytes,
        })
    );

    // `remove_loose_objects` decrements the counter by removed files and bytes.
    let removed = store
        .remove_loose_objects(&[pre_id, id1, id2, id3, id4])
        .unwrap();
    assert_eq!(removed.files_removed, 5);
    assert_eq!(removed.bytes_removed, expected_total_bytes);
    assert_eq!(
        store.read_loose_counter(),
        Some(LooseObjectStats { count: 0, bytes: 0 })
    );
}

#[cfg(target_os = "linux")]
#[test]
fn loose_counter_updates_on_finish_two_phase_with_same_mount_publish() {
    let dir = TestDir::new("loose-counter-two-phase");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    store.write_loose_counter(LooseObjectStats::default());

    let b1 = encoded_blob(b"same-mount-1");
    let b2 = encoded_blob(b"same-mount-22");
    let expected_bytes = u64::try_from(b1.len() + b2.len()).unwrap();

    let batch = store.batch();
    batch.put(&b1).unwrap();
    batch.put(&b2).unwrap();
    let _ = batch
        .finish_two_phase_with_same_mount_publish::<KernelError, _, _>(
            false,
            || Ok(()),
            false,
            || Ok(()),
        )
        .unwrap();

    assert_eq!(
        store.read_loose_counter(),
        Some(LooseObjectStats {
            count: 2,
            bytes: expected_bytes,
        })
    );
}

#[test]
fn loose_counter_rejects_corruption_wrong_algorithm_and_non_regular_files() {
    let dir = TestDir::new("loose-counter-corrupt");
    let sha384_store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let sha512_store = FsStore::new(dir.path(), HashAlgorithm::Sha512);
    let counter_path = dir.path().join("loose-objects.cache");

    sha384_store.write_loose_counter(LooseObjectStats {
        count: 7,
        bytes: 4096,
    });
    assert_eq!(
        sha384_store.read_loose_counter(),
        Some(LooseObjectStats {
            count: 7,
            bytes: 4096,
        })
    );
    // Different hash algorithm must not reuse the counter.
    assert_eq!(sha512_store.read_loose_counter(), None);

    // Flipping a bit invalidates the checksum.
    let mut raw = fs::read(&counter_path).unwrap();
    assert_eq!(raw.len(), 40);
    raw[20] ^= 0xff;
    fs::write(&counter_path, &raw).unwrap();
    assert_eq!(sha384_store.read_loose_counter(), None);

    // Truncated and oversized files are rejected.
    fs::write(&counter_path, b"short").unwrap();
    assert_eq!(sha384_store.read_loose_counter(), None);
    fs::write(&counter_path, [0u8; 64]).unwrap();
    assert_eq!(sha384_store.read_loose_counter(), None);

    // Deleting leaves it missing cleanly.
    fs::remove_file(&counter_path).unwrap();
    assert_eq!(sha384_store.read_loose_counter(), None);

    // Symlink is rejected.
    #[cfg(unix)]
    {
        let target = dir.path().join("other-file");
        fs::write(&target, [0u8; 40]).unwrap();
        std::os::unix::fs::symlink(&target, &counter_path).unwrap();
        assert_eq!(sha384_store.read_loose_counter(), None);
    }
}
