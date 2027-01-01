use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StoragePath, DEFAULT_MAX_OBJECT_BYTES,
};
use pqvcs_server_foundation_test_support::{MockFloorFs, NoopStorageFs};

#[test]
fn noop_storage_fs_modes_return_expected_results() {
    let path = StoragePath::parse(b"dir/obj.bin").unwrap();
    let mut buf = [0u8; 8];

    let mut failing = NoopStorageFs::failing();
    assert_eq!(
        failing.read_at(&path, 0, &mut buf),
        Err(StorageFailure::NotFound)
    );
    assert_eq!(failing.stat(&path), Err(StorageFailure::NotFound));
    assert_eq!(
        failing.create_exclusive(&path, b"x"),
        Err(StorageFailure::AlreadyExists)
    );
    assert_eq!(
        failing.publish(&path, b"x", PublishMode::NoReplace),
        Err(StorageFailure::Corrupted)
    );
    assert_eq!(failing.sync_dir(&StoragePath::root()), Ok(()));

    let mut not_found = NoopStorageFs::not_found();
    assert_eq!(
        not_found.read_at(&path, 0, &mut buf),
        Err(StorageFailure::NotFound)
    );
    assert_eq!(not_found.stat(&path), Err(StorageFailure::NotFound));
    assert_eq!(
        not_found.create_exclusive(&path, b"x"),
        Err(StorageFailure::NotFound)
    );
    assert_eq!(
        not_found.publish(&path, b"x", PublishMode::NoReplace),
        Err(StorageFailure::NotFound)
    );
    assert_eq!(not_found.sync_dir(&StoragePath::root()), Ok(()));

    let mut succeeding = NoopStorageFs::succeeding();
    assert_eq!(succeeding.read_at(&path, 0, &mut buf), Ok(0));
    assert_eq!(succeeding.stat(&path), Err(StorageFailure::NotFound));
    assert_eq!(succeeding.create_exclusive(&path, b"x"), Ok(()));
    assert_eq!(
        succeeding.publish(&path, b"x", PublishMode::NoReplace),
        Ok(PublishReceipt {
            generation: 1,
            fence: FenceToken::new(1),
        })
    );
    assert_eq!(succeeding.sync_dir(&StoragePath::root()), Ok(()));
}

#[test]
fn mock_floor_fs_defaults_remain_unchanged() {
    let mut fs = MockFloorFs::new();
    assert_eq!(fs.max_read_bytes(), usize::MAX);
    assert_eq!(fs.max_object_bytes(), DEFAULT_MAX_OBJECT_BYTES);

    let path = StoragePath::parse(b"a/b.bin").unwrap();
    fs.create_exclusive(&path, b"hello").unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(fs.read_at(&path, 5, &mut buf), Ok(0));
    assert!(fs.events.is_empty());
    assert!(fs.bytes_read.is_empty());
}

#[test]
fn mock_floor_fs_optional_limits_faults_and_recording_hooks() {
    let mut fs = MockFloorFs::new();
    fs.max_read_bytes = Some(17);
    fs.max_object_bytes = Some(4);
    fs.eof_out_of_range = true;
    fs.record_events = true;
    fs.track_bytes_read = true;
    assert_eq!(fs.max_read_bytes(), 17);
    assert_eq!(fs.max_object_bytes(), 4);

    let path = StoragePath::parse(b"objects/item").unwrap();
    let dir = StoragePath::parse(b"objects").unwrap();
    let other_dir = StoragePath::parse(b"other").unwrap();

    fs.fail_create_once = Some(StorageFailure::Timeout);
    assert_eq!(
        fs.create_exclusive(&path, b"ok"),
        Err(StorageFailure::Timeout)
    );
    assert_eq!(
        fs.create_exclusive(&path, b"too-long"),
        Err(StorageFailure::BoundsExceeded)
    );
    fs.create_exclusive(&path, b"ok").unwrap();

    let mut buf = [0u8; 4];
    assert_eq!(fs.read_at(&path, 0, &mut buf), Ok(2));
    assert_eq!(fs.bytes_read_for(&path), 2);
    assert_eq!(
        fs.read_at(&path, 2, &mut buf),
        Err(StorageFailure::OutOfRange)
    );
    assert_eq!(fs.event_count("read_start", &path), 1);

    fs.sync_failures = 1;
    assert_eq!(fs.sync_dir(&dir), Err(StorageFailure::Cancelled));
    fs.fail_sync_dir_once = Some((dir.clone(), StorageFailure::Timeout));
    assert_eq!(fs.sync_dir(&other_dir), Ok(()));
    assert_eq!(fs.sync_dir(&dir), Err(StorageFailure::Timeout));
    assert_eq!(fs.sync_dir(&dir), Ok(()));
    assert_eq!(fs.synced_dirs, vec![other_dir, dir]);

    let head = StoragePath::parse(b"head").unwrap();
    let receipt = fs.publish(&head, b"v1", PublishMode::NoReplace).unwrap();
    fs.publish_race_once = Some((head.clone(), b"race".to_vec()));
    assert!(matches!(
        fs.publish(
            &head,
            b"v2",
            PublishMode::ReplaceExpected {
                generation: receipt.generation,
                fence: receipt.fence,
            }
        ),
        Err(StorageFailure::GenerationMismatch { .. })
    ));
    assert_eq!(fs.bytes(&head), Some(b"race".as_slice()));
}
