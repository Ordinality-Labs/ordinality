use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::fs::{
    sync_data_hook, synced, syncfs_hook, FsStore, LINUX_SYNCFS_THRESHOLD,
};

use super::{assert_no_temp_files, encoded_blob};
use crate::test_dir::TestDir;

#[test]
fn finish_with_same_mount_publish_respects_linux_syncfs_threshold() {
    let dir = TestDir::new("store-fs-same-mount-threshold");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Below threshold: uses targeted sync, does not invoke publish_extra, and
    // returns Ok(false).
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let batch = store.batch();
    let small_extra_bytes = encoded_blob(b"same-mount-below-threshold");
    let small_extra_id = batch.put(&small_extra_bytes).unwrap();
    let mut extra_called = false;
    let used_syncfs = batch
        .finish_with_same_mount_publish::<KernelError, _>(true, || {
            extra_called = true;
            Ok(())
        })
        .unwrap();
    assert!(!used_syncfs);
    assert!(!extra_called);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 1);
    assert_eq!(store.get(&small_extra_id).unwrap(), small_extra_bytes);

    // At threshold: uses a single syncfs barrier and invokes publish_extra
    // before syncfs.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let batch = store.batch();
    for i in 0..LINUX_SYNCFS_THRESHOLD {
        let bytes = encoded_blob(format!("same-mount-at-threshold-{i}").as_bytes());
        batch.put(&bytes).unwrap();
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
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir.path());
}
