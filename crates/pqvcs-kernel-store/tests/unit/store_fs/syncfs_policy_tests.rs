use std::process::Command;

use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::sync_policy::{skip_os_fsync, ForceRealFsyncGuard, TEST_NO_FSYNC_ENV};
use pqvcs_kernel_store::fs::{syncfs_hook, FsStore, LINUX_SYNCFS_THRESHOLD};

use super::encoded_blob;
use crate::test_dir::TestDir;

const CHILD_ENV: &str = "ORD_STORE_SYNCFS_POLICY_TEST_CHILD";

#[test]
fn batch_linux_syncfs_honors_sync_policy_and_preserves_hooks() {
    if std::env::var_os(CHILD_ENV).is_some() {
        assert_eq!(
            skip_os_fsync(),
            cfg!(debug_assertions),
            "ORD_TEST_NO_FSYNC=1 must activate in debug builds only"
        );

        let dir = TestDir::new("store-syncfs-policy");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

        let make_batch = |tag: u8| -> Vec<Vec<u8>> {
            (0..LINUX_SYNCFS_THRESHOLD)
                .map(|i| encoded_blob(format!("payload-{tag}-{i}").as_bytes()))
                .collect()
        };

        // Bypassed in debug builds, yet syncfs_hook still observes both barriers.
        let batch0 = make_batch(0);
        let refs0: Vec<&[u8]> = batch0.iter().map(Vec::as_slice).collect();
        syncfs_hook::reset();
        store.put_batch(&refs0).unwrap();
        assert!(
            syncfs_hook::take_count() >= 1,
            "syncfs_hook must still fire under ORD_TEST_NO_FSYNC=1"
        );

        // Injected ENOSYS / EPERM still trigger before skip_os_fsync() and fall back cleanly.
        for (tag, errno) in [
            (1u8, rustix::io::Errno::NOSYS.raw_os_error()),
            (2u8, rustix::io::Errno::PERM.raw_os_error()),
        ] {
            let batch = make_batch(tag);
            let refs: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
            syncfs_hook::fail_on_call_errno(0, errno);
            store.put_batch(&refs).unwrap();
            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
        }

        // Injected EIO still propagates as an error before skip_os_fsync().
        let batch3 = make_batch(3);
        let refs3: Vec<&[u8]> = batch3.iter().map(Vec::as_slice).collect();
        syncfs_hook::fail_on_call_errno(0, rustix::io::Errno::IO.raw_os_error());
        assert!(
            store.put_batch(&refs3).is_err(),
            "injected EIO must fail even under ORD_TEST_NO_FSYNC=1"
        );
        assert_eq!(syncfs_hook::take_count(), 1);

        // ForceRealFsyncGuard forces real syncfs(2) barriers.
        {
            let _guard = ForceRealFsyncGuard::enter();
            assert!(!skip_os_fsync());
            let batch4 = make_batch(4);
            let refs4: Vec<&[u8]> = batch4.iter().map(Vec::as_slice).collect();
            syncfs_hook::reset();
            store.put_batch(&refs4).unwrap();
            assert!(syncfs_hook::take_count() >= 1);
        }
        assert_eq!(skip_os_fsync(), cfg!(debug_assertions));
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .arg("--exact")
        .arg("store_fs::syncfs_policy_tests::batch_linux_syncfs_honors_sync_policy_and_preserves_hooks")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(TEST_NO_FSYNC_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child kernel-store syncfs_policy test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
