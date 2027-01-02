use std::fs;
use std::io;
use std::process::Command;

use pqvcs_kernel::sync_policy::{skip_os_fsync, ForceRealFsyncGuard, TEST_NO_FSYNC_ENV};

use super::super::{fail_next_dir_sync_for_test, sync_dir, DirSyncFault};

const CHILD_ENV: &str = "ORD_KEYSTORE_SYNC_POLICY_TEST_CHILD";

#[test]
fn write_key_and_sync_dir_honor_sync_policy_and_dir_sync_fault() {
    if std::env::var_os(CHILD_ENV).is_some() {
        assert_eq!(
            skip_os_fsync(),
            cfg!(debug_assertions),
            "ORD_TEST_NO_FSYNC=1 must activate in debug builds only"
        );

        // On Linux, fsync(2) on /dev/null fails with EINVAL. Under
        // ORD_TEST_NO_FSYNC=1 in debug builds, write_key skips sync_all() and
        // succeeds; under ForceRealFsyncGuard it executes real sync_all() and
        // surfaces EINVAL.
        #[cfg(target_os = "linux")]
        {
            use std::fs::OpenOptions;
            use zeroize::Zeroizing;

            use super::super::{write_key, SecretText};

            let secret = SecretText(Zeroizing::new("pqvcs-test-secret".to_owned()));
            let mut dev_null = OpenOptions::new().write(true).open("/dev/null").unwrap();
            let res = write_key(&mut dev_null, &secret);
            if cfg!(debug_assertions) {
                assert!(
                    res.is_ok(),
                    "write_key should skip OS fsync under ORD_TEST_NO_FSYNC=1, got {res:?}"
                );
            } else {
                assert!(res.is_err(), "release build must run real fsync");
            }

            let _guard = ForceRealFsyncGuard::enter();
            assert!(!skip_os_fsync());
            let err = write_key(&mut dev_null, &secret).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "ForceRealFsyncGuard must execute real fsync on /dev/null, got {err:?}"
            );
        }

        // Verify DirSyncFault checks still execute before skip_os_fsync().
        let dir =
            std::env::temp_dir().join(format!("pqks-sync-policy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fail_next_dir_sync_for_test(&dir, DirSyncFault::Open);
        let open_err = sync_dir(&dir).unwrap_err();
        assert_eq!(open_err.kind(), io::ErrorKind::PermissionDenied);

        fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
        let flush_err = sync_dir(&dir).unwrap_err();
        assert_eq!(flush_err.kind(), io::ErrorKind::Other);

        sync_dir(&dir).unwrap();
        {
            let _guard = ForceRealFsyncGuard::enter();
            assert!(!skip_os_fsync());
            sync_dir(&dir).unwrap();
        }

        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .arg("--exact")
        .arg("file::tests::sync_policy_tests::write_key_and_sync_dir_honor_sync_policy_and_dir_sync_fault")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(TEST_NO_FSYNC_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child keystore sync_policy test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
