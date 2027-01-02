use std::fs::OpenOptions;
use std::io::Write;
use std::process::Command;

use pqvcs_kernel::sync_policy::{
    disable_test_fsync_bypass_permanently, is_force_real_fsync_active, skip_os_fsync,
    sync_file_all, sync_file_data, ForceRealFsyncGuard, TEST_NO_FSYNC_ENV,
};

use crate::test_dir::TestDir;

const CHILD_ENV: &str = "ORD_SYNC_POLICY_TEST_CHILD";

#[test]
fn force_real_fsync_guard_and_env_policy_behave_as_specified() {
    if std::env::var_os(CHILD_ENV).is_some() {
        assert_eq!(
            skip_os_fsync(),
            cfg!(debug_assertions),
            "ORD_TEST_NO_FSYNC=1 must only activate in debug builds"
        );
        assert!(!is_force_real_fsync_active());

        let dir = TestDir::new("sync-policy-child");
        let path = dir.path().join("probe.bin");
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.write_all(b"probe").unwrap();

        // Bypassed in debug builds, real OS flush in release builds.
        sync_file_data(&file).unwrap();
        sync_file_all(&file).unwrap();

        {
            let _outer = ForceRealFsyncGuard::enter();
            assert!(!skip_os_fsync());
            assert_eq!(is_force_real_fsync_active(), cfg!(debug_assertions));
            sync_file_data(&file).unwrap();
            sync_file_all(&file).unwrap();
            {
                let _inner = ForceRealFsyncGuard::enter();
                assert!(!skip_os_fsync());
                assert_eq!(is_force_real_fsync_active(), cfg!(debug_assertions));
            }
            assert!(!skip_os_fsync());
            assert_eq!(is_force_real_fsync_active(), cfg!(debug_assertions));
        }

        assert_eq!(skip_os_fsync(), cfg!(debug_assertions));
        assert!(!is_force_real_fsync_active());

        disable_test_fsync_bypass_permanently();
        assert!(!skip_os_fsync());
        assert_eq!(is_force_real_fsync_active(), cfg!(debug_assertions));
        return;
    }

    // Spawn self with ORD_TEST_NO_FSYNC=1 to verify both debug and release behavior
    // without mutating process environment variables in-process.
    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .arg("--exact")
        .arg("sync_policy_tests::force_real_fsync_guard_and_env_policy_behave_as_specified")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(TEST_NO_FSYNC_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child sync_policy test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn unset_env_defaults_to_real_os_fsync() {
    if std::env::var_os(CHILD_ENV).is_some() {
        assert!(!skip_os_fsync());
        assert!(!is_force_real_fsync_active());
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .arg("--exact")
        .arg("sync_policy_tests::unset_env_defaults_to_real_os_fsync")
        .env(CHILD_ENV, "1")
        .env_remove(TEST_NO_FSYNC_ENV)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child unset env test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
