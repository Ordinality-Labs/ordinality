#![cfg(target_os = "linux")]

use std::fs;
use std::process::Command;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::{syncfs_hook, try_syncfs_dir};
use pqvcs_kernel::sync_policy::{skip_os_fsync, ForceRealFsyncGuard, TEST_NO_FSYNC_ENV};

const CHILD_ENV: &str = "ORD_REPO_SYNCFS_POLICY_TEST_CHILD";

#[test]
fn try_syncfs_dir_honors_sync_policy_and_preserves_hooks() {
    if std::env::var_os(CHILD_ENV).is_some() {
        assert_eq!(
            skip_os_fsync(),
            cfg!(debug_assertions),
            "ORD_TEST_NO_FSYNC=1 must activate in debug builds only"
        );

        let dir = std::env::temp_dir().join(format!(
            "pqvcs-cli-core-syncfs-policy-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Bypassed in debug builds, yet syncfs_hook still observes the barrier.
        syncfs_hook::reset();
        assert!(try_syncfs_dir(&dir).unwrap());
        assert_eq!(syncfs_hook::take_count(), 1);

        // Injected ENOSYS/EPERM/EIO errors still fire before skip_os_fsync().
        for errno in [syncfs_hook::ENOSYS, syncfs_hook::EPERM] {
            syncfs_hook::fail_with_errno(errno);
            assert!(
                !try_syncfs_dir(&dir).unwrap(),
                "expected Ok(false) fallback for errno={errno}"
            );
            assert_eq!(syncfs_hook::take_count(), 1);
        }

        syncfs_hook::fail_with_errno(syncfs_hook::EIO);
        let err = try_syncfs_dir(&dir).unwrap_err();
        assert!(
            matches!(err, CliError::Io { .. }),
            "expected Io error, got {err:?}"
        );
        assert_eq!(syncfs_hook::take_count(), 1);

        // ForceRealFsyncGuard forces real syncfs(2) while still triggering the hook.
        {
            let _guard = ForceRealFsyncGuard::enter();
            assert!(!skip_os_fsync());
            syncfs_hook::reset();
            let _ = try_syncfs_dir(&dir).unwrap();
            assert_eq!(syncfs_hook::take_count(), 1);
        }
        assert_eq!(skip_os_fsync(), cfg!(debug_assertions));

        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .arg("--exact")
        .arg("try_syncfs_dir_honors_sync_policy_and_preserves_hooks")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(TEST_NO_FSYNC_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child repo sync_policy test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
