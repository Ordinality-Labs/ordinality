use std::ffi::CString;

use super::linux::{apply_bind_mount, read_mount_flags, translate_statvfs_flags, MountBind};

#[test]
fn translate_statvfs_flags_maps_st_relatime_and_standard_locked_flags() {
    assert_eq!(
        translate_statvfs_flags(libc::ST_RELATIME),
        libc::MS_RELATIME,
        "ST_RELATIME must map to MS_RELATIME, not MS_BIND or 0"
    );
    assert_eq!(
        translate_statvfs_flags(libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC
    );
    assert_eq!(translate_statvfs_flags(libc::ST_NOATIME), libc::MS_NOATIME);
    assert_eq!(
        translate_statvfs_flags(0),
        0,
        "plain strictatime without nodiratime should omit atime flags so kernel preserves atime"
    );
}

#[test]
fn translate_statvfs_flags_adds_strictatime_only_for_strict_nodiratime() {
    assert_eq!(
        translate_statvfs_flags(libc::ST_NODIRATIME),
        libc::MS_NODIRATIME | libc::MS_STRICTATIME,
        "strictatime,nodiratime must include MS_STRICTATIME so kernel does not switch to relatime"
    );
    assert_eq!(
        translate_statvfs_flags(libc::ST_NODIRATIME | libc::ST_RELATIME),
        libc::MS_NODIRATIME | libc::MS_RELATIME,
        "relatime,nodiratime must not set MS_STRICTATIME"
    );
    assert_eq!(
        translate_statvfs_flags(libc::ST_NODIRATIME | libc::ST_NOATIME),
        libc::MS_NODIRATIME | libc::MS_NOATIME,
        "noatime,nodiratime must not set MS_STRICTATIME"
    );
}

#[test]
fn read_mount_flags_returns_error_for_nonexistent_path() {
    let missing = CString::new("/nonexistent-ord-sandbox-mount-flags-test").unwrap();
    let err = read_mount_flags(&missing).expect_err("statvfs on missing path must fail");
    assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
}

#[test]
fn apply_bind_mount_fails_closed_for_required_mount_and_skips_best_effort_enoent() {
    let missing = CString::new("/nonexistent-ord-sandbox-bind-src").unwrap();
    let dst = CString::new("/nonexistent-ord-sandbox-bind-dst").unwrap();

    let required = MountBind {
        src: missing.clone(),
        dst: dst.clone(),
        ro_flags: Some(0),
        best_effort_bind: false,
    };
    let err = apply_bind_mount(&required)
        .expect_err("required bind mount with nonexistent path must fail closed");
    assert!(err.raw_os_error().is_some());

    // Note: without CAP_SYS_ADMIN in the current namespace, mount(2) may return
    // EPERM before checking path existence; only assert Ok when ENOENT/EACCES is
    // actually returned by the kernel.
    let best_effort = MountBind {
        src: missing,
        dst,
        ro_flags: Some(0),
        best_effort_bind: true,
    };
    match apply_bind_mount(&best_effort) {
        Ok(()) => {}
        Err(e) => {
            assert_ne!(
                e.raw_os_error(),
                Some(libc::ENOENT),
                "best_effort_bind must skip ENOENT"
            );
            assert_ne!(
                e.raw_os_error(),
                Some(libc::EACCES),
                "best_effort_bind must skip EACCES"
            );
        }
    }
}
