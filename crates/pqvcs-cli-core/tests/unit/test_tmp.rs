use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;

#[cfg(unix)]
use pqvcs_cli_core::test_tmp::is_executable_dir;
use pqvcs_cli_core::test_tmp::{
    disk_tmp_disabled, executable_root, resolve_executable_root_with, resolve_temp_root_in,
    temp_root,
};
#[cfg(target_os = "linux")]
use pqvcs_cli_core::test_tmp::{disk_tmp_requested, is_writable_dir, DEV_SHM};

#[test]
fn disk_tmp_disabled_parses_opt_out_values() {
    assert!(!disk_tmp_disabled(None));
    assert!(!disk_tmp_disabled(Some(OsStr::new(""))));
    assert!(!disk_tmp_disabled(Some(OsStr::new("   "))));
    assert!(!disk_tmp_disabled(Some(OsStr::new("0"))));
    assert!(!disk_tmp_disabled(Some(OsStr::new(" 0 "))));
    assert!(disk_tmp_disabled(Some(OsStr::new("1"))));
    assert!(disk_tmp_disabled(Some(OsStr::new(" 1 "))));
    assert!(disk_tmp_disabled(Some(OsStr::new("true"))));
    assert!(disk_tmp_disabled(Some(OsStr::new("yes"))));
}

#[test]
fn resolve_executable_root_falls_back_when_probe_fails_or_opted_out() {
    let candidate = PathBuf::from("/simulated/shm");
    let fallback = PathBuf::from("/simulated/disk");

    assert_eq!(
        resolve_executable_root_with(&candidate, None, fallback.clone(), |_| true),
        candidate
    );
    assert_eq!(
        resolve_executable_root_with(&candidate, Some(OsStr::new("0")), fallback.clone(), |_| {
            true
        }),
        candidate
    );
    assert_eq!(
        resolve_executable_root_with(&candidate, Some(OsStr::new("1")), fallback.clone(), |_| {
            true
        }),
        fallback
    );
    assert_eq!(
        resolve_executable_root_with(&candidate, None, fallback.clone(), |_| false),
        fallback
    );
}

#[cfg(unix)]
#[test]
fn is_executable_dir_probes_execution_cleans_up_and_rejects_unwritable_dirs() {
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!("ord-test-exec-probe-{}", std::process::id()));
    let candidate = base.join("exec-sim");
    let missing = base.join("does-not-exist");
    let file_path = base.join("not-a-dir");
    let fallback = base.join("disk-fallback");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&candidate).unwrap();
    std::fs::create_dir_all(&fallback).unwrap();
    std::fs::write(&file_path, b"file").unwrap();

    assert!(is_executable_dir(&candidate));
    assert!(
        std::fs::read_dir(&candidate).unwrap().next().is_none(),
        "probe script should be removed immediately after execution"
    );
    assert_eq!(
        resolve_executable_root_with(&candidate, None, fallback.clone(), is_executable_dir),
        candidate
    );
    assert_eq!(
        resolve_executable_root_with(
            &candidate,
            Some(OsStr::new("1")),
            fallback.clone(),
            is_executable_dir
        ),
        fallback
    );
    assert_eq!(
        resolve_executable_root_with(&missing, None, fallback.clone(), is_executable_dir),
        fallback
    );
    assert_eq!(
        resolve_executable_root_with(&file_path, None, fallback.clone(), is_executable_dir),
        fallback
    );

    let readonly = base.join("readonly-dir");
    std::fs::create_dir_all(&readonly).unwrap();
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o555)).unwrap();
    let probe = readonly.join("perm-check");
    let write_denied = std::fs::create_dir(&probe).is_err();
    let _ = std::fs::remove_dir(&probe);
    if write_denied {
        assert_eq!(
            resolve_executable_root_with(&readonly, None, fallback.clone(), is_executable_dir),
            fallback
        );
    }
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o700)).unwrap();

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
fn executable_root_uses_dev_shm_when_executable_and_enabled() {
    let root = executable_root();
    if disk_tmp_requested() {
        assert_eq!(root, std::env::temp_dir());
    } else if is_executable_dir(Path::new(DEV_SHM)) {
        assert_eq!(root, Path::new(DEV_SHM));
    } else {
        assert_eq!(root, std::env::temp_dir());
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn executable_root_uses_std_temp_dir_on_non_linux() {
    assert_eq!(executable_root(), std::env::temp_dir());
}

#[test]
fn resolve_temp_root_selects_writable_candidate_unless_opted_out() {
    let base = std::env::temp_dir().join(format!("ord-test-tmp-select-{}", std::process::id()));
    let candidate = base.join("shm-sim");
    let fallback = base.join("disk-sim");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&candidate).unwrap();
    std::fs::create_dir_all(&fallback).unwrap();

    assert_eq!(
        resolve_temp_root_in(&candidate, None, fallback.clone()),
        candidate
    );
    assert_eq!(
        resolve_temp_root_in(&candidate, Some(OsStr::new("0")), fallback.clone()),
        candidate
    );
    assert_eq!(
        resolve_temp_root_in(&candidate, Some(OsStr::new("1")), fallback.clone()),
        fallback
    );
    assert_eq!(
        resolve_temp_root_in(&candidate, Some(OsStr::new("true")), fallback.clone()),
        fallback
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn resolve_temp_root_falls_back_when_candidate_is_missing_or_unwritable() {
    let base = std::env::temp_dir().join(format!("ord-test-tmp-fallback-{}", std::process::id()));
    let missing = base.join("does-not-exist");
    let file_path = base.join("not-a-dir");
    let fallback = base.join("disk-fallback");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&fallback).unwrap();
    std::fs::write(&file_path, b"file").unwrap();

    assert_eq!(
        resolve_temp_root_in(&missing, None, fallback.clone()),
        fallback
    );
    assert_eq!(
        resolve_temp_root_in(&file_path, None, fallback.clone()),
        fallback
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let readonly = base.join("readonly-dir");
        std::fs::create_dir_all(&readonly).unwrap();
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o555)).unwrap();

        // Non-root users cannot create entries inside a 0o555 directory.
        let probe = readonly.join("perm-check");
        let write_denied = std::fs::create_dir(&probe).is_err();
        let _ = std::fs::remove_dir(&probe);
        if write_denied {
            assert_eq!(
                resolve_temp_root_in(&readonly, None, fallback.clone()),
                fallback
            );
        }

        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
fn temp_root_uses_dev_shm_when_available_and_enabled() {
    let root = temp_root();
    if disk_tmp_requested() {
        assert_eq!(root, std::env::temp_dir());
    } else if is_writable_dir(Path::new(DEV_SHM)) {
        assert_eq!(root, Path::new(DEV_SHM));
    } else {
        assert_eq!(root, std::env::temp_dir());
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn temp_root_uses_std_temp_dir_on_non_linux() {
    assert_eq!(temp_root(), std::env::temp_dir());
}
