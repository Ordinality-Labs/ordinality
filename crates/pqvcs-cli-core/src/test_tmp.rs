//! Shared test temporary-root resolution for Ordinality CLI crates.
//!
//! On Linux, non-executable test directories default to `/dev/shm` when it is
//! a writable directory and `ORD_TEST_DISK_TMP` is unset or `"0"`, falling back
//! to [`std::env::temp_dir`]. Tests that execute helper scripts or hooks use
//! [`executable_root`], which probes `/dev/shm` executability once per process
//! on Linux and falls back to [`std::env::temp_dir`] when `ORD_TEST_DISK_TMP`
//! is set, `/dev/shm` is unwritable or mounted `noexec`, or on non-Linux
//! platforms.

use std::ffi::OsStr;
#[cfg(any(target_os = "linux", test))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(any(target_os = "linux", test))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

/// Environment variable that opts out of Linux `/dev/shm` tmpfs test roots.
const DISK_TMP_ENV: &str = "ORD_TEST_DISK_TMP";

#[cfg(target_os = "linux")]
const DEV_SHM: &str = "/dev/shm";

#[cfg(target_os = "linux")]
static SHM_WRITABLE: OnceLock<bool> = OnceLock::new();

#[cfg(target_os = "linux")]
static SHM_EXECUTABLE: OnceLock<bool> = OnceLock::new();

#[cfg(any(target_os = "linux", test))]
static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns `true` when `value` disables Linux `/dev/shm` tmpfs temp roots.
///
/// Any non-empty trimmed value other than `"0"` disables `/dev/shm`.
pub fn disk_tmp_disabled(value: Option<&OsStr>) -> bool {
    value.is_some_and(|raw| {
        let text = raw.to_string_lossy();
        let trimmed = text.trim();
        !trimmed.is_empty() && trimmed != "0"
    })
}

/// Returns `true` when `ORD_TEST_DISK_TMP` requests disk-backed temp roots.
pub fn disk_tmp_requested() -> bool {
    disk_tmp_disabled(std::env::var_os(DISK_TMP_ENV).as_deref())
}

/// Returns the temporary root for executable test fixtures.
///
/// On Linux, returns `/dev/shm` when [`disk_tmp_requested`] is `false` and a
/// one-time probe confirms `/dev/shm` is writable and allows execution;
/// otherwise falls back to [`std::env::temp_dir`]. On non-Linux platforms,
/// always returns [`std::env::temp_dir`].
pub fn executable_root() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        if !disk_tmp_requested()
            && *SHM_EXECUTABLE.get_or_init(|| is_executable_dir(Path::new(DEV_SHM)))
        {
            return PathBuf::from(DEV_SHM);
        }
    }
    std::env::temp_dir()
}

/// Returns the default temporary root for non-executable Ordinality tests.
///
/// On Linux, returns `/dev/shm` when [`disk_tmp_requested`] is `false` and
/// `/dev/shm` is a writable directory; otherwise falls back to
/// [`std::env::temp_dir`]. On non-Linux platforms, always returns
/// [`std::env::temp_dir`].
pub fn temp_root() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        if !disk_tmp_requested()
            && *SHM_WRITABLE.get_or_init(|| is_writable_dir(Path::new(DEV_SHM)))
        {
            return PathBuf::from(DEV_SHM);
        }
    }
    std::env::temp_dir()
}

#[cfg(any(target_os = "linux", test))]
fn is_writable_dir(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let n = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".ord-tmp-probe-{}-{n}", std::process::id()));
    if std::fs::create_dir(&probe).is_ok() {
        let _ = std::fs::remove_dir(&probe);
        true
    } else {
        false
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn is_executable_dir(dir: &Path) -> bool {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::process::{Command, Stdio};

    struct ProbeFileGuard<'a>(&'a Path);

    impl Drop for ProbeFileGuard<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0);
        }
    }

    if !dir.is_dir() {
        return false;
    }
    let n = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".ord-exec-probe-{}-{n}", std::process::id()));
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&probe)
    {
        Ok(file) => file,
        Err(_) => return false,
    };
    let _guard = ProbeFileGuard(&probe);
    if file.write_all(b"#!/bin/sh\nexit 0\n").is_err() {
        return false;
    }
    drop(file);
    if std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o700)).is_err() {
        return false;
    }
    Command::new(&probe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(test)]
fn resolve_temp_root_in(
    candidate: &Path,
    disk_tmp_value: Option<&OsStr>,
    fallback: PathBuf,
) -> PathBuf {
    if !disk_tmp_disabled(disk_tmp_value) && is_writable_dir(candidate) {
        candidate.to_path_buf()
    } else {
        fallback
    }
}

#[cfg(test)]
fn resolve_executable_root_with(
    candidate: &Path,
    disk_tmp_value: Option<&OsStr>,
    fallback: PathBuf,
    probe: impl FnOnce(&Path) -> bool,
) -> PathBuf {
    if !disk_tmp_disabled(disk_tmp_value) && probe(candidate) {
        candidate.to_path_buf()
    } else {
        fallback
    }
}

#[cfg(test)]
mod tests {
    use super::{disk_tmp_disabled, resolve_executable_root_with, OsStr};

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
        let candidate = super::PathBuf::from("/simulated/shm");
        let fallback = super::PathBuf::from("/simulated/disk");

        assert_eq!(
            resolve_executable_root_with(&candidate, None, fallback.clone(), |_| true),
            candidate
        );
        assert_eq!(
            resolve_executable_root_with(
                &candidate,
                Some(OsStr::new("0")),
                fallback.clone(),
                |_| true
            ),
            candidate
        );
        assert_eq!(
            resolve_executable_root_with(
                &candidate,
                Some(OsStr::new("1")),
                fallback.clone(),
                |_| true
            ),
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
        use super::is_executable_dir;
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
        let root = super::executable_root();
        if super::disk_tmp_requested() {
            assert_eq!(root, std::env::temp_dir());
        } else if super::is_executable_dir(super::Path::new(super::DEV_SHM)) {
            assert_eq!(root, super::Path::new(super::DEV_SHM));
        } else {
            assert_eq!(root, std::env::temp_dir());
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn executable_root_uses_std_temp_dir_on_non_linux() {
        assert_eq!(super::executable_root(), std::env::temp_dir());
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
            super::resolve_temp_root_in(&candidate, None, fallback.clone()),
            candidate
        );
        assert_eq!(
            super::resolve_temp_root_in(&candidate, Some(OsStr::new("0")), fallback.clone()),
            candidate
        );
        assert_eq!(
            super::resolve_temp_root_in(&candidate, Some(OsStr::new("1")), fallback.clone()),
            fallback
        );
        assert_eq!(
            super::resolve_temp_root_in(&candidate, Some(OsStr::new("true")), fallback.clone()),
            fallback
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_temp_root_falls_back_when_candidate_is_missing_or_unwritable() {
        let base =
            std::env::temp_dir().join(format!("ord-test-tmp-fallback-{}", std::process::id()));
        let missing = base.join("does-not-exist");
        let file_path = base.join("not-a-dir");
        let fallback = base.join("disk-fallback");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&fallback).unwrap();
        std::fs::write(&file_path, b"file").unwrap();

        assert_eq!(
            super::resolve_temp_root_in(&missing, None, fallback.clone()),
            fallback
        );
        assert_eq!(
            super::resolve_temp_root_in(&file_path, None, fallback.clone()),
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
                    super::resolve_temp_root_in(&readonly, None, fallback.clone()),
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
        let root = super::temp_root();
        if super::disk_tmp_requested() {
            assert_eq!(root, std::env::temp_dir());
        } else if super::is_writable_dir(super::Path::new(super::DEV_SHM)) {
            assert_eq!(root, super::Path::new(super::DEV_SHM));
        } else {
            assert_eq!(root, std::env::temp_dir());
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn temp_root_uses_std_temp_dir_on_non_linux() {
        assert_eq!(super::temp_root(), std::env::temp_dir());
    }
}
