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
#[cfg(any(target_os = "linux", debug_assertions))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(any(target_os = "linux", debug_assertions))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

/// Environment variable that opts out of Linux `/dev/shm` tmpfs test roots.
const DISK_TMP_ENV: &str = "ORD_TEST_DISK_TMP";

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const DEV_SHM: &str = "/dev/shm";

#[cfg(target_os = "linux")]
static SHM_WRITABLE: OnceLock<bool> = OnceLock::new();

#[cfg(target_os = "linux")]
static SHM_EXECUTABLE: OnceLock<bool> = OnceLock::new();

#[cfg(any(target_os = "linux", debug_assertions))]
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

#[cfg(any(target_os = "linux", debug_assertions))]
#[doc(hidden)]
pub fn is_writable_dir(dir: &Path) -> bool {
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

#[cfg(any(target_os = "linux", all(debug_assertions, unix)))]
#[doc(hidden)]
pub fn is_executable_dir(dir: &Path) -> bool {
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

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn resolve_temp_root_in(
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

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn resolve_executable_root_with(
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
