//! Shared test temporary-root resolution for Ordinality CLI crates.
//!
//! On Linux, non-executable test directories default to `/dev/shm` when it is
//! a writable directory and `ORD_TEST_DISK_TMP` is unset or `"0"`, falling back
//! to [`std::env::temp_dir`]. Tests that execute helper scripts or hooks use
//! [`executable_root`], which always resolves to [`std::env::temp_dir`] so
//! suites remain safe when `/dev/shm` is mounted `noexec`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

/// Environment variable that opts out of Linux `/dev/shm` tmpfs test roots.
const DISK_TMP_ENV: &str = "ORD_TEST_DISK_TMP";

#[cfg(target_os = "linux")]
const DEV_SHM: &str = "/dev/shm";

#[cfg(target_os = "linux")]
static SHM_WRITABLE: OnceLock<bool> = OnceLock::new();

#[cfg(any(target_os = "linux", test))]
static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory guard for CLI unit and integration tests, removed
/// recursively on drop.
#[derive(Debug)]
pub struct TestDir(PathBuf);

impl TestDir {
    fn alloc_path(root: &Path, prefix: &str) -> PathBuf {
        let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = root.join(format!("{prefix}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    #[allow(clippy::expect_used)]
    fn create_in_roots(primary_root: &Path, fallback_root: &Path, prefix: &str) -> Self {
        let primary = Self::alloc_path(primary_root, prefix);
        if std::fs::create_dir_all(&primary).is_ok() {
            return Self(primary);
        }
        let fallback = Self::alloc_path(fallback_root, prefix);
        std::fs::create_dir_all(&fallback)
            .expect("create fallback temporary test directory under disk temp root");
        Self(fallback)
    }

    /// Creates a unique directory removed on drop.
    ///
    /// On Linux, places it under [`temp_root`] (`/dev/shm` when writable unless
    /// `ORD_TEST_DISK_TMP` is set), falling back to [`executable_root`]
    /// ([`std::env::temp_dir`]) if directory creation under the primary root
    /// fails.
    pub fn new(prefix: &str) -> Self {
        let primary = temp_root();
        let fallback = executable_root();
        Self::create_in_roots(&primary, &fallback, prefix)
    }

    /// Creates a unique directory under [`executable_root`]
    /// ([`std::env::temp_dir`]), opting out of Linux `/dev/shm` tmpfs storage.
    #[allow(clippy::expect_used)]
    pub fn new_on_disk(prefix: &str) -> Self {
        let root = executable_root();
        let path = Self::alloc_path(&root, prefix);
        std::fs::create_dir_all(&path)
            .expect("create temporary test directory under disk temp root");
        Self(path)
    }

    /// Creates a disk-backed directory for fixture files or hooks that the test
    /// or its child processes execute.
    ///
    /// Uses [`executable_root`] ([`std::env::temp_dir`]) rather than `/dev/shm`,
    /// which Linux systems may mount `noexec`.
    pub fn new_executable(prefix: &str) -> Self {
        Self::new_on_disk(prefix)
    }

    /// Returns the path to this temporary directory.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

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

/// Returns the disk-backed temporary root for executable test fixtures.
///
/// Always resolves to [`std::env::temp_dir`] so helper scripts and hooks can
/// execute even when Linux `/dev/shm` is mounted `noexec`.
pub fn executable_root() -> PathBuf {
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
mod tests {
    use super::*;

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
    fn executable_root_always_uses_std_temp_dir() {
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
        let base =
            std::env::temp_dir().join(format!("ord-test-tmp-fallback-{}", std::process::id()));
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

    #[test]
    fn test_dir_new_uses_temp_root_and_removes_on_drop() {
        let dir = TestDir::new("ord-test-tmp-guard");
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        assert_eq!(path.parent(), Some(temp_root().as_path()));
        assert_eq!(dir.as_ref(), path.as_path());

        let nested = path.join("sub");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(nested.join("file.txt"), b"data").unwrap();

        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn test_dir_new_executable_and_on_disk_use_executable_root() {
        let exec_dir = TestDir::new_executable("ord-test-tmp-exec");
        let disk_dir = TestDir::new_on_disk("ord-test-tmp-disk");
        let expected_root = executable_root();

        assert!(exec_dir.path().is_dir());
        assert!(disk_dir.path().is_dir());
        assert_eq!(exec_dir.path().parent(), Some(expected_root.as_path()));
        assert_eq!(disk_dir.path().parent(), Some(expected_root.as_path()));
        assert_ne!(exec_dir.path(), disk_dir.path());

        let exec_path = exec_dir.path().to_path_buf();
        let disk_path = disk_dir.path().to_path_buf();
        drop(exec_dir);
        drop(disk_dir);
        assert!(!exec_path.exists());
        assert!(!disk_path.exists());
    }

    #[test]
    fn test_dir_falls_back_to_disk_root_when_primary_creation_fails() {
        let sandbox = TestDir::new_on_disk("ord-test-tmp-fallback-sandbox");
        let blocked_primary = sandbox.path().join("file-not-a-dir");
        std::fs::write(&blocked_primary, b"blocker").unwrap();
        let fallback_root = sandbox.path().join("disk-root");
        std::fs::create_dir(&fallback_root).unwrap();

        let dir = TestDir::create_in_roots(&blocked_primary, &fallback_root, "ord-fallback");
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        assert_eq!(path.parent(), Some(fallback_root.as_path()));

        drop(dir);
        assert!(!path.exists());
    }
}
