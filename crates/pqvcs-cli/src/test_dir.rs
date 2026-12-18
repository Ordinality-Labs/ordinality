//! Shared temporary directory helper for in-crate unit tests.
//!
//! Mirrors `crates/pqvcs-cli/tests/common/mod.rs` so non-executable unit test
//! directories use `/dev/shm` on Linux when available (unless
//! `ORD_TEST_DISK_TMP` is set), while executable fixtures stay on
//! [`std::env::temp_dir`].

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns whether an `ORD_TEST_DISK_TMP` value requests disk-backed temp dirs.
pub(crate) fn disk_tmp_disabled(value: Option<&OsStr>) -> bool {
    value.is_some_and(|raw| {
        let text = raw.to_string_lossy();
        let trimmed = text.trim();
        !trimmed.is_empty() && trimmed != "0"
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn disk_tmp_requested() -> bool {
    disk_tmp_disabled(std::env::var_os("ORD_TEST_DISK_TMP").as_deref())
}

/// Creates a unique temporary directory. On Linux, places it under `/dev/shm`
/// when `/dev/shm` exists and is writable unless `ORD_TEST_DISK_TMP` is set,
/// falling back to [`std::env::temp_dir`].
pub(crate) fn create_dir(prefix: &str) -> PathBuf {
    #[cfg(target_os = "linux")]
    if !disk_tmp_requested() {
        let shm = Path::new("/dev/shm");
        if shm.is_dir() {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = shm.join(format!("pqvcs-cli-{prefix}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            if fs::create_dir_all(&path).is_ok() {
                return path;
            }
        }
    }
    create_dir_on_disk(prefix)
}

/// Creates `<temp>/pqvcs-cli-<prefix>-<pid>-<n>` under [`std::env::temp_dir`],
/// opting out of Linux `/dev/shm` tmpfs storage.
pub(crate) fn create_dir_on_disk(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("pqvcs-cli-{prefix}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

/// A temporary directory under the test temp root, unique to this process and
/// call, removed on drop (no `tempfile` crate is pinned).
#[derive(Debug)]
pub(crate) struct TestDir(PathBuf);

impl TestDir {
    /// Creates a unique directory removed on drop. On Linux, places it under
    /// `/dev/shm` when `/dev/shm` exists and is writable unless
    /// `ORD_TEST_DISK_TMP` is set, falling back to [`std::env::temp_dir`].
    pub(crate) fn new(prefix: &str) -> Self {
        Self(create_dir(prefix))
    }

    /// Creates a unique directory under [`std::env::temp_dir`], opting out of
    /// Linux `/dev/shm` tmpfs storage.
    pub(crate) fn new_on_disk(prefix: &str) -> Self {
        Self(create_dir_on_disk(prefix))
    }

    /// Creates a directory for fixture files the test or its child processes
    /// execute. These use the traditional system temp root rather than
    /// `/dev/shm`, which Linux systems may mount `noexec`.
    pub(crate) fn new_executable(prefix: &str) -> Self {
        Self::new_on_disk(prefix)
    }

    /// The directory path.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_tmp_override_parses_truthy_and_falsy_values() {
        assert!(!disk_tmp_disabled(None));
        assert!(!disk_tmp_disabled(Some(OsStr::new(""))));
        assert!(!disk_tmp_disabled(Some(OsStr::new("0"))));
        assert!(!disk_tmp_disabled(Some(OsStr::new(" 0 "))));
        assert!(disk_tmp_disabled(Some(OsStr::new("1"))));
        assert!(disk_tmp_disabled(Some(OsStr::new("true"))));
    }

    #[test]
    fn test_dir_new_on_disk_uses_temp_dir_and_cleans_up_on_drop() {
        let dir = TestDir::new_on_disk("unit-disk-check");
        let path = dir.path().to_path_buf();
        assert!(path.starts_with(std::env::temp_dir()));
        assert!(path.is_dir());
        fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn test_dir_new_executable_uses_temp_dir_and_cleans_up_on_drop() {
        let dir = TestDir::new_executable("unit-exec-check");
        let path = dir.path().to_path_buf();
        assert!(path.starts_with(std::env::temp_dir()));
        assert!(path.is_dir());
        fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_dir_new_uses_dev_shm_when_available_and_respects_opt_out() {
        let dir = TestDir::new("unit-shm-check");
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        if disk_tmp_requested() {
            assert!(path.starts_with(std::env::temp_dir()));
        } else if Path::new("/dev/shm").is_dir() {
            assert!(
                path.starts_with(Path::new("/dev/shm")) || path.starts_with(std::env::temp_dir())
            );
        }
        fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());
    }
}
