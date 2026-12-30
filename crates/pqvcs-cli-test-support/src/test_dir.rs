//! Temporary test directories removed on drop.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A directory under the test temp root, unique to this process and call,
/// removed on drop unless created via [`TestDir::persistent`].
pub struct TestDir {
    path: PathBuf,
    remove_on_drop: bool,
}

impl TestDir {
    fn alloc_path(root: PathBuf, name: &str) -> PathBuf {
        pqvcs_cli::register_runtime_hooks();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = root.join(format!("pqvcs-cli-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    /// Wraps an existing persistent or externally managed directory (such as a
    /// cross-process template cache entry) without deleting it when dropped.
    pub(crate) fn persistent(path: PathBuf) -> Self {
        pqvcs_cli::register_runtime_hooks();
        Self {
            path,
            remove_on_drop: false,
        }
    }

    /// Creates a unique directory removed on drop. On Linux, places it under
    /// `/dev/shm` when `/dev/shm` exists and is writable unless
    /// `ORD_TEST_DISK_TMP` is set, falling back to [`std::env::temp_dir`].
    pub fn new(name: &str) -> Self {
        let p = Self::alloc_path(pqvcs_cli::test_tmp::temp_root(), name);
        if std::fs::create_dir_all(&p).is_ok() {
            return Self {
                path: p,
                remove_on_drop: true,
            };
        }
        Self::new_on_disk(name)
    }

    /// Creates `<temp>/pqvcs-cli-<name>-<pid>-<n>` under
    /// [`std::env::temp_dir`], opting out of Linux `/dev/shm` tmpfs storage.
    pub fn new_on_disk(name: &str) -> Self {
        let p = Self::alloc_path(std::env::temp_dir(), name);
        std::fs::create_dir_all(&p).unwrap();
        Self {
            path: p,
            remove_on_drop: true,
        }
    }

    /// Creates a directory for fixture files the test or its child processes
    /// execute. On Linux, places it under `/dev/shm` when `/dev/shm` is
    /// writable and executable unless `ORD_TEST_DISK_TMP` is set, falling back
    /// to [`std::env::temp_dir`].
    pub fn new_executable(name: &str) -> Self {
        let p = Self::alloc_path(pqvcs_cli::test_tmp::executable_root(), name);
        if std::fs::create_dir_all(&p).is_ok() {
            return Self {
                path: p,
                remove_on_drop: true,
            };
        }
        Self::new_on_disk(name)
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        if self.remove_on_drop {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Writes `path` with an mtime far enough in the past that `wc-state` trusts it
/// at once, so no later scan rewrites the stat cache.
pub fn write_backdated(path: &Path, contents: &[u8]) {
    std::fs::write(path, contents).unwrap();
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(60))
        .unwrap();
}
