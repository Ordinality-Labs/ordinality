//! Temporary test directories removed on drop.

use std::collections::BTreeMap;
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
        crate::register_runtime_hooks();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = root.join(format!("pqvcs-cli-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    /// Wraps an existing persistent or externally managed directory (such as a
    /// cross-process template cache entry) without deleting it when dropped.
    pub(crate) fn persistent(path: PathBuf) -> Self {
        crate::register_runtime_hooks();
        Self {
            path,
            remove_on_drop: false,
        }
    }

    /// Creates a unique directory removed on drop. On Linux, places it under
    /// `/dev/shm` when `/dev/shm` exists and is writable unless
    /// `ORD_TEST_DISK_TMP` is set, falling back to [`std::env::temp_dir`].
    pub fn new(name: &str) -> Self {
        let p = Self::alloc_path(pqvcs_cli_core::test_tmp::temp_root(), name);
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
        let p = Self::alloc_path(pqvcs_cli_core::test_tmp::executable_root(), name);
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

/// Recursively snapshots every regular file under `root` as a map from path
/// relative to `root` to raw file bytes.
///
/// Panics if `root` cannot be read or traversed.
pub fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    out
}

/// Like [`snapshot_tree`], but returns an empty map if `root` does not exist
/// or cannot be opened as a directory.
pub fn snapshot_tree_if_exists(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    if std::fs::read_dir(root).is_err() {
        return BTreeMap::new();
    }
    snapshot_tree(root)
}

/// Writes `script` to `dir.path().join(name)` with mode `0o755` and returns
/// the resulting path.
#[cfg(unix)]
pub fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let path = dir.path().join(name);
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}
