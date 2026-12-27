//! Temporary test directories removed on drop.

use std::path::Path;

/// A directory under the test temp root, unique to this process and call,
/// removed on drop.
#[derive(Debug)]
pub struct TestDir(pqvcs_cli::test_tmp::TestDir);

impl TestDir {
    /// Creates a unique directory removed on drop. On Linux, places it under
    /// `/dev/shm` when `/dev/shm` exists and is writable unless
    /// `ORD_TEST_DISK_TMP` is set, falling back to [`std::env::temp_dir`].
    pub fn new(name: &str) -> Self {
        pqvcs_cli::register_runtime_hooks();
        Self(pqvcs_cli::test_tmp::TestDir::new(&format!(
            "pqvcs-cli-{name}"
        )))
    }

    /// Creates `<temp>/pqvcs-cli-<name>-<pid>-<n>` under
    /// [`std::env::temp_dir`], opting out of Linux `/dev/shm` tmpfs storage.
    pub fn new_on_disk(name: &str) -> Self {
        pqvcs_cli::register_runtime_hooks();
        Self(pqvcs_cli::test_tmp::TestDir::new_on_disk(&format!(
            "pqvcs-cli-{name}"
        )))
    }

    /// Creates a directory for fixture files the test or its child processes
    /// execute. On Linux, places it under `/dev/shm` when `/dev/shm` is
    /// writable and executable unless `ORD_TEST_DISK_TMP` is set, falling back
    /// to [`std::env::temp_dir`].
    pub fn new_executable(name: &str) -> Self {
        pqvcs_cli::register_runtime_hooks();
        Self(pqvcs_cli::test_tmp::TestDir::new_executable(&format!(
            "pqvcs-cli-{name}"
        )))
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        self.0.path()
    }
}
