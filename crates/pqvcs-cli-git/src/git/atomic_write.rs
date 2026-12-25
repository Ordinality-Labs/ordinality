//! Shared atomic write-and-retry helper for persistent Git bridge files.
//!
//! Writes bytes to a unique sibling temporary file, optionally syncs the file
//! to disk, closes the file handle before renaming (required on Windows),
//! replaces the target with [`pqvcs_kernel::atomic_rename::rename_with_retry`],
//! removes the temporary file on any error, and optionally flushes the parent
//! directory.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use pqvcs_cli_core::repo::flush_dir;
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

/// Durability policy for [`atomic_write_with_retry`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WriteDurability {
    /// Whether to call `File::sync_all` on the temporary file before renaming.
    pub(crate) sync_file: bool,
    /// Whether to flush the parent directory after renaming into place.
    pub(crate) flush_parent_dir: bool,
}

impl WriteDurability {
    /// Atomic rename without file or parent-directory fsyncs (for rebuildable caches).
    pub(crate) const NONE: Self = Self {
        sync_file: false,
        flush_parent_dir: false,
    };

    /// Sync the temporary file before renaming, without flushing the parent directory.
    #[cfg(test)]
    pub(crate) const SYNC_FILE: Self = Self {
        sync_file: true,
        flush_parent_dir: false,
    };

    /// Sync the temporary file before renaming and flush the parent directory afterward.
    pub(crate) const FULL: Self = Self {
        sync_file: true,
        flush_parent_dir: true,
    };
}

/// Atomically writes `bytes` to `path` via a unique sibling temporary file and
/// [`pqvcs_kernel::atomic_rename::rename_with_retry`].
pub(crate) fn atomic_write_with_retry(
    path: &Path,
    bytes: &[u8],
    durability: WriteDurability,
) -> Result<(), CliError> {
    atomic_write_with_retry_with_rename(path, bytes, durability, rename_for_atomic_write)
}

#[cfg(not(test))]
fn rename_for_atomic_write(from: &Path, to: &Path) -> io::Result<()> {
    pqvcs_kernel::atomic_rename::rename_with_retry(from, to)
}

#[cfg(test)]
type RenameHook = Box<dyn FnMut(&Path, &Path) -> io::Result<()>>;

#[cfg(test)]
thread_local! {
    static TEST_RENAME_HOOK: std::cell::RefCell<Option<RenameHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn rename_for_atomic_write(from: &Path, to: &Path) -> io::Result<()> {
    TEST_RENAME_HOOK.with(|slot| {
        let mut guard = slot.borrow_mut();
        if let Some(hook) = guard.as_mut() {
            pqvcs_kernel::atomic_rename::rename_with_retry_for_platform(
                from,
                to,
                true,
                |src, dst| hook(src, dst),
                |_| {},
            )
        } else {
            pqvcs_kernel::atomic_rename::rename_with_retry(from, to)
        }
    })
}

/// Test-only guard that intercepts rename attempts inside [`atomic_write_with_retry`]
/// on the current thread and clears the hook on drop.
#[cfg(test)]
pub(crate) struct TestRenameHookGuard;

#[cfg(test)]
impl TestRenameHookGuard {
    pub(crate) fn install<F>(hook: F) -> Self
    where
        F: FnMut(&Path, &Path) -> io::Result<()> + 'static,
    {
        TEST_RENAME_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        Self
    }
}

#[cfg(test)]
impl Drop for TestRenameHookGuard {
    fn drop(&mut self) {
        TEST_RENAME_HOOK.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

/// Thread-local file-sync recorder for test verification, paired with
/// [`pqvcs_cli_core::repo::dir_flush_log`].
#[cfg(test)]
pub(crate) mod file_sync_log {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    /// Records that `path` had a file `sync_all` barrier invoked.
    pub(crate) fn record(path: &Path) {
        SYNCED.with(|paths| paths.borrow_mut().push(path.to_path_buf()));
    }

    /// Returns and clears all target paths recorded on the current thread.
    pub(crate) fn take() -> Vec<PathBuf> {
        SYNCED.with(|paths| std::mem::take(&mut *paths.borrow_mut()))
    }
}

fn atomic_write_with_retry_with_rename<R>(
    path: &Path,
    bytes: &[u8],
    durability: WriteDurability,
    rename: R,
) -> Result<(), CliError>
where
    R: FnOnce(&Path, &Path) -> io::Result<()>,
{
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => {
            return Err(io_err(
                path,
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "atomic write target has no parent directory",
                ),
            ));
        }
    };
    let Some(file_name) = path.file_name() else {
        return Err(io_err(
            path,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "atomic write target has no file name",
            ),
        ));
    };

    fs::create_dir_all(parent).map_err(|source| io_err(parent, source))?;

    let prefix = file_name.to_string_lossy();
    let (temp, mut file) =
        temp_name::create_temp_file(parent, |suffix| format!("{prefix}.tmp-{suffix}"))
            .map_err(|(err_path, source)| io_err(&err_path, source))?;

    let write_res = file.write_all(bytes).and_then(|()| {
        if durability.sync_file {
            #[cfg(test)]
            file_sync_log::record(path);
            file.sync_all()
        } else {
            Ok(())
        }
    });
    // Always close the temporary file handle before renaming or removing:
    // Windows rejects renaming or unlinking an open handle.
    drop(file);
    if let Err(source) = write_res {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&temp, source));
    }

    if let Err(source) = rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(io_err(path, source));
    }

    if durability.flush_parent_dir {
        flush_dir(parent)?;
    }
    Ok(())
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_cli_core::ops::test_support::TestDir;
    use pqvcs_kernel::atomic_rename::{rename_with_retry_for_platform, BUSY_BACKOFF_MS};

    fn list_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn replaces_existing_target_atomically_and_leaves_no_temp_files() {
        let dir = TestDir::new();
        let target = dir.0.join("state");
        fs::write(&target, b"old-bytes").unwrap();

        atomic_write_with_retry(&target, b"new-bytes", WriteDurability::FULL).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new-bytes");
        assert_eq!(list_entries(&dir.0), vec!["state"]);
    }

    #[test]
    fn creates_missing_parent_directories() {
        let dir = TestDir::new();
        let target = dir.0.join("nested").join("git").join("config");

        atomic_write_with_retry(&target, b"format = 1\n", WriteDurability::SYNC_FILE).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"format = 1\n");
        assert_eq!(list_entries(target.parent().unwrap()), vec!["config"]);
    }

    #[test]
    fn durability_controls_file_sync_and_parent_dir_flush() {
        let dir = TestDir::new();
        let target = dir.0.join("cache");

        file_sync_log::take();
        pqvcs_cli_core::repo::dir_flush_log::take();
        atomic_write_with_retry(&target, b"v1", WriteDurability::NONE).unwrap();
        assert!(file_sync_log::take().is_empty());
        assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());

        atomic_write_with_retry(&target, b"v2", WriteDurability::SYNC_FILE).unwrap();
        assert_eq!(file_sync_log::take(), vec![target.clone()]);
        assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());

        atomic_write_with_retry(&target, b"v3", WriteDurability::FULL).unwrap();
        assert_eq!(file_sync_log::take(), vec![target.clone()]);
        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        assert_eq!(flushed, vec![dir.0.clone()]);
        assert_eq!(fs::read(&target).unwrap(), b"v3");
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn retries_transient_busy_errors_and_replaces_target() {
        let dir = TestDir::new();
        let target = dir.0.join("mapping-cache");
        fs::write(&target, b"before").unwrap();

        let mut attempts = 0usize;
        let mut waits = Vec::new();
        atomic_write_with_retry_with_rename(
            &target,
            b"after",
            WriteDurability::FULL,
            |src, dst| {
                rename_with_retry_for_platform(
                    src,
                    dst,
                    true,
                    |from, to| {
                        attempts += 1;
                        // Verify the temp file was written and is readable before rename.
                        assert_eq!(fs::read(from).unwrap(), b"after");
                        if attempts <= 2 {
                            Err(io::Error::from(io::ErrorKind::PermissionDenied))
                        } else {
                            fs::rename(from, to)
                        }
                    },
                    |ms| waits.push(ms),
                )
            },
        )
        .unwrap();

        assert_eq!(attempts, 3);
        assert_eq!(waits, vec![50, 100]);
        assert_eq!(fs::read(&target).unwrap(), b"after");
        assert_eq!(list_entries(&dir.0), vec!["mapping-cache"]);
    }

    #[test]
    fn cleans_up_temp_file_on_persistent_busy_error_and_preserves_target() {
        let dir = TestDir::new();
        let target = dir.0.join("config-cache");
        fs::write(&target, b"original").unwrap();

        let mut attempts = 0usize;
        let mut waits = Vec::new();
        let err = atomic_write_with_retry_with_rename(
            &target,
            b"updated",
            WriteDurability::SYNC_FILE,
            |src, dst| {
                rename_with_retry_for_platform(
                    src,
                    dst,
                    true,
                    |_, _| {
                        attempts += 1;
                        Err(io::Error::from(io::ErrorKind::PermissionDenied))
                    },
                    |ms| waits.push(ms),
                )
            },
        )
        .unwrap_err();

        match err {
            CliError::Io { path, source } => {
                assert_eq!(path, target);
                assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
            }
            other => panic!("expected CliError::Io, got {other:?}"),
        }
        assert_eq!(attempts, BUSY_BACKOFF_MS.len() + 1);
        assert_eq!(waits, BUSY_BACKOFF_MS.to_vec());
        assert_eq!(fs::read(&target).unwrap(), b"original");
        assert_eq!(list_entries(&dir.0), vec!["config-cache"]);
    }

    #[test]
    fn cleans_up_temp_file_immediately_on_non_busy_rename_error() {
        let dir = TestDir::new();
        let target = dir.0.join("skip-worktree");
        fs::write(&target, b"keep").unwrap();

        let mut attempts = 0usize;
        let mut waits = Vec::new();
        let err = atomic_write_with_retry_with_rename(
            &target,
            b"discard",
            WriteDurability::FULL,
            |src, dst| {
                rename_with_retry_for_platform(
                    src,
                    dst,
                    true,
                    |_, _| {
                        attempts += 1;
                        Err(io::Error::from(io::ErrorKind::NotFound))
                    },
                    |ms| waits.push(ms),
                )
            },
        )
        .unwrap_err();

        match err {
            CliError::Io { path, source } => {
                assert_eq!(path, target);
                assert_eq!(source.kind(), io::ErrorKind::NotFound);
            }
            other => panic!("expected CliError::Io, got {other:?}"),
        }
        assert_eq!(attempts, 1);
        assert!(waits.is_empty());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert_eq!(list_entries(&dir.0), vec!["skip-worktree"]);
    }

    #[test]
    fn rejects_target_without_parent_directory() {
        let err = atomic_write_with_retry(Path::new("bare-name"), b"x", WriteDurability::NONE)
            .unwrap_err();
        match err {
            CliError::Io { source, .. } => {
                assert_eq!(source.kind(), io::ErrorKind::InvalidInput);
            }
            other => panic!("expected CliError::Io, got {other:?}"),
        }
    }
}
