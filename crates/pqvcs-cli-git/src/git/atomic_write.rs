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
#[doc(hidden)]
pub struct WriteDurability {
    /// Whether to call `File::sync_all` on the temporary file before renaming.
    pub sync_file: bool,
    /// Whether to flush the parent directory after renaming into place.
    pub flush_parent_dir: bool,
}

impl WriteDurability {
    /// Atomic rename without file or parent-directory fsyncs (for rebuildable caches).
    pub const NONE: Self = Self {
        sync_file: false,
        flush_parent_dir: false,
    };

    /// Sync the temporary file before renaming, without flushing the parent directory.
    pub const SYNC_FILE: Self = Self {
        sync_file: true,
        flush_parent_dir: false,
    };

    /// Sync the temporary file before renaming and flush the parent directory afterward.
    pub const FULL: Self = Self {
        sync_file: true,
        flush_parent_dir: true,
    };
}

/// Atomically writes `bytes` to `path` via a unique sibling temporary file and
/// [`pqvcs_kernel::atomic_rename::rename_with_retry`].
#[doc(hidden)]
pub fn atomic_write_with_retry(
    path: &Path,
    bytes: &[u8],
    durability: WriteDurability,
) -> Result<(), CliError> {
    atomic_write_with_retry_with_rename(path, bytes, durability, rename_for_atomic_write)
}

#[cfg(not(debug_assertions))]
pub(crate) fn rename_for_atomic_write(from: &Path, to: &Path) -> io::Result<()> {
    pqvcs_kernel::atomic_rename::rename_with_retry(from, to)
}

#[cfg(debug_assertions)]
type RenameHook = Box<dyn FnMut(&Path, &Path) -> io::Result<()>>;

#[cfg(debug_assertions)]
thread_local! {
    static TEST_RENAME_HOOK: std::cell::RefCell<Option<RenameHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(debug_assertions)]
pub(crate) fn rename_for_atomic_write(from: &Path, to: &Path) -> io::Result<()> {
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
#[cfg(debug_assertions)]
#[doc(hidden)]
#[derive(Debug)]
pub struct TestRenameHookGuard;

#[cfg(debug_assertions)]
impl TestRenameHookGuard {
    #[doc(hidden)]
    pub fn install<F>(hook: F) -> Self
    where
        F: FnMut(&Path, &Path) -> io::Result<()> + 'static,
    {
        TEST_RENAME_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        Self
    }
}

#[cfg(debug_assertions)]
impl Drop for TestRenameHookGuard {
    fn drop(&mut self) {
        TEST_RENAME_HOOK.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

/// Thread-local file-sync recorder for test verification, paired with
/// [`pqvcs_cli_core::repo::dir_flush_log`].
#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod file_sync_log {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    /// Records that `path` had a file `sync_all` barrier invoked.
    pub fn record(path: &Path) {
        SYNCED.with(|paths| paths.borrow_mut().push(path.to_path_buf()));
    }

    /// Returns and clears all target paths recorded on the current thread.
    pub fn take() -> Vec<PathBuf> {
        SYNCED.with(|paths| std::mem::take(&mut *paths.borrow_mut()))
    }
}

#[doc(hidden)]
pub fn atomic_write_with_retry_with_rename<R>(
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
            #[cfg(debug_assertions)]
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
