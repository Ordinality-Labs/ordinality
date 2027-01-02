//! Directory durability helpers (`flush_dir` and Linux `syncfs(2)` barriers).

#[cfg(unix)]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io;
use std::path::Path;

use crate::error::CliError;

/// Performs the OS directory `sync_all` without recording in `dir_flush_log`.
#[cfg(unix)]
pub fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
    if pqvcs_kernel::sync_policy::skip_os_fsync() {
        return Ok(());
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| CliError::io(dir, e))
}

/// See the Unix version: Windows has no portable directory fsync.
#[cfg(not(unix))]
pub fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
    let _ = dir;
    Ok(())
}

/// Makes a new file or directory entry in `dir` durable (Requirement 5.9).
///
/// Call it after creating `config`, `oplog`, a file in `signers/` or `runs/`,
/// or a `runs/<id>` directory, with the directory that holds the new entry,
/// after the file itself was flushed with `sync_all`. Does nothing on Windows,
/// which has no portable directory fsync.
pub fn flush_dir(dir: &Path) -> Result<(), CliError> {
    #[cfg(any(test, debug_assertions))]
    super::dir_flush_log::record(dir);
    flush_dir_raw(dir)
}

#[cfg(target_os = "linux")]
fn syncfs_dir_handle(dir: &File) -> Result<(), rustix::io::Errno> {
    #[cfg(debug_assertions)]
    super::syncfs_hook::before_call()?;
    if pqvcs_kernel::sync_policy::skip_os_fsync() {
        return Ok(());
    }
    rustix::fs::syncfs(dir)
}

/// Flushes the filesystem containing `dir` with a single Linux `syncfs(2)`
/// barrier.
///
/// Returns `Ok(true)` when `syncfs(2)` succeeded, `Ok(false)` when the kernel
/// or sandbox does not permit `syncfs(2)` (`ENOSYS` or `EPERM`) or on
/// non-Linux targets, and `Err(CliError::Io)` on any other I/O error.
#[cfg(target_os = "linux")]
pub fn try_syncfs_dir(dir: &Path) -> Result<bool, CliError> {
    let handle = File::open(dir).map_err(|e| CliError::io(dir, e))?;
    match syncfs_dir_handle(&handle) {
        Ok(()) => Ok(true),
        Err(errno) if errno == rustix::io::Errno::NOSYS || errno == rustix::io::Errno::PERM => {
            Ok(false)
        }
        Err(errno) => Err(CliError::io(dir, io::Error::from(errno))),
    }
}

/// Flushes the filesystem containing `dir` with a single Linux `syncfs(2)`
/// barrier. Always returns `Ok(false)` on non-Linux targets so callers fall
/// back to per-entry syncs.
#[cfg(not(target_os = "linux"))]
pub fn try_syncfs_dir(dir: &Path) -> Result<bool, CliError> {
    let _ = dir;
    Ok(false)
}
