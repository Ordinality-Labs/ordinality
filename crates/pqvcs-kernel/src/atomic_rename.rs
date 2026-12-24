//! Portable atomic-rename retry helpers for transient file locks.
//!
//! On Windows, antivirus scanners and search indexers can briefly hold a file
//! handle during atomic replacement, returning `ERROR_ACCESS_DENIED` (5) or
//! `ERROR_SHARING_VIOLATION` (32). This module classifies those transient busy
//! errors and retries `std::fs::rename` with bounded exponential backoff.

use std::fs;
use std::io;
use std::path::Path;

/// Backoff delays in milliseconds between retry attempts when a rename or
/// removal fails with access denied or a sharing violation.
pub const BUSY_BACKOFF_MS: [u64; 5] = [50, 100, 200, 400, 800];

/// Returns `true` when `err` indicates a transient file lock or sharing
/// violation (`PermissionDenied`, or Windows `ERROR_ACCESS_DENIED` (5) /
/// `ERROR_SHARING_VIOLATION` (32)).
pub fn is_busy_error(err: &io::Error) -> bool {
    is_busy_error_parts(err.kind(), err.raw_os_error(), cfg!(windows))
}

#[doc(hidden)]
pub fn is_busy_error_parts(
    kind: io::ErrorKind,
    raw_os_error: Option<i32>,
    is_windows: bool,
) -> bool {
    kind == io::ErrorKind::PermissionDenied || (is_windows && matches!(raw_os_error, Some(5 | 32)))
}

/// Renames `from` to `to`, retrying transient busy errors with
/// [`BUSY_BACKOFF_MS`] backoff.
pub fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    rename_with_retry_using(from, to, |src, dst| fs::rename(src, dst), wait_for_retry)
}

/// Renames `from` to `to` using custom `rename_op` and `wait` callbacks,
/// retrying transient busy errors with [`BUSY_BACKOFF_MS`] backoff.
pub fn rename_with_retry_using<F, W>(
    from: &Path,
    to: &Path,
    mut rename_op: F,
    mut wait: W,
) -> io::Result<()>
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
    W: FnMut(u64),
{
    let mut waits = BUSY_BACKOFF_MS.iter();
    loop {
        match rename_op(from, to) {
            Ok(()) => return Ok(()),
            Err(err) if is_busy_error(&err) => {
                if let Some(&ms) = waits.next() {
                    wait(ms);
                    continue;
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(not(debug_assertions))]
fn wait_for_retry(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

#[cfg(debug_assertions)]
fn wait_for_retry(_ms: u64) {}
