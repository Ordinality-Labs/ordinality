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

fn is_busy_error_parts(kind: io::ErrorKind, raw_os_error: Option<i32>, is_windows: bool) -> bool {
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

#[cfg(not(test))]
fn wait_for_retry(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

#[cfg(test)]
fn wait_for_retry(_ms: u64) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::test_dir::TestDir;

    #[test]
    fn busy_error_classification_matches_permission_denied_and_windows_locks() {
        assert!(is_busy_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        assert!(!is_busy_error(&io::Error::from(io::ErrorKind::NotFound)));
        assert!(!is_busy_error(&io::Error::from(
            io::ErrorKind::AlreadyExists
        )));

        // Windows ERROR_ACCESS_DENIED (5) and ERROR_SHARING_VIOLATION (32) are
        // busy errors on Windows even when represented only by raw OS codes.
        assert!(is_busy_error_parts(io::ErrorKind::Other, Some(5), true));
        assert!(is_busy_error_parts(io::ErrorKind::Other, Some(32), true));
        assert!(!is_busy_error_parts(io::ErrorKind::Other, Some(2), true));

        // Raw OS errors 5 (EIO) and 32 (EPIPE) are not busy errors on Unix.
        assert!(!is_busy_error_parts(io::ErrorKind::Other, Some(5), false));
        assert!(!is_busy_error_parts(
            io::ErrorKind::BrokenPipe,
            Some(32),
            false
        ));
        assert!(is_busy_error_parts(
            io::ErrorKind::PermissionDenied,
            None,
            false
        ));

        // Verify live OS error classification for the current host platform.
        let err5 = io::Error::from_raw_os_error(5);
        let err32 = io::Error::from_raw_os_error(32);
        let err2 = io::Error::from_raw_os_error(2);
        if cfg!(windows) {
            assert!(is_busy_error(&err5));
            assert!(is_busy_error(&err32));
        } else {
            assert!(!is_busy_error(&err5));
            assert!(!is_busy_error(&err32));
        }
        assert!(!is_busy_error(&err2));
    }

    #[test]
    fn rename_with_retry_succeeds_after_transient_busy_errors() {
        let mut attempts = 0usize;
        let mut waits = Vec::new();
        let res = rename_with_retry_using(
            Path::new("src"),
            Path::new("dst"),
            |_, _| {
                attempts += 1;
                if attempts <= 3 {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                } else {
                    Ok(())
                }
            },
            |ms| waits.push(ms),
        );
        assert!(res.is_ok());
        assert_eq!(attempts, 4);
        assert_eq!(waits, vec![50, 100, 200]);
    }

    #[test]
    fn rename_with_retry_exhausts_bounded_schedule_on_persistent_busy_error() {
        let mut attempts = 0usize;
        let mut waits = Vec::new();
        let err = rename_with_retry_using(
            Path::new("src"),
            Path::new("dst"),
            |_, _| {
                attempts += 1;
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            },
            |ms| waits.push(ms),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(attempts, BUSY_BACKOFF_MS.len() + 1);
        assert_eq!(waits, BUSY_BACKOFF_MS.to_vec());
    }

    #[test]
    fn rename_with_retry_does_not_retry_non_busy_errors() {
        let mut attempts = 0usize;
        let mut waits = Vec::new();
        let err = rename_with_retry_using(
            Path::new("src"),
            Path::new("dst"),
            |_, _| {
                attempts += 1;
                Err(io::Error::from(io::ErrorKind::NotFound))
            },
            |ms| waits.push(ms),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(attempts, 1);
        assert!(waits.is_empty());
    }

    #[test]
    fn rename_with_retry_moves_file_on_disk() {
        let dir = TestDir::new("atomic-rename");
        let from = dir.path().join("from");
        let to = dir.path().join("to");
        fs::write(&from, b"payload").unwrap();

        rename_with_retry(&from, &to).unwrap();

        assert!(!from.exists());
        assert_eq!(fs::read(&to).unwrap(), b"payload");
    }
}
