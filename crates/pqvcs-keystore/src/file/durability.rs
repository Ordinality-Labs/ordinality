//! Per-entry durability marker verification and creation helpers.

use std::path::Path;

#[cfg(unix)]
use std::fs::File;

use super::check_private;
#[cfg(not(unix))]
use super::{check_private_dir, create_private, open_regular_nofollow};
#[cfg(unix)]
use super::{open_private_dir, require_regular_file};

/// Checks that `marker_name` inside `dir` is an existing, non-symlink,
/// private, empty regular file.
#[cfg(unix)]
pub(super) fn has_valid_marker_file(dir: &Path, marker_name: &str, marker_path: &Path) -> bool {
    use rustix::fs::{openat, Mode, OFlags};

    let Ok(dir_file) = open_private_dir(dir) else {
        return false;
    };
    let Ok(fd) = openat(
        &dir_file,
        marker_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    let file = File::from(fd);
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    let Ok((_file, meta)) = require_regular_file(file, metadata) else {
        return false;
    };
    meta.len() == 0 && check_private(marker_path, &meta).is_ok()
}

#[cfg(not(unix))]
pub(super) fn has_valid_marker_file(dir: &Path, _marker_name: &str, marker_path: &Path) -> bool {
    if check_private_dir(dir).is_err() {
        return false;
    }
    let Ok((_file, meta)) = open_regular_nofollow(marker_path) else {
        return false;
    };
    meta.len() == 0 && check_private(marker_path, &meta).is_ok()
}

/// Creates the empty per-entry durability marker without following symlinks or
/// overwriting any existing file. Errors (such as `AlreadyExists`,
/// `PermissionDenied`, or read-only filesystems) are ignored because the
/// durability barrier has already completed.
#[cfg(unix)]
pub(super) fn record_marker_file(dir: &Path, marker_name: &str, _marker_path: &Path) {
    use rustix::fs::{openat, Mode, OFlags};

    let Ok(dir_file) = open_private_dir(dir) else {
        return;
    };
    let _ = openat(
        &dir_file,
        marker_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    );
}

#[cfg(not(unix))]
pub(super) fn record_marker_file(_dir: &Path, _marker_name: &str, marker_path: &Path) {
    let _ = create_private(marker_path);
}
