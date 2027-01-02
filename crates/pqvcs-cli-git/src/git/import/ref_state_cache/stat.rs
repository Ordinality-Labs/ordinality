//! Platform file and directory stat fingerprinting for `.ord/git/ref-state-cache`.

#[cfg(any(unix, windows))]
use std::io;
use std::path::Path;

use pqvcs_cli_core::wc::state::{unix_fingerprint_settled_threshold_ns, FAST_PATH_MARGIN_NS};

/// Nanoseconds per second for detecting coarse whole-second timestamps.
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Sub-second racy-timestamp margin on Windows NTFS (50 ms, well above the
/// ~15.6 ms system clock quantum used by `GetSystemTimeAsFileTime`).
const WINDOWS_SUBSECOND_MARGIN_NS: u64 = 50_000_000;

#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
#[cfg(windows)]
const FILE_ATTRIBUTE_DEVICE: u32 = 0x0000_0040;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Platform-specific file or directory identity metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PlatformIdentity {
    Unix {
        dev: u64,
        ino: u64,
        ctime_ns: u64,
        mode: u32,
    },
    Windows {
        volume_serial: u32,
        file_index: u64,
        creation_time_ns: u64,
        file_attributes: u32,
    },
}

/// Metadata fingerprint for a single file or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StatFingerprint {
    pub(super) size: u64,
    pub(super) mtime_ns: u64,
    pub(super) identity: PlatformIdentity,
}

impl StatFingerprint {
    /// Returns the timestamp (`written_ns`) at or after which this entry is
    /// considered settled past the filesystem clock quantum, or `None` if
    /// `mtime_ns == 0` or the threshold overflows.
    pub(super) fn settled_threshold_ns(&self) -> Option<u64> {
        if self.mtime_ns == 0 {
            return None;
        }
        match self.identity {
            PlatformIdentity::Unix { ctime_ns, .. } => {
                unix_fingerprint_settled_threshold_ns(self.mtime_ns, ctime_ns)
            }
            PlatformIdentity::Windows { .. } => {
                let margin = if !self.mtime_ns.is_multiple_of(NANOS_PER_SEC) {
                    WINDOWS_SUBSECOND_MARGIN_NS
                } else {
                    FAST_PATH_MARGIN_NS
                };
                self.mtime_ns.checked_add(margin)
            }
        }
    }

    /// Returns `true` when this entry's timestamp is strictly settled past the
    /// filesystem clock quantum relative to `written_ns`.
    pub(super) fn is_settled(&self, written_ns: u64) -> bool {
        if written_ns == 0 {
            return false;
        }
        self.settled_threshold_ns().is_some_and(|t| written_ns >= t)
    }
}

pub(super) fn entry_matches_present(
    path: &Path,
    expect_dir: bool,
    expected: &StatFingerprint,
    written_ns: u64,
) -> bool {
    if !expected.is_settled(written_ns) {
        return false;
    }
    #[cfg(windows)]
    if let Some(matched) = windows_fast_entry_matches_present(path, expect_dir, expected) {
        return matched;
    }
    stat_present(path, expect_dir).is_some_and(|actual| actual == *expected)
}

pub(super) fn entry_matches_optional(
    path: &Path,
    expect_dir: bool,
    expected: Option<&StatFingerprint>,
    written_ns: u64,
) -> bool {
    match expected {
        Some(expected_stat) => entry_matches_present(path, expect_dir, expected_stat, written_ns),
        None => {
            #[cfg(windows)]
            if let Some(absent) = windows_fast_entry_is_absent(path) {
                return absent;
            }
            matches!(stat_optional(path, expect_dir), Some(None))
        }
    }
}

/// Validates a settled Windows entry using `std::fs::symlink_metadata`
/// (`GetFileAttributesExW`) without opening a file handle.
///
/// Returns:
/// - `Some(true)` when size, mtime, creation time, and attributes match and
///   neither `FILE_ATTRIBUTE_REPARSE_POINT` nor `FILE_ATTRIBUTE_DEVICE` is set
///   and `FILE_ATTRIBUTE_DIRECTORY` matches `expect_dir`;
/// - `Some(false)` on `NotFound`/`NotADirectory` or a non-Windows cached
///   identity;
/// - `None` to fall back to `stat_present` (`entry_info_for_path`) on any
///   attribute/metadata mismatch, reparse point, device, or unexpected error.
#[cfg(windows)]
fn windows_fast_entry_matches_present(
    path: &Path,
    expect_dir: bool,
    expected: &StatFingerprint,
) -> Option<bool> {
    use std::os::windows::fs::MetadataExt;

    let PlatformIdentity::Windows {
        creation_time_ns,
        file_attributes,
        ..
    } = expected.identity
    else {
        return Some(false);
    };

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || err.kind() == io::ErrorKind::NotADirectory =>
        {
            return Some(false);
        }
        Err(_) => return None,
    };

    let attrs = meta.file_attributes();
    if (attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) != 0 {
        return None;
    }
    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if is_dir != expect_dir {
        return None;
    }

    let mtime_ns =
        pqvcs_cli_core::windows_file_info::filetime_ticks_to_unix_ns(meta.last_write_time());
    let actual_creation_time_ns =
        pqvcs_cli_core::windows_file_info::filetime_ticks_to_unix_ns(meta.creation_time());
    if meta.file_size() == expected.size
        && mtime_ns == expected.mtime_ns
        && actual_creation_time_ns == creation_time_ns
        && attrs == file_attributes
    {
        Some(true)
    } else {
        None
    }
}

/// Checks whether `path` is absent on Windows using `std::fs::symlink_metadata`
/// without opening a file handle, falling back to `stat_optional` only on
/// unexpected I/O errors.
#[cfg(windows)]
fn windows_fast_entry_is_absent(path: &Path) -> Option<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Some(false),
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || err.kind() == io::ErrorKind::NotADirectory =>
        {
            Some(true)
        }
        Err(_) => None,
    }
}

/// Stats `path` without following symlinks/reparse points, returning `None` if
/// absent, wrong file type, symlink/reparse point, or unsupported platform.
pub(super) fn stat_present(path: &Path, expect_dir: bool) -> Option<StatFingerprint> {
    match stat_optional(path, expect_dir) {
        Some(Some(stat)) => Some(stat),
        _ => None,
    }
}

/// Stats `path` without following symlinks/reparse points.
/// - `Some(Some(stat))`: exists with expected type (`expect_dir`).
/// - `Some(None)`: `NotFound` (or `NotADirectory` along a missing parent).
/// - `None`: symlink, reparse point, wrong file type, or I/O error.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_optional(path: &Path, expect_dir: bool) -> Option<Option<StatFingerprint>> {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || err.kind() == io::ErrorKind::NotADirectory =>
        {
            return Some(None);
        }
        Err(_) => return None,
    };
    if meta.file_type().is_symlink() {
        return None;
    }
    if expect_dir {
        if !meta.is_dir() {
            return None;
        }
    } else if !meta.is_file() {
        return None;
    }
    let mtime_ns = pqvcs_cli_core::wc::state::mtime_ns(&meta);
    let ctime_sec = meta.ctime();
    let ctime_nsec = meta.ctime_nsec();
    let ctime_ns = if ctime_sec < 0 || ctime_nsec < 0 {
        0
    } else {
        (ctime_sec as u64)
            .checked_mul(NANOS_PER_SEC)
            .and_then(|s| s.checked_add(ctime_nsec as u64))
            .unwrap_or(0)
    };
    Some(Some(StatFingerprint {
        size: meta.len(),
        mtime_ns,
        identity: PlatformIdentity::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_ns,
            mode: meta.mode(),
        },
    }))
}

#[cfg(windows)]
pub(super) fn stat_optional(path: &Path, expect_dir: bool) -> Option<Option<StatFingerprint>> {
    let info = match pqvcs_cli_core::windows_file_info::entry_info_for_path(path) {
        Ok(Some(info)) => info,
        Ok(None) => return None,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || err.kind() == io::ErrorKind::NotADirectory =>
        {
            return Some(None);
        }
        Err(_) => return None,
    };
    let is_dir = (info.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if is_dir != expect_dir {
        return None;
    }
    Some(Some(StatFingerprint {
        size: info.size,
        mtime_ns: info.mtime_ns,
        identity: PlatformIdentity::Windows {
            volume_serial: info.volume_serial,
            file_index: info.file_index,
            creation_time_ns: info.creation_time_ns,
            file_attributes: info.file_attributes,
        },
    }))
}

#[cfg(not(any(unix, windows)))]
pub(super) fn stat_optional(_path: &Path, _expect_dir: bool) -> Option<Option<StatFingerprint>> {
    None
}
