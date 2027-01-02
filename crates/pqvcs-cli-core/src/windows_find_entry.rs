//! Isolated Windows single-entry directory lookup backed by `windows-sys`
//! (`FindFirstFileExW` with `FindExInfoBasic`).
//!
//! Together with [`crate::windows_file_info`] and [`crate::windows_owner`],
//! this module isolates Win32 FFI inside `pqvcs-cli-core` so downstream crates
//! (including `pqvcs-cli-git`) retain `#![deny(unsafe_code)]`.

#![allow(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::MaybeUninit;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FILE_ATTRIBUTE_DEVICE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, WIN32_FIND_DATAW,
};

use crate::wc::portable::windows_name_problem;

/// Number of 100-nanosecond intervals between 1601-01-01 (Windows FILETIME
/// epoch) and 1970-01-01 (Unix epoch): `11_644_473_600 * 10_000_000`.
const WINDOWS_EPOCH_OFFSET_100NS: u64 = 116_444_736_000_000_000;

/// Number of 100-nanosecond ticks per second.
const TICKS_PER_SEC: u64 = 10_000_000;

/// UTF-16 length threshold above which non-verbatim paths are upgraded to
/// extended-length (`\\?\` or `\\?\UNC\`) form before calling
/// `FindFirstFileExW`.
const EXTENDED_PATH_THRESHOLD: usize = 248;

/// Non-regular file attribute mask rejected for regular files.
const NON_REGULAR_ATTRS: u32 =
    FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE;

/// Single directory-entry metadata returned by `FindFirstFileExW` with
/// `FindExInfoBasic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsDirEntry {
    /// Canonical on-disk filename from `WIN32_FIND_DATAW.cFileName` (never
    /// `cAlternateFileName`).
    pub file_name: OsString,
    /// Raw Win32 file attributes (`dwFileAttributes`).
    pub file_attributes: u32,
    /// Last-write time (`ftLastWriteTime`) as raw 100-ns ticks since
    /// 1601-01-01 UTC (`(dwHighDateTime << 32) | dwLowDateTime`).
    pub last_write_time_ticks: u64,
    /// 64-bit file size in bytes (`(nFileSizeHigh << 32) | nFileSizeLow`).
    pub size: u64,
}

impl WindowsDirEntry {
    /// Returns `true` if `FILE_ATTRIBUTE_REPARSE_POINT` is set (covering
    /// symlinks, NTFS directory junctions, and mount points).
    pub const fn is_reparse_point(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    /// Returns `true` if this entry is a real directory (not a reparse point
    /// or device).
    pub const fn is_real_dir(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
            && (self.file_attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) == 0
    }

    /// Returns `true` if this entry is a real regular file (neither a
    /// directory, nor a reparse point, nor a device).
    pub const fn is_real_file(&self) -> bool {
        (self.file_attributes & NON_REGULAR_ATTRS) == 0
    }

    /// Returns `true` when the canonical on-disk filename (`cFileName`) matches
    /// `expected` exactly (case-sensitively, rejecting 8.3 short-name aliases).
    pub fn exact_name_matches(&self, expected: &OsStr) -> bool {
        self.file_name.as_os_str() == expected
    }

    /// Converts `last_write_time_ticks` (`ftLastWriteTime`) into a
    /// [`SystemTime`] relative to [`UNIX_EPOCH`], returning `None` for
    /// pre-epoch or unrepresentable timestamps.
    pub fn modified(&self) -> Option<SystemTime> {
        let since_unix_100ns = self
            .last_write_time_ticks
            .checked_sub(WINDOWS_EPOCH_OFFSET_100NS)?;
        let secs = since_unix_100ns.checked_div(TICKS_PER_SEC)?;
        let rem_100ns = u32::try_from(since_unix_100ns.checked_rem(TICKS_PER_SEC)?).ok()?;
        let nanos = rem_100ns.checked_mul(100)?;
        UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
    }
}

/// Encodes `parent_path\name` as a NUL-terminated UTF-16 buffer suitable for
/// `FindFirstFileExW`, preserving verbatim `\\?\` / `\\.\` prefixes and
/// upgrading long paths to extended-length form.
fn encode_find_path_wide(parent_path: &Path, name: &str) -> io::Result<Vec<u16>> {
    let full = parent_path.join(name);
    let mut wide = Vec::new();
    for unit in full.as_os_str().encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains interior NUL",
            ));
        }
        wide.push(unit);
    }

    let is_verbatim_or_device = matches!(
        wide.get(..4),
        Some(&[0x005C, 0x005C, 0x003F | 0x002E, 0x005C])
    );
    if !is_verbatim_or_device && wide.len() >= EXTENDED_PATH_THRESHOLD {
        let abs = std::path::absolute(&full)?;
        let mut abs_wide = Vec::new();
        for unit in abs.as_os_str().encode_wide() {
            if unit == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "path contains interior NUL",
                ));
            }
            // Extended-length `\\?\` paths do not normalize `/` to `\`.
            abs_wide.push(if unit == u16::from(b'/') {
                u16::from(b'\\')
            } else {
                unit
            });
        }
        let abs_is_verbatim = matches!(
            abs_wide.get(..4),
            Some(&[0x005C, 0x005C, 0x003F | 0x002E, 0x005C])
        );
        if abs_is_verbatim {
            wide = abs_wide;
        } else if matches!(abs_wide.get(..2), Some(&[0x005C, 0x005C])) {
            // UNC path `\\server\share\...` -> `\\?\UNC\server\share\...`.
            let rest = abs_wide.get(2..).unwrap_or(&[]);
            let mut prefixed = Vec::with_capacity(rest.len().saturating_add(9));
            prefixed.extend_from_slice(&[
                u16::from(b'\\'),
                u16::from(b'\\'),
                u16::from(b'?'),
                u16::from(b'\\'),
                u16::from(b'U'),
                u16::from(b'N'),
                u16::from(b'C'),
                u16::from(b'\\'),
            ]);
            prefixed.extend_from_slice(rest);
            wide = prefixed;
        } else if matches!(
            abs_wide.get(..3),
            Some(&[drive, 0x003A, 0x005C])
                if (u16::from(b'A')..=u16::from(b'Z')).contains(&drive)
                    || (u16::from(b'a')..=u16::from(b'z')).contains(&drive)
        ) {
            // Drive path `C:\...` -> `\\?\C:\...`.
            let mut prefixed = Vec::with_capacity(abs_wide.len().saturating_add(5));
            prefixed.extend_from_slice(&[
                u16::from(b'\\'),
                u16::from(b'\\'),
                u16::from(b'?'),
                u16::from(b'\\'),
            ]);
            prefixed.extend_from_slice(&abs_wide);
            wide = prefixed;
        } else {
            wide = abs_wide;
        }
    }

    wide.push(0);
    Ok(wide)
}

/// Performs an O(1) single-entry Win32 lookup for `parent_path\name` via
/// `FindFirstFileExW(FindExInfoBasic)`.
///
/// Rejects empty names, `.`, `..`, wildcards (`*`, `?`), reserved device
/// names, and any other segment rejected by [`windows_name_problem`] before
/// calling into Win32. Returns `Ok(None)` when the entry or an ancestor
/// directory does not exist.
pub fn find_single_entry(parent_path: &Path, name: &str) -> io::Result<Option<WindowsDirEntry>> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || windows_name_problem(name.as_bytes()).is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows directory entry name",
        ));
    }

    let wide = encode_find_path_wide(parent_path, name)?;
    let mut data = MaybeUninit::<WIN32_FIND_DATAW>::uninit();

    // SAFETY: `wide` is a NUL-terminated UTF-16 path with no interior NULs,
    // `name` has been validated by `windows_name_problem` to contain no
    // wildcards or reserved device names, and `data.as_mut_ptr()` points to
    // writable `WIN32_FIND_DATAW` storage.
    let handle = unsafe {
        FindFirstFileExW(
            wide.as_ptr(),
            FindExInfoBasic,
            data.as_mut_ptr().cast(),
            FindExSearchNameMatch,
            std::ptr::null(),
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        return match err.raw_os_error().and_then(|code| u32::try_from(code).ok()) {
            Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_NO_MORE_FILES) => Ok(None),
            _ if err.kind() == io::ErrorKind::NotFound => Ok(None),
            _ => Err(err),
        };
    }

    // SAFETY: `handle` is a valid search handle returned by `FindFirstFileExW`.
    let _ = unsafe { FindClose(handle) };
    // SAFETY: `FindFirstFileExW` returned a valid handle and initialized `data`.
    let data = unsafe { data.assume_init() };

    let name_len = data
        .cFileName
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(data.cFileName.len());
    let file_name = OsString::from_wide(data.cFileName.get(..name_len).unwrap_or(&[]));
    let last_write_time_ticks = ((u64::from(data.ftLastWriteTime.dwHighDateTime)) << 32)
        | u64::from(data.ftLastWriteTime.dwLowDateTime);
    let size = (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow);

    Ok(Some(WindowsDirEntry {
        file_name,
        file_attributes: data.dwFileAttributes,
        last_write_time_ticks,
        size,
    }))
}

#[cfg(test)]
mod tests;
