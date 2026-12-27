//! Isolated Windows regular-file identity and metadata queries backed by
//! `windows-sys` (`GetFileInformationByHandle` and `GetFileType`).
//!
//! Together with [`crate::windows_owner`], this module isolates Win32 FFI
//! inside `pqvcs-cli-core` so downstream crates (`pqvcs-cli-wc`) remain free
//! of `unsafe`.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io;
use std::mem::MaybeUninit;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Storage::FileSystem::{
    FileAttributeTagInfo, GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
};

use crate::wc::state::WcFingerprint;

/// Number of 100-nanosecond intervals between 1601-01-01 (Windows FILETIME
/// epoch) and 1970-01-01 (Unix epoch): `11_644_473_600 * 10_000_000`.
const WINDOWS_EPOCH_OFFSET_100NS: u64 = 116_444_736_000_000_000;

/// Share mode allowing concurrent readers, writers, and deletes while querying
/// or reading a working-copy file.
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Non-regular file attribute mask rejected by Windows file fingerprinting.
const NON_REGULAR_ATTRS: u32 =
    FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE;

/// Strong Windows regular-file metadata captured from an open file handle via
/// `GetFileInformationByHandle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsFileInfo {
    /// Volume serial number (`dwVolumeSerialNumber`).
    pub volume_serial: u32,
    /// 64-bit file index (`(nFileIndexHigh << 32) | nFileIndexLow`).
    pub file_index: u64,
    /// File size in bytes (`(nFileSizeHigh << 32) | nFileSizeLow`).
    pub size: u64,
    /// Last-write time (`ftLastWriteTime`) in ns since the Unix epoch, or 0
    /// when unknown or before the epoch.
    pub mtime_ns: u64,
    /// Creation time (`ftCreationTime`) in ns since the Unix epoch, or 0 when
    /// unknown or before the epoch.
    pub creation_time_ns: u64,
    /// Raw file attributes (`dwFileAttributes`), verified to be a non-reparse
    /// regular disk file.
    pub file_attributes: u32,
}

impl WindowsFileInfo {
    /// Converts this metadata into a persisted [`WcFingerprint::Windows`].
    pub const fn wc_fingerprint(&self) -> WcFingerprint {
        WcFingerprint::Windows {
            volume_serial: self.volume_serial,
            file_index: self.file_index,
            creation_time_ns: self.creation_time_ns,
            file_attributes: self.file_attributes,
        }
    }

    /// Whether `FILE_ATTRIBUTE_READONLY` is set on this file.
    pub const fn is_readonly(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_READONLY) != 0
    }
}

/// Returns `true` when `attrs` describes a regular file (neither a directory,
/// nor a reparse point, nor a device).
pub const fn is_regular_file_attributes(attrs: u32) -> bool {
    (attrs & NON_REGULAR_ATTRS) == 0
}

/// Converts a Windows `FILETIME` (100-ns ticks since 1601-01-01 UTC) into
/// nanoseconds since the Unix epoch (1970-01-01 UTC), returning `0` for zero,
/// pre-epoch, or overflowing timestamps.
pub const fn filetime_to_unix_ns(ft: FILETIME) -> u64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    let Some(since_unix_100ns) = ticks.checked_sub(WINDOWS_EPOCH_OFFSET_100NS) else {
        return 0;
    };
    match since_unix_100ns.checked_mul(100) {
        Some(ns) => ns,
        None => 0,
    }
}

/// Queries [`WindowsFileInfo`] from an already-open `File` handle via
/// `GetFileType` and `GetFileInformationByHandle`. Returns `Ok(None)` if the
/// handle is not a non-reparse regular disk file.
pub fn query_regular_file_info(file: &File) -> io::Result<Option<WindowsFileInfo>> {
    let handle = file.as_raw_handle();
    // SAFETY: `handle` is borrowed from a live `std::fs::File` for the
    // duration of this call.
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return Ok(None);
    }

    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: `handle` is a valid open file handle and `info.as_mut_ptr()`
    // points to writable storage for `BY_HANDLE_FILE_INFORMATION`.
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandle` returned non-zero and initialized
    // `info`.
    let info = unsafe { info.assume_init() };
    if !is_regular_file_attributes(info.dwFileAttributes) {
        return Ok(None);
    }

    let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    Ok(Some(WindowsFileInfo {
        volume_serial: info.dwVolumeSerialNumber,
        file_index,
        size,
        mtime_ns: filetime_to_unix_ns(info.ftLastWriteTime),
        creation_time_ns: filetime_to_unix_ns(info.ftCreationTime),
        file_attributes: info.dwFileAttributes,
    }))
}

/// Queries [`WindowsFileInfo`] for `path` without following reparse points and
/// without requesting read or write data access (`access_mode(0)`). Returns
/// `Ok(None)` if `path` is a reparse point or non-regular file.
pub fn regular_file_info_for_path(path: &Path) -> io::Result<Option<WindowsFileInfo>> {
    let file = OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    query_regular_file_info(&file)
}

/// Queries [`WindowsFileInfo`] for a non-reparse regular disk file or
/// directory at `path` without following reparse points and without requesting
/// read or write data access (`access_mode(0)`). Returns `Ok(None)` if `path`
/// is a reparse point, device, or non-disk handle.
#[doc(hidden)]
pub fn entry_info_for_path(path: &Path) -> io::Result<Option<WindowsFileInfo>> {
    let file = OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let handle = file.as_raw_handle();
    // SAFETY: `handle` is borrowed from a live `std::fs::File` for the
    // duration of this call.
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return Ok(None);
    }

    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: `handle` is a valid open file handle and `info.as_mut_ptr()`
    // points to writable storage for `BY_HANDLE_FILE_INFORMATION`.
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandle` returned non-zero and initialized
    // `info`.
    let info = unsafe { info.assume_init() };
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) != 0 {
        return Ok(None);
    }

    let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    Ok(Some(WindowsFileInfo {
        volume_serial: info.dwVolumeSerialNumber,
        file_index,
        size,
        mtime_ns: filetime_to_unix_ns(info.ftLastWriteTime),
        creation_time_ns: filetime_to_unix_ns(info.ftCreationTime),
        file_attributes: info.dwFileAttributes,
    }))
}

/// Queries `(size, mtime_ns, fingerprint)` from an already-open `File` handle
/// via `GetFileType` and `GetFileInformationByHandle`.
///
/// Regular disk files return `Some(WcFingerprint::Windows { .. })`, while
/// directories, symlinks, reparse points, and non-disk handles return `None`
/// for the fingerprint.
pub(crate) fn query_record_metadata(file: &File) -> io::Result<(u64, u64, Option<WcFingerprint>)> {
    let handle = file.as_raw_handle();
    // SAFETY: `handle` is borrowed from a live `std::fs::File` for the
    // duration of this call.
    let file_type = unsafe { GetFileType(handle) };

    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: `handle` is a valid open file handle and `info.as_mut_ptr()`
    // points to writable storage for `BY_HANDLE_FILE_INFORMATION`.
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandle` returned non-zero and initialized
    // `info`.
    let info = unsafe { info.assume_init() };
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    let mtime_ns = filetime_to_unix_ns(info.ftLastWriteTime);
    let fingerprint = (file_type == FILE_TYPE_DISK
        && is_regular_file_attributes(info.dwFileAttributes))
    .then(|| {
        let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        WindowsFileInfo {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
            size,
            mtime_ns,
            creation_time_ns: filetime_to_unix_ns(info.ftCreationTime),
            file_attributes: info.dwFileAttributes,
        }
        .wc_fingerprint()
    });
    Ok((size, mtime_ns, fingerprint))
}

/// Queries `(size, mtime_ns, fingerprint)` for `path` in a single Win32 handle
/// open without following reparse points and without requesting read or write
/// data access (`access_mode(0)`).
///
/// Passes `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS` so
/// regular files, symlinks, directories, and directory junctions open in one
/// call. Regular disk files return `Some(WcFingerprint::Windows { .. })`,
/// while directories, symlinks, reparse points, and non-disk handles return
/// `None` for the fingerprint.
pub fn record_metadata_for_path(path: &Path) -> io::Result<(u64, u64, Option<WcFingerprint>)> {
    let file = OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    query_record_metadata(&file)
}

/// Opens `path` for reading without following reparse points and captures its
/// [`WindowsFileInfo`] from the same handle. Returns `Ok(None)` if `path` is a
/// reparse point or non-regular disk file.
pub fn open_regular_file_read_nofollow(path: &Path) -> io::Result<Option<(File, WindowsFileInfo)>> {
    let file = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    match query_regular_file_info(&file)? {
        Some(info) => Ok(Some((file, info))),
        None => Ok(None),
    }
}

/// Returns `Ok(true)` when `path` is a true Windows symbolic link reparse point
/// (`IO_REPARSE_TAG_SYMLINK`), and `Ok(false)` for non-symlink reparse points
/// such as NTFS directory junctions (`IO_REPARSE_TAG_MOUNT_POINT`) or
/// non-reparse entries.
pub(crate) fn is_true_symlink_reparse_point(path: &Path) -> io::Result<bool> {
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    let file = OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let mut info = MaybeUninit::<FILE_ATTRIBUTE_TAG_INFO>::uninit();
    // SAFETY: `file` is a valid open Win32 handle, and `FileAttributeTagInfo`
    // writes a `FILE_ATTRIBUTE_TAG_INFO` struct of exact size `size_of::<FILE_ATTRIBUTE_TAG_INFO>()`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            info.as_mut_ptr().cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandleEx` succeeded and initialized `info`.
    let info = unsafe { info.assume_init() };
    Ok((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        && info.ReparseTag == IO_REPARSE_TAG_SYMLINK)
}

#[cfg(test)]
mod tests {
    use super::{record_metadata_for_path, regular_file_info_for_path};
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = crate::test_tmp::temp_root().join(format!(
                "ord-win-file-info-{label}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn record_metadata_for_path_regular_file_returns_fingerprint() {
        let dir = TestDir::new("regular");
        let file_path = dir.path().join("sample.txt");
        let payload = b"single-open-regular-file";
        fs::write(&file_path, payload).unwrap();

        let (size, mtime_ns, fp) = record_metadata_for_path(&file_path).unwrap();
        let info = regular_file_info_for_path(&file_path)
            .unwrap()
            .expect("regular file must return WindowsFileInfo");

        assert_eq!(size, payload.len() as u64);
        assert_eq!(mtime_ns, info.mtime_ns);
        assert!(mtime_ns > 0);
        assert_eq!(fp, Some(info.wc_fingerprint()));
    }

    #[test]
    fn record_metadata_for_path_directory_returns_none_fingerprint() {
        let dir = TestDir::new("dir");
        let sub = dir.path().join("subdir");
        fs::create_dir(&sub).unwrap();

        let (_size, mtime_ns, fp) = record_metadata_for_path(&sub).unwrap();
        assert!(mtime_ns > 0);
        assert_eq!(fp, None);
    }

    #[test]
    fn record_metadata_for_path_symlinks_return_none_fingerprint() {
        let dir = TestDir::new("symlink");
        let target_file = dir.path().join("target.txt");
        fs::write(&target_file, b"symlink-target").unwrap();
        let target_dir = dir.path().join("target_dir");
        fs::create_dir(&target_dir).unwrap();

        let file_link = dir.path().join("file_link.txt");
        if std::os::windows::fs::symlink_file(&target_file, &file_link).is_ok() {
            let (_size, mtime_ns, fp) = record_metadata_for_path(&file_link).unwrap();
            assert!(mtime_ns > 0);
            assert_eq!(
                fp, None,
                "file symlink must never receive a regular-file fingerprint"
            );
        }

        let dir_link = dir.path().join("dir_link");
        if std::os::windows::fs::symlink_dir(&target_dir, &dir_link).is_ok() {
            let (_size, mtime_ns, fp) = record_metadata_for_path(&dir_link).unwrap();
            assert!(mtime_ns > 0);
            assert_eq!(
                fp, None,
                "directory symlink must never receive a regular-file fingerprint"
            );
        }
    }

    #[test]
    fn record_metadata_for_path_missing_returns_not_found() {
        let dir = TestDir::new("missing");
        let missing = dir.path().join("does-not-exist.txt");
        let err = record_metadata_for_path(&missing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
