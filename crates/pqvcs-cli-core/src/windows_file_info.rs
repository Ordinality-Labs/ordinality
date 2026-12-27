//! Isolated Windows regular-file identity and metadata queries backed by
//! `windows-sys` (`GetFileInformationByHandle` and `GetFileType`).
//!
//! Together with [`crate::windows_owner`], this module isolates Win32 FFI
//! inside `pqvcs-cli-core` so downstream crates (`pqvcs-cli-wc`) remain free
//! of `unsafe`.

#![allow(unsafe_code)]

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::mem::MaybeUninit;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, GetFileType, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DEVICE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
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

/// Converts a 64-bit Windows `FILETIME` tick count (100-ns intervals since
/// 1601-01-01 UTC) into nanoseconds since the Unix epoch (1970-01-01 UTC),
/// returning `0` for zero, pre-epoch, or overflowing timestamps.
const fn filetime_ticks_to_unix_ns(ticks: u64) -> u64 {
    let Some(since_unix_100ns) = ticks.checked_sub(WINDOWS_EPOCH_OFFSET_100NS) else {
        return 0;
    };
    match since_unix_100ns.checked_mul(100) {
        Some(ns) => ns,
        None => 0,
    }
}

/// Converts a Windows `FILETIME` (100-ns ticks since 1601-01-01 UTC) into
/// nanoseconds since the Unix epoch (1970-01-01 UTC), returning `0` for zero,
/// pre-epoch, or overflowing timestamps.
pub const fn filetime_to_unix_ns(ft: FILETIME) -> u64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    filetime_ticks_to_unix_ns(ticks)
}

/// Returns `true` when raw Windows `creation_time` (100-ns ticks since
/// 1601-01-01 UTC) and `file_attributes` describe a regular file matching
/// `fingerprint`.
const fn cached_fields_match_fingerprint(
    creation_time_ticks: u64,
    file_attributes: u32,
    fingerprint: WcFingerprint,
) -> bool {
    if !is_regular_file_attributes(file_attributes) {
        return false;
    }
    match fingerprint {
        WcFingerprint::Windows {
            creation_time_ns: recorded_creation_time_ns,
            file_attributes: recorded_attributes,
            ..
        } => {
            file_attributes == recorded_attributes
                && filetime_ticks_to_unix_ns(creation_time_ticks) == recorded_creation_time_ns
        }
        WcFingerprint::Unix { .. } => false,
    }
}

/// Returns `true` when cached Windows `fs::Metadata` (such as from
/// `FindNextFile` during `fs::read_dir`) describes a regular file whose
/// `creation_time` and `file_attributes` match a persisted
/// [`WcFingerprint::Windows`].
pub fn cached_metadata_matches_fingerprint(meta: &Metadata, fingerprint: WcFingerprint) -> bool {
    cached_fields_match_fingerprint(meta.creation_time(), meta.file_attributes(), fingerprint)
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

#[cfg(test)]
mod tests {
    use super::*;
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
    fn filetime_ticks_to_unix_ns_handles_boundaries() {
        assert_eq!(filetime_ticks_to_unix_ns(0), 0);
        assert_eq!(filetime_ticks_to_unix_ns(WINDOWS_EPOCH_OFFSET_100NS - 1), 0);
        assert_eq!(filetime_ticks_to_unix_ns(WINDOWS_EPOCH_OFFSET_100NS), 0);
        assert_eq!(
            filetime_ticks_to_unix_ns(WINDOWS_EPOCH_OFFSET_100NS + 42),
            4_200
        );
        assert_eq!(filetime_ticks_to_unix_ns(u64::MAX), 0);

        let ticks = WINDOWS_EPOCH_OFFSET_100NS + 123_456_789;
        let ft = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        assert_eq!(filetime_to_unix_ns(ft), filetime_ticks_to_unix_ns(ticks));
    }

    #[test]
    fn cached_fields_match_fingerprint_checks_attributes_creation_time_and_variant() {
        const ARCHIVE: u32 = 0x20;
        let creation_ticks = WINDOWS_EPOCH_OFFSET_100NS + 17_000_000_000;
        let creation_ns = filetime_ticks_to_unix_ns(creation_ticks);
        let fp = WcFingerprint::Windows {
            volume_serial: 0x1234_5678,
            file_index: 99,
            creation_time_ns: creation_ns,
            file_attributes: ARCHIVE,
        };

        assert!(cached_fields_match_fingerprint(creation_ticks, ARCHIVE, fp));
        // Creation time mismatch invalidates match.
        assert!(!cached_fields_match_fingerprint(
            creation_ticks + 1,
            ARCHIVE,
            fp
        ));
        // Attribute change (e.g. toggling READONLY) invalidates match.
        assert!(!cached_fields_match_fingerprint(
            creation_ticks,
            ARCHIVE | FILE_ATTRIBUTE_READONLY,
            fp
        ));
        // Non-regular attributes are always rejected, even if equal to recorded.
        for non_regular in [
            FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ATTRIBUTE_DEVICE,
        ] {
            let bad_fp = WcFingerprint::Windows {
                volume_serial: 0x1234_5678,
                file_index: 99,
                creation_time_ns: creation_ns,
                file_attributes: non_regular,
            };
            assert!(!cached_fields_match_fingerprint(
                creation_ticks,
                non_regular,
                bad_fp
            ));
        }
        // Unix fingerprint variant is rejected.
        let unix_fp = WcFingerprint::Unix {
            dev: 1,
            ino: 2,
            ctime_ns: creation_ns,
            mode: 0o100644,
        };
        assert!(!cached_fields_match_fingerprint(
            creation_ticks,
            ARCHIVE,
            unix_fp
        ));
    }

    #[test]
    fn cached_metadata_matches_fingerprint_validates_read_dir_metadata() {
        let dir = TestDir::new("cached-meta");
        let path = dir.path().join("sample.txt");
        fs::write(&path, b"hello windows").unwrap();

        let info = regular_file_info_for_path(&path).unwrap().unwrap();
        let fp = info.wc_fingerprint();

        let entry_meta = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.file_name() == "sample.txt")
            .unwrap()
            .metadata()
            .unwrap();
        assert!(cached_metadata_matches_fingerprint(&entry_meta, fp));

        // Mutated creation_time_ns must not match.
        let stale_creation = WcFingerprint::Windows {
            volume_serial: info.volume_serial,
            file_index: info.file_index,
            creation_time_ns: info.creation_time_ns.wrapping_add(100),
            file_attributes: info.file_attributes,
        };
        assert!(!cached_metadata_matches_fingerprint(
            &entry_meta,
            stale_creation
        ));

        // Changing file attributes (readonly) must invalidate the cached match.
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms).unwrap();

        let readonly_meta = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.file_name() == "sample.txt")
            .unwrap()
            .metadata()
            .unwrap();
        let matches_old = cached_metadata_matches_fingerprint(&readonly_meta, fp);

        // Restore writable so TestDir cleanup succeeds on Windows.
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(false);
        fs::set_permissions(&path, perms).unwrap();

        assert!(!matches_old);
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
