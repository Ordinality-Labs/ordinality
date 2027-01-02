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
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, FILETIME,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileAttributeTagInfo, FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetFileType, MoveFileExW, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
    FILE_WRITE_ATTRIBUTES,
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

/// Converts Windows `FILETIME` 100-ns ticks since 1601-01-01 UTC (as returned
/// by `std::os::windows::fs::MetadataExt::creation_time`) into nanoseconds
/// since the Unix epoch (1970-01-01 UTC), returning `0` for zero, pre-epoch,
/// or overflowing timestamps.
pub const fn filetime_ticks_to_unix_ns(ticks: u64) -> u64 {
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
const fn filetime_to_unix_ns(ft: FILETIME) -> u64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    filetime_ticks_to_unix_ns(ticks)
}

/// Queries [`WindowsFileInfo`] from an already-open `File` handle via
/// `GetFileType` and `GetFileInformationByHandle`. Returns `Ok(None)` if the
/// handle is not a non-reparse regular disk file.
pub fn regular_file_info_for_file(file: &File) -> io::Result<Option<WindowsFileInfo>> {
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

#[cfg(any(test, debug_assertions))]
mod path_probe_tracker {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    static ACTIVE_WATCHERS: AtomicUsize = AtomicUsize::new(0);
    static WATCHERS: Mutex<Vec<(PathBuf, Arc<AtomicUsize>)>> = Mutex::new(Vec::new());
    static ACTIVE_REPARSE_WATCHERS: AtomicUsize = AtomicUsize::new(0);
    static REPARSE_WATCHERS: Mutex<Vec<(PathBuf, Arc<AtomicUsize>)>> = Mutex::new(Vec::new());
    static ACTIVE_ENTRY_WATCHERS: AtomicUsize = AtomicUsize::new(0);
    static ENTRY_WATCHERS: Mutex<Vec<(PathBuf, Arc<AtomicUsize>)>> = Mutex::new(Vec::new());

    /// Scoped counter tracking `regular_file_info_for_path` calls under a root
    /// directory across all threads (including parallel scan workers).
    #[derive(Debug)]
    pub struct RegularFileInfoPathWatcher {
        count: Arc<AtomicUsize>,
    }

    impl RegularFileInfoPathWatcher {
        /// Starts counting `regular_file_info_for_path` calls for paths under
        /// `root`.
        pub fn under(root: &Path) -> Self {
            let count = Arc::new(AtomicUsize::new(0));
            if let Ok(mut guard) = WATCHERS.lock() {
                guard.push((root.to_path_buf(), Arc::clone(&count)));
                ACTIVE_WATCHERS.fetch_add(1, Ordering::Relaxed);
            }
            Self { count }
        }

        /// Returns the number of matching `regular_file_info_for_path` calls
        /// observed so far.
        pub fn count(&self) -> usize {
            self.count.load(Ordering::Relaxed)
        }

        /// Resets the observed call count to zero.
        pub fn reset(&self) {
            self.count.store(0, Ordering::Relaxed);
        }
    }

    impl Drop for RegularFileInfoPathWatcher {
        fn drop(&mut self) {
            if let Ok(mut guard) = WATCHERS.lock() {
                let before = guard.len();
                guard.retain(|(_, c)| !Arc::ptr_eq(c, &self.count));
                let removed = before.saturating_sub(guard.len());
                if removed > 0 {
                    ACTIVE_WATCHERS.fetch_sub(removed, Ordering::Relaxed);
                }
            }
        }
    }

    pub(super) fn note_path_query(path: &Path) {
        if ACTIVE_WATCHERS.load(Ordering::Relaxed) == 0 {
            return;
        }
        if let Ok(guard) = WATCHERS.lock() {
            for (root, counter) in guard.iter() {
                if path.starts_with(root) {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Scoped counter tracking `is_true_symlink_reparse_point` calls under a
    /// root directory across all threads (including parallel scan workers).
    #[derive(Debug)]
    pub struct ReparseTagProbeWatcher {
        count: Arc<AtomicUsize>,
    }

    impl ReparseTagProbeWatcher {
        /// Starts counting `is_true_symlink_reparse_point` calls for paths
        /// under `root`.
        pub fn under(root: &Path) -> Self {
            let count = Arc::new(AtomicUsize::new(0));
            if let Ok(mut guard) = REPARSE_WATCHERS.lock() {
                guard.push((root.to_path_buf(), Arc::clone(&count)));
                ACTIVE_REPARSE_WATCHERS.fetch_add(1, Ordering::Relaxed);
            }
            Self { count }
        }

        /// Returns the number of matching `is_true_symlink_reparse_point` calls
        /// observed so far.
        pub fn count(&self) -> usize {
            self.count.load(Ordering::Relaxed)
        }

        /// Resets the observed call count to zero.
        pub fn reset(&self) {
            self.count.store(0, Ordering::Relaxed);
        }
    }

    impl Drop for ReparseTagProbeWatcher {
        fn drop(&mut self) {
            if let Ok(mut guard) = REPARSE_WATCHERS.lock() {
                let before = guard.len();
                guard.retain(|(_, c)| !Arc::ptr_eq(c, &self.count));
                let removed = before.saturating_sub(guard.len());
                if removed > 0 {
                    ACTIVE_REPARSE_WATCHERS.fetch_sub(removed, Ordering::Relaxed);
                }
            }
        }
    }

    pub(super) fn note_reparse_tag_query(path: &Path) {
        if ACTIVE_REPARSE_WATCHERS.load(Ordering::Relaxed) == 0 {
            return;
        }
        if let Ok(guard) = REPARSE_WATCHERS.lock() {
            for (root, counter) in guard.iter() {
                if path.starts_with(root) {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Scoped counter tracking `entry_info_for_path` calls under a root
    /// directory across all threads.
    #[derive(Debug)]
    pub struct EntryInfoPathWatcher {
        count: Arc<AtomicUsize>,
    }

    impl EntryInfoPathWatcher {
        /// Starts counting `entry_info_for_path` calls for paths under `root`.
        pub fn under(root: &Path) -> Self {
            let count = Arc::new(AtomicUsize::new(0));
            if let Ok(mut guard) = ENTRY_WATCHERS.lock() {
                guard.push((root.to_path_buf(), Arc::clone(&count)));
                ACTIVE_ENTRY_WATCHERS.fetch_add(1, Ordering::Relaxed);
            }
            Self { count }
        }

        /// Returns the number of matching `entry_info_for_path` calls observed
        /// so far.
        pub fn count(&self) -> usize {
            self.count.load(Ordering::Relaxed)
        }

        /// Resets the observed call count to zero.
        pub fn reset(&self) {
            self.count.store(0, Ordering::Relaxed);
        }
    }

    impl Drop for EntryInfoPathWatcher {
        fn drop(&mut self) {
            if let Ok(mut guard) = ENTRY_WATCHERS.lock() {
                let before = guard.len();
                guard.retain(|(_, c)| !Arc::ptr_eq(c, &self.count));
                let removed = before.saturating_sub(guard.len());
                if removed > 0 {
                    ACTIVE_ENTRY_WATCHERS.fetch_sub(removed, Ordering::Relaxed);
                }
            }
        }
    }

    pub(super) fn note_entry_path_query(path: &Path) {
        if ACTIVE_ENTRY_WATCHERS.load(Ordering::Relaxed) == 0 {
            return;
        }
        if let Ok(guard) = ENTRY_WATCHERS.lock() {
            for (root, counter) in guard.iter() {
                if path.starts_with(root) {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub use path_probe_tracker::{
    EntryInfoPathWatcher, RegularFileInfoPathWatcher, ReparseTagProbeWatcher,
};

/// Queries [`WindowsFileInfo`] for `path` without following reparse points and
/// without requesting read or write data access (`access_mode(0)`). Returns
/// `Ok(None)` if `path` is a reparse point or non-regular file.
pub fn regular_file_info_for_path(path: &Path) -> io::Result<Option<WindowsFileInfo>> {
    #[cfg(any(test, debug_assertions))]
    path_probe_tracker::note_path_query(path);
    let file = OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    regular_file_info_for_file(&file)
}

/// Opens `path` with metadata-only access (`access_mode(0)`) without following
/// reparse points and with `FILE_FLAG_BACKUP_SEMANTICS` so regular files,
/// directories, symlinks, and junctions can all be opened.
fn open_entry_no_follow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Queries the `(volume_serial, file_index)` identity of an open disk handle
/// via `GetFileType` and `GetFileInformationByHandle`.
///
/// Returns `Ok(None)` when the handle is not `FILE_TYPE_DISK`, reports a zero
/// `volume_serial` or `file_index`, or resides on a filesystem that does not
/// support `GetFileInformationByHandle`.
fn query_entry_id(file: &File) -> io::Result<Option<(u32, u64)>> {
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
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Unsupported
            || matches!(
                err.raw_os_error().and_then(|code| u32::try_from(code).ok()),
                Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)
            )
        {
            return Ok(None);
        }
        return Err(err);
    }
    // SAFETY: `GetFileInformationByHandle` returned non-zero and initialized
    // `info`.
    let info = unsafe { info.assume_init() };
    let volume_serial = info.dwVolumeSerialNumber;
    let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    if volume_serial == 0 || file_index == 0 {
        return Ok(None);
    }
    Ok(Some((volume_serial, file_index)))
}

/// Returns `Ok(true)` if `a` and `b` refer to the same Windows disk directory
/// entry without following symlinks or reparse points.
///
/// Both paths are opened concurrently with `access_mode(0)`,
/// `share_mode(SHARE_ALL)`, and
/// `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS` so directories,
/// symlinks, and junctions are inspected as their own entries and NTFS cannot
/// reuse a file index between the two queries.
///
/// Returns `Ok(false)` when either path is `NotFound`, either handle is not
/// `FILE_TYPE_DISK`, either entry reports a zero `volume_serial` or
/// `file_index`, or the filesystem does not support
/// `GetFileInformationByHandle`.
pub fn same_entry_no_follow(a: &Path, b: &Path) -> io::Result<bool> {
    let (file_a, file_b) = match (open_entry_no_follow(a), open_entry_no_follow(b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    let (Some(id_a), Some(id_b)) = (query_entry_id(&file_a)?, query_entry_id(&file_b)?) else {
        return Ok(false);
    };
    // Keep both handles open across both queries to prevent NTFS file-index
    // reuse between calls.
    drop((file_a, file_b));
    Ok(id_a == id_b)
}

/// Queries [`WindowsFileInfo`] for a non-reparse regular disk file or
/// directory at `path` without following reparse points and without requesting
/// read or write data access (`access_mode(0)`). Returns `Ok(None)` if `path`
/// is a reparse point, device, or non-disk handle.
#[doc(hidden)]
pub fn entry_info_for_path(path: &Path) -> io::Result<Option<WindowsFileInfo>> {
    #[cfg(any(test, debug_assertions))]
    path_probe_tracker::note_entry_path_query(path);
    let file = open_entry_no_follow(path)?;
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
pub fn query_record_metadata(file: &File) -> io::Result<(u64, u64, Option<WcFingerprint>)> {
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
    match regular_file_info_for_file(&file)? {
        Some(info) => Ok(Some((file, info))),
        None => Ok(None),
    }
}

/// Returns `Ok(true)` when `path` is a true Windows symbolic link reparse point
/// (`IO_REPARSE_TAG_SYMLINK`), and `Ok(false)` for non-symlink reparse points
/// such as NTFS directory junctions (`IO_REPARSE_TAG_MOUNT_POINT`) or
/// non-reparse entries.
pub(crate) fn is_true_symlink_reparse_point(path: &Path) -> io::Result<bool> {
    #[cfg(any(test, debug_assertions))]
    path_probe_tracker::note_reparse_tag_query(path);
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

/// Clears `FILE_ATTRIBUTE_READONLY` on `path` without following symlinks or
/// Windows reparse points (such as NTFS directory junctions).
///
/// Opens `path` with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`
/// so regular files, directories, and link entries themselves are updated in
/// place without ever touching a symlink or junction target. Returns `Ok(true)`
/// if `FILE_ATTRIBUTE_READONLY` was set and cleared, or `Ok(false)` if the
/// attribute was not set.
pub(crate) fn clear_readonly_no_follow(path: &Path) -> io::Result<bool> {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let handle = file.as_raw_handle();

    let mut info = MaybeUninit::<FILE_BASIC_INFO>::uninit();
    // SAFETY: `handle` is borrowed from a live `std::fs::File`, and
    // `FileBasicInfo` writes a `FILE_BASIC_INFO` struct of exact size
    // `size_of::<FILE_BASIC_INFO>()`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            info.as_mut_ptr().cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandleEx` succeeded and initialized `info`.
    let current = unsafe { info.assume_init() };
    if (current.FileAttributes & FILE_ATTRIBUTE_READONLY) == 0 {
        return Ok(false);
    }

    let cleared = current.FileAttributes & !FILE_ATTRIBUTE_READONLY;
    // In `FILE_BASIC_INFO`, `FileAttributes == 0` means "leave attributes
    // unchanged", so substitute `FILE_ATTRIBUTE_NORMAL` when clearing the last
    // attribute bit.
    let updated_attrs = if cleared == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        cleared
    };
    let updated = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: updated_attrs,
    };
    // SAFETY: `handle` is a valid open Win32 handle with
    // `FILE_WRITE_ATTRIBUTES` access, and `updated` points to a valid
    // `FILE_BASIC_INFO` of exact size `size_of::<FILE_BASIC_INFO>()`.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileBasicInfo,
            (&raw const updated).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

/// Converts a signed 64-bit Windows `FILETIME` (100-ns ticks since 1601-01-01
/// UTC, as stored in `FILE_BASIC_INFO`) into nanoseconds since the Unix epoch
/// (1970-01-01 UTC), returning `0` for non-positive, pre-epoch, or overflowing
/// timestamps.
fn i64_filetime_to_unix_ns(ticks: i64) -> u64 {
    let Ok(ticks) = u64::try_from(ticks) else {
        return 0;
    };
    let Some(since_unix_100ns) = ticks.checked_sub(WINDOWS_EPOCH_OFFSET_100NS) else {
        return 0;
    };
    since_unix_100ns.checked_mul(100).unwrap_or(0)
}

/// Cross-platform `.ord/oplog` provenance captured from an already-open
/// Windows `File` handle via `GetFileInformationByHandle` and
/// `GetFileInformationByHandleEx(FileBasicInfo)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowsOplogProvenance {
    pub(crate) file_len: u64,
    pub(crate) volume_serial: u64,
    pub(crate) file_index: u64,
    pub(crate) mtime_ns: u64,
    pub(crate) change_time_ns: u64,
}

/// Queries `.ord/oplog` provenance metadata from an already-open `File` handle
/// without issuing a separate path-based `stat` call. Returns `Ok(None)` if
/// the handle is not a non-reparse regular disk file.
pub(crate) fn oplog_provenance_from_file(
    file: &File,
) -> io::Result<Option<WindowsOplogProvenance>> {
    let Some(info) = regular_file_info_for_file(file)? else {
        return Ok(None);
    };
    let mut basic = MaybeUninit::<FILE_BASIC_INFO>::uninit();
    // SAFETY: `file` is a live `std::fs::File`, and `FileBasicInfo` writes a
    // `FILE_BASIC_INFO` struct of exact size `size_of::<FILE_BASIC_INFO>()`.
    let basic_ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileBasicInfo,
            basic.as_mut_ptr().cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    let change_time_ns = if basic_ok != 0 {
        // SAFETY: `GetFileInformationByHandleEx` returned non-zero and
        // initialized `basic`.
        let basic = unsafe { basic.assume_init() };
        let change_ns = i64_filetime_to_unix_ns(basic.ChangeTime);
        if change_ns != 0 {
            change_ns
        } else {
            info.creation_time_ns
        }
    } else {
        info.creation_time_ns
    };
    Ok(Some(WindowsOplogProvenance {
        file_len: info.size,
        volume_serial: u64::from(info.volume_serial),
        file_index: info.file_index,
        mtime_ns: info.mtime_ns,
        change_time_ns,
    }))
}

/// Encodes `path` as a NUL-terminated UTF-16 vector for Win32 wide APIs,
/// rejecting paths containing interior NUL code units.
fn encode_wide_nul(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains interior NUL byte",
            ));
        }
        wide.push(unit);
    }
    wide.push(0);
    Ok(wide)
}

/// Atomically renames `from` to `to` on the same volume without replacing an
/// existing entry (`MoveFileExW` with `dwFlags = 0`, omitting
/// `MOVEFILE_REPLACE_EXISTING` and `MOVEFILE_COPY_ALLOWED`).
///
/// Returns [`io::ErrorKind::InvalidInput`] if either path contains an interior
/// NUL code unit, and [`io::ErrorKind::AlreadyExists`] when `to` already exists
/// (including an existing file, directory, symlink, or case-folded alias, which
/// Windows reports as `ERROR_ALREADY_EXISTS` or `ERROR_FILE_EXISTS`).
pub fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let from_wide = encode_wide_nul(from)?;
    let to_wide = encode_wide_nul(to)?;
    // SAFETY: `from_wide` and `to_wide` are NUL-terminated UTF-16 strings live
    // for the duration of this call. Passing `dwFlags = 0` omits
    // `MOVEFILE_REPLACE_EXISTING` and `MOVEFILE_COPY_ALLOWED`, ensuring an
    // atomic same-volume no-replace rename.
    if unsafe { MoveFileExW(from_wide.as_ptr(), to_wide.as_ptr(), 0) } == 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error().and_then(|code| u32::try_from(code).ok()),
            Some(ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS)
        ) && err.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, err));
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
