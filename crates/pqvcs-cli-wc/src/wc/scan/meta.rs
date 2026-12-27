//! Scoped directory handles, `statat`-backed metadata wrappers (`EntryMeta`),
//! and deferred child path construction (`LazyPath`) for working-copy scans.

use std::borrow::Cow;
use std::ffi::OsStr;
#[cfg(unix)]
use std::ffi::OsString;
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::fd::{BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
use std::path::Path;
#[cfg(unix)]
use std::sync::Arc;

#[cfg(unix)]
use rustix::fs::{open, statat, AtFlags, FileType as UnixFileType, Mode as FsMode, OFlags, Stat};
#[cfg(unix)]
use rustix::io::Errno;

#[cfg(windows)]
use pqvcs_cli_core::helpers::classify_metadata_at;
use pqvcs_cli_core::helpers::{classify_metadata, FsEntryKind};
use pqvcs_kernel::history::EntryKind;

use crate::wc::file_kind;
use crate::wc::state::{fingerprint_of_metadata, mtime_ns, WcFingerprint};

#[cfg(not(unix))]
use super::helpers::symlink_metadata;
use super::helpers::DirListingEntry;
use super::os_bytes;

/// Lightweight directory-entry kind cached from directory iteration (`d_type`
/// on Unix, `DirEntry::file_type` on fallback and non-Unix).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl DirEntryKind {
    pub(super) fn from_std(ft: fs::FileType) -> Self {
        if ft.is_symlink() {
            Self::Symlink
        } else if ft.is_dir() {
            Self::Dir
        } else if ft.is_file() {
            Self::File
        } else {
            Self::Other
        }
    }

    #[cfg(unix)]
    fn from_unix(ft: UnixFileType) -> Option<Self> {
        match ft {
            UnixFileType::RegularFile => Some(Self::File),
            UnixFileType::Directory => Some(Self::Dir),
            UnixFileType::Symlink => Some(Self::Symlink),
            UnixFileType::Unknown => None,
            _ => Some(Self::Other),
        }
    }
}

/// Directory listing together with an optional scoped directory handle on Unix.
pub(super) struct DirListing {
    pub(super) entries: Vec<DirListingEntry>,
    #[cfg(unix)]
    pub(super) dir_fd: Option<Arc<OwnedFd>>,
}

/// Deferred path representation avoiding `dir.join(name)` allocations on Unix
/// when an entry is clean, ignored, or only probed via `statat`.
#[derive(Clone, Copy)]
pub(super) enum LazyPath<'a> {
    Full(&'a Path),
    Child { dir: &'a Path, name: &'a OsStr },
}

impl<'a> LazyPath<'a> {
    pub(super) fn to_cow(self) -> Cow<'a, Path> {
        match self {
            Self::Full(p) => Cow::Borrowed(p),
            Self::Child { dir, name } => Cow::Owned(dir.join(name)),
        }
    }
}

/// Internal entry metadata wrapper reading fields directly from `rustix::fs::Stat`
/// on Unix (when probed via `statat`) and from `std::fs::Metadata` on fallback
/// and non-Unix platforms.
pub(super) enum EntryMeta {
    #[cfg(unix)]
    UnixStat(Stat),
    Std(fs::Metadata),
}

#[cfg(unix)]
fn unix_time_ns(sec: i64, nsec: i64) -> u64 {
    if sec < 0 || nsec < 0 {
        return 0;
    }
    #[allow(clippy::cast_sign_loss)]
    let sec_u64 = sec as u64;
    #[allow(clippy::cast_sign_loss)]
    let nsec_u64 = nsec as u64;
    sec_u64
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nsec_u64))
        .unwrap_or(0)
}

impl EntryMeta {
    pub(super) fn len(&self) -> u64 {
        match self {
            #[cfg(unix)]
            Self::UnixStat(st) => u64::try_from(st.st_size).unwrap_or(0),
            Self::Std(m) => m.len(),
        }
    }

    #[allow(clippy::unnecessary_cast)]
    pub(super) fn mtime_ns(&self) -> u64 {
        match self {
            #[cfg(unix)]
            Self::UnixStat(st) => unix_time_ns(st.st_mtime as i64, st.st_mtime_nsec as i64),
            Self::Std(m) => mtime_ns(m),
        }
    }

    #[allow(clippy::unnecessary_cast)]
    pub(super) fn fingerprint(&self) -> Option<WcFingerprint> {
        match self {
            #[cfg(unix)]
            Self::UnixStat(st) => Some(WcFingerprint::Unix {
                dev: st.st_dev as u64,
                ino: st.st_ino as u64,
                ctime_ns: unix_time_ns(st.st_ctime as i64, st.st_ctime_nsec as i64),
                mode: st.st_mode as u32,
            }),
            Self::Std(m) => fingerprint_of_metadata(m),
        }
    }

    #[allow(clippy::unnecessary_cast)]
    pub(super) fn classify_without_path(&self) -> FsEntryKind {
        match self {
            #[cfg(unix)]
            Self::UnixStat(st) => match UnixFileType::from_raw_mode(st.st_mode as _) {
                UnixFileType::Symlink => FsEntryKind::Symlink,
                UnixFileType::Directory => FsEntryKind::RealDir,
                UnixFileType::RegularFile => FsEntryKind::RealFile,
                _ => FsEntryKind::Other,
            },
            Self::Std(m) => classify_metadata(m),
        }
    }

    pub(super) fn classify_at(&self, abs: &LazyPath<'_>) -> FsEntryKind {
        match self {
            #[cfg(unix)]
            Self::UnixStat(_) => self.classify_without_path(),
            Self::Std(m) => {
                #[cfg(windows)]
                {
                    let path = abs.to_cow();
                    classify_metadata_at(&path, m)
                }
                #[cfg(not(windows))]
                {
                    let _ = abs;
                    classify_metadata(m)
                }
            }
        }
    }

    #[allow(clippy::unnecessary_cast)]
    pub(super) fn classify_regular_file(&self, prior_kind: Option<EntryKind>) -> EntryKind {
        match self {
            #[cfg(unix)]
            Self::UnixStat(st) => {
                let owner_exec = (st.st_mode as u32) & 0o100 != 0;
                file_kind::classify_regular_file_for_platform(true, owner_exec, prior_kind)
            }
            Self::Std(m) => file_kind::classify_regular_file(m, prior_kind),
        }
    }

    /// Captures a platform file fingerprint when the bytes read match `self.len()`.
    pub(super) fn file_fingerprint(
        &self,
        abs: &LazyPath<'_>,
        size: u64,
        mtime: u64,
    ) -> Option<WcFingerprint> {
        if size != self.len() {
            return None;
        }
        #[cfg(windows)]
        {
            let path = abs.to_cow();
            pqvcs_cli_core::windows_file_info::regular_file_info_for_path(&path)
                .ok()
                .flatten()
                .filter(|info| info.size == size && info.mtime_ns == mtime)
                .map(|info| info.wc_fingerprint())
        }
        #[cfg(not(windows))]
        {
            let _ = (abs, mtime);
            self.fingerprint()
        }
    }
}

/// Probes entry metadata relative to `dir_fd` on Unix via `statat(..., SYMLINK_NOFOLLOW)`,
/// falling back to `fs::symlink_metadata` when no directory handle is available or on
/// non-Unix platforms.
pub(super) fn probe_entry_meta(
    dir_abs: &Path,
    #[cfg(unix)] dir_fd: Option<BorrowedFd<'_>>,
    name_os: &OsStr,
) -> io::Result<EntryMeta> {
    #[cfg(unix)]
    {
        #[cfg(test)]
        super::helpers::log_symlink_metadata_entry(dir_abs, name_os);
        if let Some(fd) = dir_fd {
            return statat(fd, name_os, AtFlags::SYMLINK_NOFOLLOW)
                .map(EntryMeta::UnixStat)
                .map_err(io::Error::from);
        }
        fs::symlink_metadata(dir_abs.join(name_os)).map(EntryMeta::Std)
    }
    #[cfg(not(unix))]
    {
        let child_abs = dir_abs.join(name_os);
        symlink_metadata(&child_abs).map(EntryMeta::Std)
    }
}

/// Standard `fs::read_dir` listing used on non-Unix platforms, on `EMFILE`/`ENFILE`
/// fallback, and by callers that only need sorted entry names.
pub(super) fn list_dir_std(dir: &Path) -> io::Result<Vec<DirListingEntry>> {
    let mut entries = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let os = e.file_name();
        let file_type = e.file_type().ok().map(DirEntryKind::from_std);
        #[cfg(windows)]
        let metadata = e.metadata().ok();
        entries.push(DirListingEntry {
            name: os_bytes(&os),
            os,
            file_type,
            #[cfg(windows)]
            metadata,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.os.cmp(&b.os)));
    Ok(entries)
}

#[cfg(all(test, unix))]
std::thread_local! {
    static NEXT_DIR_OPEN_ERRNO: std::cell::Cell<Option<Errno>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, unix))]
pub(super) fn inject_next_dir_open_errno(errno: Option<Errno>) {
    NEXT_DIR_OPEN_ERRNO.with(|c| c.set(errno));
}

#[cfg(all(test, unix))]
fn take_next_dir_open_errno() -> Option<Errno> {
    NEXT_DIR_OPEN_ERRNO.with(|c| c.take())
}

#[cfg(unix)]
fn open_dir_handle(dir: &Path) -> Result<OwnedFd, Errno> {
    #[cfg(test)]
    if let Some(err) = take_next_dir_open_errno() {
        return Err(err);
    }
    open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FsMode::empty(),
    )
}

#[cfg(target_os = "linux")]
fn read_dir_entries_from_fd(dir_fd: &OwnedFd) -> Result<Vec<DirListingEntry>, Errno> {
    use std::mem::MaybeUninit;

    let mut entries = Vec::new();
    let mut buf = [MaybeUninit::<u8>::uninit(); 8192];
    let mut iter = rustix::fs::RawDir::new(dir_fd, &mut buf);
    while let Some(next) = iter.next() {
        let entry = match next {
            Ok(e) => e,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        };
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let name_vec = bytes.to_vec();
        let os = OsString::from_vec(name_vec.clone());
        let file_type = DirEntryKind::from_unix(entry.file_type());
        entries.push(DirListingEntry {
            name: Some(name_vec),
            os,
            file_type,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.os.cmp(&b.os)));
    Ok(entries)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read_dir_entries_from_fd(dir_fd: &OwnedFd) -> Result<Vec<DirListingEntry>, Errno> {
    let mut entries = Vec::new();
    let mut dir_iter = rustix::fs::Dir::read_from(dir_fd)?;
    while let Some(next) = dir_iter.read() {
        let entry = match next {
            Ok(e) => e,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        };
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let name_vec = bytes.to_vec();
        let os = OsString::from_vec(name_vec.clone());
        let file_type = DirEntryKind::from_unix(entry.file_type());
        entries.push(DirListingEntry {
            name: Some(name_vec),
            os,
            file_type,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.os.cmp(&b.os)));
    Ok(entries)
}

/// Lists `dir` and, on Unix, retains a scoped `OwnedFd` opened with
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` for `statat` probes.
/// Falls back cleanly to `fs::read_dir` (with `dir_fd: None`) on `EMFILE`/`ENFILE`.
pub(super) fn list_dir_with_handle(dir: &Path) -> io::Result<DirListing> {
    #[cfg(unix)]
    {
        let fd = match open_dir_handle(dir) {
            Ok(fd) => fd,
            Err(Errno::MFILE | Errno::NFILE) => {
                return Ok(DirListing {
                    entries: list_dir_std(dir)?,
                    dir_fd: None,
                });
            }
            Err(e) => return Err(io::Error::from(e)),
        };
        match read_dir_entries_from_fd(&fd) {
            Ok(entries) => Ok(DirListing {
                entries,
                dir_fd: Some(Arc::new(fd)),
            }),
            Err(Errno::MFILE | Errno::NFILE) => {
                drop(fd);
                Ok(DirListing {
                    entries: list_dir_std(dir)?,
                    dir_fd: None,
                })
            }
            Err(e) => Err(io::Error::from(e)),
        }
    }
    #[cfg(not(unix))]
    {
        Ok(DirListing {
            entries: list_dir_std(dir)?,
        })
    }
}
