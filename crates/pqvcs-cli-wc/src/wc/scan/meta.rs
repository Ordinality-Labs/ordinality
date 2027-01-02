//! Scoped directory handles, `statat`-backed metadata wrappers (`EntryMeta`),
//! and deferred child path construction (`LazyPath`) for working-copy scans.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::fd::{BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
#[cfg(all(test, unix))]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use rustix::fs::{
    open, openat, readlinkat, statat, AtFlags, FileType as UnixFileType, Mode as FsMode, OFlags,
    Stat,
};
#[cfg(unix)]
use rustix::io::Errno;

#[cfg(windows)]
use pqvcs_cli_core::helpers::classify_metadata_at;
use pqvcs_cli_core::helpers::{classify_metadata, os_bytes, FsEntryKind};
use pqvcs_kernel::chunk::{
    read_blob_from_reader, read_small_file_blob, SmallFileBlob, CHUNK_THRESHOLD,
};
use pqvcs_kernel::history::EntryKind;
#[cfg(unix)]
use pqvcs_kernel::regular_file::open_read_only_at_with_metadata;
use pqvcs_kernel::regular_file::open_read_only_with_metadata;
use pqvcs_kernel::KernelError;

use crate::wc::file_kind;
use crate::wc::ignore::IgnoreRules;
use crate::wc::state::{
    fingerprint_of_metadata, mtime_ns, PathState, WcFingerprint, WcRecord, WcState,
};

use super::dir_fd::DirAnchor;
#[cfg(not(unix))]
use super::helpers::symlink_metadata;
use super::helpers::DirListingEntry;
use super::input::{EntryLookup, ScanInput};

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

/// Coarse entry classification derived from cached directory-listing data
/// without issuing extra syscalls (`d_type` / `DirEntry::file_type` on Unix;
/// cached `WIN32_FIND_DATAW` metadata via `classify_metadata` on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreClassifiedEntry {
    /// Known real directory (never a symlink or Windows reparse point).
    RealDir,
    /// Known non-directory eligible for early untracked-ignore pruning
    /// before `mark_seen` or Win32 reparse-tag probes.
    PrunableNonDir,
    /// Entry kind is unknown or requires full metadata probing before
    /// classification.
    Unknown,
}

/// Maps a Windows coarse [`FsEntryKind`] (from `classify_metadata`) into a
/// [`PreClassifiedEntry`].
///
/// Includes `RealFile`, `Symlink` (which on Windows covers both true symlinks
/// and name-surrogate reparse points such as NTFS junctions), and
/// `ReparsePoint` in `PrunableNonDir` so ignored junctions and non-surrogate
/// reparse points are pruned before `mark_seen` and before any reparse-tag
/// syscall.
#[cfg(any(windows, test))]
pub(super) const fn preclassify_windows_kind(kind: FsEntryKind) -> PreClassifiedEntry {
    match kind {
        FsEntryKind::RealDir => PreClassifiedEntry::RealDir,
        FsEntryKind::RealFile | FsEntryKind::Symlink | FsEntryKind::ReparsePoint => {
            PreClassifiedEntry::PrunableNonDir
        }
        FsEntryKind::Other => PreClassifiedEntry::Unknown,
    }
}

/// Derives an early coarse classification from cached directory-listing state.
///
/// - On Unix, uses `cached_ft` (`d_type` / `DirEntry::file_type`).
/// - On Windows, never trusts `cached_ft` because `DirEntry::file_type().is_dir()`
///   does not check `FILE_ATTRIBUTE_REPARSE_POINT`; always classifies via
///   `classify_metadata(meta)` on `cached_meta`.
pub(super) fn preclassify_entry(
    cached_ft: Option<DirEntryKind>,
    cached_meta: Option<&fs::Metadata>,
) -> PreClassifiedEntry {
    #[cfg(unix)]
    {
        let _ = cached_meta;
        match cached_ft {
            Some(DirEntryKind::Dir) => PreClassifiedEntry::RealDir,
            Some(DirEntryKind::File | DirEntryKind::Symlink) => PreClassifiedEntry::PrunableNonDir,
            Some(DirEntryKind::Other) | None => PreClassifiedEntry::Unknown,
        }
    }
    #[cfg(windows)]
    {
        let _ = cached_ft;
        match cached_meta {
            Some(meta) => preclassify_windows_kind(classify_metadata(meta)),
            None => PreClassifiedEntry::Unknown,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (cached_ft, cached_meta);
        PreClassifiedEntry::Unknown
    }
}

/// Looks up `path` in `input` and returns `None` when it is an untracked,
/// ignored non-directory entry that should be pruned immediately.
///
/// Empty-directory markers (`EntryKind::Directory`) are Git round-trip
/// metadata, not tracked file content, so they do not keep an ignored
/// replacement file tracked. Non-normal checkout records (`Unmaterialized`,
/// `Pending`, `ConflictWritten`, `SymlinkAsFile`) are always kept.
pub(super) fn lookup_if_not_ignored<'a>(
    input: &ScanInput<'a>,
    rules: &IgnoreRules,
    path: &[u8],
    basename_start: usize,
    ignored: bool,
) -> Option<EntryLookup<'a>> {
    let lookup = input.lookup_entry(path);
    let has_nondirectory_entry = lookup
        .old_entry
        .is_some_and(|(kind, _)| kind != EntryKind::Directory);
    let checkout_record = lookup
        .old_rec
        .is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
    let basename = path.get(basename_start..).unwrap_or(path);
    if !has_nondirectory_entry
        && !checkout_record
        && (ignored || rules.is_ignored_in_scope_with_basename(path, basename, false))
    {
        return None;
    }
    Some(lookup)
}

/// Directory listing together with an optional scoped directory handle on Unix.
pub(super) struct DirListing {
    pub(super) entries: Vec<DirListingEntry>,
    #[cfg(unix)]
    pub(super) dir_fd: Option<OwnedFd>,
}

/// Deferred path representation avoiding `dir.join(name)` allocations on Unix
/// when an entry is clean, ignored, or only probed via `statat`.
#[derive(Clone, Copy)]
pub(super) enum LazyPath<'a> {
    Full(&'a Path),
    Child { dir: &'a Path, name: &'a OsStr },
}

impl<'a> LazyPath<'a> {
    pub(super) fn child(dir: &'a Path, name: &'a OsStr) -> Self {
        Self::Child { dir, name }
    }

    pub(super) fn to_cow(self) -> Cow<'a, Path> {
        #[cfg(test)]
        LAZY_PATH_TO_COW_COUNT.with(|c| c.set(c.get().saturating_add(1)));
        match self {
            Self::Full(p) => Cow::Borrowed(p),
            Self::Child { dir, name } => Cow::Owned(dir.join(name)),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static LAZY_PATH_TO_COW_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_lazy_path_to_cow_count() {
    LAZY_PATH_TO_COW_COUNT.with(|c| c.set(0));
}

#[cfg(test)]
pub(super) fn lazy_path_to_cow_count() -> usize {
    LAZY_PATH_TO_COW_COUNT.with(std::cell::Cell::get)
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
                let kind = classify_metadata(m);
                #[cfg(windows)]
                if kind == FsEntryKind::Symlink {
                    let path = abs.to_cow();
                    return classify_metadata_at(&path, m);
                }
                #[cfg(not(windows))]
                let _ = abs;
                kind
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

    /// Checks `old_state.is_fresh` and validates `rec`'s cached fingerprint
    /// against `self` without opening the file, returning `Some(fp_to_record)`
    /// when the fast path may trust `rec`, or `None` when the caller must fall
    /// through to the slow path and re-read the file.
    pub(super) fn fresh_fingerprint_if_unchanged(
        &self,
        old_state: &WcState,
        rec: &WcRecord,
        mtime: u64,
    ) -> Option<Option<WcFingerprint>> {
        let current_fp = self.fingerprint();
        if !old_state.is_fresh(rec, self.len(), mtime, current_fp) {
            return None;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let _ = current_fp;
            match rec.fingerprint {
                None => Some(None),
                Some(WcFingerprint::Windows {
                    creation_time_ns,
                    file_attributes,
                    ..
                }) => {
                    let Self::Std(m) = self;
                    let meta_creation_ns =
                        pqvcs_cli_core::windows_file_info::filetime_ticks_to_unix_ns(
                            m.creation_time(),
                        );
                    (meta_creation_ns == creation_time_ns && m.file_attributes() == file_attributes)
                        .then_some(rec.fingerprint)
                }
                Some(_) => None,
            }
        }
        #[cfg(not(windows))]
        {
            Some(current_fp)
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
    static BEFORE_POST_READ_FSTAT_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
static DIR_OPENAT_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, unix))]
static FILE_OPENAT_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, unix))]
static SYMLINK_READLINKAT_COUNT: AtomicUsize = AtomicUsize::new(0);

#[cfg(all(test, unix))]
pub(super) fn inject_next_dir_open_errno(errno: Option<Errno>) {
    NEXT_DIR_OPEN_ERRNO.with(|c| c.set(errno));
}

#[cfg(all(test, unix))]
fn take_next_dir_open_errno() -> Option<Errno> {
    NEXT_DIR_OPEN_ERRNO.with(|c| c.take())
}

#[cfg(all(test, unix))]
pub(super) fn reset_at_op_counts() {
    DIR_OPENAT_COUNT.store(0, Ordering::Relaxed);
    FILE_OPENAT_COUNT.store(0, Ordering::Relaxed);
    SYMLINK_READLINKAT_COUNT.store(0, Ordering::Relaxed);
}

#[cfg(all(test, unix))]
pub(super) fn at_op_counts() -> (usize, usize, usize) {
    (
        DIR_OPENAT_COUNT.load(Ordering::Relaxed),
        FILE_OPENAT_COUNT.load(Ordering::Relaxed),
        SYMLINK_READLINKAT_COUNT.load(Ordering::Relaxed),
    )
}

#[cfg(all(test, unix))]
pub(super) fn set_before_post_read_fstat_hook(hook: Option<Box<dyn FnOnce()>>) {
    BEFORE_POST_READ_FSTAT_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

#[cfg(unix)]
fn open_dir_handle(dir: &Path, anchor: DirAnchor<'_>) -> Result<OwnedFd, Errno> {
    #[cfg(test)]
    if let Some(err) = take_next_dir_open_errno() {
        return Err(err);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    if let Some((pfd, name)) = anchor.parts() {
        #[cfg(test)]
        DIR_OPENAT_COUNT.fetch_add(1, Ordering::Relaxed);
        openat(pfd, name, flags, FsMode::empty())
    } else {
        open(dir, flags, FsMode::empty())
    }
}

/// Opens a regular file read-only without following symlinks, anchoring to
/// `anchor` via `openat` on Unix when available, and returns both the opened
/// [`fs::File`] and its post-open `fstat` [`fs::Metadata`].
pub(super) fn open_regular_file_with_metadata(
    abs: &LazyPath<'_>,
    anchor: DirAnchor<'_>,
) -> io::Result<(fs::File, fs::Metadata)> {
    #[cfg(unix)]
    if let Some((fd, name)) = anchor.parts() {
        #[cfg(test)]
        FILE_OPENAT_COUNT.fetch_add(1, Ordering::Relaxed);
        return open_read_only_at_with_metadata(fd, name);
    }
    #[cfg(not(unix))]
    let _ = anchor;
    let abs_path = abs.to_cow();
    open_read_only_with_metadata(abs_path.as_ref())
}

/// Computes the recorded [`WcFingerprint`] from post-open `open_meta`, omitting
/// it when `size` does not match `open_meta.len()` or a post-read handle check
/// shows the descriptor's identity, mode/attributes, size, or timestamps
/// changed during reading.
pub(super) fn post_read_file_fingerprint(
    file: &fs::File,
    open_meta: &fs::Metadata,
    size: u64,
    open_mtime: u64,
) -> Option<WcFingerprint> {
    if size != open_meta.len() {
        return None;
    }
    #[cfg(all(test, unix))]
    if let Some(hook) = BEFORE_POST_READ_FSTAT_HOOK.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
    #[cfg(unix)]
    {
        let post_meta = file.metadata().ok()?;
        if !post_meta.is_file() || post_meta.len() != size || mtime_ns(&post_meta) != open_mtime {
            return None;
        }
        let open_fp = fingerprint_of_metadata(open_meta)?;
        let post_fp = fingerprint_of_metadata(&post_meta)?;
        (open_fp == post_fp).then_some(open_fp)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let open_creation_ns =
            pqvcs_cli_core::windows_file_info::filetime_ticks_to_unix_ns(open_meta.creation_time());
        let open_attrs = open_meta.file_attributes();
        pqvcs_cli_core::windows_file_info::regular_file_info_for_file(file)
            .ok()
            .flatten()
            .filter(|info| {
                info.size == size
                    && info.mtime_ns == open_mtime
                    && info.creation_time_ns == open_creation_ns
                    && info.file_attributes == open_attrs
            })
            .map(|info| info.wc_fingerprint())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, open_mtime);
        fingerprint_of_metadata(open_meta)
    }
}

/// Reads a symlink's target via `readlinkat` relative to `anchor` on Unix when
/// available, falling back to `fs::read_link` otherwise.
pub(super) fn read_symlink_target(
    abs: &LazyPath<'_>,
    anchor: DirAnchor<'_>,
) -> io::Result<OsString> {
    #[cfg(unix)]
    if let Some((fd, name)) = anchor.parts() {
        #[cfg(test)]
        SYMLINK_READLINKAT_COUNT.fetch_add(1, Ordering::Relaxed);
        let raw = readlinkat(fd, name, Vec::new()).map_err(io::Error::from)?;
        return Ok(OsString::from_vec(raw.into_bytes()));
    }
    #[cfg(not(unix))]
    let _ = anchor;
    let abs_path = abs.to_cow();
    fs::read_link(abs_path.as_ref()).map(PathBuf::into_os_string)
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
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (via `openat` when
/// `anchor` is present) for `statat`, `openat`, and `readlinkat` operations.
/// Falls back cleanly to `fs::read_dir` (with `dir_fd: None`) on
/// `EMFILE`/`ENFILE`.
pub(super) fn list_dir_with_handle(dir: &Path, anchor: DirAnchor<'_>) -> io::Result<DirListing> {
    #[cfg(unix)]
    {
        let fd = match open_dir_handle(dir, anchor) {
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
                dir_fd: Some(fd),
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
        let _ = anchor;
        Ok(DirListing {
            entries: list_dir_std(dir)?,
        })
    }
}

/// Pre-read canonical blob payload and post-open metadata from a worker thread.
pub(super) struct PreReadBlob {
    pub(super) encoded: Vec<u8>,
    pub(super) size: u64,
    pub(super) mtime: u64,
    pub(super) fingerprint: Option<WcFingerprint>,
    pub(super) kind: EntryKind,
}

/// Outcome of worker-side small-file pre-read in `classify_file`.
pub(super) enum PreReadOutcome {
    Blob(PreReadBlob),
    DeferToCoordinator,
    IoError(io::Error),
}

/// Opens a dirty regular file (via `dir_fd` `openat` when available), reads its
/// canonical small-file blob payload, and computes post-open `mtime_ns`,
/// `EntryKind`, and post-read `WcFingerprint`.
pub(super) fn preread_regular_file(
    abs: &LazyPath<'_>,
    anchor: DirAnchor<'_>,
    link: bool,
    old_kind: Option<EntryKind>,
) -> PreReadOutcome {
    let (mut file, open_meta) = match open_regular_file_with_metadata(abs, anchor) {
        Ok(pair) => pair,
        Err(e) => return PreReadOutcome::IoError(e),
    };
    let open_len = open_meta.len();
    if !link && open_len >= CHUNK_THRESHOLD {
        return PreReadOutcome::DeferToCoordinator;
    }
    let (encoded, size) = if link {
        match read_blob_from_reader(&mut file, open_len) {
            Ok(pair) => pair,
            Err(KernelError::Io(e)) => return PreReadOutcome::IoError(e),
            Err(_) => return PreReadOutcome::DeferToCoordinator,
        }
    } else {
        match read_small_file_blob(&mut file, open_len) {
            Ok(SmallFileBlob::Blob { encoded, len }) => (encoded, len),
            Ok(SmallFileBlob::ReachedThreshold { .. }) => {
                return PreReadOutcome::DeferToCoordinator;
            }
            Err(e) => return PreReadOutcome::IoError(e),
        }
    };
    let open_mtime = mtime_ns(&open_meta);
    let open_kind = file_kind::classify_regular_file(&open_meta, old_kind);
    let fingerprint = post_read_file_fingerprint(&file, &open_meta, size, open_mtime);
    PreReadOutcome::Blob(PreReadBlob {
        encoded,
        size,
        mtime: open_mtime,
        fingerprint,
        kind: open_kind,
    })
}
