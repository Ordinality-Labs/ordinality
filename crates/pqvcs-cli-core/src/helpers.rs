//! Shared helpers for `pqvcs-cli` workspace crates.

use std::borrow::Cow;
use std::cell::Cell;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::wc::portable::NameFolding;

/// Non-following classification of a filesystem entry from `fs::symlink_metadata`
/// (or Windows `DirEntry::metadata`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsEntryKind {
    /// A real directory (not a symlink or Windows reparse point).
    RealDir,
    /// A real regular file (not a symlink or Windows reparse point).
    RealFile,
    /// A symbolic link.
    Symlink,
    /// A Windows reparse point that is not reported as a symlink (such as an
    /// NTFS directory junction or mount point).
    ReparsePoint,
    /// Any other filesystem entry (socket, FIFO, device node, etc.).
    Other,
}

/// Returns whether `meta` (from `fs::symlink_metadata`) represents a Windows
/// reparse point (such as a symlink or directory junction).
#[cfg(windows)]
pub fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Non-Windows platforms do not have Windows reparse points; symlinks are
/// already identified by `fs::symlink_metadata`.
#[cfg(not(windows))]
pub fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

/// Classifies `meta` (from `fs::symlink_metadata` or Windows `DirEntry::metadata`)
/// without following symlinks or Windows reparse points.
///
/// Note: on Windows, Rust's `FileType::is_symlink()` returns `true` for all
/// name-surrogate reparse points (including NTFS directory junctions), so
/// `classify_metadata` alone reports junctions as [`FsEntryKind::Symlink`].
/// Callers that only distinguish `RealDir`/`RealFile` from links can use this
/// zero-syscall helper; callers that distinguish true symlinks from junctions
/// must use [`classify_metadata_at`] or [`classify_path`].
pub fn classify_metadata(meta: &fs::Metadata) -> FsEntryKind {
    let ft = meta.file_type();
    if ft.is_symlink() {
        FsEntryKind::Symlink
    } else if is_reparse_point(meta) {
        FsEntryKind::ReparsePoint
    } else if ft.is_dir() {
        FsEntryKind::RealDir
    } else if ft.is_file() {
        FsEntryKind::RealFile
    } else {
        FsEntryKind::Other
    }
}

/// Classifies `meta` at `path` without following symlinks or Windows reparse
/// points, distinguishing true Windows symlinks (`IO_REPARSE_TAG_SYMLINK`) from
/// NTFS directory junctions and other reparse points.
///
/// On Windows, the extra Win32 reparse-tag query is performed only when
/// `meta` is already classified as [`FsEntryKind::Symlink`], incurring zero
/// extra syscalls for regular files and real directories.
pub fn classify_metadata_at(path: &Path, meta: &fs::Metadata) -> FsEntryKind {
    let kind = classify_metadata(meta);
    #[cfg(windows)]
    if kind == FsEntryKind::Symlink {
        return match crate::windows_file_info::is_true_symlink_reparse_point(path) {
            Ok(true) => FsEntryKind::Symlink,
            Ok(false) | Err(_) => FsEntryKind::ReparsePoint,
        };
    }
    #[cfg(not(windows))]
    let _ = path;
    kind
}

/// Classifies `path` via `fs::symlink_metadata` without following symlinks or
/// Windows reparse points. Returns `Ok(None)` when `path` does not exist.
pub fn classify_path(path: &Path) -> Result<Option<FsEntryKind>, CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(classify_metadata_at(path, &meta))),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(CliError::io(path, source)),
    }
}

/// Returns whether `meta` (from `fs::symlink_metadata`) describes a symlink or
/// a Windows reparse point (such as an NTFS directory junction).
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    matches!(
        classify_metadata(meta),
        FsEntryKind::Symlink | FsEntryKind::ReparsePoint
    )
}

/// Returns whether `meta` (from `fs::symlink_metadata`) describes a real
/// directory and not a symlink or Windows reparse point.
pub fn is_real_dir_metadata(meta: &fs::Metadata) -> bool {
    classify_metadata(meta) == FsEntryKind::RealDir
}

/// Returns whether `path` is a real directory without following symlinks or
/// Windows reparse points.
pub fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| is_real_dir_metadata(&meta))
}

/// Returns whether `path` is a real regular file without following symlinks or
/// Windows reparse points.
pub fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| classify_metadata(&meta) == FsEntryKind::RealFile)
}

#[cfg(windows)]
fn is_windows_dir_link_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::{FileTypeExt, MetadataExt};
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    meta.file_type().is_symlink_dir()
        || (is_reparse_point(meta) && (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0))
}

#[cfg(not(windows))]
fn is_windows_dir_link_or_reparse(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(windows)]
fn retry_remove_after_clearing_readonly<F>(path: &Path, err: io::Error, retry: F) -> io::Result<()>
where
    F: FnOnce() -> io::Result<()>,
{
    if err.kind() != io::ErrorKind::PermissionDenied {
        return Err(err);
    }
    match crate::windows_file_info::clear_readonly_no_follow(path) {
        Ok(true) => retry(),
        Ok(false) => Err(err),
        Err(clear_err) if clear_err.kind() == io::ErrorKind::NotFound => Err(clear_err),
        Err(_) => Err(err),
    }
}

/// Unlinks one non-directory entry (regular file, symlink, Windows junction, or
/// other special file) without descending into any link target, returning
/// regular-file bytes removed.
fn remove_non_dir_entry(path: &Path, meta: &fs::Metadata) -> Result<u64, CliError> {
    let len = if classify_metadata(meta) == FsEntryKind::RealFile {
        meta.len()
    } else {
        0
    };
    let is_dir_link = is_windows_dir_link_or_reparse(meta);
    let remove_once = || {
        if is_dir_link {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        }
    };
    let res = remove_once();
    #[cfg(windows)]
    let res = match res {
        Ok(()) => Ok(()),
        Err(err) => retry_remove_after_clearing_readonly(path, err, remove_once),
    };
    match res {
        Ok(()) => Ok(len),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(source) => Err(CliError::io(path, source)),
    }
}

/// Unlinks a single non-directory path using already-fetched non-following
/// metadata (from `fs::symlink_metadata` or `DirEntry::metadata`) without
/// following symlinks or Windows reparse points, and without deleting real
/// directories.
///
/// Returns regular-file bytes removed, or `Ok(0)` when `path` disappears before
/// unlinking. Returns an error if `meta` describes a real directory.
pub fn remove_non_dir_no_follow_with_metadata(
    path: &Path,
    meta: &fs::Metadata,
) -> Result<u64, CliError> {
    if classify_metadata(meta) == FsEntryKind::RealDir {
        return Err(CliError::io(
            path,
            io::Error::new(
                io::ErrorKind::IsADirectory,
                "refusing to unlink real directory as non-directory entry",
            ),
        ));
    }
    remove_non_dir_entry(path, meta)
}

/// Unlinks a single non-directory path (regular file, symlink, Windows
/// directory symlink/junction, or other special file) without following
/// symlinks or Windows reparse points, and without deleting real directories.
///
/// Returns regular-file bytes removed, or `Ok(0)` when `path` does not exist.
/// Returns an error if `path` is a real directory.
pub fn remove_non_dir_no_follow(path: &Path) -> Result<u64, CliError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(source) => return Err(CliError::io(path, source)),
    };
    remove_non_dir_no_follow_with_metadata(path, &meta)
}

/// Removes one empty real directory using already-fetched non-following
/// metadata (from `fs::symlink_metadata` or `DirEntry::metadata`) without
/// following symlinks or Windows reparse points (such as NTFS directory
/// junctions).
///
/// Refuses non-directories, symlinks, and Windows reparse points. On Windows,
/// when `fs::remove_dir` fails with `PermissionDenied`, verifies that `path` is
/// still an empty real directory before clearing `FILE_ATTRIBUTE_READONLY`
/// without following links and retrying once.
pub fn remove_empty_dir_no_follow_with_metadata(
    path: &Path,
    meta: &fs::Metadata,
) -> io::Result<()> {
    if !is_real_dir_metadata(meta) {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "refusing to remove non-directory or link as empty directory",
        ));
    }
    #[cfg(not(windows))]
    {
        fs::remove_dir(path)
    }
    #[cfg(windows)]
    {
        match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                // On Windows, `fs::remove_dir` can return `PermissionDenied` on a
                // read-only directory before checking emptiness. Re-verify that
                // `path` is still an empty real directory so we never clear
                // `FILE_ATTRIBUTE_READONLY` on a non-empty directory or link.
                let current_meta = fs::symlink_metadata(path)?;
                if !is_real_dir_metadata(&current_meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::NotADirectory,
                        "refusing to remove non-directory or link as empty directory",
                    ));
                }
                let is_empty = {
                    let mut entries = fs::read_dir(path)?;
                    match entries.next() {
                        None => true,
                        Some(Ok(_)) => false,
                        Some(Err(read_err)) => return Err(read_err),
                    }
                };
                if !is_empty {
                    return Err(io::Error::new(
                        io::ErrorKind::DirectoryNotEmpty,
                        "directory is not empty",
                    ));
                }
                retry_remove_after_clearing_readonly(path, err, || fs::remove_dir(path))
            }
            Err(err) => Err(err),
        }
    }
}

/// Removes one empty real directory without following symlinks or Windows
/// reparse points (such as NTFS directory junctions).
///
/// Refuses non-directories, symlinks, and Windows reparse points. On Windows,
/// when `fs::remove_dir` fails with `PermissionDenied`, verifies that `path` is
/// still an empty real directory before clearing `FILE_ATTRIBUTE_READONLY`
/// without following links and retrying once.
pub fn remove_empty_dir_no_follow(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    remove_empty_dir_no_follow_with_metadata(path, &meta)
}

/// Recursively deletes `root` without ever following symlinks or Windows
/// reparse points (such as NTFS directory junctions), returning total
/// regular-file bytes removed.
pub fn remove_dir_tree_no_follow(root: &Path) -> Result<u64, CliError> {
    let root_meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(source) => return Err(CliError::io(root, source)),
    };
    if classify_metadata(&root_meta) != FsEntryKind::RealDir {
        return remove_non_dir_entry(root, &root_meta);
    }

    let mut removed_bytes: u64 = 0;
    let mut stack: Vec<(PathBuf, bool)> = vec![(root.to_path_buf(), false)];
    while let Some((dir, ready_to_remove)) = stack.pop() {
        if ready_to_remove {
            let res = fs::remove_dir(&dir);
            #[cfg(windows)]
            let res = match res {
                Ok(()) => Ok(()),
                Err(err) => {
                    retry_remove_after_clearing_readonly(&dir, err, || fs::remove_dir(&dir))
                }
            };
            match res {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(source) => return Err(CliError::io(dir.as_path(), source)),
            }
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(CliError::io(dir.as_path(), source)),
        };
        stack.push((dir.clone(), true));
        for entry in entries {
            let entry = entry.map_err(|source| CliError::io(dir.as_path(), source))?;
            let child = entry.path();
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => return Err(CliError::io(child.as_path(), source)),
            };
            if classify_metadata(&meta) == FsEntryKind::RealDir {
                stack.push((child, false));
            } else {
                let len = remove_non_dir_entry(&child, &meta)?;
                removed_bytes = removed_bytes.saturating_add(len);
            }
        }
    }
    Ok(removed_bytes)
}

/// Recursively counts regular files and total bytes under `root` without
/// following symlinks or Windows reparse points.
///
/// Returns `(total_bytes, total_files)`.
pub fn dir_usage_no_follow(root: &Path) -> Result<(u64, u64), CliError> {
    let root_meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(source) => return Err(CliError::io(root, source)),
    };
    if classify_metadata(&root_meta) != FsEntryKind::RealDir {
        return Ok((0, 0));
    }

    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(CliError::io(dir.as_path(), source)),
        };
        for entry in entries {
            let entry = entry.map_err(|source| CliError::io(dir.as_path(), source))?;
            let path = entry.path();
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => return Err(CliError::io(path.as_path(), source)),
            };
            match classify_metadata(&meta) {
                FsEntryKind::RealDir => stack.push(path),
                FsEntryKind::RealFile => {
                    total_bytes = total_bytes.saturating_add(meta.len());
                    total_files = total_files.saturating_add(1);
                }
                FsEntryKind::Symlink | FsEntryKind::ReparsePoint | FsEntryKind::Other => {}
            }
        }
    }
    Ok((total_bytes, total_files))
}

/// Loads one [`View`] object from `store`.
pub fn load_view(store: &dyn ObjectStore, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&store.get(id)?).map_err(KernelError::from)?)
}

/// Loads one [`Change`] object from `store`.
pub fn load_change_from_store(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&store.get(id)?).map_err(KernelError::from)?)
}

/// Reads at most `max` bytes of `path`; a longer file is `InvalidData`.
pub fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    match regular_file::read_bounded_following_symlinks(path, max)? {
        BoundedFile::Bytes(bytes) => Ok(bytes),
        BoundedFile::NotFound => Err(io::Error::from(io::ErrorKind::NotFound)),
        BoundedFile::NotRegular => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        )),
        BoundedFile::TooLarge => Err(io::Error::new(io::ErrorKind::InvalidData, "file too long")),
    }
}

/// Constructs a [`KernelError::Corrupt`] error at log `position`.
pub fn corrupt(position: usize) -> CliError {
    KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    }
    .into()
}

#[derive(Debug, Clone, Copy)]
enum StderrColorState {
    Resolved(bool),
    Deferred(fn() -> bool),
}

thread_local! {
    static STDERR_COLOR: Cell<StderrColorState> = const { Cell::new(StderrColorState::Resolved(false)) };
}

/// RAII guard restoring the previous thread-local standard error color setting.
#[derive(Debug)]
#[must_use]
pub struct StderrColorGuard {
    previous: StderrColorState,
}

impl Drop for StderrColorGuard {
    fn drop(&mut self) {
        STDERR_COLOR.with(|flag| flag.set(self.previous));
    }
}

/// Enables or disables styled standard error output on the current thread until
/// the returned guard is dropped.
pub fn set_stderr_color_guard(enabled: bool) -> StderrColorGuard {
    let previous = STDERR_COLOR.with(|flag| flag.replace(StderrColorState::Resolved(enabled)));
    StderrColorGuard { previous }
}

/// Installs a lazy resolver for styled standard error output on the current
/// thread until the returned guard is dropped. The resolver is called at most
/// once on the first error/warning emission and its result is cached for
/// subsequent writes within this guard's scope.
pub fn set_stderr_color_resolver_guard(resolver: fn() -> bool) -> StderrColorGuard {
    let previous = STDERR_COLOR.with(|flag| flag.replace(StderrColorState::Deferred(resolver)));
    StderrColorGuard { previous }
}

/// Returns whether styled standard error output is currently enabled on this thread.
fn stderr_color_enabled() -> bool {
    STDERR_COLOR.with(|flag| match flag.get() {
        StderrColorState::Resolved(enabled) => enabled,
        StderrColorState::Deferred(resolver) => {
            let enabled = resolver();
            flag.set(StderrColorState::Resolved(enabled));
            enabled
        }
    })
}

/// Formats an `ord: <text>` error line, highlighting the `ord:` prefix in bold
/// red (`\x1b[1;31m`, matching `Style::conflict`) and any subsequent `hint: `
/// label in bold cyan (`\x1b[1;36m`, matching `Style::hint`) when `color` is
/// true.
fn format_error_line(text: &str, color: bool) -> String {
    if !color {
        return format!("ord: {text}");
    }
    let mut lines = text.split('\n');
    let first = lines.next().unwrap_or("");
    let mut out = format!("\x1b[1;31mord:\x1b[0m {first}");
    for line in lines {
        out.push('\n');
        if let Some(rest) = line.strip_prefix("hint: ") {
            out.push_str("\x1b[1;36mhint:\x1b[0m ");
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Formats an `ord: warning: <text>` line, highlighting the `ord: warning:`
/// prefix in bold yellow (`\x1b[1;33m`, matching `Style::warning`) when `color`
/// is true.
fn format_warning_line(text: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;33mord: warning:\x1b[0m {text}")
    } else {
        format!("ord: warning: {text}")
    }
}

/// Writes an error line to standard error (best-effort), styling the `ord:`
/// prefix when interactive stderr color is active.
pub fn write_error(text: &str) {
    let line = format_error_line(text, stderr_color_enabled());
    crate::stderr::write_line(&line);
}

/// Writes a warning line to standard error (best-effort), styling the
/// `ord: warning:` prefix when interactive stderr color is active.
pub fn write_warning(text: &str) {
    let line = format_warning_line(text, stderr_color_enabled());
    crate::stderr::write_line(&line);
}

/// Strips the Windows verbatim path prefix (`\\?\` for drive paths and
/// `\\?\UNC\` for UNC paths) so paths returned by [`std::fs::canonicalize`]
/// can be passed to external tools such as Git on Windows.
///
/// Non-drive, non-UNC verbatim paths (such as `\\?\Volume{...}\`) and
/// already-normal paths are returned unchanged. On non-Windows targets this
/// returns `Cow::Borrowed(path)`.
pub fn strip_windows_verbatim_prefix(path: &Path) -> Cow<'_, Path> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        match strip_windows_verbatim_wide(&wide) {
            Some(stripped) => Cow::Owned(PathBuf::from(OsString::from_wide(&stripped))),
            None => Cow::Borrowed(path),
        }
    }
    #[cfg(not(windows))]
    {
        Cow::Borrowed(path)
    }
}

/// Pure UTF-16 implementation of Windows verbatim prefix stripping, compiled on
/// Windows and in tests so cross-platform test suites cover all prefix forms.
#[cfg(any(windows, test))]
fn strip_windows_verbatim_wide(wide: &[u16]) -> Option<Vec<u16>> {
    const BACKSLASH: u16 = b'\\' as u16;
    const SLASH: u16 = b'/' as u16;
    const COLON: u16 = b':' as u16;
    const VERBATIM_PREFIX: [u16; 4] = [BACKSLASH, BACKSLASH, b'?' as u16, BACKSLASH];

    let rest = wide.strip_prefix(&VERBATIM_PREFIX)?;

    // `\\?\C:\...`, `\\?\C:/...`, or `\\?\C:` -> `C:\...`, `C:/...`, or `C:`.
    if let [drive, colon, tail @ ..] = rest {
        let is_ascii_alpha = (u16::from(b'A')..=u16::from(b'Z')).contains(drive)
            || (u16::from(b'a')..=u16::from(b'z')).contains(drive);
        let valid_after_colon = tail.first().is_none_or(|&c| c == BACKSLASH || c == SLASH);
        if is_ascii_alpha && *colon == COLON && valid_after_colon {
            return Some(rest.to_vec());
        }
    }

    // `\\?\UNC\server\share...` (case-insensitive `UNC`) -> `\\server\share...`.
    if let [u, n, c, sep, tail @ ..] = rest {
        let is_unc = (*u == u16::from(b'U') || *u == u16::from(b'u'))
            && (*n == u16::from(b'N') || *n == u16::from(b'n'))
            && (*c == u16::from(b'C') || *c == u16::from(b'c'))
            && (*sep == BACKSLASH || *sep == SLASH);
        if is_unc && !tail.is_empty() {
            let mut out = Vec::with_capacity(tail.len().saturating_add(2));
            out.push(BACKSLASH);
            out.push(BACKSLASH);
            out.extend_from_slice(tail);
            return Some(out);
        }
    }

    None
}

/// Strips `root` from `path`, returning the repository-relative remainder.
///
/// Uses [`Path::strip_prefix`] as a zero-syscall fast path. When that does not
/// match, canonicalizes `root` and walks ancestor prefixes of `path` top-down
/// until a prefix canonicalizes to `canon_root` (validating non-symlink
/// components against `folding` and Windows verbatim-prefix rules), then
/// returns the untouched trailing slice of `path` without dereferencing any
/// component inside the repository.
pub fn strip_repo_prefix<'a>(
    path: &'a Path,
    root: &Path,
    folding: NameFolding,
) -> Option<&'a Path> {
    if let Ok(rel) = path.strip_prefix(root) {
        return Some(rel);
    }
    if path.is_absolute() != root.is_absolute() {
        return None;
    }
    let canon_root = fs::canonicalize(root).ok()?;
    let mut path_comps = path.components();
    let mut candidate_root = PathBuf::new();
    while let Some(pc) = path_comps.next() {
        candidate_root.push(pc.as_os_str());
        if matches!(pc, Component::Prefix(_)) {
            if matches!(path_comps.clone().next(), Some(Component::RootDir)) {
                if let Some(root_dir) = path_comps.next() {
                    candidate_root.push(root_dir.as_os_str());
                }
            } else {
                continue;
            }
        }
        if let Ok(canon_candidate) = fs::canonicalize(&candidate_root)
            && canon_candidate == canon_root
            && candidate_matches_folding(&candidate_root, &canon_root, folding)
        {
            return Some(path_comps.as_path());
        }
    }
    None
}

/// Verifies that `candidate` (already known to canonicalize to `canon_root`)
/// does not rely on case or Unicode folding forbidden by `folding` on any
/// non-symlink component, while allowing symlinks, Windows reparse points, and
/// non-folding filesystem aliases (such as Windows 8.3 short names).
fn candidate_matches_folding(candidate: &Path, canon_root: &Path, folding: NameFolding) -> bool {
    const ALL_FOLDING: NameFolding = NameFolding {
        case: true,
        normalization: crate::wc::portable::Normalization::Canonical,
    };

    let mut prefix = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Prefix(p) => {
                prefix.push(p.as_os_str());
                if let Some(Component::Prefix(root_p)) = canon_root.components().next()
                    && !prefix_eq(p.kind(), root_p.kind(), folding)
                {
                    return false;
                }
            }
            Component::RootDir | Component::CurDir | Component::ParentDir => {
                prefix.push(comp.as_os_str());
            }
            Component::Normal(name) => {
                prefix.push(name);
                let Ok(meta) = fs::symlink_metadata(&prefix) else {
                    return false;
                };
                if is_symlink_or_reparse(&meta) {
                    continue;
                }
                let Ok(canon_prefix) = fs::canonicalize(&prefix) else {
                    return false;
                };
                let Some(canon_name) = canon_prefix.file_name() else {
                    return false;
                };
                if component_eq(
                    Component::Normal(canon_name),
                    Component::Normal(name),
                    folding,
                ) {
                    continue;
                }
                if os_eq_ci(canon_name, name, ALL_FOLDING) {
                    return false;
                }
            }
        }
    }
    true
}

fn component_eq(a: Component<'_>, b: Component<'_>, folding: NameFolding) -> bool {
    match (a, b) {
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(a), Component::Normal(b)) => {
            if folding.any() {
                os_eq_ci(a, b, folding)
            } else {
                a == b
            }
        }
        (Component::Prefix(a), Component::Prefix(b)) => prefix_eq(a.kind(), b.kind(), folding),
        _ => false,
    }
}

fn prefix_eq(a: Prefix<'_>, b: Prefix<'_>, folding: NameFolding) -> bool {
    match (a, b) {
        (Prefix::Disk(a) | Prefix::VerbatimDisk(a), Prefix::Disk(b) | Prefix::VerbatimDisk(b)) => {
            a.eq_ignore_ascii_case(&b)
        }
        (
            Prefix::UNC(a_server, a_share) | Prefix::VerbatimUNC(a_server, a_share),
            Prefix::UNC(b_server, b_share) | Prefix::VerbatimUNC(b_server, b_share),
        ) => {
            let unc_folding = NameFolding {
                case: true,
                normalization: folding.normalization,
            };
            os_eq_ci(a_server, b_server, unc_folding) && os_eq_ci(a_share, b_share, unc_folding)
        }
        (Prefix::Verbatim(a), Prefix::Verbatim(b)) | (Prefix::DeviceNS(a), Prefix::DeviceNS(b)) => {
            if folding.any() {
                os_eq_ci(a, b, folding)
            } else {
                a == b
            }
        }
        _ => false,
    }
}

fn os_eq_ci(a: &OsStr, b: &OsStr, folding: NameFolding) -> bool {
    if a == b {
        return true;
    }
    match (os_bytes(a), os_bytes(b)) {
        (Some(a), Some(b)) => folding.key(&a) == folding.key(&b),
        _ => false,
    }
}

/// Converts an [`OsStr`] into raw bytes: the underlying bytes on Unix,
/// UTF-8 bytes on non-Unix targets, or `None` if the value is not valid
/// Unicode on non-Unix targets.
pub fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(s.as_bytes().to_vec())
    }
    #[cfg(not(unix))]
    {
        s.to_str().map(|s| s.as_bytes().to_vec())
    }
}

/// Converts raw bytes into an [`OsStr`]: directly on Unix, or via UTF-8
/// validation on non-Unix targets (returning `None` for invalid UTF-8).
pub fn os_str_from_bytes(bytes: &[u8]) -> Option<&OsStr> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(OsStr::from_bytes(bytes))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(OsStr::new)
    }
}

#[cfg(test)]
mod os_str_tests;
#[cfg(test)]
mod remove_tests;
#[cfg(test)]
mod stderr_color_tests;
#[cfg(test)]
mod tests;
