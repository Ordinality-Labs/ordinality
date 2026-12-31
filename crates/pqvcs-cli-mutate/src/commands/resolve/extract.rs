//! Conflict extraction and platform-aware working-copy path validation for `ord resolve`.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use pqvcs_cli_core::helpers::{
    classify_metadata, is_symlink_or_reparse, os_str_from_bytes, FsEntryKind,
};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::history::{check_entry_name, EntryKind, Tree};
use pqvcs_kernel::regular_file;
use pqvcs_kernel::store::ObjectStore;

use crate::display::escape;
use crate::error::CliError;
use crate::wc::portable::{is_hfs_repository_alias, windows_name_problem};
use crate::wc::tree::{flatten, EmptyDirs};

pub(super) fn extract_tree(
    store: &dyn ObjectStore,
    tree: &Tree,
    dest: &Path,
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    extract_tree_for_platform(
        store,
        tree,
        dest,
        trusted_anchor,
        DiskPathPlatform::current(),
    )
}

pub(super) fn extract_tree_for_platform(
    store: &dyn ObjectStore,
    tree: &Tree,
    dest: &Path,
    trusted_anchor: Option<&Path>,
    platform: DiskPathPlatform,
) -> Result<(), CliError> {
    let mut entries = BTreeMap::new();
    flatten(store, tree, &mut entries, None, EmptyDirs::Keep)?;
    let mut planned = Vec::with_capacity(entries.len());
    for (rel, entry) in entries {
        let full = disk_path_for_platform(dest, &rel, platform)?;
        planned.push((full, entry));
    }
    ensure_dir_no_symlinks(dest, trusted_anchor)?;
    for (full, entry) in planned {
        match entry.kind {
            EntryKind::Directory => {
                ensure_dir_no_symlinks(&full, Some(dest))?;
            }
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_file(
                    &full,
                    &bytes,
                    entry.kind == EntryKind::Executable,
                    Some(dest),
                )?;
            }
            EntryKind::Symlink => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_symlink(&full, &bytes, Some(dest))?;
            }
            EntryKind::Submodule | EntryKind::Conflict => {}
        }
    }
    Ok(())
}

pub(super) fn write_extracted_file(
    dest: &Path,
    bytes: &[u8],
    executable: bool,
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_no_symlinks(parent, trusted_anchor)?;
    }
    reject_symlink_leaf(dest)?;
    let mut file = open_extracted_file_nofollow(dest)?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        file.set_permissions(perms).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
}

pub(super) fn write_extracted_symlink(
    dest: &Path,
    target_bytes: &[u8],
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_no_symlinks(parent, trusted_anchor)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(meta) = fs::symlink_metadata(dest)
            && !meta.file_type().is_dir()
        {
            fs::remove_file(dest).map_err(|source| CliError::Io {
                path: dest.to_path_buf(),
                source,
            })?;
        }
        let target = OsStr::from_bytes(target_bytes);
        std::os::unix::fs::symlink(target, dest).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        write_extracted_file(dest, target_bytes, false, trusted_anchor)
    }
}

/// Joins relative destinations against `cwd` and strips trailing slashes and
/// `.` components so `symlink_metadata` inspects the leaf itself rather than
/// following a symlink via POSIX trailing-slash resolution.
pub(super) fn normalize_extract_path(cwd: &Path, dest: &Path) -> PathBuf {
    let raw = if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        cwd.join(dest)
    };
    let mut out = PathBuf::new();
    for comp in raw.components() {
        if comp != Component::CurDir {
            out.push(comp.as_os_str());
        }
    }
    if out.as_os_str().is_empty() {
        cwd.to_path_buf()
    } else {
        out
    }
}

/// Returns `Some(cwd)` when `dest_abs` descends strictly beneath `cwd` without
/// `..` components, so walking components starts at `cwd` instead of re-checking
/// OS-level symlinks above `cwd`.
pub(super) fn extract_trusted_anchor<'a>(
    cwd: &'a Path,
    dest: &Path,
    dest_abs: &Path,
) -> Option<&'a Path> {
    let has_parent_dir = dest.components().any(|c| matches!(c, Component::ParentDir));
    if has_parent_dir {
        return None;
    }
    dest_abs.starts_with(cwd).then_some(cwd)
}

fn symlink_extract_error(path: &Path) -> CliError {
    CliError::Resolve(format!(
        "cannot extract through symlink {}",
        escape(path.as_os_str().as_encoded_bytes())
    ))
}

pub(super) fn reject_symlink_leaf(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(CliError::Resolve(format!(
            "cannot extract to symlink {}",
            escape(path.as_os_str().as_encoded_bytes())
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotADirectory => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Rewrites macOS top-level OS symlinks (`/var`, `/tmp`, `/etc`) to their
/// canonical `/private/...` targets when they appear as a proper ancestor prefix.
#[cfg(target_os = "macos")]
fn rewrite_macos_os_prefix(path: &Path) -> PathBuf {
    for (alias, real) in [
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    ] {
        if let Ok(rest) = path.strip_prefix(alias)
            && !rest.as_os_str().is_empty()
        {
            return Path::new(real).join(rest);
        }
    }
    path.to_path_buf()
}

/// Walks every component of `dir` (starting from `trusted_anchor` when
/// applicable) using `symlink_metadata`, rejecting any symlink or non-directory
/// component and creating missing directories one component at a time.
fn ensure_dir_no_symlinks(dir: &Path, trusted_anchor: Option<&Path>) -> Result<(), CliError> {
    #[cfg(target_os = "macos")]
    let owned_dir;
    let (mut cur, remainder): (PathBuf, &Path) = match trusted_anchor
        .and_then(|anchor| dir.strip_prefix(anchor).ok().map(|rest| (anchor, rest)))
    {
        Some((anchor, rest)) if !rest.components().any(|c| matches!(c, Component::ParentDir)) => {
            (anchor.to_path_buf(), rest)
        }
        _ => {
            #[cfg(target_os = "macos")]
            {
                owned_dir = rewrite_macos_os_prefix(dir);
                (PathBuf::new(), owned_dir.as_path())
            }
            #[cfg(not(target_os = "macos"))]
            {
                (PathBuf::new(), dir)
            }
        }
    };

    for comp in remainder.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if is_symlink_or_reparse(&meta) => {
                        return Err(symlink_extract_error(&cur));
                    }
                    Ok(meta) if classify_metadata(&meta) == FsEntryKind::RealDir => {}
                    Ok(_) => {
                        return Err(CliError::Resolve(format!(
                            "cannot extract through non-directory {}",
                            escape(cur.as_os_str().as_encoded_bytes())
                        )));
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        match fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(create_err)
                                if create_err.kind() == io::ErrorKind::AlreadyExists =>
                            {
                                let meta =
                                    fs::symlink_metadata(&cur).map_err(|source| CliError::Io {
                                        path: cur.clone(),
                                        source,
                                    })?;
                                if is_symlink_or_reparse(&meta) {
                                    return Err(symlink_extract_error(&cur));
                                }
                                if classify_metadata(&meta) != FsEntryKind::RealDir {
                                    return Err(CliError::Resolve(format!(
                                        "cannot extract through non-directory {}",
                                        escape(cur.as_os_str().as_encoded_bytes())
                                    )));
                                }
                            }
                            Err(source) => {
                                return Err(CliError::Io { path: cur, source });
                            }
                        }
                    }
                    Err(source) => {
                        return Err(CliError::Io { path: cur, source });
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    use rustix::fs::{open, Mode, OFlags};

    let fd = open(
        dest,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::TRUNC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
    )
    .map_err(|err| {
        if err == rustix::io::Errno::LOOP {
            CliError::Resolve(format!(
                "cannot extract to symlink {}",
                escape(dest.as_os_str().as_encoded_bytes())
            ))
        } else {
            CliError::Io {
                path: dest.to_path_buf(),
                source: io::Error::from(err),
            }
        }
    })?;
    let file = fs::File::from(fd);
    let meta = file.metadata().map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(CliError::Resolve(format!(
            "cannot extract to non-regular file {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dest)
        .map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    let meta = file.metadata().map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.file_type().is_symlink() {
        return Err(CliError::Resolve(format!(
            "cannot extract to symlink {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    if !meta.is_file() {
        return Err(CliError::Resolve(format!(
            "cannot extract to non-regular file {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    file.set_len(0).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dest)
        .map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DiskPathPlatform {
    Unix,
    MacOs,
    Windows,
}

impl DiskPathPlatform {
    const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(unix) {
            Self::Unix
        } else {
            Self::Windows
        }
    }
}

fn validate_disk_path_component(comp: &[u8], platform: DiskPathPlatform) -> Result<(), CliError> {
    if check_entry_name(comp).is_err() {
        return Err(CliError::Resolve(format!(
            "refusing unsafe path component {}: invalid or reserved repository entry name",
            escape(comp)
        )));
    }
    if is_hfs_repository_alias(comp) {
        return Err(CliError::Resolve(format!(
            "refusing unsafe path component {}: repository directory alias",
            escape(comp)
        )));
    }
    match platform {
        DiskPathPlatform::Unix => Ok(()),
        DiskPathPlatform::MacOs => {
            if std::str::from_utf8(comp).is_err() {
                return Err(CliError::Resolve(format!(
                    "refusing unsafe path component {}: path is not valid UTF-8 on macOS",
                    escape(comp)
                )));
            }
            Ok(())
        }
        DiskPathPlatform::Windows => {
            if let Some(problem) = windows_name_problem(comp) {
                return Err(CliError::Resolve(format!(
                    "refusing unsafe path component {}: {}",
                    escape(comp),
                    problem.reason()
                )));
            }
            Ok(())
        }
    }
}

fn symlink_ancestor_error(path: &Path) -> CliError {
    CliError::Resolve(format!(
        "cannot traverse symlink {}",
        escape(path.as_os_str().as_encoded_bytes())
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AncestorStatus {
    Present,
    Missing,
}

/// Read-only ancestor walk under `root` that verifies every parent directory
/// component of `abs` using `symlink_metadata`, rejecting symlinks and Windows
/// reparse points without creating missing directories.
pub(super) fn verify_ancestors_no_symlinks(
    root: &Path,
    abs: &Path,
) -> Result<AncestorStatus, CliError> {
    let Some(parent) = abs.parent() else {
        return Err(CliError::Resolve(format!(
            "refusing path outside repository root: {}",
            escape(abs.as_os_str().as_encoded_bytes())
        )));
    };
    let remainder = parent.strip_prefix(root).map_err(|_| {
        CliError::Resolve(format!(
            "refusing path outside repository root: {}",
            escape(abs.as_os_str().as_encoded_bytes())
        ))
    })?;

    let mut cur = root.to_path_buf();
    for comp in remainder.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if is_symlink_or_reparse(&meta) => {
                        return Err(symlink_ancestor_error(&cur));
                    }
                    Ok(meta) if classify_metadata(&meta) == FsEntryKind::RealDir => {}
                    Ok(_) => {
                        return Ok(AncestorStatus::Missing);
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        return Ok(AncestorStatus::Missing);
                    }
                    Err(source) => {
                        return Err(CliError::Io { path: cur, source });
                    }
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CliError::Resolve(format!(
                    "refusing unsafe ancestor component in {}",
                    escape(abs.as_os_str().as_encoded_bytes())
                )));
            }
        }
    }
    Ok(AncestorStatus::Present)
}

/// Verifies all ancestor directories under `root` and inspects `abs` via
/// `fs::symlink_metadata`, returning `Ok(None)` when an ancestor or the leaf
/// does not exist.
pub(super) fn symlink_metadata_checked(
    root: &Path,
    abs: &Path,
) -> Result<Option<fs::Metadata>, CliError> {
    if verify_ancestors_no_symlinks(root, abs)? == AncestorStatus::Missing {
        return Ok(None);
    }
    match fs::symlink_metadata(abs) {
        Ok(meta) => Ok(Some(meta)),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(source) => Err(CliError::Io {
            path: abs.to_path_buf(),
            source,
        }),
    }
}

pub(super) enum RegularFileRead {
    Bytes(Vec<u8>),
    NotFound,
    NotRegular,
}

fn is_not_regular_open_error(path: &Path, err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::InvalidData {
        return true;
    }
    #[cfg(unix)]
    {
        let _ = path;
        if err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
            return true;
        }
        if err.raw_os_error() == Some(rustix::io::Errno::ISDIR.raw_os_error()) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        if err.kind() == io::ErrorKind::PermissionDenied
            && fs::symlink_metadata(path)
                .is_ok_and(|meta| classify_metadata(&meta) != FsEntryKind::RealFile)
        {
            return true;
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = path;
    false
}

/// Reads an existing regular file at `abs` without following leaf symlinks or
/// Windows reparse points. Callers must have already verified ancestor
/// directories under `repo.root()`.
pub(super) fn read_regular_file_nofollow_leaf(abs: &Path) -> Result<RegularFileRead, CliError> {
    let mut file = match regular_file::open_read_only(abs) {
        Ok(file) => file,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(RegularFileRead::NotFound);
        }
        Err(err) if is_not_regular_open_error(abs, &err) => {
            return Ok(RegularFileRead::NotRegular);
        }
        Err(source) => {
            return Err(CliError::Io {
                path: abs.to_path_buf(),
                source,
            });
        }
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: abs.to_path_buf(),
            source,
        })?;
    Ok(RegularFileRead::Bytes(bytes))
}

/// Verifies ancestor directories under `root` and reads an existing regular
/// file at `abs` without following symlinks or Windows reparse points.
pub(super) fn read_regular_file_nofollow(
    root: &Path,
    abs: &Path,
) -> Result<RegularFileRead, CliError> {
    if verify_ancestors_no_symlinks(root, abs)? == AncestorStatus::Missing {
        return Ok(RegularFileRead::NotFound);
    }
    read_regular_file_nofollow_leaf(abs)
}

/// Verifies existing ancestor directories under `root` (without creating
/// missing directories) and writes `bytes` to `dest` without following leaf
/// symlinks or Windows reparse points, preserving existing Unix mode bits.
pub(super) fn write_regular_file_nofollow(
    root: &Path,
    dest: &Path,
    bytes: &[u8],
) -> Result<(), CliError> {
    if verify_ancestors_no_symlinks(root, dest)? == AncestorStatus::Missing {
        return Err(CliError::Io {
            path: dest.to_path_buf(),
            source: io::Error::from(io::ErrorKind::NotFound),
        });
    }
    reject_symlink_leaf(dest)?;
    let mut file = open_extracted_file_nofollow(dest)?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })
}

pub(super) fn disk_path(root: &Path, rel: &[u8]) -> Result<PathBuf, CliError> {
    disk_path_for_platform(root, rel, DiskPathPlatform::current())
}

pub(super) fn disk_path_for_platform(
    root: &Path,
    rel: &[u8],
    platform: DiskPathPlatform,
) -> Result<PathBuf, CliError> {
    let mut out = root.to_path_buf();
    for comp in rel.split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        validate_disk_path_component(comp, platform)?;
        let os = os_str_from_bytes(comp).ok_or_else(|| {
            CliError::Resolve(format!(
                "refusing unsafe path component {}: path is not valid Unicode on this platform",
                escape(comp)
            ))
        })?;
        out.push(os);
    }
    Ok(out)
}
