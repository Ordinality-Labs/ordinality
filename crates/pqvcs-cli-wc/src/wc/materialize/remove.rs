//! Guarded recursive directory removal helpers for tree materialization.
//!
//! Before deleting any directory tree, these helpers scan the tree without
//! following symlinks or Windows reparse points and refuse removal with
//! [`CliError::Bisect`] if any `.git` or `.ord` marker file or directory is
//! present.

#[cfg(unix)]
use std::ffi::{CStr, OsStr};
#[cfg(any(not(unix), not(target_os = "linux"), test))]
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
#[cfg(any(not(unix), not(target_os = "linux"), test))]
use std::path::PathBuf;

use pqvcs_cli_core::error::CliError;
#[cfg(any(not(unix), not(target_os = "linux"), test))]
use pqvcs_cli_core::helpers::is_real_dir_metadata;
#[cfg(unix)]
use rustix::fs::{openat, statat, unlinkat, AtFlags, Dir, FileType, Mode as FsMode, OFlags};
#[cfg(unix)]
use rustix::io::Errno;

use crate::wc::portable::is_any_repository_alias;

/// Returns whether a directory entry name is a `.git` or `.ord` repository or
/// submodule marker under any supported filesystem alias rule.
pub(super) fn is_repo_marker_name(name: &[u8]) -> bool {
    is_any_repository_alias(name)
}

fn repo_marker_error(display: &Path) -> CliError {
    CliError::Bisect(format!(
        "refusing to recursively remove directory '{}' containing repository or submodule marker",
        display.display()
    ))
}

#[cfg(unix)]
fn is_dir_via_statat(
    dir_fd: BorrowedFd<'_>,
    entry_name: &CStr,
    display: &Path,
    raw: &[u8],
) -> Result<Option<bool>, CliError> {
    match statat(dir_fd, entry_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            #[allow(clippy::unnecessary_cast)]
            let ft = FileType::from_raw_mode(st.st_mode as _);
            Ok(Some(ft == FileType::Directory))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(e) => {
            let child_display = display.join(OsStr::from_bytes(raw));
            Err(CliError::io(child_display.as_path(), io::Error::from(e)))
        }
    }
}

/// Checks whether the directory tree rooted at `(parent_fd, name)` contains
/// any `.git` or `.ord` marker file or directory without following symlinks.
#[cfg(unix)]
fn dir_tree_contains_repo_marker_unix(
    parent_fd: BorrowedFd<'_>,
    name: &OsStr,
    display: &Path,
) -> Result<bool, CliError> {
    let child_fd = match openat(
        parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FsMode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return Ok(false),
        Err(e) => return Err(CliError::io(display, io::Error::from(e))),
    };

    let dir = Dir::read_from(&child_fd).map_err(|e| CliError::io(display, io::Error::from(e)))?;
    for entry_res in dir {
        let entry = entry_res.map_err(|e| CliError::io(display, io::Error::from(e)))?;
        let entry_name = entry.file_name();
        let raw = entry_name.to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        if is_repo_marker_name(raw) {
            return Ok(true);
        }
        let is_dir = match entry.file_type() {
            FileType::Directory => true,
            FileType::Unknown => {
                is_dir_via_statat(child_fd.as_fd(), entry_name, display, raw)?.unwrap_or(false)
            }
            _ => false,
        };
        if is_dir {
            let child_display = display.join(OsStr::from_bytes(raw));
            if dir_tree_contains_repo_marker_unix(
                child_fd.as_fd(),
                OsStr::from_bytes(raw),
                &child_display,
            )? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Checks whether the directory tree rooted at `root` contains any `.git` or
/// `.ord` marker file or directory without following symlinks or Windows
/// reparse points.
#[cfg(any(not(unix), not(target_os = "linux"), test))]
pub(super) fn dir_tree_contains_repo_marker_path(root: &Path) -> Result<bool, CliError> {
    let root_meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(CliError::io(root, e)),
    };
    if !is_real_dir_metadata(&root_meta) {
        return Ok(false);
    }

    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(CliError::io(dir.as_path(), e)),
        };
        for entry_res in entries {
            let entry = entry_res.map_err(|e| CliError::io(dir.as_path(), e))?;
            let name_os = entry.file_name();
            #[cfg(unix)]
            let is_marker = is_repo_marker_name(name_os.as_bytes());
            #[cfg(not(unix))]
            let is_marker = name_os
                .to_str()
                .is_some_and(|s| is_repo_marker_name(s.as_bytes()));
            if is_marker {
                return Ok(true);
            }
            let child = entry.path();
            let meta = match fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(CliError::io(child.as_path(), e)),
            };
            if is_real_dir_metadata(&meta) {
                stack.push(child);
            }
        }
    }
    Ok(false)
}

/// Recursively removes a directory tree anchored at `parent_fd` using only
/// `openat(O_DIRECTORY | O_NOFOLLOW)` and `unlinkat`, never following symlinks
/// and refusing removal if any `.git` or `.ord` marker is present.
#[cfg(unix)]
pub(super) fn remove_dir_tree_unix(
    parent_fd: BorrowedFd<'_>,
    name: &OsStr,
    display: &Path,
) -> Result<(), CliError> {
    if dir_tree_contains_repo_marker_unix(parent_fd, name, display)? {
        return Err(repo_marker_error(display));
    }
    remove_dir_tree_unix_unchecked(parent_fd, name, display)
}

#[cfg(unix)]
fn remove_dir_tree_unix_unchecked(
    parent_fd: BorrowedFd<'_>,
    name: &OsStr,
    display: &Path,
) -> Result<(), CliError> {
    let child_fd = match openat(
        parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FsMode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(CliError::io(display, io::Error::from(e))),
    };

    {
        let dir =
            Dir::read_from(&child_fd).map_err(|e| CliError::io(display, io::Error::from(e)))?;
        for entry_res in dir {
            let entry = entry_res.map_err(|e| CliError::io(display, io::Error::from(e)))?;
            let entry_name = entry.file_name();
            let raw = entry_name.to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            if is_repo_marker_name(raw) {
                return Err(repo_marker_error(display));
            }
            let entry_is_dir = match entry.file_type() {
                FileType::Directory => true,
                FileType::Unknown => {
                    match is_dir_via_statat(child_fd.as_fd(), entry_name, display, raw)? {
                        Some(is_dir) => is_dir,
                        None => continue,
                    }
                }
                _ => match unlinkat(&child_fd, entry_name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => continue,
                    Err(e @ (Errno::ISDIR | Errno::PERM)) => {
                        match is_dir_via_statat(child_fd.as_fd(), entry_name, display, raw)? {
                            Some(true) => true,
                            Some(false) => {
                                let child_display = display.join(OsStr::from_bytes(raw));
                                return Err(CliError::io(
                                    child_display.as_path(),
                                    io::Error::from(e),
                                ));
                            }
                            None => continue,
                        }
                    }
                    Err(e) => {
                        let child_display = display.join(OsStr::from_bytes(raw));
                        return Err(CliError::io(child_display.as_path(), io::Error::from(e)));
                    }
                },
            };
            if entry_is_dir {
                let child_display = display.join(OsStr::from_bytes(raw));
                remove_dir_tree_unix_unchecked(
                    child_fd.as_fd(),
                    OsStr::from_bytes(raw),
                    &child_display,
                )?;
            } else {
                match unlinkat(&child_fd, entry_name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(e) => {
                        let child_display = display.join(OsStr::from_bytes(raw));
                        return Err(CliError::io(child_display.as_path(), io::Error::from(e)));
                    }
                }
            }
        }
    }
    drop(child_fd);

    match unlinkat(parent_fd, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(CliError::io(display, io::Error::from(e))),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(super) fn remove_path_verified_fallback(abs: &Path) -> Result<(), CliError> {
    if dir_tree_contains_repo_marker_path(abs)? {
        return Err(repo_marker_error(abs));
    }
    remove_path_verified_fallback_unchecked(abs)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn remove_path_verified_fallback_unchecked(abs: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(abs) {
        Ok(m) if is_real_dir_metadata(&m) => {
            for entry_res in fs::read_dir(abs).map_err(|e| CliError::io(abs, e))? {
                let entry = entry_res.map_err(|e| CliError::io(abs, e))?;
                if is_repo_marker_name(entry.file_name().as_bytes()) {
                    return Err(repo_marker_error(abs));
                }
                remove_path_verified_fallback_unchecked(&entry.path())?;
            }
            match fs::remove_dir(abs) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(CliError::io(abs, e)),
            }
        }
        Ok(_) => match fs::remove_file(abs) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CliError::io(abs, e)),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::io(abs, e)),
    }
}

#[cfg(not(unix))]
pub(super) fn remove_dir_tree_non_unix(dir: &Path) -> Result<(), CliError> {
    if dir_tree_contains_repo_marker_path(dir)? {
        return Err(repo_marker_error(dir));
    }
    pqvcs_cli_core::helpers::remove_dir_tree_no_follow(dir).map(|_| ())
}
