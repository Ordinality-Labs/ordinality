//! Guarded recursive directory removal helpers for tree materialization.
//!
//! Before deleting any directory tree, these helpers scan the tree without
//! following symlinks or Windows reparse points and refuse removal with
//! [`CliError::Bisect`] if any `.git` or `.ord` marker file or directory is
//! present.

use std::collections::HashSet;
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

#[cfg(not(target_os = "linux"))]
use crate::wc::checkout::abs_path;
#[cfg(unix)]
use crate::wc::checkout::dir_cache::{abs_path_or_root, DirLookup};
#[cfg(unix)]
use crate::wc::checkout::os_name;
use crate::wc::checkout::{ancestors, split_last};
use crate::wc::portable::is_any_repository_alias;

use super::{ancestor_blocked_error, unnameable_error, Materializer};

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
#[cfg(any(all(unix, not(target_os = "linux")), test))]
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
            let meta = match entry.metadata() {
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

/// Recursively removes `dir` in a single directory-enumeration pass without
/// following symlinks or Windows reparse points, refusing removal before any
/// filesystem mutation if any `.git` or `.ord` marker exists at any depth.
///
/// Each directory in the subtree is enumerated once via `fs::read_dir` and
/// classified via `DirEntry::metadata()` (zero per-entry metadata syscalls on
/// Windows). Buffering the removal plan uses memory proportional to the number
/// of entries in the removed subtree.
#[cfg(any(not(unix), test))]
fn remove_dir_tree_non_unix_with_meta(dir: &Path, root_meta: fs::Metadata) -> Result<(), CliError> {
    if !is_real_dir_metadata(&root_meta) {
        pqvcs_cli_core::helpers::remove_non_dir_no_follow_with_metadata(dir, &root_meta)?;
        return Ok(());
    }

    let mut non_dirs: Vec<(PathBuf, fs::Metadata)> = Vec::new();
    let mut dirs: Vec<(PathBuf, fs::Metadata)> = Vec::new();
    let mut stack: Vec<(PathBuf, fs::Metadata)> = vec![(dir.to_path_buf(), root_meta)];

    while let Some((current, current_meta)) = stack.pop() {
        let entries = match fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(CliError::io(current.as_path(), e)),
        };
        dirs.push((current.clone(), current_meta));
        for entry_res in entries {
            let entry = entry_res.map_err(|e| CliError::io(current.as_path(), e))?;
            let name_os = entry.file_name();
            #[cfg(unix)]
            let is_marker = is_repo_marker_name(name_os.as_bytes());
            #[cfg(not(unix))]
            let is_marker = name_os
                .to_str()
                .is_some_and(|s| is_repo_marker_name(s.as_bytes()));
            if is_marker {
                return Err(repo_marker_error(dir));
            }
            let child = entry.path();
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(CliError::io(child.as_path(), e)),
            };
            if is_real_dir_metadata(&meta) {
                stack.push((child, meta));
            } else {
                non_dirs.push((child, meta));
            }
        }
    }

    for (path, meta) in non_dirs {
        pqvcs_cli_core::helpers::remove_non_dir_no_follow_with_metadata(&path, &meta)?;
    }
    for (dir_path, dir_meta) in dirs.into_iter().rev() {
        match pqvcs_cli_core::helpers::remove_empty_dir_no_follow_with_metadata(
            &dir_path, &dir_meta,
        ) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CliError::io(dir_path.as_path(), e)),
        }
    }
    Ok(())
}

#[cfg(test)]
fn remove_dir_tree_non_unix(dir: &Path) -> Result<(), CliError> {
    let root_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CliError::io(dir, e)),
    };
    remove_dir_tree_non_unix_with_meta(dir, root_meta)
}

impl<'a> Materializer<'a> {
    /// Removes a path deleted by a tree diff without pruning empty parent
    /// directories, returning `true` when removal was attempted (not skipped
    /// due to a folded-spelling mismatch).
    pub(super) fn remove_removed_path_without_pruning(
        &mut self,
        rel: &[u8],
    ) -> Result<bool, CliError> {
        if self.folding.any() && !self.exact_spelling_exists(rel)? {
            return Ok(false);
        }
        self.remove_path_if_exists(rel)?;
        Ok(true)
    }

    /// Removes a path deleted by a tree diff and immediately prunes empty
    /// parent directories, verifying exact on-disk spelling when
    /// `self.folding.any()` is true.
    #[cfg(test)]
    pub(super) fn remove_removed_path(&mut self, rel: &[u8]) -> Result<(), CliError> {
        if self.remove_removed_path_without_pruning(rel)? {
            self.prune_empty_parents(rel)?;
        }
        Ok(())
    }

    pub(super) fn remove_path_if_exists(&mut self, rel: &[u8]) -> Result<(), CliError> {
        #[cfg(unix)]
        {
            let (parent, leaf) = split_last(rel);
            let leaf_os = os_name(leaf).ok_or_else(|| unnameable_error(rel))?;
            let is_dir = match self.dir_cache.resolve(self.root, parent)? {
                DirLookup::Absent => return Ok(()),
                DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                DirLookup::Unnameable => return Err(unnameable_error(parent)),
                DirLookup::Dir(parent_fd) => match unlinkat(parent_fd, leaf_os, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {
                        self.note_removed_listing(rel, false);
                        return Ok(());
                    }
                    Err(Errno::ISDIR) => true,
                    Err(Errno::PERM) => match statat(parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW)
                    {
                        Ok(st) => {
                            #[allow(clippy::unnecessary_cast)]
                            let ft = FileType::from_raw_mode(st.st_mode as _);
                            if ft == FileType::Directory {
                                true
                            } else {
                                return Err(CliError::io(
                                    abs_path_or_root(self.root, rel),
                                    io::Error::from(Errno::PERM),
                                ));
                            }
                        }
                        Err(Errno::NOENT) => {
                            self.note_removed_listing(rel, false);
                            return Ok(());
                        }
                        Err(_) => {
                            return Err(CliError::io(
                                abs_path_or_root(self.root, rel),
                                io::Error::from(Errno::PERM),
                            ));
                        }
                    },
                    Err(e) => {
                        return Err(CliError::io(
                            abs_path_or_root(self.root, rel),
                            io::Error::from(e),
                        ));
                    }
                },
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => {
                    let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
                    return remove_path_verified_fallback(&abs);
                }
            };

            if is_dir {
                self.dir_cache.invalidate(rel, self.folding);
                let display = abs_path_or_root(self.root, rel);
                match self.dir_cache.resolve(self.root, parent)? {
                    DirLookup::Dir(parent_fd) => {
                        remove_dir_tree_unix(parent_fd, leaf_os, &display)?;
                    }
                    DirLookup::Absent => {}
                    DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                    DirLookup::Unnameable => return Err(unnameable_error(parent)),
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => {
                        let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
                        remove_path_verified_fallback(&abs)?;
                    }
                }
                self.note_removed_listing(rel, true);
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            // Verify every ancestor is a real directory before touching the leaf.
            let (parent, _) = split_last(rel);
            if !self.verify_non_unix_dir(parent)? {
                return Ok(());
            }

            let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
            match fs::symlink_metadata(&abs) {
                Ok(m) if is_real_dir_metadata(&m) => {
                    self.dir_cache.invalidate(rel, self.folding);
                    remove_dir_tree_non_unix_with_meta(&abs, m)?;
                    self.note_removed_listing(rel, true);
                    Ok(())
                }
                Ok(m) => {
                    pqvcs_cli_core::helpers::remove_non_dir_no_follow_with_metadata(&abs, &m)?;
                    self.note_removed_listing(rel, false);
                    Ok(())
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(CliError::io(abs.as_path(), e)),
            }
        }
    }

    pub(super) fn prune_candidate_dirs(&mut self, dirs: &[&[u8]]) -> Result<(), CliError> {
        let mut non_empty_ancestors: HashSet<&[u8]> = HashSet::new();
        for &dir in dirs {
            if non_empty_ancestors.contains(dir) {
                continue;
            }
            if !self.prune_one_empty_dir(dir)? {
                for anc in ancestors(dir) {
                    non_empty_ancestors.insert(anc);
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn prune_empty_parents(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let ancs: Vec<&[u8]> = ancestors(rel).collect();
        for dir in ancs.into_iter().rev() {
            if !self.prune_one_empty_dir(dir)? {
                break;
            }
        }
        Ok(())
    }

    fn prune_one_empty_dir(&mut self, dir: &[u8]) -> Result<bool, CliError> {
        #[cfg(unix)]
        {
            let (gp, comp) = split_last(dir);
            let Some(comp_os) = os_name(comp) else {
                return Ok(false);
            };
            let outcome = match self.dir_cache.resolve(self.root, gp)? {
                DirLookup::Dir(gp_fd) => unlinkat(gp_fd, comp_os, AtFlags::REMOVEDIR),
                DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                DirLookup::Absent | DirLookup::Unnameable => return Ok(false),
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => {
                    let Some(dir_abs) = abs_path(self.root, dir) else {
                        return Ok(false);
                    };
                    return match fs::symlink_metadata(&dir_abs) {
                        Ok(m) if is_real_dir_metadata(&m) => match fs::remove_dir(&dir_abs) {
                            Ok(()) => {
                                self.dir_cache.invalidate(dir, self.folding);
                                self.note_removed_listing(dir, true);
                                Ok(true)
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                                self.dir_cache.invalidate(dir, self.folding);
                                self.note_removed_listing(dir, true);
                                Ok(true)
                            }
                            Err(_) => Ok(false),
                        },
                        _ => Ok(false),
                    };
                }
            };
            match outcome {
                Ok(()) | Err(Errno::NOENT) => {
                    self.dir_cache.invalidate(dir, self.folding);
                    self.note_removed_listing(dir, true);
                    Ok(true)
                }
                Err(Errno::BUSY) => {
                    self.dir_cache.invalidate(dir, self.folding);
                    let retry = match self.dir_cache.resolve(self.root, gp)? {
                        DirLookup::Dir(gp_fd) => unlinkat(gp_fd, comp_os, AtFlags::REMOVEDIR),
                        DirLookup::Blocked(blocker) => {
                            return Err(ancestor_blocked_error(&blocker));
                        }
                        DirLookup::Absent | DirLookup::Unnameable => return Ok(false),
                        #[cfg(not(target_os = "linux"))]
                        DirLookup::SearchOnly => return Ok(false),
                    };
                    match retry {
                        Ok(()) | Err(Errno::NOENT) => {
                            self.note_removed_listing(dir, true);
                            Ok(true)
                        }
                        Err(_) => Ok(false),
                    }
                }
                Err(_) => Ok(false),
            }
        }
        #[cfg(not(unix))]
        {
            // Verify every proper ancestor of `dir` is a real directory, and
            // that `dir` itself is a real directory (never a junction/symlink).
            let verified = self.dir_cache.is_verified(dir);
            if !verified {
                let (gp, _) = split_last(dir);
                if !self.dir_cache.is_verified(gp) {
                    for a in ancestors(dir) {
                        if self.dir_cache.is_verified(a) {
                            continue;
                        }
                        let anc_abs = abs_path(self.root, a).ok_or_else(|| unnameable_error(a))?;
                        match fs::symlink_metadata(&anc_abs) {
                            Ok(m) if is_real_dir_metadata(&m) => {
                                self.dir_cache.mark_verified(a);
                            }
                            Ok(_) => return Err(ancestor_blocked_error(a)),
                            Err(_) => return Ok(false),
                        }
                    }
                }
            }
            let Some(dir_abs) = abs_path(self.root, dir) else {
                return Ok(false);
            };
            let res = if verified {
                pqvcs_cli_core::helpers::remove_empty_dir_no_follow(&dir_abs)
            } else {
                let meta = match fs::symlink_metadata(&dir_abs) {
                    Ok(m) if is_real_dir_metadata(&m) => m,
                    _ => return Ok(false),
                };
                pqvcs_cli_core::helpers::remove_empty_dir_no_follow_with_metadata(&dir_abs, &meta)
            };
            match res {
                Ok(()) => {
                    self.dir_cache.invalidate(dir, self.folding);
                    self.note_removed_listing(dir, true);
                    Ok(true)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.dir_cache.invalidate(dir, self.folding);
                    self.note_removed_listing(dir, true);
                    Ok(true)
                }
                Err(_) => Ok(false),
            }
        }
    }
}

#[cfg(test)]
mod tests;
