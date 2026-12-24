//! Registry-driven temp-file and abandoned `.ord-init-*` staging directory
//! discovery and symlink-safe removal for `ord gc`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::temp_name::{RepoTempScope, INIT_DIR_PREFIX, REPO_TEMP_PATTERNS};

use super::dir_usage;
use crate::error::CliError;

/// Lists orphaned temporary files across all locations registered in
/// [`REPO_TEMP_PATTERNS`] without following symlinks.
pub(super) fn list_registered_repo_temp_files(
    repo_dir: &Path,
) -> Result<Vec<(PathBuf, u64)>, CliError> {
    let mut out = Vec::new();
    let mut root_prefixes: Vec<&'static str> = Vec::new();
    let mut subdirs: Vec<(&'static str, Vec<&'static str>)> = Vec::new();
    let mut child_parents: Vec<(&'static str, Vec<&'static str>)> = Vec::new();

    for pattern in REPO_TEMP_PATTERNS {
        match pattern.scope {
            RepoTempScope::RepoRoot => root_prefixes.push(pattern.prefix),
            RepoTempScope::Subdir(dir) => {
                if let Some((_, list)) = subdirs.iter_mut().find(|(d, _)| *d == dir) {
                    list.push(pattern.prefix);
                } else {
                    subdirs.push((dir, vec![pattern.prefix]));
                }
            }
            RepoTempScope::ChildDirsOf(parent) => {
                if let Some((_, list)) = child_parents.iter_mut().find(|(d, _)| *d == parent) {
                    list.push(pattern.prefix);
                } else {
                    child_parents.push((parent, vec![pattern.prefix]));
                }
            }
        }
    }

    scan_dir_for_prefixes(repo_dir, &root_prefixes, &mut out)?;
    for (subdir, prefixes) in subdirs {
        scan_dir_for_prefixes(&repo_dir.join(subdir), &prefixes, &mut out)?;
    }
    for (parent, prefixes) in child_parents {
        let parent_dir = repo_dir.join(parent);
        if !is_real_dir(&parent_dir)? {
            continue;
        }
        let entries = fs::read_dir(&parent_dir).map_err(|source| CliError::Io {
            path: parent_dir.clone(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| CliError::Io {
                path: parent_dir.clone(),
                source,
            })?;
            let ft = entry.file_type().map_err(|source| CliError::Io {
                path: entry.path(),
                source,
            })?;
            if ft.is_dir() {
                scan_dir_for_prefixes(&entry.path(), &prefixes, &mut out)?;
            }
        }
    }

    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Lists abandoned `<root>/.ord-init-*` staging directories and their regular-file
/// byte totals without following symlinks.
pub(super) fn list_abandoned_init_dirs(repo_root: &Path) -> Result<Vec<(PathBuf, u64)>, CliError> {
    let mut out = Vec::new();
    let entries = fs::read_dir(repo_root).map_err(|source| CliError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: repo_root.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(INIT_DIR_PREFIX) {
            continue;
        }
        let path = entry.path();
        let ft = entry.file_type().map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        if ft.is_dir() {
            let (bytes, _) = dir_usage(&path)?;
            out.push((path, bytes));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Removes abandoned `<root>/.ord-init-*` directories without following symlinks,
/// returning `(dirs_removed, regular_file_bytes_removed)`.
pub(super) fn remove_abandoned_init_dirs(dirs: &[(PathBuf, u64)]) -> Result<(u64, u64), CliError> {
    let mut removed_dirs: u64 = 0;
    let mut removed_bytes: u64 = 0;
    for (dir, _) in dirs {
        if !is_real_dir(dir)? {
            continue;
        }
        let bytes = remove_dir_tree_no_follow(dir)?;
        removed_dirs = removed_dirs.saturating_add(1);
        removed_bytes = removed_bytes.saturating_add(bytes);
    }
    Ok((removed_dirs, removed_bytes))
}

/// Returns `true` if `path` exists and is a real directory (not a symlink).
fn is_real_dir(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.is_dir()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Appends regular files inside `dir` whose filename matches any prefix in
/// `prefixes`. Skips missing directories and never follows symlinks.
fn scan_dir_for_prefixes(
    dir: &Path,
    prefixes: &[&str],
    out: &mut Vec<(PathBuf, u64)>,
) -> Result<(), CliError> {
    if prefixes.is_empty() || !is_real_dir(dir)? {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|source| CliError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !prefixes.iter().any(|prefix| name_str.starts_with(prefix)) {
            continue;
        }
        let path = entry.path();
        let ft = entry.file_type().map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        if ft.is_file() {
            let len = fs::symlink_metadata(&path)
                .map_err(|source| CliError::Io {
                    path: path.clone(),
                    source,
                })?
                .len();
            out.push((path, len));
        }
    }
    Ok(())
}

/// Recursively deletes `root` (which must be a real directory) without ever
/// following symlinks, returning total regular-file bytes removed.
fn remove_dir_tree_no_follow(root: &Path) -> Result<u64, CliError> {
    let mut removed_bytes: u64 = 0;
    let mut stack: Vec<(PathBuf, bool)> = vec![(root.to_path_buf(), false)];
    while let Some((dir, ready_to_remove)) = stack.pop() {
        if ready_to_remove {
            match fs::remove_dir(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(source) => return Err(CliError::Io { path: dir, source }),
            }
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(CliError::Io { path: dir, source }),
        };
        stack.push((dir.clone(), true));
        for entry in entries {
            let entry = entry.map_err(|source| CliError::Io {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            let ft = entry.file_type().map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            if ft.is_symlink() {
                remove_symlink(&path)?;
            } else if ft.is_dir() {
                stack.push((path, false));
            } else {
                let len = match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() => meta.len(),
                    Ok(_) => 0,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(source) => return Err(CliError::Io { path, source }),
                };
                match fs::remove_file(&path) {
                    Ok(()) => removed_bytes = removed_bytes.saturating_add(len),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(source) => return Err(CliError::Io { path, source }),
                }
            }
        }
    }
    Ok(removed_bytes)
}

fn remove_symlink(path: &Path) -> Result<(), CliError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        #[cfg(windows)]
        Err(_) => match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            }),
        },
        #[cfg(not(windows))]
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}
