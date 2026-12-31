//! Registry-driven temp-file and abandoned `.ord-init-*` staging directory
//! discovery and symlink-safe removal for `ord gc`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::helpers::{
    classify_metadata, classify_path, dir_usage_no_follow, remove_dir_tree_no_follow, FsEntryKind,
};
use pqvcs_cli_core::temp_name::{RepoTempScope, INIT_DIR_PREFIX, REPO_TEMP_PATTERNS};

use crate::error::CliError;

/// Lists orphaned temporary files across all locations registered in
/// [`REPO_TEMP_PATTERNS`] without following symlinks.
///
/// When run from a secondary workspace (`workspace_dir != repo_dir`), also
/// sweeps workspace-local root and `git/` temporary files (such as
/// `export-pending.tmp-*`) under `workspace_dir`.
pub(super) fn list_registered_repo_temp_files(
    repo_dir: &Path,
    workspace_dir: &Path,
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
    for (subdir, prefixes) in &subdirs {
        scan_dir_for_prefixes(&repo_dir.join(subdir), prefixes, &mut out)?;
    }
    if workspace_dir != repo_dir {
        scan_dir_for_prefixes(workspace_dir, &root_prefixes, &mut out)?;
        for (subdir, prefixes) in &subdirs {
            scan_dir_for_prefixes(&workspace_dir.join(subdir), prefixes, &mut out)?;
        }
    }
    for (parent, prefixes) in child_parents {
        let parent_dir = repo_dir.join(parent);
        if classify_path(&parent_dir)? != Some(FsEntryKind::RealDir) {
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
            let path = entry.path();
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => return Err(CliError::Io { path, source }),
            };
            if classify_metadata(&meta) == FsEntryKind::RealDir {
                scan_dir_for_prefixes(&path, &prefixes, &mut out)?;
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
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(CliError::Io { path, source }),
        };
        if classify_metadata(&meta) == FsEntryKind::RealDir {
            let (bytes, _) = dir_usage_no_follow(&path)?;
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
        if classify_path(dir)? != Some(FsEntryKind::RealDir) {
            continue;
        }
        let bytes = remove_dir_tree_no_follow(dir)?;
        removed_dirs = removed_dirs.saturating_add(1);
        removed_bytes = removed_bytes.saturating_add(bytes);
    }
    Ok((removed_dirs, removed_bytes))
}

/// Appends regular files inside `dir` whose filename matches any prefix in
/// `prefixes`. Skips missing directories and never follows symlinks or Windows
/// reparse points.
fn scan_dir_for_prefixes(
    dir: &Path,
    prefixes: &[&str],
    out: &mut Vec<(PathBuf, u64)>,
) -> Result<(), CliError> {
    if prefixes.is_empty() || classify_path(dir)? != Some(FsEntryKind::RealDir) {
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
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(CliError::Io { path, source }),
        };
        if classify_metadata(&meta) == FsEntryKind::RealFile {
            out.push((path, meta.len()));
        }
    }
    Ok(())
}

const MS_PER_DAY: u64 = 86_400_000;

/// Parses the `<unix-ms>` timestamp from `<log>.discarded-<unix-ms>-<offset>`.
pub(super) fn parse_discarded_sidecar_ms(file_name: &str) -> Option<u64> {
    let (_, rest) = file_name.split_once(".discarded-")?;
    let (ms_str, offset_str) = rest.split_once('-')?;
    if ms_str.is_empty() || offset_str.is_empty() {
        return None;
    }
    let ms: u64 = ms_str.parse().ok()?;
    let _offset: u64 = offset_str.parse().ok()?;
    Some(ms)
}

/// Lists `<log>.discarded-<unix-ms>-<offset>` sidecars in `repo_dir` eligible
/// for deletion given `now_ms` and `keep_discarded_days`.
pub(super) fn list_aged_discarded_sidecars(
    repo_dir: &Path,
    now_ms: u64,
    keep_discarded_days: u64,
) -> Result<Vec<(PathBuf, u64)>, CliError> {
    let retention_ms = keep_discarded_days.saturating_mul(MS_PER_DAY);
    let mut out = Vec::new();
    let entries = fs::read_dir(repo_dir).map_err(|source| CliError::Io {
        path: repo_dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: repo_dir.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(sidecar_ms) = parse_discarded_sidecar_ms(name_str) else {
            continue;
        };
        let eligible =
            keep_discarded_days == 0 || now_ms.saturating_sub(sidecar_ms) >= retention_ms;
        if eligible {
            let path = entry.path();
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => return Err(CliError::Io { path, source }),
            };
            if classify_metadata(&meta) == FsEntryKind::RealFile {
                out.push((path, meta.len()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}
