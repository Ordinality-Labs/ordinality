//! Rebases `.ord/git/config-cache` after copying a template repository worktree
//! into a fresh [`OrdHarness`].

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pqvcs_cli::git::config::{read_cache, write_cache, FileKey};

use crate::OrdHarness;

/// Rebases `.ord/git/config-cache` in `to.work()` from `from`'s harness paths
/// to `to`'s harness paths and refreshes file metadata so unmodified template
/// instances hit the warm cache without spawning Git discovery or config
/// subprocesses.
///
/// Returns early as a no-op when `to.work()` has no `.ord/git/config-cache`
/// file. If any rebased `files` entry is missing or any rebased `candidates`
/// entry changes between present and absent, aborts and leaves the copied cache
/// untouched so Git re-probes safely.
pub fn rebase_config_cache(from: &OrdHarness, to: &OrdHarness) {
    rebase_config_cache_paths(&from.work(), &to.work(), from.dir(), to.dir());
}

/// Rebases `.ord/git/config-cache` in `to_work` from `(from_work, from_home)`
/// to `(to_work, to_home)` and refreshes file metadata so unmodified template
/// copies hit the warm cache without spawning Git discovery or config
/// subprocesses.
///
/// Supports both [`OrdHarness`] layouts (where `from_work` sits inside
/// `from_home`) and fixtures whose worktree is copied while sharing one
/// `from_home == to_home` directory. Returns early as a no-op when `to_work`
/// has no `.ord/git/config-cache` file, and aborts without writing if any
/// expected `files` or `candidates` metadata mismatches.
pub fn rebase_config_cache_paths(
    from_work: &Path,
    to_work: &Path,
    from_home: &Path,
    to_home: &Path,
) {
    let cache_path = to_work.join(".ord").join("git").join("config-cache");
    let Some(mut cache) = read_cache(&cache_path) else {
        return;
    };

    if let Some(rebased) = rebase_path(&cache.git_dir, from_work, to_work) {
        cache.git_dir = rebased;
    }

    let from_home_bytes = from_home.as_os_str().as_encoded_bytes();
    let to_home_bytes = to_home.as_os_str().as_encoded_bytes();
    if cache.home.as_deref() == Some(from_home_bytes) {
        cache.home = Some(to_home_bytes.to_vec());
    }
    if cache.userprofile.as_deref() == Some(from_home_bytes) {
        cache.userprofile = Some(to_home_bytes.to_vec());
    }

    let from_xdg = from_home.join(".config");
    let to_xdg = to_home.join(".config");
    if cache.xdg_config_home.as_deref() == Some(from_xdg.as_os_str().as_encoded_bytes()) {
        cache.xdg_config_home = Some(to_xdg.as_os_str().as_encoded_bytes().to_vec());
    }

    for file in &mut cache.files {
        if let Some(rebased) =
            rebase_work_or_home(&file.path, from_work, to_work, from_home, to_home)
        {
            if stat_key(&file.path).ok().as_ref() != Some(file) {
                return;
            }
            let Ok(updated) = stat_key(&rebased) else {
                return;
            };
            *file = updated;
        }
    }

    for candidate in &mut cache.candidates {
        if let Some(rebased) =
            rebase_work_or_home(&candidate.path, from_work, to_work, from_home, to_home)
        {
            if stat_key(&candidate.path).ok() != candidate.key {
                return;
            }
            candidate.path = rebased;
            match &mut candidate.key {
                Some(key) => {
                    let Ok(updated) = stat_key(&candidate.path) else {
                        return;
                    };
                    *key = updated;
                }
                None => {
                    if stat_key(&candidate.path).is_ok() {
                        return;
                    }
                }
            }
        }
    }

    for opt_path in [
        &mut cache.config.excludes_file,
        &mut cache.config.attributes_file,
        &mut cache.config.lfs_storage,
        &mut cache.config.hooks_path,
    ] {
        if let Some(path) = opt_path.as_mut()
            && let Some(rebased) = rebase_work_or_home(path, from_work, to_work, from_home, to_home)
        {
            *path = rebased;
        }
    }

    let _ = write_cache(&cache_path, &cache);
}

/// Rebases `.ord/git/config-cache` in `to_work` after a template directory has
/// been atomically moved (renamed) from `(from_work, from_home)` to
/// `(to_work, to_home)`.
///
/// Unlike [`rebase_config_cache_paths`], the source paths no longer exist after
/// rename, so each rebased `files` and `candidates` entry is validated directly
/// at its destination path.
pub(crate) fn rebase_moved_config_cache_paths(
    from_work: &Path,
    to_work: &Path,
    from_home: &Path,
    to_home: &Path,
) {
    let cache_path = to_work.join(".ord").join("git").join("config-cache");
    let Some(mut cache) = read_cache(&cache_path) else {
        return;
    };

    if let Some(rebased) = rebase_path(&cache.git_dir, from_work, to_work) {
        cache.git_dir = rebased;
    }

    let from_home_bytes = from_home.as_os_str().as_encoded_bytes();
    let to_home_bytes = to_home.as_os_str().as_encoded_bytes();
    if cache.home.as_deref() == Some(from_home_bytes) {
        cache.home = Some(to_home_bytes.to_vec());
    }
    if cache.userprofile.as_deref() == Some(from_home_bytes) {
        cache.userprofile = Some(to_home_bytes.to_vec());
    }

    let from_xdg = from_home.join(".config");
    let to_xdg = to_home.join(".config");
    if cache.xdg_config_home.as_deref() == Some(from_xdg.as_os_str().as_encoded_bytes()) {
        cache.xdg_config_home = Some(to_xdg.as_os_str().as_encoded_bytes().to_vec());
    }

    for file in &mut cache.files {
        if let Some(rebased) =
            rebase_work_or_home(&file.path, from_work, to_work, from_home, to_home)
        {
            let Ok(updated) = stat_key(&rebased) else {
                return;
            };
            if updated.size != file.size || updated.mtime_ns != file.mtime_ns {
                return;
            }
            *file = updated;
        }
    }

    for candidate in &mut cache.candidates {
        if let Some(rebased) =
            rebase_work_or_home(&candidate.path, from_work, to_work, from_home, to_home)
        {
            candidate.path = rebased;
            match &mut candidate.key {
                Some(key) => {
                    let Ok(updated) = stat_key(&candidate.path) else {
                        return;
                    };
                    if updated.size != key.size || updated.mtime_ns != key.mtime_ns {
                        return;
                    }
                    *key = updated;
                }
                None => {
                    if stat_key(&candidate.path).is_ok() {
                        return;
                    }
                }
            }
        }
    }

    for opt_path in [
        &mut cache.config.excludes_file,
        &mut cache.config.attributes_file,
        &mut cache.config.lfs_storage,
        &mut cache.config.hooks_path,
    ] {
        if let Some(path) = opt_path.as_mut()
            && let Some(rebased) = rebase_work_or_home(path, from_work, to_work, from_home, to_home)
        {
            *path = rebased;
        }
    }

    let _ = write_cache(&cache_path, &cache);
}

fn rebase_work_or_home(
    path: &Path,
    from_work: &Path,
    to_work: &Path,
    from_home: &Path,
    to_home: &Path,
) -> Option<PathBuf> {
    rebase_path(path, from_work, to_work).or_else(|| rebase_path(path, from_home, to_home))
}

fn rebase_path(path: &Path, from_dir: &Path, to_dir: &Path) -> Option<PathBuf> {
    path.strip_prefix(from_dir).ok().map(|rel| to_dir.join(rel))
}

fn stat_key(path: &Path) -> io::Result<FileKey> {
    let metadata = fs::metadata(path)?;
    let mtime_ns = metadata
        .modified()?
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    Ok(FileKey {
        path: path.to_path_buf(),
        size: metadata.len(),
        mtime_ns,
    })
}
