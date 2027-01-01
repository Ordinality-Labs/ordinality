//! Rebases `.ord/git/config-cache` after copying a template repository worktree
//! into a fresh [`OrdHarness`].

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pqvcs_cli_git::git::config::{read_cache, write_cache, Cache, FileKey, GitConfig};

use super::probe::{cached_probe_exe, is_probe_exe_path};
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
    rebase_config_cache_with(from, to, |_| {});
}

/// Like [`rebase_config_cache`], but also applies `patch` to the cached
/// [`GitConfig`] before persisting `.ord/git/config-cache`.
pub(crate) fn rebase_config_cache_with(
    from: &OrdHarness,
    to: &OrdHarness,
    patch: impl FnOnce(&mut GitConfig),
) {
    rebase_config_cache_paths_with(&from.work(), &to.work(), from.dir(), to.dir(), patch);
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
    rebase_config_cache_paths_with(from_work, to_work, from_home, to_home, |_| {});
}

/// Like [`rebase_config_cache_paths`], but also applies `patch` to the cached
/// [`GitConfig`] before persisting `.ord/git/config-cache`.
pub fn rebase_config_cache_paths_with(
    from_work: &Path,
    to_work: &Path,
    from_home: &Path,
    to_home: &Path,
    patch: impl FnOnce(&mut GitConfig),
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

    rebase_remote_urls(&mut cache.config, from_home, to_home);

    if !rebase_probe_executable(&mut cache) {
        return;
    }

    patch(&mut cache.config);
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

    rebase_remote_urls(&mut cache.config, from_home, to_home);

    let _ = write_cache(&cache_path, &cache);
}

/// Rewrites `.ord/git/config-cache` paths inside `from_dir/work` from
/// `from_dir` to `to_dir` before an atomic directory rename publishes
/// `from_dir` at `to_dir`.
///
/// File sizes and modification timestamps are preserved because renaming the
/// containing directory does not alter file metadata.
pub(crate) fn rebase_config_cache_in_place(from_dir: &Path, to_dir: &Path) {
    let cache_path = from_dir
        .join("work")
        .join(".ord")
        .join("git")
        .join("config-cache");
    let Some(mut cache) = read_cache(&cache_path) else {
        return;
    };

    if let Some(rebased) = rebase_path(&cache.git_dir, from_dir, to_dir) {
        cache.git_dir = rebased;
    }

    let from_home_bytes = from_dir.as_os_str().as_encoded_bytes();
    let to_home_bytes = to_dir.as_os_str().as_encoded_bytes();
    if cache.home.as_deref() == Some(from_home_bytes) {
        cache.home = Some(to_home_bytes.to_vec());
    }
    if cache.userprofile.as_deref() == Some(from_home_bytes) {
        cache.userprofile = Some(to_home_bytes.to_vec());
    }

    let from_xdg = from_dir.join(".config");
    let to_xdg = to_dir.join(".config");
    if cache.xdg_config_home.as_deref() == Some(from_xdg.as_os_str().as_encoded_bytes()) {
        cache.xdg_config_home = Some(to_xdg.as_os_str().as_encoded_bytes().to_vec());
    }

    for file in &mut cache.files {
        if let Some(rebased) = rebase_path(&file.path, from_dir, to_dir) {
            file.path = rebased;
        }
    }

    for candidate in &mut cache.candidates {
        if let Some(rebased) = rebase_path(&candidate.path, from_dir, to_dir) {
            candidate.path = rebased.clone();
            if let Some(key) = candidate.key.as_mut() {
                key.path = rebased;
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
            && let Some(rebased) = rebase_path(path, from_dir, to_dir)
        {
            *path = rebased;
        }
    }

    rebase_remote_urls(&mut cache.config, from_dir, to_dir);

    let _ = write_cache(&cache_path, &cache);
}

fn rebase_remote_urls(config: &mut GitConfig, from_dir: &Path, to_dir: &Path) {
    let from_slash = from_dir.to_string_lossy().replace('\\', "/");
    let to_slash = to_dir.to_string_lossy().replace('\\', "/");
    for map in [&mut config.remote_urls, &mut config.remote_push_urls] {
        for value in map.values_mut() {
            let Ok(text) = std::str::from_utf8(value) else {
                continue;
            };
            let (prefix, rest) = if let Some(stripped) = text.strip_prefix("file:///") {
                ("file:///", stripped)
            } else if let Some(stripped) = text.strip_prefix("file://") {
                ("file://", stripped)
            } else {
                ("", text)
            };
            let rest_slash = rest.replace('\\', "/");
            let (target_from, target_to) = if prefix == "file:///" {
                (
                    from_slash.trim_start_matches('/'),
                    to_slash.trim_start_matches('/'),
                )
            } else {
                (from_slash.as_str(), to_slash.as_str())
            };
            if let Some(tail) = rest_slash.strip_prefix(target_from)
                && (tail.is_empty() || tail.starts_with('/'))
            {
                *value = format!("{prefix}{target_to}{tail}").into_bytes();
            }
        }
    }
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

/// Rebases `GitProbe` executable fields in `cache` to the current process's
/// cached probe shim when `cache.binary.path` points at a `GitProbe` shim.
///
/// Returns `false` if the cache records an inconsistent `ORD_GIT` value or if
/// the current probe shim cannot be statted, signalling the caller to abort
/// without overwriting `.ord/git/config-cache`.
fn rebase_probe_executable(cache: &mut Cache) -> bool {
    if !is_probe_exe_path(&cache.binary.path) {
        return true;
    }
    if cache.ord_git.as_deref() != Some(cache.binary.path.as_os_str().as_encoded_bytes()) {
        return false;
    }
    let current_probe_exe = cached_probe_exe();
    if cache.binary.path == current_probe_exe {
        return true;
    }
    let Ok(updated_binary) = stat_key(current_probe_exe) else {
        return false;
    };
    let old_probe_bin = cache.binary.path.parent().map(Path::to_path_buf);
    cache.binary = updated_binary;
    cache.ord_git = Some(current_probe_exe.as_os_str().as_encoded_bytes().to_vec());
    if let (Some(old_bin), Some(new_bin), Some(path_bytes)) = (
        old_probe_bin.as_deref(),
        current_probe_exe.parent(),
        cache.path.as_deref(),
    ) && let Some(rebased_path) = rebase_probe_path_env(path_bytes, old_bin, new_bin)
    {
        cache.path = Some(rebased_path);
    }
    true
}

fn rebase_probe_path_env(
    path_bytes: &[u8],
    old_probe_bin: &Path,
    new_probe_bin: &Path,
) -> Option<Vec<u8>> {
    let raw_path = os_str_from_bytes(path_bytes)?;
    let mut entries = std::env::split_paths(raw_path);
    let first = entries.next()?;
    if first != old_probe_bin {
        return None;
    }
    let joined =
        std::env::join_paths(std::iter::once(new_probe_bin.to_path_buf()).chain(entries)).ok()?;
    Some(joined.as_encoded_bytes().to_vec())
}

fn os_str_from_bytes(bytes: &[u8]) -> Option<&OsStr> {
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
