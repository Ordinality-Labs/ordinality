//! Warm `config-cache` validation and read-only config lookup helpers.

use std::path::Path;

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;

use super::super::binary::Git;
use super::super::colocate::ResolvedGitDirs;
use super::{config_cache_path, env_bytes, read_cache, stat_key, Cache, FileKey, GitConfig};

/// Cached Git binary metadata paired with a read-only config lookup so callers
/// can lazily construct [`Git`] only when a subprocess is actually needed.
#[derive(Debug)]
pub(crate) struct CachedBinaryHint {
    binary: FileKey,
    version: (u32, u32, u32),
}

impl CachedBinaryHint {
    /// Constructs a [`Git`] handle reusing `dirs` after validating the cached
    /// binary metadata on disk.
    pub(crate) fn into_git(self, repo_root: &Path, dirs: &ResolvedGitDirs) -> Option<Git> {
        let root = std::path::absolute(repo_root).ok()?;
        let current = stat_key(&self.binary.path).ok()?;
        if current != self.binary {
            return None;
        }
        let git =
            Git::from_cached_version_with_dirs(root, self.binary.path.clone(), self.version, dirs)?;
        super::super::binary::cache_selected_executable(self.binary.path);
        Some(git)
    }
}

/// Config-only warm-cache lookup for read-only working-copy rules: validates
/// config inputs and executable-selection environment without statting the Git
/// binary or constructing a [`Git`] handle on the verbatim fast path, falling
/// back to resolved-executable identity verification when only `PATH` or
/// `PATHEXT` differs.
pub(crate) fn read_cached_config_after_dot_git_check(
    repo: &Repo,
    dirs: &ResolvedGitDirs,
) -> Result<Option<(GitConfig, CachedBinaryHint)>, CliError> {
    let cache_path = config_cache_path(repo);
    let Some(cache) = read_cache(&cache_path) else {
        return Ok(None);
    };
    let env_ok =
        executable_env_matches(&cache) || resolved_executable_matches_cache(&cache).is_some();
    if !env_ok || !config_env_and_files_match(&cache, &dirs.git_dir) {
        return Ok(None);
    }
    super::super::colocate::validate_supported_layout(&cache.config)?;
    let hint = CachedBinaryHint {
        binary: cache.binary,
        version: cache.version,
    };
    Ok(Some((cache.config, hint)))
}

/// Validates a warm `config-cache` directly against `cache.binary.path` and
/// the recorded executable-selection environment without calling
/// `binary::selected_executable()` on the verbatim fast path. When only `PATH`
/// or `PATHEXT` differs while `ORD_GIT` and `MSYSTEM` match, resolves the
/// active executable via `binary::selected_executable()` and accepts the cache
/// if its [`FileKey`] still matches `cache.binary`. On a hit, seeds both
/// `VERIFIED_VERSIONS` and `SELECTED_EXECUTABLES` and returns `(Git, GitConfig)`.
pub(super) fn validate_warm_cache(
    root: &Path,
    cache_path: &Path,
    check_git_dir: bool,
    dirs: Option<&ResolvedGitDirs>,
) -> Result<Option<(Git, GitConfig)>, CliError> {
    let Some(cache) = read_cache(cache_path) else {
        return Ok(None);
    };
    let binary = if executable_env_matches(&cache) {
        let Ok(binary) = stat_key(&cache.binary.path) else {
            return Ok(None);
        };
        binary
    } else if let Some(binary) = resolved_executable_matches_cache(&cache) {
        binary
    } else {
        return Ok(None);
    };
    let resolved_dirs;
    let git_dir = match dirs {
        Some(dirs) => dirs.git_dir.as_path(),
        None => {
            resolved_dirs = super::super::binary::resolve_git_and_common_dir(root);
            resolved_dirs.0.as_path()
        }
    };
    if !config_inputs_match(&cache, &binary, git_dir) {
        return Ok(None);
    }
    let Some(git) = (match dirs {
        Some(dirs) => Git::from_cached_version_with_dirs(
            root.to_path_buf(),
            cache.binary.path.clone(),
            cache.version,
            dirs,
        ),
        None => {
            Git::from_cached_version(root.to_path_buf(), cache.binary.path.clone(), cache.version)
        }
    }) else {
        return Ok(None);
    };
    super::super::binary::cache_selected_executable(cache.binary.path);
    if check_git_dir {
        super::super::colocate::validate_git_dir(git.git_dir())?;
    }
    super::super::colocate::validate_supported_layout(&cache.config)?;
    Ok(Some((git, cache.config)))
}

/// Reads the last cached [`GitConfig`] when Git is currently unavailable
/// (e.g. `ORD_GIT` points to a missing binary or `git` is not on `PATH`),
/// provided the previously recorded binary and configuration inputs still
/// match. This lets working-copy snapshots preserve settings such as
/// `core.symlinks = false` instead of reinterpreting Git symlink placeholders
/// as plain files while Git is temporarily unavailable.
pub(crate) fn read_cached_config_when_git_unavailable(
    repo: &Repo,
) -> Result<Option<GitConfig>, CliError> {
    let cache_path = config_cache_path(repo);
    let Some(cache) = read_cache(&cache_path) else {
        return Ok(None);
    };
    let Ok(binary) = stat_key(&cache.binary.path) else {
        return Ok(None);
    };
    let Ok(root) = std::path::absolute(repo.root()) else {
        return Ok(None);
    };
    let (git_dir, _) = super::super::binary::resolve_git_and_common_dir(&root);
    if !config_inputs_match(&cache, &binary, &git_dir) {
        return Ok(None);
    }
    super::super::colocate::validate_supported_layout(&cache.config)?;
    Ok(Some(cache.config))
}

/// Whether the environment variables that select the Git executable still
/// match the values recorded in `cache`.
fn executable_env_matches(cache: &Cache) -> bool {
    cache.ord_git == super::super::binary::effective_ord_git_bytes()
        && cache.path == env_bytes("PATH")
        && cache.pathext == env_bytes("PATHEXT")
        && cache.msystem == env_bytes("MSYSTEM")
}

/// Whether the strict executable-selection environment variables (`ORD_GIT`
/// and `MSYSTEM`) still match the values recorded in `cache`.
fn strict_executable_env_matches(cache: &Cache) -> bool {
    cache.ord_git == super::super::binary::effective_ord_git_bytes()
        && cache.msystem == env_bytes("MSYSTEM")
}

/// Resolves the currently active Git executable via filesystem metadata only
/// and returns its [`FileKey`] when `ORD_GIT` and `MSYSTEM` match `cache` and
/// the resolved binary still matches `cache.binary`.
fn resolved_executable_matches_cache(cache: &Cache) -> Option<FileKey> {
    if !strict_executable_env_matches(cache) {
        return None;
    }
    let exe = super::super::binary::selected_executable()?;
    let binary = stat_key(&exe).ok()?;
    (binary == cache.binary).then_some(binary)
}

/// Whether the recorded `git_dir`, configuration files/candidates, and
/// configuration-selection environment variables still match `cache`.
fn config_env_and_files_match(cache: &Cache, git_dir: &Path) -> bool {
    let environment_matches = cache.home == env_bytes("HOME")
        && cache.xdg_config_home == env_bytes("XDG_CONFIG_HOME")
        && cache.git_config_nosystem == env_bytes("GIT_CONFIG_NOSYSTEM")
        && cache.userprofile == env_bytes("USERPROFILE");
    if !environment_matches || cache.git_dir != git_dir {
        return false;
    }
    let files_match = cache
        .files
        .iter()
        .all(|expected| stat_key(&expected.path).is_ok_and(|current| current == *expected));
    let candidates_match = cache
        .candidates
        .iter()
        .all(|expected| stat_key(&expected.path).ok() == expected.key);
    files_match && candidates_match
}

/// Whether the recorded binary, resolved `git_dir`, configuration
/// files/candidates, and configuration-selection environment variables still
/// match `cache`.
fn config_inputs_match(cache: &Cache, binary: &FileKey, git_dir: &Path) -> bool {
    cache.binary == *binary && config_env_and_files_match(cache, git_dir)
}

/// Whether the non-version parts of a cache key still match the filesystem
/// and the environment that chooses Git's executable and configuration files.
pub(super) fn cache_key_matches(cache: &Cache, binary: &FileKey, git_dir: &Path) -> bool {
    let env_ok =
        executable_env_matches(cache) || resolved_executable_matches_cache(cache).is_some();
    env_ok && config_inputs_match(cache, binary, git_dir)
}
