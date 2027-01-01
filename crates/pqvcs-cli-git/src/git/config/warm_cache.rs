//! Warm `config-cache` validation and read-only config lookup helpers.

use std::path::Path;

use pqvcs_cli_core::repo::{normalization_probe, Repo};
use pqvcs_cli_core::wc::portable::Normalization;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::binary::Git;
use super::super::colocate::ResolvedGitDirs;
use super::super::refs::MAX_REF_FILE_BYTES;
use super::{
    config_cache_path, read_cache, stat_key, Cache, ConfigEntry, FileKey, GitConfig, RefStorage,
};

/// Write policy for `.ord/git/config-cache` on a cache miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CacheWritePolicy {
    /// Persist the refreshed cache and propagate any write error.
    Required,
    /// Attempt an atomic cache refresh and ignore any I/O error (e.g. on a
    /// read-only `.ord/` mount), returning the probed configuration.
    BestEffort,
    /// Never create or modify `.ord/git/config-cache`.
    Never,
}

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

/// Result of validating `.ord/git/config-cache` on a warm-cache lookup.
#[derive(Debug)]
pub(super) enum WarmCacheLookup {
    /// Both the cached Git executable and configuration inputs are still valid.
    Hit(Git, Box<GitConfig>),
    /// The executable-selection environment and cached Git binary metadata still
    /// match disk, but configuration inputs changed and must be re-probed.
    BinaryOnly {
        binary: FileKey,
        version: (u32, u32, u32),
    },
    /// The cache is missing, corrupt, or the cached executable is no longer valid.
    Miss,
}

impl WarmCacheLookup {
    pub(super) fn into_hit(self) -> Option<(Git, GitConfig)> {
        match self {
            Self::Hit(git, config) => Some((git, *config)),
            Self::BinaryOnly { .. } | Self::Miss => None,
        }
    }
}

/// Validates a warm `config-cache` directly against `cache.binary.path` and
/// the recorded executable-selection environment without calling
/// `binary::selected_executable()` on the verbatim fast path. When only `PATH`
/// or `PATHEXT` differs while `ORD_GIT` and `MSYSTEM` match, resolves the
/// active executable via `binary::selected_executable()` and accepts the cache
/// if its [`FileKey`] still matches `cache.binary`.
///
/// On a full hit, seeds both `VERIFIED_VERSIONS` and `SELECTED_EXECUTABLES`
/// and returns [`WarmCacheLookup::Hit`]. When the cached binary is still valid
/// but configuration inputs changed, returns [`WarmCacheLookup::BinaryOnly`] so
/// callers can reuse `cache.version` without spawning `git version`.
pub(super) fn validate_warm_cache(
    root: &Path,
    cache_path: &Path,
    check_git_dir: bool,
    dirs: Option<&ResolvedGitDirs>,
) -> Result<WarmCacheLookup, CliError> {
    let Some(cache) = read_cache(cache_path) else {
        return Ok(WarmCacheLookup::Miss);
    };
    let Some(binary) = validate_cached_binary(&cache) else {
        return Ok(WarmCacheLookup::Miss);
    };
    let resolved_dirs;
    let git_dir = match dirs {
        Some(dirs) => dirs.git_dir.as_path(),
        None => {
            resolved_dirs = super::super::binary::resolve_git_and_common_dir(root);
            resolved_dirs.0.as_path()
        }
    };
    if !config_env_and_files_match(&cache, git_dir) {
        return Ok(WarmCacheLookup::BinaryOnly {
            binary,
            version: cache.version,
        });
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
        return Ok(WarmCacheLookup::Miss);
    };
    super::super::binary::cache_selected_executable(cache.binary.path);
    if check_git_dir {
        super::super::colocate::validate_git_dir(git.git_dir())?;
    }
    super::super::colocate::validate_supported_layout(&cache.config)?;
    Ok(WarmCacheLookup::Hit(git, Box::new(cache.config)))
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
/// the resolved binary still matches `cache.binary`. When the executable came
/// from a fresh scan rather than the user-level cache, persists the verified
/// `(env, exe, cache.version)` mapping best-effort without spawning `git version`.
fn resolved_executable_matches_cache(cache: &Cache) -> Option<FileKey> {
    if !strict_executable_env_matches(cache) {
        return None;
    }
    let (exe, from_fresh_scan) = super::super::binary::selected_executable_with_source()?;
    let binary = stat_key(&exe).ok()?;
    if binary != cache.binary {
        return None;
    }
    if from_fresh_scan {
        super::super::binary::store_verified_executable_best_effort(&exe, cache.version);
    }
    Some(binary)
}

/// Probes Unicode ref-name normalization on the Git common directory.
pub(super) fn probe_ref_normalization(common_dir: &Path, ref_storage: RefStorage) -> Normalization {
    if !matches!(ref_storage, RefStorage::Files) {
        return Normalization::None;
    }
    normalization_probe(common_dir).unwrap_or(Normalization::None)
}

/// An environment variable's raw bytes, keeping unset distinct from empty.
pub(super) fn env_bytes(name: &str) -> Option<Vec<u8>> {
    pqvcs_cli_core::env::var_os(name).map(|value| value.as_encoded_bytes().to_vec())
}

/// Reads bounded bytes representing the active `HEAD` state for `git_dir` and
/// `ref_storage`: `<git_dir>/HEAD` for `RefStorage::Files` and
/// `<git_dir>/reftable/tables.list` for `RefStorage::Reftable`. Returns `None`
/// on missing, empty, non-regular, oversized, or unreadable files so callers
/// fail closed.
pub(super) fn read_head_state(git_dir: &Path, ref_storage: RefStorage) -> Option<Vec<u8>> {
    let path = match ref_storage {
        RefStorage::Files => git_dir.join("HEAD"),
        RefStorage::Reftable => git_dir.join("reftable").join("tables.list"),
    };
    match read_bounded(&path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) if !bytes.is_empty() => Some(bytes),
        _ => None,
    }
}

/// Captures `HEAD` state when `entries` contains an `includeIf.onbranch:`
/// directive. Returns `None` when no `onbranch` include exists, avoiding extra
/// disk reads and cache churn on branch switches. When an `onbranch` include
/// exists but reading `HEAD` state fails, stores `Some(Vec::new())` so warm
/// cache validation fails closed instead of skipping the `HEAD` check.
pub(super) fn probe_head_state(
    git_dir: &Path,
    ref_storage: RefStorage,
    entries: &[ConfigEntry],
) -> Option<Vec<u8>> {
    if !super::parse::has_onbranch_include(entries) {
        return None;
    }
    Some(read_head_state(git_dir, ref_storage).unwrap_or_default())
}

/// Whether the recorded `git_dir`, `HEAD` state (when `onbranch` includes
/// exist), configuration files/candidates, and configuration-selection
/// environment variables still match `cache`.
fn config_env_and_files_match(cache: &Cache, git_dir: &Path) -> bool {
    let environment_matches = cache.home == env_bytes("HOME")
        && cache.xdg_config_home == env_bytes("XDG_CONFIG_HOME")
        && cache.git_config_nosystem == env_bytes("GIT_CONFIG_NOSYSTEM")
        && cache.userprofile == env_bytes("USERPROFILE");
    if !environment_matches || cache.git_dir != git_dir {
        return false;
    }
    if let Some(expected) = &cache.head_state
        && read_head_state(git_dir, cache.config.ref_storage).as_deref()
            != Some(expected.as_slice())
    {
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

/// Validates the executable-selection environment and checks that the cached
/// Git binary metadata still matches disk, returning its [`FileKey`] on match.
fn validate_cached_binary(cache: &Cache) -> Option<FileKey> {
    if executable_env_matches(cache) {
        let binary = stat_key(&cache.binary.path).ok()?;
        (binary == cache.binary).then_some(binary)
    } else {
        resolved_executable_matches_cache(cache)
    }
}

/// Whether the executable-selection environment and recorded binary metadata
/// still match `cache` for `binary`, without checking configuration inputs.
pub(super) fn binary_cache_key_matches(cache: &Cache, binary: &FileKey) -> bool {
    let env_ok =
        executable_env_matches(cache) || resolved_executable_matches_cache(cache).is_some();
    env_ok && cache.binary == *binary
}

/// The version in a configuration cache for `root` and `exe`, without starting
/// Git. Accepts `cache.version` whenever the executable-selection environment
/// and recorded binary metadata still match `exe`, even if Git configuration
/// files changed.
pub(crate) fn cached_version(root: &Path, exe: &Path) -> Option<(u32, u32, u32)> {
    let cache_path = root.join(".ord").join("git").join("config-cache");
    let cache = read_cache(&cache_path)?;
    let binary = stat_key(exe).ok()?;
    binary_cache_key_matches(&cache, &binary).then_some(cache.version)
}

/// Reads a still-valid cached Git handle and configuration without starting
/// Git or scanning `$PATH`. The cache ties its version and executable path to
/// the recorded executable-selection environment and binary file key, so an
/// unchanged environment, binary, and configuration inputs validate both the
/// binary and its configuration in one pass. Returns `Ok(None)` when anything
/// does not match; the caller can then fall back to [`super::find_and_read`] or
/// [`super::read`]. Fails closed if `.git` is invalid or the cached configuration
/// describes an unsupported layout.
#[doc(hidden)]
pub fn read_cache_valid(repo: &Repo) -> Result<Option<(Git, GitConfig)>, CliError> {
    let dirs = super::super::colocate::resolve_git_dirs(repo.root())?;
    read_cache_valid_after_dot_git_check(repo, &dirs)
}

/// Like [`read_cache_valid`], but validates `.ord/git/config-cache` directly
/// from `repo_root` without requiring an open [`Repo`] handle. Strictly
/// read-only: never writes or mutates `.ord/git/config-cache`.
#[doc(hidden)]
pub fn read_cache_valid_at(repo_root: &Path) -> Result<Option<(Git, GitConfig)>, CliError> {
    let dirs = super::super::colocate::resolve_git_dirs(repo_root)?;
    let Ok(root) = std::path::absolute(repo_root) else {
        return Ok(None);
    };
    let cache_path = root.join(".ord").join("git").join("config-cache");
    Ok(validate_warm_cache(&root, &cache_path, false, Some(&dirs))?.into_hit())
}

/// Like [`read_cache_valid`], for callers that already validated `.git` via
/// [`crate::BridgeContext`].
pub(crate) fn read_cache_valid_after_dot_git_check(
    repo: &Repo,
    dirs: &ResolvedGitDirs,
) -> Result<Option<(Git, GitConfig)>, CliError> {
    let Ok(root) = std::path::absolute(repo.root()) else {
        return Ok(None);
    };
    let cache_path = config_cache_path(repo);
    Ok(validate_warm_cache(&root, &cache_path, false, Some(dirs))?.into_hit())
}

/// Whether the non-version parts of a cache key still match the filesystem
/// and the environment that chooses Git's executable and configuration files.
pub(super) fn cache_key_matches(cache: &Cache, binary: &FileKey, git_dir: &Path) -> bool {
    binary_cache_key_matches(cache, binary) && config_env_and_files_match(cache, git_dir)
}
