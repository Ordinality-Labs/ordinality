//! Git settings used by the bridge.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::binary::{Git, Unavailable};
use super::MAX_GIT_CONFIG_BYTES;
use pqvcs_cli_core::repo::{normalization_probe, Repo};
use pqvcs_cli_core::wc::portable::Normalization;
use pqvcs_cli_core::CliError;

mod cache_codec;
mod path_helpers;
mod warm_cache;

use self::path_helpers::{
    default_config_file, expand_tilde_path, home_dir, optional_config_path, path_from_bytes,
};

#[doc(hidden)]
pub use self::cache_codec::{parse_cache, read_cache, render_cache, write_cache};
use self::warm_cache::{cache_key_matches, validate_warm_cache};
pub(crate) use self::warm_cache::{
    read_cached_config_after_dot_git_check, read_cached_config_when_git_unavailable,
};

/// The `core.autocrlf` setting.
#[derive(Debug, Clone, Copy)]
pub enum AutoCrlf {
    /// Do not imply line-ending conversion.
    False,
    /// Normalize on input and use CRLF on checkout.
    True,
    /// Normalize on input only.
    Input,
}

/// The line ending requested by Git config or attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eol {
    /// Use the platform's native line ending.
    Native,
    /// Use LF.
    Lf,
    /// Use CRLF.
    Crlf,
}

/// The Git ref storage backend.
#[derive(Debug, Clone, Copy)]
pub enum RefStorage {
    /// Loose and packed ref files.
    Files,
    /// The reftable backend.
    Reftable,
}

/// Effective Git configuration for a colocated repository.
#[derive(Debug, Clone)]
pub struct GitConfig {
    /// Automatic line-ending conversion mode.
    pub autocrlf: AutoCrlf,
    /// Default working-tree line ending for text files.
    pub eol: Eol,
    /// Whether Git checks out symlinks as symlinks.
    pub symlinks: bool,
    /// Whether Git treats paths as case-insensitive.
    pub ignorecase: bool,
    /// Unicode normalization rule probed on the Git common directory.
    pub normalization: Normalization,
    /// The configured commit identity name, if set.
    pub name: Option<Vec<u8>>,
    /// The configured commit identity email, if set.
    pub email: Option<Vec<u8>>,
    /// The configured commit editor (`core.editor`), if set.
    pub editor: Option<Vec<u8>>,
    /// The global excludes file to read, if any.
    pub excludes_file: Option<PathBuf>,
    /// The global attributes file, if configured.
    pub attributes_file: Option<PathBuf>,
    /// Whether `attributes_file` (resolved against the repository work tree)
    /// existed on disk when Git configuration was probed.
    pub attributes_file_exists: bool,
    /// Whether `.git/info/attributes` (under the Git common directory) existed
    /// on disk when Git configuration was probed.
    pub info_attributes_exists: bool,
    /// The repository's Git object ID format.
    pub object_format: ObjectFormat,
    /// The ref storage backend.
    pub ref_storage: RefStorage,
    /// Whether sparse checkout is enabled in Git config.
    pub sparse_checkout: bool,
    /// Configured partial-clone promisor remote (`extensions.partialclone` or
    /// `remote.<name>.promisor = true`), if this repository is a partial clone.
    pub partial_clone_remote: Option<Vec<u8>>,
    /// The explicit work tree setting, if present.
    pub worktree: Option<Vec<u8>>,
    /// Whether Git considers the repository bare.
    pub bare: bool,
    /// Configured `filter.<name>.clean`, `filter.<name>.smudge`, and
    /// `filter.<name>.process` commands, keyed by the exact config key.
    pub filters: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Filter driver names with `filter.<name>.required = true`.
    pub filter_required: BTreeSet<Vec<u8>>,
    /// Filter driver names explicitly marked non-deterministic via
    /// `filter.<name>.deterministic = false`.
    pub non_deterministic_filters: BTreeSet<Vec<u8>>,
    /// Configured `lfs.storage` directory, if set.
    pub lfs_storage: Option<PathBuf>,
    /// Configured `core.hooksPath` from Git config files (excluding internal
    /// `-c` overrides). `None` means unset; `Some(empty)` means explicitly
    /// disabled.
    pub hooks_path: Option<PathBuf>,
    /// Configured `branch.<name>.remote` values, keyed by case-sensitive branch name.
    pub branch_remotes: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Configured `branch.<name>.merge` values, keyed by case-sensitive branch name.
    pub branch_merges: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Configured `remote.<name>.fetch` refspec lists in precedence order, keyed
    /// by case-sensitive remote name.
    pub remote_fetches: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
}

impl GitConfig {
    /// Returns `true` when this Git repository is configured as a partial-clone
    /// promisor repository (`extensions.partialclone` or `remote.<name>.promisor`).
    pub fn is_partial_clone(&self) -> bool {
        self.partial_clone_remote.is_some()
    }

    /// Returns `true` when either the configured global attributes file
    /// (`core.attributesFile` or default `~/.config/git/attributes`) or
    /// `.git/info/attributes` existed on disk when Git configuration was probed.
    pub fn has_external_attributes(&self) -> bool {
        self.attributes_file_exists || self.info_attributes_exists
    }
}

/// Result of finding Git and reading its effective configuration in one
/// `config-cache` validation pass.
#[derive(Debug)]
pub enum FoundGitConfig {
    /// A supported Git binary and its effective configuration.
    Ready(Git, Box<GitConfig>),
    /// No supported Git binary is available.
    Unavailable(Unavailable),
}

#[cfg(debug_assertions)]
std::thread_local! {
    static FIND_AND_READ_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static READ_UNCACHED_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_find_and_read_count() {
    FIND_AND_READ_CALLS.with(|count| count.set(0));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn find_and_read_count() -> usize {
    FIND_AND_READ_CALLS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_read_uncached_count() {
    READ_UNCACHED_CALLS.with(|count| count.set(0));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn read_uncached_count() -> usize {
    READ_UNCACHED_CALLS.with(std::cell::Cell::get)
}

/// Finds a supported Git binary and reads the repository's effective Git
/// configuration while validating `config-cache` at most once.
pub fn find_and_read(repo: &Repo) -> Result<FoundGitConfig, CliError> {
    #[cfg(debug_assertions)]
    FIND_AND_READ_CALLS.with(|count| count.set(count.get().saturating_add(1)));
    find_and_read_inner(repo, true)
}

/// Like [`find_and_read`], but strictly read-only: reuses a valid `config-cache`
/// without writing to `.ord/` on cache miss.
pub fn find_and_read_read_only(repo: &Repo) -> Result<FoundGitConfig, CliError> {
    find_and_read_inner(repo, false)
}

pub(super) fn config_cache_path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join("git").join("config-cache")
}

fn find_and_read_inner(repo: &Repo, write_cache_on_miss: bool) -> Result<FoundGitConfig, CliError> {
    let Ok(root) = std::path::absolute(repo.root()) else {
        return Ok(FoundGitConfig::Unavailable(Unavailable(
            "repository root unavailable",
        )));
    };
    let cache_path = config_cache_path(repo);
    if let Some((git, config)) = validate_warm_cache(&root, &cache_path, true, None)? {
        return Ok(FoundGitConfig::Ready(git, Box::new(config)));
    }
    let Some(exe) = super::binary::selected_executable() else {
        return Ok(FoundGitConfig::Unavailable(Unavailable("git not found")));
    };
    let binary = if write_cache_on_miss {
        Some(stat_key(&exe).map_err(|e| CliError::io(exe.as_path(), e))?)
    } else {
        stat_key(&exe).ok()
    };
    let git = match Git::find_without_config_cache(root, exe) {
        Ok(git) => git,
        Err(unavailable) => return Ok(FoundGitConfig::Unavailable(unavailable)),
    };
    super::colocate::validate_git_dir(git.git_dir())?;
    let config = match binary {
        Some(binary) if write_cache_on_miss => read_fresh(&git, repo, &cache_path, binary, true)?,
        _ => read_uncached_for(&git, Some(repo))?,
    };
    Ok(FoundGitConfig::Ready(git, Box::new(config)))
}

/// Reads the effective Git configuration for the repository.
pub fn read(git: &Git, repo: &Repo) -> Result<GitConfig, CliError> {
    read_with_discovery(git, repo, true)
}

/// Reads the effective Git configuration immediately after `ord` created a
/// fresh local `.git` directory with `git init`, skipping the redundant
/// `git rev-parse --absolute-git-dir` ownership discovery probe.
pub(crate) fn read_after_init(git: &Git, repo: &Repo) -> Result<GitConfig, CliError> {
    read_with_discovery(git, repo, false)
}

fn read_with_discovery(
    git: &Git,
    repo: &Repo,
    check_discovery: bool,
) -> Result<GitConfig, CliError> {
    super::colocate::validate_git_dir(git.git_dir())?;
    let cache_path = config_cache_path(repo);
    let binary = stat_key(git.exe()).map_err(|e| CliError::io(git.exe(), e))?;
    if let Some(cache) = read_cache(&cache_path)
        && cache.version == git.version()
        && cache_key_matches(&cache, &binary, git.git_dir())
    {
        super::colocate::validate_supported_layout(&cache.config)?;
        return Ok(cache.config);
    }
    read_fresh(git, repo, &cache_path, binary, check_discovery)
}

/// Reads Git configuration directly from `git` and updates `config-cache`.
fn read_fresh(
    git: &Git,
    repo: &Repo,
    cache_path: &Path,
    binary: FileKey,
    check_discovery: bool,
) -> Result<GitConfig, CliError> {
    let probed = probe_uncached_with_binary(git, Some(repo), repo.root(), binary, check_discovery)?;
    write_cache(cache_path, &probed.cache)?;
    Ok(probed.cache.config)
}

/// A validated Git configuration reading and its cache metadata, captured
/// before `.ord` exists so [`write_probed_cache`] can persist `config-cache`
/// without invoking Git a second time.
#[derive(Debug)]
pub(crate) struct ProbedConfig {
    cache: Cache,
}

impl ProbedConfig {
    /// The parsed effective Git configuration.
    pub(crate) fn config(&self) -> &GitConfig {
        &self.cache.config
    }

    /// Consumes the probe and returns the effective Git configuration.
    pub(crate) fn into_config(self) -> GitConfig {
        self.cache.config
    }
}

fn require_repo_config(git: &Git, repo: Option<&Repo>, root: &Path) -> bool {
    repo.is_some_and(super::colocate::is_colocated)
        || super::colocate::is_colocated_at(root)
        || git.git_dir() != git.common_dir()
}

/// Probes Git discovery and effective configuration without reading or writing
/// `.ord/git/config-cache`, returning the full cache payload for later reuse.
pub(crate) fn probe_uncached(git: &Git, root: &Path) -> Result<ProbedConfig, CliError> {
    let binary = stat_key(git.exe()).map_err(|e| CliError::io(git.exe(), e))?;
    probe_uncached_with_binary(git, None, root, binary, true)
}

fn probe_uncached_with_binary(
    git: &Git,
    repo: Option<&Repo>,
    root: &Path,
    binary: FileKey,
    check_discovery: bool,
) -> Result<ProbedConfig, CliError> {
    // Refuse non-regular or oversized `.git/config` before invoking Git, which
    // would otherwise block indefinitely on a FIFO or read unbounded config.
    check_repo_config_regular(git.common_dir(), require_repo_config(git, repo, root))?;
    // A fresh reading first lets Git discover the repository itself, so its
    // ownership check can refuse a repository owned by someone else.
    if check_discovery {
        git.check_discovery()?;
    }
    let version = git.version();
    let output = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("-z"),
            OsStr::new("--list"),
            OsStr::new("--show-origin"),
        ],
        b"",
    )?;
    let entries = parse_config_output(&output)?;
    let files = config_files(&entries, root)?;
    let mut config = effective_config(&entries)?;
    let (candidates, attributes_file_exists, info_attributes_exists) = config_candidates(
        git.exe(),
        git.git_dir(),
        git.common_dir(),
        git.work_tree(),
        &config,
        &files,
    );
    config.attributes_file_exists = attributes_file_exists;
    config.info_attributes_exists = info_attributes_exists;
    config.normalization = probe_ref_normalization(git.common_dir(), config.ref_storage);
    super::colocate::validate_supported_layout(&config)?;
    Ok(ProbedConfig {
        cache: Cache {
            version,
            binary,
            git_dir: git.git_dir().to_path_buf(),
            files,
            candidates,
            home: env_bytes("HOME"),
            xdg_config_home: env_bytes("XDG_CONFIG_HOME"),
            git_config_nosystem: env_bytes("GIT_CONFIG_NOSYSTEM"),
            userprofile: env_bytes("USERPROFILE"),
            ord_git: super::binary::effective_ord_git_bytes(),
            path: env_bytes("PATH"),
            pathext: env_bytes("PATHEXT"),
            msystem: env_bytes("MSYSTEM"),
            config,
        },
    })
}

/// Persists a previously probed configuration to `.ord/git/config-cache`.
pub(crate) fn write_probed_cache(repo: &Repo, probed: &ProbedConfig) -> Result<(), CliError> {
    let cache_path = config_cache_path(repo);
    write_cache(&cache_path, &probed.cache)
}

/// The version in a valid configuration cache for `root` and `exe`, without
/// starting Git. This is the cache lookup half of Requirement 3.6: the binary
/// and every configuration file or candidate must still have the recorded
/// path, size and modification time, and the environment that selects those
/// files must be unchanged.
pub(crate) fn cached_version(root: &Path, exe: &Path) -> Option<(u32, u32, u32)> {
    let cache_path = root.join(".ord").join("git").join("config-cache");
    let cache = read_cache(&cache_path)?;
    let binary = stat_key(exe).ok()?;
    let (git_dir, _) = super::binary::resolve_git_and_common_dir(root);
    cache_key_matches(&cache, &binary, &git_dir).then_some(cache.version)
}

/// Reads a still-valid cached Git handle and configuration without starting
/// Git or scanning `$PATH`. The cache ties its version and executable path to
/// the recorded executable-selection environment and binary file key, so an
/// unchanged environment, binary, and configuration inputs validate both the
/// binary and its configuration in one pass. Returns `Ok(None)` when anything
/// does not match; the caller can then fall back to [`find_and_read`] or
/// [`read`]. Fails closed if `.git` is invalid or the cached configuration
/// describes an unsupported layout.
#[doc(hidden)]
pub fn read_cache_valid(repo: &Repo) -> Result<Option<(Git, GitConfig)>, CliError> {
    let dirs = super::colocate::resolve_git_dirs(repo.root())?;
    read_cache_valid_after_dot_git_check(repo, &dirs)
}

/// Like [`read_cache_valid`], but validates `.ord/git/config-cache` directly
/// from `repo_root` without requiring an open [`Repo`] handle. Strictly
/// read-only: never writes or mutates `.ord/git/config-cache`.
#[doc(hidden)]
pub fn read_cache_valid_at(repo_root: &Path) -> Result<Option<(Git, GitConfig)>, CliError> {
    let dirs = super::colocate::resolve_git_dirs(repo_root)?;
    let Ok(root) = std::path::absolute(repo_root) else {
        return Ok(None);
    };
    let cache_path = root.join(".ord").join("git").join("config-cache");
    validate_warm_cache(&root, &cache_path, false, Some(&dirs))
}

/// Like [`read_cache_valid`], for callers that already validated `.git` via
/// [`crate::BridgeContext`].
pub(crate) fn read_cache_valid_after_dot_git_check(
    repo: &Repo,
    dirs: &super::colocate::ResolvedGitDirs,
) -> Result<Option<(Git, GitConfig)>, CliError> {
    let Ok(root) = std::path::absolute(repo.root()) else {
        return Ok(None);
    };
    let cache_path = config_cache_path(repo);
    validate_warm_cache(&root, &cache_path, false, Some(dirs))
}

/// Reads the effective Git configuration without a Repository or its cache,
/// for checks that run before `.ord` exists. Like a fresh [`read`], it first
/// lets Git discover the repository itself, so its ownership check can
/// refuse a repository owned by someone else before any repository-controlled
/// configuration is processed.
pub fn read_uncached(git: &Git) -> Result<GitConfig, CliError> {
    read_uncached_for(git, None)
}

fn read_uncached_for(git: &Git, repo: Option<&Repo>) -> Result<GitConfig, CliError> {
    #[cfg(debug_assertions)]
    READ_UNCACHED_CALLS.with(|count| count.set(count.get().saturating_add(1)));
    let require = require_repo_config(git, repo, git.work_tree());
    check_repo_config_regular(git.common_dir(), require)?;
    git.check_discovery()?;
    let output = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("-z"),
            OsStr::new("--list"),
            OsStr::new("--show-origin"),
        ],
        b"",
    )?;
    let mut config = effective_config(&parse_config_output(&output)?)?;
    config.attributes_file_exists = config
        .attributes_file
        .as_ref()
        .is_some_and(|file| stat_key(&git.work_tree().join(file)).is_ok());
    config.info_attributes_exists =
        stat_key(&git.common_dir().join("info").join("attributes")).is_ok();
    config.normalization = probe_ref_normalization(git.common_dir(), config.ref_storage);
    super::colocate::validate_supported_layout(&config)?;
    Ok(config)
}

fn probe_ref_normalization(common_dir: &Path, ref_storage: RefStorage) -> Normalization {
    if !matches!(ref_storage, RefStorage::Files) {
        return Normalization::None;
    }
    normalization_probe(common_dir).unwrap_or(Normalization::None)
}

/// One NUL-terminated origin/key/value pair in `git config -z` output.
#[derive(Debug)]
#[doc(hidden)]
pub struct ConfigEntry {
    #[doc(hidden)]
    pub origin: Vec<u8>,
    #[doc(hidden)]
    pub key: Vec<u8>,
    #[doc(hidden)]
    pub value: Vec<u8>,
    #[doc(hidden)]
    pub has_value: bool,
}

/// One file whose identity keys a cached Git configuration reading.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FileKey {
    #[doc(hidden)]
    pub path: PathBuf,
    #[doc(hidden)]
    pub size: u64,
    #[doc(hidden)]
    pub mtime_ns: u128,
}

/// One configuration file Git would read if it existed, with its stat key
/// when it existed at the reading and an absent marker when it did not.
#[derive(Debug)]
#[doc(hidden)]
pub struct CandidateFile {
    #[doc(hidden)]
    pub path: PathBuf,
    #[doc(hidden)]
    pub key: Option<FileKey>,
}

/// The serialized configuration cache.
#[derive(Debug)]
#[doc(hidden)]
pub struct Cache {
    #[doc(hidden)]
    pub version: (u32, u32, u32),
    #[doc(hidden)]
    pub binary: FileKey,
    #[doc(hidden)]
    pub git_dir: PathBuf,
    #[doc(hidden)]
    pub files: Vec<FileKey>,
    #[doc(hidden)]
    pub candidates: Vec<CandidateFile>,
    #[doc(hidden)]
    pub home: Option<Vec<u8>>,
    #[doc(hidden)]
    pub xdg_config_home: Option<Vec<u8>>,
    #[doc(hidden)]
    pub git_config_nosystem: Option<Vec<u8>>,
    #[doc(hidden)]
    pub userprofile: Option<Vec<u8>>,
    #[doc(hidden)]
    pub ord_git: Option<Vec<u8>>,
    #[doc(hidden)]
    pub path: Option<Vec<u8>>,
    #[doc(hidden)]
    pub pathext: Option<Vec<u8>>,
    #[doc(hidden)]
    pub msystem: Option<Vec<u8>>,
    #[doc(hidden)]
    pub config: GitConfig,
}

/// Parses `git config -z --list --show-origin` output.
#[doc(hidden)]
pub fn parse_config_output(output: &[u8]) -> Result<Vec<ConfigEntry>, CliError> {
    let mut rest = output;
    let mut entries = Vec::new();
    while !rest.is_empty() {
        let (origin, after_origin) =
            nul_field(rest).ok_or(CliError::GitData("malformed git config output"))?;
        rest = after_origin;
        let (entry, after_entry) =
            nul_field(rest).ok_or(CliError::GitData("malformed git config output"))?;
        rest = after_entry;
        let (key, value, has_value) = match entry.iter().position(|b| *b == b'\n') {
            Some(position) => {
                let (key, tail) = entry.split_at(position);
                let value = tail
                    .strip_prefix(b"\n")
                    .ok_or(CliError::GitData("malformed git config output"))?;
                (key.to_vec(), value.to_vec(), true)
            }
            None => (entry.to_vec(), Vec::new(), false),
        };
        if key.is_empty() {
            return Err(CliError::GitData("malformed git config output"));
        }
        entries.push(ConfigEntry {
            origin: origin.to_vec(),
            key,
            value,
            has_value,
        });
    }
    Ok(entries)
}

/// Splits one NUL-terminated field into the field and the remaining input.
fn nul_field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let position = bytes.iter().position(|b| *b == 0)?;
    let (field, tail) = bytes.split_at(position);
    let rest = tail.strip_prefix(&[0])?;
    Some((field, rest))
}

/// Applies the keys the bridge reads, in the order Git reports them. Later
/// entries win, matching Git's configuration precedence.
#[doc(hidden)]
pub fn effective_config(entries: &[ConfigEntry]) -> Result<GitConfig, CliError> {
    let mut config = GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        normalization: Normalization::None,
        name: None,
        email: None,
        editor: None,
        excludes_file: default_config_file("ignore"),
        attributes_file: default_config_file("attributes"),
        attributes_file_exists: true,
        info_attributes_exists: true,
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout: false,
        partial_clone_remote: None,
        worktree: None,
        bare: false,
        filters: BTreeMap::new(),
        filter_required: BTreeSet::new(),
        non_deterministic_filters: BTreeSet::new(),
        lfs_storage: None,
        hooks_path: None,
        branch_remotes: BTreeMap::new(),
        branch_merges: BTreeMap::new(),
        remote_fetches: BTreeMap::new(),
    };
    for entry in entries {
        if let Some(branch) = subsection_key(&entry.key, b"branch.", b".remote") {
            if entry.has_value && !entry.value.is_empty() {
                config
                    .branch_remotes
                    .insert(branch.to_vec(), entry.value.clone());
            } else {
                config.branch_remotes.remove(branch);
            }
            continue;
        }
        if let Some(branch) = subsection_key(&entry.key, b"branch.", b".merge") {
            if entry.has_value && !entry.value.is_empty() {
                config
                    .branch_merges
                    .insert(branch.to_vec(), entry.value.clone());
            } else {
                config.branch_merges.remove(branch);
            }
            continue;
        }
        if let Some(remote) = subsection_key(&entry.key, b"remote.", b".fetch") {
            if entry.has_value && !entry.value.is_empty() {
                config
                    .remote_fetches
                    .entry(remote.to_vec())
                    .or_default()
                    .push(entry.value.clone());
            } else {
                // An empty `remote.<name>.fetch` entry resets the refspec list.
                config.remote_fetches.remove(remote);
            }
            continue;
        }
        if is_filter_command_key(&entry.key) {
            // The last value wins, and an empty one disables the filter.
            if entry.has_value && !entry.value.is_empty() {
                config
                    .filters
                    .insert(entry.key.clone(), entry.value.clone());
            } else {
                config.filters.remove(&entry.key);
            }
            continue;
        }
        if let Some(driver) = filter_bool_driver(&entry.key, b".required") {
            if parse_entry_bool(entry)? {
                config.filter_required.insert(driver.to_vec());
            } else {
                config.filter_required.remove(driver);
            }
            continue;
        }
        if let Some(driver) = filter_bool_driver(&entry.key, b".deterministic") {
            if parse_entry_bool(entry)? {
                config.non_deterministic_filters.remove(driver);
            } else {
                config.non_deterministic_filters.insert(driver.to_vec());
            }
            continue;
        }
        let key = ascii_lower(&entry.key);
        if key == b"core.autocrlf" {
            config.autocrlf = parse_entry_autocrlf(entry)?;
        } else if key == b"core.eol" {
            config.eol = parse_eol(&entry.value)?;
        } else if key == b"core.symlinks" {
            config.symlinks = parse_entry_bool(entry)?;
        } else if key == b"core.ignorecase" {
            config.ignorecase = parse_entry_bool(entry)?;
        } else if key == b"user.name" {
            config.name = Some(entry.value.clone());
        } else if key == b"user.email" {
            config.email = Some(entry.value.clone());
        } else if key == b"core.editor" {
            if entry.has_value && !entry.value.is_empty() {
                config.editor = Some(entry.value.clone());
            } else {
                config.editor = None;
            }
        } else if key == b"core.excludesfile" {
            config.excludes_file = optional_config_path(entry)?;
        } else if key == b"core.attributesfile" {
            config.attributes_file = optional_config_path(entry)?;
        } else if key == b"extensions.objectformat" {
            config.object_format = parse_object_format(&entry.value)?;
        } else if key == b"extensions.refstorage" {
            config.ref_storage = parse_ref_storage(&entry.value)?;
        } else if key == b"core.sparsecheckout" {
            config.sparse_checkout = parse_entry_bool(entry)?;
        } else if key == b"extensions.partialclone" {
            if entry.has_value && !entry.value.is_empty() {
                config.partial_clone_remote = Some(entry.value.clone());
            }
        } else if let Some(rest) = key.strip_prefix(b"remote.")
            && let Some(remote_name) = rest.strip_suffix(b".promisor")
            && !remote_name.is_empty()
            && parse_entry_bool(entry)?
            && config.partial_clone_remote.is_none()
        {
            config.partial_clone_remote = Some(remote_name.to_vec());
        } else if key == b"core.worktree" {
            config.worktree = Some(entry.value.clone());
        } else if key == b"core.bare" {
            config.bare = parse_entry_bool(entry)?;
        } else if key == b"lfs.storage" {
            config.lfs_storage = optional_config_path(entry)?;
        } else if key == b"core.hookspath" && entry.origin != b"command line:" {
            config.hooks_path = if entry.value.is_empty() {
                Some(PathBuf::new())
            } else {
                Some(expand_tilde_path(&entry.value)?)
            };
        }
    }
    Ok(config)
}

/// The file keys for every distinct `file:` origin in the config output.
fn config_files(entries: &[ConfigEntry], root: &Path) -> Result<Vec<FileKey>, CliError> {
    let mut files = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let Some(raw_path) = entry.origin.strip_prefix(b"file:") else {
            continue;
        };
        let path = path_from_bytes(raw_path)?;
        let path = if path.is_absolute() {
            path
        } else {
            root.join(path)
        };
        if seen.contains(&path) {
            continue;
        }
        // shortcut: a change in a file reached through include.path whose including file didn't change is seen only when another file changes; upgrade by recording included files too.
        seen.push(path.clone());
        let key = stat_key(&path).map_err(|e| CliError::io(path.as_path(), e))?;
        files.push(key);
    }
    Ok(files)
}

/// The files Git would read configuration from if they existed, plus external
/// Git attribute files (`core.attributesFile` and `<common-dir>/info/attributes`),
/// each with its stat key or an absent marker. `--show-origin` names only files
/// that supplied an entry, so a file missing or empty at the reading is invisible
/// there; keying the candidates makes one appearing later a cache mismatch.
///
/// Returns `(candidates, attributes_file_exists, info_attributes_exists)`.
fn config_candidates(
    exe: &Path,
    git_dir: &Path,
    common_dir: &Path,
    work_tree: &Path,
    config: &GitConfig,
    existing_files: &[FileKey],
) -> (Vec<CandidateFile>, bool, bool) {
    let mut raw: Vec<PathBuf> = Vec::new();
    raw.push(git_dir.join("config.worktree"));
    if let Some(home) = home_dir() {
        raw.push(home.join(".gitconfig"));
    }
    if let Some(xdg_config) = default_config_file("config") {
        raw.push(xdg_config);
    }
    if !system_config_disabled() {
        raw.extend(system_config_paths(exe));
    }
    let mut candidates = Vec::new();
    let mut push_candidate = |path: PathBuf| -> bool {
        if existing_files.iter().any(|f| f.path == path) {
            return true;
        }
        if let Some(existing) = candidates.iter().find(|c: &&CandidateFile| c.path == path) {
            return existing.key.is_some();
        }
        let key = stat_key(&path).ok();
        let exists = key.is_some();
        candidates.push(CandidateFile { path, key });
        exists
    };
    for path in raw {
        let _ = push_candidate(path);
    }
    let attributes_file_exists = config
        .attributes_file
        .as_ref()
        .is_some_and(|file| push_candidate(work_tree.join(file)));
    let info_attributes_exists = push_candidate(common_dir.join("info").join("attributes"));
    (candidates, attributes_file_exists, info_attributes_exists)
}

/// Whether Git skips the system-wide configuration file. An unparseable
/// value counts as unset so the system candidates stay keyed.
fn system_config_disabled() -> bool {
    pqvcs_cli_core::env::var_os("GIT_CONFIG_NOSYSTEM")
        .and_then(|value| parse_bool(value.as_encoded_bytes()).ok())
        .unwrap_or(false)
}

/// The system-wide configuration paths Git may read. Unix builds read
/// `/etc/gitconfig` unless compiled for a different sysconfdir, so the
/// install root derived from the binary covers custom prefixes; Git for
/// Windows reads `<install>/etc/gitconfig`.
fn system_config_paths(exe: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    #[cfg(unix)]
    paths.push(PathBuf::from("/etc/gitconfig"));
    let mut root = exe.parent();
    while let Some(dir) = root {
        let install_component = dir.file_name().is_some_and(|name| {
            matches!(
                ascii_lower(name.as_encoded_bytes()).as_slice(),
                b"bin" | b"cmd" | b"mingw64" | b"mingw32" | b"ucrt64" | b"clang64" | b"clangarm64"
            )
        });
        if !install_component {
            break;
        }
        root = dir.parent();
    }
    if let Some(dir) = root {
        #[cfg(unix)]
        let skip_prefix_etc = dir == Path::new("/")
            || (dir == Path::new("/usr") && !Path::new("/usr/etc/gitconfig").exists());
        #[cfg(not(unix))]
        let skip_prefix_etc = false;
        if !skip_prefix_etc {
            paths.push(dir.join("etc").join("gitconfig"));
        }
    }
    paths
}

/// An environment variable's raw bytes, keeping unset distinct from empty.
fn env_bytes(name: &str) -> Option<Vec<u8>> {
    pqvcs_cli_core::env::var_os(name).map(|value| value.as_encoded_bytes().to_vec())
}

/// The file's size and modification time in nanoseconds since the Unix epoch.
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

/// Parses one Boolean-valued config entry. A key written without `=` is
/// true, while an explicitly empty value follows Git's normal false rules.
fn parse_entry_bool(entry: &ConfigEntry) -> Result<bool, CliError> {
    if entry.has_value {
        parse_bool(&entry.value)
    } else {
        Ok(true)
    }
}

/// Parses Git's Boolean syntax: an explicitly empty value is false, words
/// are case-insensitive, and a number is true when nonzero.
#[doc(hidden)]
pub fn parse_bool(value: &[u8]) -> Result<bool, CliError> {
    if value.is_empty() {
        return Ok(false);
    }
    let lower = ascii_lower(value);
    match lower.as_slice() {
        b"true" | b"yes" | b"on" => Ok(true),
        b"false" | b"no" | b"off" => Ok(false),
        _ => std::str::from_utf8(&lower)
            .ok()
            .and_then(|text| text.parse::<i64>().ok())
            .map(|number| number != 0)
            .ok_or(CliError::GitData("invalid Git boolean setting")),
    }
}

/// Parses one `core.autocrlf` entry, including the no-`=` Boolean form.
#[doc(hidden)]
pub fn parse_entry_autocrlf(entry: &ConfigEntry) -> Result<AutoCrlf, CliError> {
    if entry.has_value && ascii_lower(&entry.value) == b"input" {
        return Ok(AutoCrlf::Input);
    }
    match parse_entry_bool(entry)? {
        true => Ok(AutoCrlf::True),
        false => Ok(AutoCrlf::False),
    }
}

/// Parses `core.eol`.
fn parse_eol(value: &[u8]) -> Result<Eol, CliError> {
    match ascii_lower(value).as_slice() {
        b"native" => Ok(Eol::Native),
        b"lf" => Ok(Eol::Lf),
        b"crlf" => Ok(Eol::Crlf),
        _ => Err(CliError::GitData("invalid core.eol")),
    }
}

/// Parses `extensions.objectFormat`.
fn parse_object_format(value: &[u8]) -> Result<ObjectFormat, CliError> {
    match ascii_lower(value).as_slice() {
        b"sha1" => Ok(ObjectFormat::Sha1),
        b"sha256" => Ok(ObjectFormat::Sha256),
        _ => Err(CliError::GitData("invalid extensions.objectFormat")),
    }
}

/// Parses `extensions.refStorage`.
fn parse_ref_storage(value: &[u8]) -> Result<RefStorage, CliError> {
    match ascii_lower(value).as_slice() {
        b"files" => Ok(RefStorage::Files),
        b"reftable" => Ok(RefStorage::Reftable),
        _ => Err(CliError::GitData("invalid extensions.refStorage")),
    }
}

/// ASCII-lowercases a key or enum value.
fn ascii_lower(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b.to_ascii_lowercase()).collect()
}

/// Extracts the case-sensitive `<name>` subsection from a `<section>.<name>.<var>`
/// key where `<section>` and `<var>` are matched ASCII-case-insensitively.
fn subsection_key<'a>(key: &'a [u8], prefix: &[u8], suffix: &[u8]) -> Option<&'a [u8]> {
    let min_len = prefix.len().saturating_add(suffix.len());
    if key.len() <= min_len {
        return None;
    }
    let (head, rest) = key.split_at_checked(prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let name_len = rest.len().checked_sub(suffix.len())?;
    let (name, tail) = rest.split_at_checked(name_len)?;
    if name.is_empty() || !tail.eq_ignore_ascii_case(suffix) {
        return None;
    }
    Some(name)
}

/// Whether `key` names a `filter.<name>.clean`, `.smudge`, or `.process`
/// command, preserving the case-sensitive `<name>` subsection.
fn is_filter_command_key(key: &[u8]) -> bool {
    if key.contains(&b'=') {
        return false;
    }
    let Some(rest) = key.strip_prefix(b"filter.") else {
        return false;
    };
    let name = rest
        .strip_suffix(b".clean")
        .or_else(|| rest.strip_suffix(b".smudge"))
        .or_else(|| rest.strip_suffix(b".process"));
    name.is_some_and(|name| !name.is_empty())
}

/// Extracts the case-sensitive `<name>` subsection from a `filter.<name><suffix>`
/// boolean key.
fn filter_bool_driver<'a>(key: &'a [u8], suffix: &[u8]) -> Option<&'a [u8]> {
    if key.contains(&b'=') {
        return None;
    }
    let rest = key.strip_prefix(b"filter.")?;
    let name = rest.strip_suffix(suffix)?;
    (!name.is_empty()).then_some(name)
}

/// Verifies that `common_dir` is a real local directory and `common_dir/config`
/// is a bounded regular file (refusing missing `config` when `require_exists`
/// is true, i.e., for an already-colocated repository or linked worktree).
#[doc(hidden)]
pub fn check_repo_config_regular(common_dir: &Path, require_exists: bool) -> Result<(), CliError> {
    super::colocate::validate_git_dir(common_dir)?;
    let path = common_dir.join("config");
    match read_bounded(&path, MAX_GIT_CONFIG_BYTES) {
        Ok(BoundedFile::Bytes(_)) => Ok(()),
        Ok(BoundedFile::NotFound) if !require_exists => Ok(()),
        Ok(BoundedFile::NotFound) => Err(CliError::GitData(".git/config is missing")),
        Ok(BoundedFile::NotRegular) => Err(CliError::GitData(".git/config is not a regular file")),
        Ok(BoundedFile::TooLarge) => Err(CliError::GitData(".git/config exceeds size limit")),
        Err(source) => Err(CliError::io(path.as_path(), source)),
    }
}
