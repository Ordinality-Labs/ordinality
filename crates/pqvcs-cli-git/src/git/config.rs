//! Git settings used by the bridge.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::binary::{Git, Unavailable};
use super::MAX_GIT_CONFIG_BYTES;
use pqvcs_cli_core::display::escape_ascii;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;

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
    /// The repository's Git object ID format.
    pub object_format: ObjectFormat,
    /// The ref storage backend.
    pub ref_storage: RefStorage,
    /// Whether sparse checkout is enabled in Git config.
    pub sparse_checkout: bool,
    /// The explicit work tree setting, if present.
    pub worktree: Option<Vec<u8>>,
    /// Whether Git considers the repository bare.
    pub bare: bool,
    /// Configured `filter.<name>.clean`, `filter.<name>.smudge`, and
    /// `filter.<name>.process` commands, keyed by the exact config key.
    pub filters: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Configured `lfs.storage` directory, if set.
    pub lfs_storage: Option<PathBuf>,
    /// Configured `core.hooksPath` from Git config files (excluding internal
    /// `-c` overrides). `None` means unset; `Some(empty)` means explicitly
    /// disabled.
    pub hooks_path: Option<PathBuf>,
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

/// Finds a supported Git binary and reads the repository's effective Git
/// configuration while validating `config-cache` at most once.
pub fn find_and_read(repo: &Repo) -> Result<FoundGitConfig, CliError> {
    find_and_read_inner(repo, true)
}

/// Like [`find_and_read`], but strictly read-only: reuses a valid `config-cache`
/// without writing to `.ord/` on cache miss.
pub fn find_and_read_read_only(repo: &Repo) -> Result<FoundGitConfig, CliError> {
    find_and_read_inner(repo, false)
}

fn find_and_read_inner(repo: &Repo, write_cache_on_miss: bool) -> Result<FoundGitConfig, CliError> {
    let Ok(root) = std::path::absolute(repo.root()) else {
        return Ok(FoundGitConfig::Unavailable(Unavailable(
            "repository root unavailable",
        )));
    };
    let cache_path = repo.dir().join("git").join("config-cache");
    if let Some((git, config)) = validate_warm_cache(&root, &cache_path, true)? {
        return Ok(FoundGitConfig::Ready(git, Box::new(config)));
    }
    let Some(exe) = super::binary::selected_executable() else {
        return Ok(FoundGitConfig::Unavailable(Unavailable("git not found")));
    };
    let binary = if write_cache_on_miss {
        Some(stat_key(&exe).map_err(|e| io_err(&exe, e))?)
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
        _ => read_uncached(&git)?,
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
    let cache_path = repo.dir().join("git").join("config-cache");
    let binary = stat_key(git.exe()).map_err(|e| io_err(git.exe(), e))?;
    if let Some(cache) = read_cache(&cache_path) {
        if cache.version == git.version() && cache_key_matches(&cache, &binary) {
            super::colocate::validate_supported_layout(&cache.config)?;
            return Ok(cache.config);
        }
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
    let probed = probe_uncached_with_binary(git, repo.root(), binary, check_discovery)?;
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

/// Probes Git discovery and effective configuration without reading or writing
/// `.ord/git/config-cache`, returning the full cache payload for later reuse.
pub(crate) fn probe_uncached(git: &Git, root: &Path) -> Result<ProbedConfig, CliError> {
    let binary = stat_key(git.exe()).map_err(|e| io_err(git.exe(), e))?;
    probe_uncached_with_binary(git, root, binary, true)
}

fn probe_uncached_with_binary(
    git: &Git,
    root: &Path,
    binary: FileKey,
    check_discovery: bool,
) -> Result<ProbedConfig, CliError> {
    // Refuse non-regular or oversized `.git/config` before invoking Git, which
    // would otherwise block indefinitely on a FIFO or read unbounded config.
    check_repo_config_regular(git.git_dir(), super::colocate::is_colocated_at(root))?;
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
    let candidates = config_candidates(git.exe(), &files);
    let config = effective_config(&entries)?;
    super::colocate::validate_supported_layout(&config)?;
    Ok(ProbedConfig {
        cache: Cache {
            version,
            binary,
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
    let cache_path = repo.dir().join("git").join("config-cache");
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
    cache_key_matches(&cache, &binary).then_some(cache.version)
}

/// Reads a still-valid cached Git handle and configuration without starting
/// Git or scanning `$PATH`. The cache ties its version and executable path to
/// the recorded executable-selection environment and binary file key, so an
/// unchanged environment, binary, and configuration inputs validate both the
/// binary and its configuration in one pass. Returns `Ok(None)` when anything
/// does not match; the caller can then fall back to [`find_and_read`] or
/// [`read`]. Fails closed if `.git` is invalid or the cached configuration
/// describes an unsupported layout.
#[cfg(test)]
pub(crate) fn read_cache_valid(repo: &Repo) -> Result<Option<(Git, GitConfig)>, CliError> {
    super::colocate::validate_dot_git(repo.root())?;
    read_cache_valid_after_dot_git_check(repo)
}

/// Like [`read_cache_valid`], for callers that already validated `.git` via
/// [`crate::BridgeContext`].
pub(crate) fn read_cache_valid_after_dot_git_check(
    repo: &Repo,
) -> Result<Option<(Git, GitConfig)>, CliError> {
    let Ok(root) = std::path::absolute(repo.root()) else {
        return Ok(None);
    };
    let cache_path = repo.dir().join("git").join("config-cache");
    validate_warm_cache(&root, &cache_path, false)
}

/// Validates a warm `config-cache` directly against `cache.binary.path` and
/// the recorded executable-selection environment without calling
/// `binary::selected_executable()`. On a hit, seeds both `VERIFIED_VERSIONS`
/// and `SELECTED_EXECUTABLES` and returns `(Git, GitConfig)`.
fn validate_warm_cache(
    root: &Path,
    cache_path: &Path,
    check_git_dir: bool,
) -> Result<Option<(Git, GitConfig)>, CliError> {
    let Some(cache) = read_cache(cache_path) else {
        return Ok(None);
    };
    if !executable_env_matches(&cache) {
        return Ok(None);
    }
    let Ok(binary) = stat_key(&cache.binary.path) else {
        return Ok(None);
    };
    if !cache_key_matches(&cache, &binary) {
        return Ok(None);
    }
    let Some(git) =
        Git::from_cached_version(root.to_path_buf(), cache.binary.path.clone(), cache.version)
    else {
        return Ok(None);
    };
    super::binary::cache_selected_executable(cache.binary.path);
    if check_git_dir {
        super::colocate::validate_git_dir(git.git_dir())?;
    }
    super::colocate::validate_supported_layout(&cache.config)?;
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
    let cache_path = repo.dir().join("git").join("config-cache");
    let Some(cache) = read_cache(&cache_path) else {
        return Ok(None);
    };
    let Ok(binary) = stat_key(&cache.binary.path) else {
        return Ok(None);
    };
    if !config_inputs_match(&cache, &binary) {
        return Ok(None);
    }
    super::colocate::validate_supported_layout(&cache.config)?;
    Ok(Some(cache.config))
}

/// Whether the environment variables that select the Git executable still
/// match the values recorded in `cache`.
fn executable_env_matches(cache: &Cache) -> bool {
    cache.ord_git == super::binary::effective_ord_git_bytes()
        && cache.path == env_bytes("PATH")
        && cache.pathext == env_bytes("PATHEXT")
        && cache.msystem == env_bytes("MSYSTEM")
}

/// Whether the recorded binary, configuration files/candidates, and
/// configuration-selection environment variables still match `cache`.
fn config_inputs_match(cache: &Cache, binary: &FileKey) -> bool {
    let environment_matches = cache.home == env_bytes("HOME")
        && cache.xdg_config_home == env_bytes("XDG_CONFIG_HOME")
        && cache.git_config_nosystem == env_bytes("GIT_CONFIG_NOSYSTEM")
        && cache.userprofile == env_bytes("USERPROFILE");
    if !environment_matches || cache.binary != *binary {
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

/// Whether the non-version parts of a cache key still match the filesystem
/// and the environment that chooses Git's executable and configuration files.
fn cache_key_matches(cache: &Cache, binary: &FileKey) -> bool {
    executable_env_matches(cache) && config_inputs_match(cache, binary)
}

/// Reads the effective Git configuration without a Repository or its cache,
/// for checks that run before `.ord` exists. Like a fresh [`read`], it first
/// lets Git discover the repository itself, so its ownership check can
/// refuse a repository owned by someone else before any repository-controlled
/// configuration is processed.
pub fn read_uncached(git: &Git) -> Result<GitConfig, CliError> {
    check_repo_config_regular(
        git.git_dir(),
        super::colocate::is_colocated_at(git.work_tree()),
    )?;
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
    let config = effective_config(&parse_config_output(&output)?)?;
    super::colocate::validate_supported_layout(&config)?;
    Ok(config)
}

/// One NUL-terminated origin/key/value pair in `git config -z` output.
#[derive(Debug)]
struct ConfigEntry {
    origin: Vec<u8>,
    key: Vec<u8>,
    value: Vec<u8>,
    has_value: bool,
}

/// One file whose identity keys a cached Git configuration reading.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileKey {
    path: PathBuf,
    size: u64,
    mtime_ns: u128,
}

/// One configuration file Git would read if it existed, with its stat key
/// when it existed at the reading and an absent marker when it did not.
#[derive(Debug)]
struct CandidateFile {
    path: PathBuf,
    key: Option<FileKey>,
}

/// The serialized configuration cache.
#[derive(Debug)]
struct Cache {
    version: (u32, u32, u32),
    binary: FileKey,
    files: Vec<FileKey>,
    candidates: Vec<CandidateFile>,
    home: Option<Vec<u8>>,
    xdg_config_home: Option<Vec<u8>>,
    git_config_nosystem: Option<Vec<u8>>,
    userprofile: Option<Vec<u8>>,
    ord_git: Option<Vec<u8>>,
    path: Option<Vec<u8>>,
    pathext: Option<Vec<u8>>,
    msystem: Option<Vec<u8>>,
    config: GitConfig,
}

/// Parses `git config -z --list --show-origin` output.
fn parse_config_output(output: &[u8]) -> Result<Vec<ConfigEntry>, CliError> {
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
fn effective_config(entries: &[ConfigEntry]) -> Result<GitConfig, CliError> {
    let mut config = GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        editor: None,
        excludes_file: default_config_file("ignore"),
        attributes_file: default_config_file("attributes"),
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout: false,
        worktree: None,
        bare: false,
        filters: BTreeMap::new(),
        lfs_storage: None,
        hooks_path: None,
    };
    for entry in entries {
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
        let key = stat_key(&path).map_err(|e| io_err(&path, e))?;
        files.push(key);
    }
    Ok(files)
}

/// The files Git would read configuration from if they existed, each with
/// its stat key or an absent marker. `--show-origin` names only files that
/// supplied an entry, so a file missing or empty at the reading is invisible
/// there; keying the candidates makes one appearing later a cache mismatch.
fn config_candidates(exe: &Path, existing_files: &[FileKey]) -> Vec<CandidateFile> {
    let mut raw: Vec<PathBuf> = Vec::new();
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
    for path in raw {
        if existing_files.iter().any(|f| f.path == path)
            || candidates.iter().any(|c: &CandidateFile| c.path == path)
        {
            continue;
        }
        let key = stat_key(&path).ok();
        candidates.push(CandidateFile { path, key });
    }
    candidates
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
        paths.push(dir.join("etc").join("gitconfig"));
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
fn parse_bool(value: &[u8]) -> Result<bool, CliError> {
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
fn parse_entry_autocrlf(entry: &ConfigEntry) -> Result<AutoCrlf, CliError> {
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

/// The default global config-data file named by git-config(1).
fn default_config_file(name: &str) -> Option<PathBuf> {
    if let Some(xdg) =
        pqvcs_cli_core::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty())
    {
        return Some(PathBuf::from(xdg).join("git").join(name));
    }
    home_dir().map(|home| home.join(".config").join("git").join(name))
}

/// Parses a pathname-valued setting. As in Git, an empty value disables the
/// setting rather than naming the current directory.
fn optional_config_path(entry: &ConfigEntry) -> Result<Option<PathBuf>, CliError> {
    if entry.value.is_empty() {
        Ok(None)
    } else {
        expand_tilde_path(&entry.value).map(Some)
    }
}

/// Expands a leading `~/` in a configured path and converts it to a host path.
fn expand_tilde_path(bytes: &[u8]) -> Result<PathBuf, CliError> {
    if bytes == b"~" {
        if let Some(home) = home_dir() {
            return Ok(home);
        }
    }
    let rest = bytes
        .strip_prefix(b"~/")
        .or_else(|| bytes.strip_prefix(b"~\\"));
    if let (Some(rest), Some(mut home)) = (rest, home_dir()) {
        if !rest.is_empty() {
            home.push(path_from_bytes(rest)?);
        }
        return Ok(home);
    }
    path_from_bytes(bytes)
}

/// The user's home directory for Git's default config paths.
fn home_dir() -> Option<PathBuf> {
    pqvcs_cli_core::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .or_else(|| pqvcs_cli_core::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
        .map(PathBuf::from)
}

/// Converts Git's bytes to a path. Unix paths are byte-exact; Windows paths
/// must be valid UTF-8 because Windows OS strings are Unicode.
fn path_from_bytes(bytes: &[u8]) -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|_| CliError::GitData("non-UTF-8 Git path"))
    }
}

/// Verifies that `git_dir` is a real local directory and `.git/config` is a
/// bounded regular file (refusing missing `.git/config` when `require_exists`
/// is true, i.e., for an already-colocated repository).
pub(crate) fn check_repo_config_regular(
    git_dir: &Path,
    require_exists: bool,
) -> Result<(), CliError> {
    super::colocate::validate_git_dir(git_dir)?;
    let path = git_dir.join("config");
    match read_bounded(&path, MAX_GIT_CONFIG_BYTES) {
        Ok(BoundedFile::Bytes(_)) => Ok(()),
        Ok(BoundedFile::NotFound) if !require_exists => Ok(()),
        Ok(BoundedFile::NotFound) => Err(CliError::GitData(".git/config is missing")),
        Ok(BoundedFile::NotRegular) => Err(CliError::GitData(".git/config is not a regular file")),
        Ok(BoundedFile::TooLarge) => Err(CliError::GitData(".git/config exceeds size limit")),
        Err(source) => Err(io_err(&path, source)),
    }
}

fn read_cache(path: &Path) -> Option<Cache> {
    let BoundedFile::Bytes(bytes) = read_bounded(path, MAX_GIT_CONFIG_BYTES).ok()? else {
        return None;
    };
    parse_cache(&bytes)
}

/// Writes the cache deterministically as `key = value` lines.
fn write_cache(path: &Path, cache: &Cache) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    }
    let mut file = File::create(path).map_err(|e| io_err(path, e))?;
    file.write_all(render_cache(cache).as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err(path, e))
}

/// Renders the cache. Arbitrary bytes use `display::escape_ascii`, so the text
/// is printable ASCII even when a path or identity is not.
fn render_cache(cache: &Cache) -> String {
    let mut out = String::new();
    line(&mut out, "format", "4");
    line(
        &mut out,
        "version",
        &format!(
            "{}.{}.{}",
            cache.version.0, cache.version.1, cache.version.2
        ),
    );
    line(&mut out, "binary", &render_file_key(&cache.binary));
    line(
        &mut out,
        "autocrlf",
        match cache.config.autocrlf {
            AutoCrlf::False => "false",
            AutoCrlf::True => "true",
            AutoCrlf::Input => "input",
        },
    );
    line(
        &mut out,
        "eol",
        match cache.config.eol {
            Eol::Native => "native",
            Eol::Lf => "lf",
            Eol::Crlf => "crlf",
        },
    );
    line(&mut out, "symlinks", bool_text(cache.config.symlinks));
    line(&mut out, "ignorecase", bool_text(cache.config.ignorecase));
    line(&mut out, "name", &render_option_bytes(&cache.config.name));
    line(&mut out, "email", &render_option_bytes(&cache.config.email));
    line(
        &mut out,
        "editor",
        &render_option_bytes(&cache.config.editor),
    );
    line(
        &mut out,
        "excludes_file",
        &render_option_path(&cache.config.excludes_file),
    );
    line(
        &mut out,
        "attributes_file",
        &render_option_path(&cache.config.attributes_file),
    );
    line(
        &mut out,
        "object_format",
        match cache.config.object_format {
            ObjectFormat::Sha1 => "sha1",
            ObjectFormat::Sha256 => "sha256",
        },
    );
    line(
        &mut out,
        "ref_storage",
        match cache.config.ref_storage {
            RefStorage::Files => "files",
            RefStorage::Reftable => "reftable",
        },
    );
    line(
        &mut out,
        "sparse_checkout",
        bool_text(cache.config.sparse_checkout),
    );
    line(
        &mut out,
        "worktree",
        &render_option_bytes(&cache.config.worktree),
    );
    line(&mut out, "bare", bool_text(cache.config.bare));
    line(
        &mut out,
        "lfs_storage",
        &render_option_path(&cache.config.lfs_storage),
    );
    line(
        &mut out,
        "hooks_path",
        &render_option_path(&cache.config.hooks_path),
    );
    for (key, command) in &cache.config.filters {
        line(
            &mut out,
            "filter",
            &format!("{}={}", escape_ascii(key), escape_ascii(command)),
        );
    }
    line(&mut out, "home", &render_option_bytes(&cache.home));
    line(
        &mut out,
        "xdg_config_home",
        &render_option_bytes(&cache.xdg_config_home),
    );
    line(
        &mut out,
        "git_config_nosystem",
        &render_option_bytes(&cache.git_config_nosystem),
    );
    line(
        &mut out,
        "userprofile",
        &render_option_bytes(&cache.userprofile),
    );
    line(&mut out, "ord_git", &render_option_bytes(&cache.ord_git));
    line(&mut out, "path", &render_option_bytes(&cache.path));
    line(&mut out, "pathext", &render_option_bytes(&cache.pathext));
    line(&mut out, "msystem", &render_option_bytes(&cache.msystem));
    for file in &cache.files {
        line(&mut out, "file", &render_file_key(file));
    }
    for candidate in &cache.candidates {
        line(&mut out, "candidate", &render_candidate(candidate));
    }
    out
}

/// Appends one `key = value` line.
fn line(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str(" = ");
    out.push_str(value);
    out.push('\n');
}

/// Renders a Boolean cache value.
fn bool_text(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

/// Renders optional raw bytes without ambiguity for an empty or `-` value.
fn render_option_bytes(value: &Option<Vec<u8>>) -> String {
    match value {
        Some(bytes) => format!("some {}", escape_ascii(bytes)),
        None => "none".to_owned(),
    }
}

/// Renders an optional path byte-wise.
fn render_option_path(value: &Option<PathBuf>) -> String {
    match value {
        Some(path) => format!("some {}", escape_ascii(path.as_os_str().as_encoded_bytes())),
        None => "none".to_owned(),
    }
}

/// Renders a file key in the design's `file = size mtime path` form.
fn render_file_key(file: &FileKey) -> String {
    format!(
        "{} {} {}",
        file.size,
        file.mtime_ns,
        escape_ascii(file.path.as_os_str().as_encoded_bytes())
    )
}

/// Renders one candidate file as `present <size> <mtime> <path>` or
/// `absent <path>`.
fn render_candidate(candidate: &CandidateFile) -> String {
    match &candidate.key {
        Some(key) => format!("present {}", render_file_key(key)),
        None => format!(
            "absent {}",
            escape_ascii(candidate.path.as_os_str().as_encoded_bytes())
        ),
    }
}

/// Parses a cache file. Anything unexpected makes the whole cache invalid.
fn parse_cache(bytes: &[u8]) -> Option<Cache> {
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n')?;
    let mut format = None;
    let mut version = None;
    let mut binary = None;
    let mut autocrlf = None;
    let mut eol = None;
    let mut symlinks = None;
    let mut ignorecase = None;
    let mut name = None;
    let mut email = None;
    let mut editor = None;
    let mut excludes_file = None;
    let mut attributes_file = None;
    let mut object_format = None;
    let mut ref_storage = None;
    let mut sparse_checkout = None;
    let mut worktree = None;
    let mut bare = None;
    let mut lfs_storage = None;
    let mut hooks_path = None;
    let mut home = None;
    let mut xdg_config_home = None;
    let mut git_config_nosystem = None;
    let mut userprofile = None;
    let mut ord_git = None;
    let mut path = None;
    let mut pathext = None;
    let mut msystem = None;
    let mut files = Vec::new();
    let mut candidates = Vec::new();
    let mut filters = BTreeMap::new();

    for text_line in body.split('\n') {
        let (key, value) = text_line.split_once(" = ")?;
        match key {
            "format" => set_once(&mut format, parse_exact_bool_or_u64(value, "4")?)?,
            "version" => set_once(&mut version, parse_cache_version(value)?)?,
            "binary" => set_once(&mut binary, parse_file_key(value)?)?,
            "autocrlf" => set_once(&mut autocrlf, parse_cache_autocrlf(value)?)?,
            "eol" => set_once(&mut eol, parse_cache_eol(value)?)?,
            "symlinks" => set_once(&mut symlinks, parse_cache_bool(value)?)?,
            "ignorecase" => set_once(&mut ignorecase, parse_cache_bool(value)?)?,
            "name" => set_once(&mut name, parse_option_bytes(value)?)?,
            "email" => set_once(&mut email, parse_option_bytes(value)?)?,
            "editor" => set_once(&mut editor, parse_option_bytes(value)?)?,
            "excludes_file" => set_once(&mut excludes_file, parse_option_path(value)?)?,
            "attributes_file" => set_once(&mut attributes_file, parse_option_path(value)?)?,
            "object_format" => set_once(&mut object_format, parse_cache_object_format(value)?)?,
            "ref_storage" => set_once(&mut ref_storage, parse_cache_ref_storage(value)?)?,
            "sparse_checkout" => set_once(&mut sparse_checkout, parse_cache_bool(value)?)?,
            "worktree" => set_once(&mut worktree, parse_option_bytes(value)?)?,
            "bare" => set_once(&mut bare, parse_cache_bool(value)?)?,
            "lfs_storage" => set_once(&mut lfs_storage, parse_option_path(value)?)?,
            "hooks_path" => set_once(&mut hooks_path, parse_option_path(value)?)?,
            "home" => set_once(&mut home, parse_option_bytes(value)?)?,
            "xdg_config_home" => set_once(&mut xdg_config_home, parse_option_bytes(value)?)?,
            "git_config_nosystem" => {
                set_once(&mut git_config_nosystem, parse_option_bytes(value)?)?
            }
            "userprofile" => set_once(&mut userprofile, parse_option_bytes(value)?)?,
            "ord_git" => set_once(&mut ord_git, parse_option_bytes(value)?)?,
            "path" => set_once(&mut path, parse_option_bytes(value)?)?,
            "pathext" => set_once(&mut pathext, parse_option_bytes(value)?)?,
            "msystem" => set_once(&mut msystem, parse_option_bytes(value)?)?,
            "file" => files.push(parse_file_key(value)?),
            "candidate" => candidates.push(parse_candidate(value)?),
            "filter" => {
                let (filter_key, filter_cmd) = parse_filter_entry(value)?;
                filters.insert(filter_key, filter_cmd);
            }
            _ => return None,
        }
    }
    if format != Some(1) {
        return None;
    }
    Some(Cache {
        version: version?,
        binary: binary?,
        files,
        candidates,
        home: home?,
        xdg_config_home: xdg_config_home?,
        git_config_nosystem: git_config_nosystem?,
        userprofile: userprofile?,
        ord_git: ord_git?,
        path: path?,
        pathext: pathext?,
        msystem: msystem?,
        config: GitConfig {
            autocrlf: autocrlf?,
            eol: eol?,
            symlinks: symlinks?,
            ignorecase: ignorecase?,
            name: name?,
            email: email?,
            editor: editor?,
            excludes_file: excludes_file?,
            attributes_file: attributes_file?,
            object_format: object_format?,
            ref_storage: ref_storage?,
            sparse_checkout: sparse_checkout?,
            worktree: worktree?,
            bare: bare?,
            filters,
            lfs_storage: lfs_storage?,
            hooks_path: hooks_path?,
        },
    })
}

/// Sets an optional cache field once.
fn set_once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    if slot.replace(value).is_some() {
        return None;
    }
    Some(())
}

/// Parses the cache format marker as either text `1` or nothing.
fn parse_exact_bool_or_u64(value: &str, expected: &str) -> Option<u64> {
    if value == expected {
        Some(1)
    } else {
        None
    }
}

/// Parses a cached version triplet.
fn parse_cache_version(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split('.');
    let major = parse_u32(parts.next()?)?;
    let minor = parse_u32(parts.next()?)?;
    let patch = parse_u32(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Parses a decimal `u32` with digits only.
fn parse_u32(value: &str) -> Option<u32> {
    (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

/// Parses a strict cache Boolean.
fn parse_cache_bool(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Parses a cached autocrlf value.
fn parse_cache_autocrlf(value: &str) -> Option<AutoCrlf> {
    match value {
        "false" => Some(AutoCrlf::False),
        "true" => Some(AutoCrlf::True),
        "input" => Some(AutoCrlf::Input),
        _ => None,
    }
}

/// Parses a cached EOL value.
fn parse_cache_eol(value: &str) -> Option<Eol> {
    match value {
        "native" => Some(Eol::Native),
        "lf" => Some(Eol::Lf),
        "crlf" => Some(Eol::Crlf),
        _ => None,
    }
}

/// Parses a cached object format.
fn parse_cache_object_format(value: &str) -> Option<ObjectFormat> {
    match value {
        "sha1" => Some(ObjectFormat::Sha1),
        "sha256" => Some(ObjectFormat::Sha256),
        _ => None,
    }
}

/// Parses a cached ref storage value.
fn parse_cache_ref_storage(value: &str) -> Option<RefStorage> {
    match value {
        "files" => Some(RefStorage::Files),
        "reftable" => Some(RefStorage::Reftable),
        _ => None,
    }
}

/// Parses optional escaped bytes.
fn parse_option_bytes(value: &str) -> Option<Option<Vec<u8>>> {
    if value == "none" {
        return Some(None);
    }
    let escaped = value.strip_prefix("some ")?;
    unescape(escaped.as_bytes()).map(Some)
}

/// Parses an optional escaped path.
fn parse_option_path(value: &str) -> Option<Option<PathBuf>> {
    match parse_option_bytes(value)? {
        Some(bytes) => path_from_bytes(&bytes).ok().map(Some),
        None => Some(None),
    }
}

/// Parses `<size> <mtime ns> <escaped path>`.
fn parse_file_key(value: &str) -> Option<FileKey> {
    let (size, rest) = value.split_once(' ')?;
    let (mtime_ns, escaped_path) = rest.split_once(' ')?;
    let bytes = unescape(escaped_path.as_bytes())?;
    Some(FileKey {
        path: path_from_bytes(&bytes).ok()?,
        size: size.parse().ok()?,
        mtime_ns: mtime_ns.parse().ok()?,
    })
}

/// Parses `present <size> <mtime ns> <escaped path>` or `absent <escaped path>`.
fn parse_candidate(value: &str) -> Option<CandidateFile> {
    if let Some(rest) = value.strip_prefix("present ") {
        let key = parse_file_key(rest)?;
        return Some(CandidateFile {
            path: key.path.clone(),
            key: Some(key),
        });
    }
    let escaped = value.strip_prefix("absent ")?;
    let bytes = unescape(escaped.as_bytes())?;
    Some(CandidateFile {
        path: path_from_bytes(&bytes).ok()?,
        key: None,
    })
}

/// Parses `<escaped filter key>=<escaped filter command>`.
fn parse_filter_entry(value: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (raw_key, raw_cmd) = value.split_once('=')?;
    let key = unescape(raw_key.as_bytes())?;
    let cmd = unescape(raw_cmd.as_bytes())?;
    if !is_filter_command_key(&key) || cmd.is_empty() {
        return None;
    }
    Some((key, cmd))
}

/// Decodes the exact escaping produced by `display::escape_ascii`.
fn unescape(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut input = bytes.iter().copied();
    while let Some(byte) = input.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        match input.next()? {
            b'\\' => out.push(b'\\'),
            b'x' => {
                let high = input.next()?;
                let low = input.next()?;
                out.push(hex_pair(high, low)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Parses two hexadecimal digits as one byte.
fn hex_pair(high: u8, low: u8) -> Option<u8> {
    let pair = [high, low];
    let text = std::str::from_utf8(&pair).ok()?;
    u8::from_str_radix(text, 16).ok()
}

/// A path-based I/O error in this module.
fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests;
