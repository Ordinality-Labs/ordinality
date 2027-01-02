//! Path and home-directory resolution helpers for Git configuration files.

use std::path::{Path, PathBuf};

use pqvcs_cli_core::CliError;

use super::super::binary::{Git, GitHooksPath};
use super::parse::{ascii_lower, parse_bool};
use super::{ConfigEntry, GitConfig};

/// Returns `true` when a `core.hooksPath` value still contains Git
/// path-interpolation syntax (`~`, `~user/`, `%(prefix)/`, or `%(prefix)\`)
/// that [`expand_tilde_path`] does not resolve.
pub(crate) fn hooks_path_needs_git_expansion(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    bytes.starts_with(b"~") || bytes.starts_with(b"%(prefix)/") || bytes.starts_with(b"%(prefix)\\")
}

/// Resolves interpolated `core.hooksPath` values once via
/// `git config --path -z --get core.hooksPath` (without repeating discovery).
pub(super) fn resolve_interpolated_hooks_path(git: &Git, config: &mut GitConfig) {
    let needs_expansion = config
        .hooks_path
        .as_deref()
        .is_some_and(hooks_path_needs_git_expansion);
    if !needs_expansion {
        return;
    }
    match git.read_hooks_path_without_discovery() {
        Ok(GitHooksPath::Unset) => config.hooks_path = None,
        Ok(GitHooksPath::Disabled) => config.hooks_path = Some(PathBuf::new()),
        Ok(GitHooksPath::Custom(path)) => config.hooks_path = Some(path),
        Err(_) => {}
    }
}

/// Matches `git config --show-origin` `file:` origins against the repository's
/// local `<common_dir>/config` file.
pub(super) struct LocalConfigMatcher<'a> {
    root: &'a Path,
    local_config: PathBuf,
    local_config_canon: Option<Option<PathBuf>>,
}

impl<'a> LocalConfigMatcher<'a> {
    pub(super) fn new(root: &'a Path, common_dir: &Path) -> Self {
        Self {
            root,
            local_config: common_dir.join("config"),
            local_config_canon: None,
        }
    }

    pub(super) fn matches(&mut self, origin: &[u8]) -> bool {
        let Some(raw_path) = origin.strip_prefix(b"file:") else {
            return false;
        };
        let Ok(path) = path_from_bytes(raw_path) else {
            return false;
        };
        let resolved = if path.is_absolute() {
            path
        } else {
            self.root.join(path)
        };
        if resolved == self.local_config {
            return true;
        }
        let canon_local = self
            .local_config_canon
            .get_or_insert_with(|| std::fs::canonicalize(&self.local_config).ok());
        if let (Some(canon_local), Ok(canon_resolved)) =
            (canon_local.as_deref(), std::fs::canonicalize(&resolved))
        {
            return canon_resolved == canon_local;
        }
        false
    }
}

/// The default global config-data file named by git-config(1).
pub(super) fn default_config_file(name: &str) -> Option<PathBuf> {
    if let Some(xdg) =
        pqvcs_cli_core::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty())
    {
        return Some(PathBuf::from(xdg).join("git").join(name));
    }
    home_dir().map(|home| home.join(".config").join("git").join(name))
}

/// Parses a pathname-valued setting. As in Git, an empty value disables the
/// setting rather than naming the current directory.
pub(super) fn optional_config_path(entry: &ConfigEntry) -> Result<Option<PathBuf>, CliError> {
    if entry.value.is_empty() {
        Ok(None)
    } else {
        expand_tilde_path(&entry.value).map(Some)
    }
}

/// Expands a leading `~/` in a configured path and converts it to a host path.
pub(super) fn expand_tilde_path(bytes: &[u8]) -> Result<PathBuf, CliError> {
    if bytes == b"~"
        && let Some(home) = home_dir()
    {
        return Ok(home);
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
pub(super) fn home_dir() -> Option<PathBuf> {
    pqvcs_cli_core::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .or_else(|| pqvcs_cli_core::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
        .map(PathBuf::from)
}

/// Whether Git skips the system-wide configuration file. An unparseable
/// value counts as unset so the system candidates stay keyed.
pub(super) fn system_config_disabled() -> bool {
    pqvcs_cli_core::env::var_os("GIT_CONFIG_NOSYSTEM")
        .and_then(|value| parse_bool(value.as_encoded_bytes()).ok())
        .unwrap_or(false)
}

/// The system-wide configuration paths Git may read. Unix builds read
/// `/etc/gitconfig` unless compiled for a different sysconfdir, so the
/// install root derived from the binary covers custom prefixes; Git for
/// Windows reads `<install>/etc/gitconfig`.
pub(super) fn system_config_paths(exe: &Path) -> Vec<PathBuf> {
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

/// Converts Git's bytes to a path. Unix paths are byte-exact; Windows paths
/// must be valid UTF-8 because Windows OS strings are Unicode.
pub(super) fn path_from_bytes(bytes: &[u8]) -> Result<PathBuf, CliError> {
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
