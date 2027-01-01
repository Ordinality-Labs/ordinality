//! Path and home-directory resolution helpers for Git configuration files.

use std::path::{Path, PathBuf};

use pqvcs_cli_core::CliError;

use super::parse::subsection_key;
use super::{ConfigEntry, GitConfig};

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

/// Applies `branch.<name>.remote` or `branch.<name>.merge` to `config`,
/// recording local-origin branch names (including empty values) in
/// `config.local_tracking_branches`. Returns `true` if `entry` was handled.
pub(super) fn apply_branch_tracking_entry(
    config: &mut GitConfig,
    entry: &ConfigEntry,
    local_matcher: Option<&mut LocalConfigMatcher<'_>>,
) -> bool {
    if let Some(branch) = subsection_key(&entry.key, b"branch.", b".remote") {
        if local_matcher.is_some_and(|m| m.matches(&entry.origin)) {
            config.local_tracking_branches.insert(branch.to_vec());
        }
        if entry.has_value && !entry.value.is_empty() {
            config
                .branch_remotes
                .insert(branch.to_vec(), entry.value.clone());
        } else {
            config.branch_remotes.remove(branch);
        }
        return true;
    }
    if let Some(branch) = subsection_key(&entry.key, b"branch.", b".merge") {
        if local_matcher.is_some_and(|m| m.matches(&entry.origin)) {
            config.local_tracking_branches.insert(branch.to_vec());
        }
        if entry.has_value && !entry.value.is_empty() {
            config
                .branch_merges
                .insert(branch.to_vec(), entry.value.clone());
        } else {
            config.branch_merges.remove(branch);
        }
        return true;
    }
    false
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
