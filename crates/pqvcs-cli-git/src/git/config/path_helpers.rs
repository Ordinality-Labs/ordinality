//! Path and home-directory resolution helpers for Git configuration files.

use std::path::PathBuf;

use pqvcs_cli_core::CliError;

use super::ConfigEntry;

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
