//! Semantic path accessors on [`Git`] separating shared common-directory
//! artifacts from per-worktree artifacts.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_cli_core::CliError;

use super::Git;

impl Git {
    /// Returns the shared `common_dir/info/exclude` path.
    pub fn info_exclude_path(&self) -> PathBuf {
        self.common_dir.join("info").join("exclude")
    }

    /// Returns the shared `common_dir/config` path.
    pub fn config_path(&self) -> PathBuf {
        self.common_dir.join("config")
    }

    /// Returns the shared `common_dir/hooks` directory path.
    pub fn hooks_dir(&self) -> PathBuf {
        self.common_dir.join("hooks")
    }

    /// Returns the per-worktree `git_dir/info/sparse-checkout` path.
    pub fn sparse_checkout_path(&self) -> PathBuf {
        self.git_dir.join("info").join("sparse-checkout")
    }

    /// Returns the per-worktree `git_dir/index` path.
    pub fn index_path(&self) -> PathBuf {
        self.git_dir.join("index")
    }

    /// Returns the per-worktree `git_dir/HEAD` path.
    pub fn head_path(&self) -> PathBuf {
        self.git_dir.join("HEAD")
    }
}

/// Converts raw Git discovery path bytes into a [`PathBuf`].
pub(super) fn discovery_path_from_bytes(bytes: &[u8]) -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|_| CliError::GitData("non-UTF-8 Git path"))
    }
}

/// Converts raw Git config path bytes into a [`PathBuf`].
pub(super) fn hooks_path_from_bytes(bytes: &[u8]) -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|_| CliError::GitData("non-UTF-8 core.hooksPath"))
    }
}

/// Builds one `--option=<path>` argument without requiring the path to be UTF-8.
pub(super) fn prefixed_os(prefix: &str, path: &Path) -> OsString {
    let simplified = strip_windows_verbatim_prefix(path);
    let mut out = OsString::from(prefix);
    out.push(simplified.as_os_str());
    out
}
