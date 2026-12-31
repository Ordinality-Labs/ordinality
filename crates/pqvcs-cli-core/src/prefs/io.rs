//! Filesystem path discovery and atomic read/write helpers for layered
//! preferences files.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::regular_file::{self, BoundedFile};

use crate::error::CliError;
use crate::repo::{bad, flush_dir};

use super::{Preferences, CONFIG_HOME_ENV, MAX_PREFS_LEN};

/// Resolves the user-global preferences file path using `crate::env::var_os`.
///
/// Order:
/// 1. `$ORD_CONFIG_HOME/preferences`
/// 2. Unix: `$XDG_CONFIG_HOME/ord/preferences`, then `$HOME/.config/ord/preferences`
/// 3. Windows: `%APPDATA%\ord\preferences`
pub fn global_preferences_path() -> Result<PathBuf, CliError> {
    if let Some(dir) = non_empty_env(CONFIG_HOME_ENV) {
        return Ok(PathBuf::from(dir).join("preferences"));
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = non_empty_env("APPDATA") {
            return Ok(PathBuf::from(appdata).join("ord").join("preferences"));
        }
        Err(bad(
            "preferences",
            "cannot locate global preferences directory: set ORD_CONFIG_HOME or APPDATA",
        ))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty_env("XDG_CONFIG_HOME") {
            return Ok(PathBuf::from(xdg).join("ord").join("preferences"));
        }
        if let Some(home) = non_empty_env("HOME") {
            return Ok(PathBuf::from(home)
                .join(".config")
                .join("ord")
                .join("preferences"));
        }
        Err(bad(
            "preferences",
            "cannot locate global preferences directory: set ORD_CONFIG_HOME, XDG_CONFIG_HOME, or HOME",
        ))
    }
}

/// Path to the repository-local preferences file inside `repo_dir`.
pub fn local_preferences_path(repo_dir: &Path) -> PathBuf {
    repo_dir.join("preferences")
}

fn non_empty_env(name: &str) -> Option<OsString> {
    crate::env::var_os(name).filter(|v| !v.is_empty())
}

/// Reads and parses a preferences file if it exists, returning an empty
/// [`Preferences`] when the file does not exist.
pub fn read_preferences_if_exists(path: &Path) -> Result<Preferences, CliError> {
    let Some(bytes) = read_preferences_bytes_if_exists(path)? else {
        return Ok(Preferences::new());
    };
    Preferences::parse(&bytes)
}

/// Reads and parses a repository-local preferences file if it exists,
/// rejecting any `[when.*]` conditional sections.
pub fn read_local_preferences_if_exists(path: &Path) -> Result<Preferences, CliError> {
    let Some(bytes) = read_preferences_bytes_if_exists(path)? else {
        return Ok(Preferences::new());
    };
    Preferences::parse_local(&bytes)
}

fn read_preferences_bytes_if_exists(path: &Path) -> Result<Option<Vec<u8>>, CliError> {
    match regular_file::read_bounded_following_symlinks(path, MAX_PREFS_LEN) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(Some(bytes)),
        Ok(BoundedFile::NotFound) => Ok(None),
        Ok(BoundedFile::TooLarge) => Err(bad("preferences", "too long")),
        Ok(BoundedFile::NotRegular) => Err(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
        }),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Atomically writes `prefs` to `path` using a sibling temporary file,
/// `sync_all`, rename, and directory flush.
pub fn write_preferences(path: &Path, prefs: &Preferences) -> Result<(), CliError> {
    let rendered = prefs.render();
    let bytes = rendered.as_bytes();
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_PREFS_LEN) {
        return Err(bad("preferences", "too long"));
    }
    Preferences::parse(bytes)?;

    let parent = path.parent().ok_or_else(|| CliError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::InvalidInput,
            "preferences path has no parent directory",
        ),
    })?;
    fs::create_dir_all(parent).map_err(|source| CliError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    atomic_publish_file(
        path,
        bytes,
        AtomicPublishOptions::default()
            .with_temp_prefix("preferences.tmp")
            .with_sync_parent_dir(false),
    )
    .map_err(|err| CliError::Io {
        path: err.path,
        source: err.source,
    })?;
    flush_dir(parent)?;
    Ok(())
}
