//! Tracked repository preferences (`.ordconfig`) allowlist and bounded I/O.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::regular_file::{self, BoundedFile};

use super::{PrefKey, Preferences, MAX_PREFS_LEN};
use crate::error::CliError;
use crate::repo::{bad, flush_dir};

/// Filename of the tracked repository-wide safe preference file at `<repo_root>/.ordconfig`.
const TRACKED_PREFERENCES_FILE: &str = ".ordconfig";

impl PrefKey {
    /// Whether this key is allowed in the tracked repository `.ordconfig` file.
    ///
    /// Only declarative agent guardrails, revset aliases, and log display
    /// defaults are permitted. Execution-capable and identity keys
    /// (`core.editor`, `merge.tool`, `merge.tool_cmd`, `user.name`,
    /// `user.email`, `alias.*`) are rejected.
    pub(super) fn is_allowed_in_tracked(&self) -> bool {
        match self {
            Self::AgentDefaultName
            | Self::AgentDefaultHours
            | Self::AgentDefaultTtl
            | Self::AgentDefaultTimeout
            | Self::AgentOnScopeViolation
            | Self::AgentDefaultScope
            | Self::AgentDenyPaths
            | Self::AgentProfile { .. }
            | Self::RevsetAlias(_)
            | Self::LogDefaultRevset
            | Self::LogTemplate => true,
            Self::CoreEditor
            | Self::UserName
            | Self::UserEmail
            | Self::UiColor
            | Self::UiPager
            | Self::UiTime
            | Self::DiffContext
            | Self::DiffTool
            | Self::DiffToolCmd
            | Self::MergeTool
            | Self::MergeToolCmd
            | Self::Alias(_) => false,
        }
    }
}

/// Validates that `key` is permitted in the tracked repository `.ordconfig` file.
pub(super) fn validate_tracked_key(key: &PrefKey) -> Result<(), CliError> {
    if key.is_allowed_in_tracked() {
        return Ok(());
    }
    Err(bad(
        &key.as_key_string(),
        "key is not allowed in tracked .ordconfig (only declarative agent.*, revset-alias.*, and log.* keys are permitted; set execution-capable or identity keys in --local or --global scope)",
    ))
}

impl Preferences {
    /// Strictly parses UTF-8 tracked `.ordconfig` bytes, enforcing the safe-key
    /// allowlist in addition to all standard preference validation rules.
    pub(super) fn parse_tracked(bytes: &[u8]) -> Result<Self, CliError> {
        let prefs = Self::parse(bytes)?;
        for (key, _) in prefs.iter() {
            validate_tracked_key(key)?;
        }
        Ok(prefs)
    }
}

/// Path to the tracked repository preferences file at `<repo_root>/.ordconfig`.
pub(super) fn tracked_preferences_path(repo_root: &Path) -> PathBuf {
    repo_root.join(TRACKED_PREFERENCES_FILE)
}

/// Reads and parses a tracked `.ordconfig` file if it exists, refusing
/// symlinks, reparse points, non-regular files, files exceeding
/// `MAX_PREFS_LEN`, and any key outside the safe-key allowlist.
pub(super) fn read_tracked_preferences_if_exists(path: &Path) -> Result<Preferences, CliError> {
    let bytes = match regular_file::read_bounded(path, MAX_PREFS_LEN) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(Preferences::new()),
        Ok(BoundedFile::TooLarge) => return Err(bad(TRACKED_PREFERENCES_FILE, "too long")),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected a regular non-symlink file",
                ),
            });
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    Preferences::parse_tracked(&bytes)
}

/// Atomically writes tracked `.ordconfig` preferences to `path`, enforcing the
/// safe-key allowlist and refusing to overwrite symlinks or non-regular files.
pub(super) fn write_tracked_preferences(path: &Path, prefs: &Preferences) -> Result<(), CliError> {
    for (key, _) in prefs.iter() {
        validate_tracked_key(key)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || crate::helpers::is_reparse_point(&meta)
                || !meta.is_file()
            {
                return Err(CliError::Io {
                    path: path.to_path_buf(),
                    source: io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected a regular non-symlink file",
                    ),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let rendered = prefs.render();
    let bytes = rendered.as_bytes();
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_PREFS_LEN) {
        return Err(bad(TRACKED_PREFERENCES_FILE, "too long"));
    }
    Preferences::parse_tracked(bytes)?;

    let parent = path.parent().ok_or_else(|| CliError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::InvalidInput,
            "tracked preferences path has no parent directory",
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
            .with_temp_prefix(".ordconfig.tmp")
            .with_sync_parent_dir(false),
    )
    .map_err(|err| CliError::Io {
        path: err.path,
        source: err.source,
    })?;
    flush_dir(parent)?;
    Ok(())
}
