//! Atomic preference file reading and writing helpers.

use std::fs;
use std::io;
use std::path::Path;

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::regular_file::{self, BoundedFile};

use super::{Preferences, MAX_PREFS_LEN};
use crate::error::CliError;
use crate::repo::{bad, flush_dir};

/// Reads and parses a preferences file if it exists, returning an empty
/// [`Preferences`] when the file does not exist.
pub fn read_preferences_if_exists(path: &Path) -> Result<Preferences, CliError> {
    let bytes = match regular_file::read_bounded_following_symlinks(path, MAX_PREFS_LEN) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(Preferences::new()),
        Ok(BoundedFile::TooLarge) => return Err(bad("preferences", "too long")),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
            });
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    Preferences::parse(&bytes)
}

/// Atomically writes `prefs` to `path` using a sibling temporary file,
/// `sync_all`, rename, and directory flush.
pub fn write_preferences(path: &Path, prefs: &Preferences) -> Result<(), CliError> {
    let (parent, bytes) = prepare_preferences_write(path, prefs)?;
    atomic_publish_file(
        path,
        &bytes,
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

/// Atomically writes `prefs` to `path` via a sibling temporary file and rename
/// without issuing per-file or parent-directory fsyncs. Callers must follow
/// this with a durability barrier (such as a coalesced `syncfs` or explicit
/// file/directory sync).
pub fn write_preferences_unsynced(path: &Path, prefs: &Preferences) -> Result<(), CliError> {
    let (parent, bytes) = prepare_preferences_write(path, prefs)?;
    let (temp_path, mut file) = crate::temp_name::create_prefixed_temp_file(
        parent,
        crate::temp_name::PREFERENCES_TEMP_PREFIX,
    )
    .map_err(|(err_path, source)| CliError::Io {
        path: err_path,
        source,
    })?;
    if let Err(source) = io::Write::write_all(&mut file, &bytes) {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io {
            path: temp_path,
            source,
        });
    }
    drop(file);
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

fn prepare_preferences_write<'a>(
    path: &'a Path,
    prefs: &Preferences,
) -> Result<(&'a Path, Vec<u8>), CliError> {
    let rendered = prefs.render();
    let bytes = rendered.into_bytes();
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_PREFS_LEN) {
        return Err(bad("preferences", "too long"));
    }
    Preferences::parse(&bytes)?;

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
    Ok((parent, bytes))
}
