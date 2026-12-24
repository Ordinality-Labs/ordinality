//! Loose-ref path resolution and exact on-disk presence checks.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::CliError;

use super::{os_bytes, os_name};

pub(super) fn loose_ref_path(git_dir: &Path, name: &[u8]) -> Result<PathBuf, CliError> {
    let mut path = git_dir.to_path_buf();
    for component in name.split(|&b| b == b'/') {
        let Some(component) = os_name(component) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        path.push(component);
    }
    Ok(path)
}

// Verifies that every `/`-separated component of `name` exists on disk under
// `git_dir` with exact byte spelling, so case-insensitive filesystems do not
// treat a differently-cased loose ref as an exact match.
fn exact_loose_ref_spelling(git_dir: &Path, name: &[u8]) -> Result<bool, CliError> {
    let mut dir = git_dir.to_path_buf();
    for component in name.split(|&b| b == b'/') {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(CliError::io(dir.as_path(), e)),
        };
        let mut found = false;
        for entry in entries {
            let entry = entry.map_err(|e| CliError::io(dir.as_path(), e))?;
            if os_bytes(&entry.file_name()).as_deref() == Some(component) {
                found = true;
                break;
            }
        }
        if !found {
            return Ok(false);
        }
        let Some(os) = os_name(component) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        dir.push(os);
    }
    Ok(true)
}

// A symbolic ref whose target is missing still has its loose file, though
// `for-each-ref` leaves it out. On case-insensitive filesystems, verify exact
// on-disk component spelling so a case-colliding loose ref does not trigger
// false `RefError::Moved` retry loops.
pub(super) fn files_ref_present(
    git_dir: &Path,
    name: &[u8],
    ignorecase: bool,
) -> Result<bool, CliError> {
    let path = loose_ref_path(git_dir, name)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_dir() => Ok(false),
        Ok(_) => {
            if ignorecase {
                exact_loose_ref_spelling(git_dir, name)
            } else {
                Ok(true)
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(CliError::io(path.as_path(), e)),
    }
}
