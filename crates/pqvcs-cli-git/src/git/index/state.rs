//! Persistence for the Bridge's remembered `skip-worktree` path set.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::{flush_dir, Repo};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};

use super::SKIP_WORKTREE_FILE;

pub(super) fn state_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join(SKIP_WORKTREE_FILE)
}

/// Reads the remembered skip-worktree set; empty when the file is missing.
/// NUL-separated paths have no invalid encoding, so any content parses.
pub(super) fn read_marked(path: &Path) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(CliError::io(path, e)),
    };
    Ok(bytes
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

/// Writes the remembered skip-worktree set, NUL-separated and sorted,
/// through a temporary file renamed into place.
pub(super) fn write_marked(path: &Path, marked: &BTreeSet<Vec<u8>>) -> Result<(), CliError> {
    let parent = path
        .parent()
        .ok_or(CliError::GitData("skip-worktree state path"))?;
    fs::create_dir_all(parent).map_err(|e| CliError::io(parent, e))?;
    let mut bytes = Vec::new();
    for path in marked {
        bytes.extend_from_slice(path);
        bytes.push(0);
    }
    atomic_publish_file(
        path,
        &bytes,
        AtomicPublishOptions::default()
            .with_temp_prefix(&format!("{SKIP_WORKTREE_FILE}.tmp"))
            .with_sync_parent_dir(false),
    )
    .map_err(|err| CliError::io(err.path, err.source))?;
    flush_dir(parent)
}
