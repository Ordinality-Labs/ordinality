//! Skip-worktree state persistence and NUL/newline byte helpers for Git index operations.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::{flush_dir, Repo};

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
    let temp = parent.join(format!("{SKIP_WORKTREE_FILE}.tmp-{}", std::process::id()));
    let written = fs::File::create(&temp)
        .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&temp, path));
    if let Err(e) = written {
        let _ = fs::remove_file(&temp);
        return Err(CliError::io(path, e));
    }
    flush_dir(parent)
}

pub(super) fn nul_join(paths: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for path in paths {
        out.extend_from_slice(path);
        out.push(0);
    }
    out
}

pub(super) fn trim_newline(output: &[u8]) -> &[u8] {
    let end = output
        .iter()
        .position(|b| *b == b'\n' || *b == 0)
        .unwrap_or(output.len());
    output.get(..end).unwrap_or(output)
}
