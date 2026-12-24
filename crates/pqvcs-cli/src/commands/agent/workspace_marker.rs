//! Per-run workspace attribution marker helpers under `.ord/runs/<Run_ID>/workspace`.

use std::fs;
use std::io;
use std::path::Path;

use crate::error::CliError;
use crate::repo::{flush_dir, Repo};

/// Records the owning workspace identifier (`primary` or the 32-hex-character
/// linked workspace ID) under `.ord/runs/<Run_ID hex>/workspace` so dead-run
/// recovery and `ord workspace doctor` attribute each run to its workspace.
pub(super) fn write_run_workspace_marker(repo: &Repo, run: &[u8; 16]) -> Result<(), CliError> {
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("workspace");
    let value = match repo.workspace() {
        Some(ws) => ws.id.to_hex(),
        None => "primary".to_owned(),
    };
    pqvcs_cli_core::workspace::durability::write_atomic_b1_b3(&path, value.as_bytes())
}

/// Reads the owning workspace identifier from `.ord/runs/<Run_ID hex>/workspace`.
/// Returns `None` when absent or unreadable (legacy runs default to primary).
pub(crate) fn read_run_workspace_marker(repo: &Repo, run: &[u8; 16]) -> Option<String> {
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("workspace");
    let raw = fs::read(&path).ok()?;
    if raw.len() > 128 {
        return None;
    }
    let text = std::str::from_utf8(&raw).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    Some(text.to_owned())
}

/// Returns `true` when `run` belongs to the workspace currently opened by `repo`.
pub(super) fn run_belongs_to_current_workspace(repo: &Repo, run: &[u8; 16]) -> bool {
    let marker = read_run_workspace_marker(repo, run);
    match (repo.workspace(), marker.as_deref()) {
        (Some(ws), Some(id)) => id == ws.id.to_hex(),
        (Some(_), None) => false,
        (None, None | Some("primary")) => true,
        (None, Some(_)) => false,
    }
}

/// Flushes the parent directory of a file just created in it.
pub(super) fn flush_dir_for_file(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(dir) => flush_dir_io(dir),
        None => Ok(()),
    }
}

/// `flush_dir` as an `io::Result`, for use inside standard I/O operations.
fn flush_dir_io(dir: &Path) -> io::Result<()> {
    flush_dir(dir).map_err(|e| match e {
        CliError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    })
}
