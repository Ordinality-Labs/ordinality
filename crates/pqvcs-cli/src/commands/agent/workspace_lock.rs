//! Per-workspace active-run mutual-exclusion locks and run workspace metadata.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, Write};

use crate::error::CliError;
use crate::repo::Repo;

use super::{flush_dir_for_file, io_err};

/// Acquires the exclusive per-workspace active-run lock at
/// `<shared_dir>/workspaces/<workspace>/active-run`.
///
/// Rejects overlapping runs in the same workspace with
/// [`CliError::WorkspaceAgentActive`] while allowing concurrent runs in
/// distinct workspaces.
pub(super) fn acquire_workspace_active_lock(repo: &Repo, run: &[u8; 16]) -> Result<File, CliError> {
    let path = repo.active_run_lock_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| io_err(&path, e))?;
    match file.try_lock() {
        Ok(()) => {
            file.set_len(0).map_err(|e| io_err(&path, e))?;
            file.seek(io::SeekFrom::Start(0))
                .map_err(|e| io_err(&path, e))?;
            let line = format!("{}\n", hex::encode(run));
            file.write_all(line.as_bytes())
                .map_err(|e| io_err(&path, e))?;
            file.sync_all().map_err(|e| io_err(&path, e))?;
            flush_dir_for_file(&path).map_err(|e| io_err(&path, e))?;
            Ok(file)
        }
        Err(TryLockError::WouldBlock) => {
            let run_id = read_locked_run_id(&mut file);
            Err(CliError::WorkspaceAgentActive {
                workspace: repo.workspace().to_owned(),
                run_id,
            })
        }
        Err(TryLockError::Error(source)) => Err(io_err(&path, source)),
    }
}

/// Returns the active run ID hex string if an agent run currently holds the
/// active-run lock for `repo.workspace()`.
pub(crate) fn active_run_in_workspace(repo: &Repo) -> Result<Option<String>, CliError> {
    active_run_in_workspace_name(repo, repo.workspace())
}

/// Returns the active run ID hex string if an agent run currently holds the
/// active-run lock for workspace `name`.
pub(crate) fn active_run_in_workspace_name(
    repo: &Repo,
    name: &str,
) -> Result<Option<String>, CliError> {
    let path = repo.active_run_lock_path_for(name);
    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_err(&path, source)),
    };
    match file.try_lock_shared() {
        Ok(()) => {
            drop(file);
            Ok(None)
        }
        Err(TryLockError::WouldBlock) => Ok(Some(read_locked_run_id(&mut file))),
        Err(TryLockError::Error(source)) => Err(io_err(&path, source)),
    }
}

fn read_locked_run_id(file: &mut File) -> String {
    let _ = file.seek(io::SeekFrom::Start(0));
    let mut content = String::new();
    let _ = file.read_to_string(&mut content);
    let trimmed = content.trim();
    if trimmed.is_empty() {
        "active".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Persists the workspace name associated with `run` in `.sor/runs/<run>/workspace`.
pub(super) fn write_run_workspace(
    repo: &Repo,
    run: &[u8; 16],
    workspace: &str,
) -> Result<(), CliError> {
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("workspace");
    let mut file = File::create(&path).map_err(|e| io_err(&path, e))?;
    file.write_all(format!("{workspace}\n").as_bytes())
        .map_err(|e| io_err(&path, e))?;
    file.sync_all().map_err(|e| io_err(&path, e))?;
    flush_dir_for_file(&path).map_err(|e| io_err(&path, e))?;
    Ok(())
}

/// Reads the workspace name recorded for `run`, if present.
pub(super) fn read_run_workspace(repo: &Repo, run: &[u8]) -> Option<String> {
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("workspace");
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}
