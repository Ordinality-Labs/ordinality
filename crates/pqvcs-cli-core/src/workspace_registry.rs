//! Local workspace root registry stored under `<primary>/.ord/workspaces/<name>/root`.
//!
//! Records the absolute root path of each secondary workspace inside the
//! primary repository's `.ord/workspaces/` directory so lifecycle commands
//! (`root`, `rename`, `remove`, `prune`), `ord switch` cross-workspace branch
//! conflict checks, `ord orphan`, and `ord doctor --fix` share a single source
//! of truth without altering frozen kernel View schemas.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::error::CliError;
use crate::helpers::remove_dir_tree_no_follow;
use crate::repo::{flush_dir, Repo};
use crate::temp_name;

/// Subdirectory inside the primary `.ord/` directory storing per-workspace root metadata.
const WORKSPACES_DIR: &str = "workspaces";
/// File inside `.ord/workspaces/<name>/` recording the workspace's absolute root path.
const ROOT_FILE: &str = "root";
/// Maximum accepted size of `.ord/workspaces/<name>/root` in bytes.
const MAX_ROOT_FILE_BYTES: u64 = 4096;

/// Returns `<primary_dir>/workspaces/<name>`.
fn entry_dir(primary_dir: &Path, name: &str) -> PathBuf {
    primary_dir.join(WORKSPACES_DIR).join(name)
}

/// Normalizes a workspace root path to its canonical form (with any Windows
/// verbatim prefix stripped) when the path exists on disk, falling back to
/// [`std::path::absolute`] when the path does not exist (for example, stale
/// entries queried by `prune` or `remove`).
pub fn normalize_workspace_root(path: &Path) -> Result<PathBuf, CliError> {
    match fs::canonicalize(path) {
        Ok(canonical) => Ok(crate::helpers::strip_windows_verbatim_prefix(&canonical).into_owned()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::path::absolute(path).map_err(|source| CliError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Atomically writes `ws_root` to `<primary_dir>/workspaces/<name>/root`.
pub fn write_workspace_root(
    primary_dir: &Path,
    name: &str,
    ws_root: &Path,
) -> Result<(), CliError> {
    Repo::validate_workspace_name(name)?;
    let abs_root = normalize_workspace_root(ws_root)?;
    let root_text = abs_root.to_str().ok_or_else(|| {
        CliError::Workspace(format!(
            "workspace root path '{}' is not valid UTF-8",
            abs_root.display()
        ))
    })?;
    if root_text.is_empty()
        || root_text
            .bytes()
            .any(|b| b == 0 || b == b'\n' || b == b'\r')
    {
        return Err(CliError::Workspace(format!(
            "invalid workspace root path '{}'",
            abs_root.display()
        )));
    }

    let ws_parent = primary_dir.join(WORKSPACES_DIR);
    let dir = ws_parent.join(name);
    fs::create_dir_all(&dir).map_err(|source| CliError::Io {
        path: dir.clone(),
        source,
    })?;

    let (temp, mut file) =
        temp_name::create_temp_file(&dir, |suffix| format!("{ROOT_FILE}.tmp-{suffix}"))
            .map_err(|(path, source)| CliError::Io { path, source })?;
    let payload = format!("{root_text}\n");
    let written = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);

    let target = dir.join(ROOT_FILE);
    let renamed =
        written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
    if let Err(source) = renamed {
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io {
            path: target,
            source,
        });
    }
    flush_dir(&dir)?;
    flush_dir(&ws_parent)
}

/// Reads the recorded root path for `name` from `<primary_dir>/workspaces/<name>/root`.
///
/// For `"default"`, returns the parent directory of `primary_dir` (the primary
/// working-copy root). Returns `Ok(None)` if no root file exists for `name`.
pub fn read_workspace_root(primary_dir: &Path, name: &str) -> Result<Option<PathBuf>, CliError> {
    if name == Repo::DEFAULT_WORKSPACE_NAME {
        return Ok(primary_dir.parent().map(Path::to_path_buf));
    }
    Repo::validate_workspace_name(name)?;
    let path = entry_dir(primary_dir, name).join(ROOT_FILE);
    let bytes = match read_bounded(&path, MAX_ROOT_FILE_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(None),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::corrupt_local_metadata(
                &path,
                "workspace root metadata entry must be a regular file",
            ));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::corrupt_local_metadata(
                &path,
                "workspace root metadata entry exceeds maximum size",
            ));
        }
        Err(source) => return Err(CliError::Io { path, source }),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        CliError::corrupt_local_metadata(&path, "workspace root metadata is not valid UTF-8")
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(PathBuf::from(trimmed)))
}

/// Removes `<primary_dir>/workspaces/<name>` if present and flushes
/// `<primary_dir>/workspaces`.
pub fn remove_workspace_root(primary_dir: &Path, name: &str) -> Result<(), CliError> {
    Repo::validate_workspace_name(name)?;
    let dir = entry_dir(primary_dir, name);
    match fs::symlink_metadata(&dir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(CliError::Io { path: dir, source }),
    }
    remove_dir_tree_no_follow(&dir)?;
    let ws_parent = primary_dir.join(WORKSPACES_DIR);
    if ws_parent.is_dir() {
        flush_dir(&ws_parent)?;
    }
    Ok(())
}

/// Renames a recorded workspace root entry from `old_name` to `new_name`.
///
/// If `fallback_root` is provided and no existing registry entry exists for
/// `old_name`, writes `fallback_root` under `new_name`.
pub fn rename_workspace_root(
    primary_dir: &Path,
    old_name: &str,
    new_name: &str,
    fallback_root: Option<&Path>,
) -> Result<Option<PathBuf>, CliError> {
    Repo::validate_workspace_name(old_name)?;
    Repo::validate_workspace_name(new_name)?;
    let existing = read_workspace_root(primary_dir, old_name)?;
    let root = existing.or_else(|| fallback_root.map(Path::to_path_buf));
    if let Some(ref ws_root) = root {
        write_workspace_root(primary_dir, new_name, ws_root)?;
    }
    remove_workspace_root(primary_dir, old_name)?;
    Ok(root)
}

/// One damaged `.ord/workspaces/<name>/root` entry discovered during read-only inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRootFailure {
    /// Workspace name (subdirectory under `.ord/workspaces/`).
    pub name: String,
    /// Path to `.ord/workspaces/<name>/root`.
    pub path: PathBuf,
    /// Concise corruption or read-failure reason.
    pub reason: String,
    /// Full formatted error text for diagnostics.
    pub display: String,
}

/// Read-only inspection result for all entries under `<primary_dir>/workspaces/`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WorkspaceRootScan {
    /// Valid `(name, root_path)` entries sorted by workspace name.
    pub valid: Vec<(String, PathBuf)>,
    /// Corrupt or unreadable `.ord/workspaces/<name>/root` entries sorted by workspace name.
    pub corrupt: Vec<WorkspaceRootFailure>,
}

/// Scans `<primary_dir>/workspaces/` read-only, returning both valid workspace
/// root entries and structured failures from [`read_workspace_root`].
pub fn inspect_workspace_roots(primary_dir: &Path) -> Result<WorkspaceRootScan, CliError> {
    let ws_parent = primary_dir.join(WORKSPACES_DIR);
    let entries = match fs::read_dir(&ws_parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(WorkspaceRootScan::default()),
        Err(source) => {
            return Err(CliError::Io {
                path: ws_parent,
                source,
            });
        }
    };
    let mut scan = WorkspaceRootScan::default();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name == Repo::DEFAULT_WORKSPACE_NAME || Repo::validate_workspace_name(&name).is_err() {
            continue;
        }
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        match read_workspace_root(primary_dir, &name) {
            Ok(Some(root)) => scan.valid.push((name, root)),
            Ok(None) => {}
            Err(err) => {
                let default_path = entry_dir(primary_dir, &name).join(ROOT_FILE);
                let display = err.to_string();
                let (path, reason) = match err {
                    CliError::CorruptLocalMetadata { path, reason } => (path, reason),
                    _ => (default_path, display.clone()),
                };
                scan.corrupt.push(WorkspaceRootFailure {
                    name,
                    path,
                    reason,
                    display,
                });
            }
        }
    }
    scan.valid.sort_by(|a, b| a.0.cmp(&b.0));
    scan.corrupt.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(scan)
}

/// Lists all valid `(name, root_path)` entries recorded under `<primary_dir>/workspaces/`.
#[cfg(test)]
pub(crate) fn list_workspace_roots(primary_dir: &Path) -> Result<Vec<(String, PathBuf)>, CliError> {
    Ok(inspect_workspace_roots(primary_dir)?.valid)
}

#[cfg(test)]
mod tests;
