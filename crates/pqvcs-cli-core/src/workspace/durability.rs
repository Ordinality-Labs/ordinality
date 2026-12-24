//! Named durability boundaries B1 through B4 for local workspace state writes
//! (`docs/m9/design.md` Section 3.4).
//!
//! - **B1**: Write sibling temporary file in the target directory and `sync_all`.
//! - **B2**: Atomic rename (`rename_with_retry`) over the target file.
//! - **B3**: Flush the parent directory (`flush_dir`).
//! - **B4**: Append the operation to the shared operation log (when applicable).

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use crate::error::CliError;
use crate::repo::flush_dir;
use crate::temp_name;

/// Environment variable used by `fault-injection` crash-corpus tests to abort
/// at a named durability boundary (`workspace_b1`, `workspace_b2`,
/// `workspace_b3`, `workspace_b4`).
#[cfg(feature = "fault-injection")]
pub(crate) const WORKSPACE_FAULT_ENV: &str = "ORD_TEST_WORKSPACE_FAULT";

/// Durability boundary identifiers for fault-injection testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Boundary {
    /// After writing and syncing the temporary file, before renaming into place.
    B1,
    /// After renaming the temporary file over the target, before flushing the directory.
    B2,
    /// After flushing the target directory.
    B3,
    /// After appending the operation to the operation log.
    B4,
}

impl Boundary {
    /// Stable environment token name for this boundary.
    #[cfg(feature = "fault-injection")]
    pub(crate) const fn env_token(self) -> &'static str {
        match self {
            Self::B1 => "workspace_b1",
            Self::B2 => "workspace_b2",
            Self::B3 => "workspace_b3",
            Self::B4 => "workspace_b4",
        }
    }
}

/// Checks whether a test fault is armed for `boundary`.
///
/// Under `fault-injection` builds, if `ORD_TEST_WORKSPACE_FAULT` equals
/// `boundary.env_token()` (or `<token>:<file_name>` matching `tag`), this
/// immediately exits the process with code 99 (simulating a sudden crash /
/// SIGKILL without running destructors) so crash-corpus tests can verify
/// on-disk state and recovery on restart.
///
/// In normal builds this is a zero-cost no-op.
#[cfg(feature = "fault-injection")]
pub(crate) fn hit_boundary(boundary: Boundary, tag: &str) {
    let Ok(spec) = std::env::var(WORKSPACE_FAULT_ENV) else {
        return;
    };
    let token = boundary.env_token();
    let matched = if let Some((left, right)) = spec.split_once(':') {
        left == token && right == tag
    } else {
        spec == token
    };
    if matched {
        std::process::exit(99);
    }
}

/// No-op in builds without `fault-injection`.
#[cfg(not(feature = "fault-injection"))]
#[inline]
pub(crate) fn hit_boundary(_boundary: Boundary, _tag: &str) {}

/// Writes `bytes` to `target` using durability boundaries B1, B2, and B3:
///
/// 1. **B1**: Creates a unique sibling temporary file in `target`'s parent
///    directory, writes `bytes`, and calls `sync_all()`.
/// 2. **B2**: Atomically renames the temporary file over `target` via
///    `rename_with_retry`.
/// 3. **B3**: Flushes `target`'s parent directory via `flush_dir`.
///
/// On any error before B2 succeeds, the temporary file is removed best-effort.
pub fn write_atomic_b1_b3(target: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let parent = target.parent().ok_or_else(|| CliError::Io {
        path: target.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::InvalidInput,
            "target file has no parent directory",
        ),
    })?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");

    // B1: write sibling temporary file and sync_all.
    let (temp_path, mut temp_file) =
        temp_name::create_temp_file(parent, |suffix| format!("{file_name}.tmp-{suffix}"))
            .map_err(|(path, source)| CliError::Io { path, source })?;
    let write_res = temp_file
        .write_all(bytes)
        .and_then(|()| temp_file.sync_all());
    drop(temp_file);
    if let Err(source) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io {
            path: temp_path,
            source,
        });
    }
    hit_boundary(Boundary::B1, file_name);

    // B2: atomic rename over target.
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io {
            path: target.to_path_buf(),
            source,
        });
    }
    hit_boundary(Boundary::B2, file_name);

    // B3: flush parent directory.
    flush_dir(parent)?;
    hit_boundary(Boundary::B3, file_name);
    Ok(())
}

/// Removes any leftover `<file_name>.tmp-*` sibling files in `dir` after a
/// crash between B1 and B2, leaving the valid target untouched.
///
/// Only called by write paths; read-only commands such as `ord workspace doctor`
/// never remove files.
pub fn cleanup_stale_temps(dir: &Path, file_name: &str) {
    let prefix = format!("{file_name}.tmp-");
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(name_str) = name.to_str() {
            if name_str.starts_with(&prefix) {
                let path = entry.path();
                if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
}
