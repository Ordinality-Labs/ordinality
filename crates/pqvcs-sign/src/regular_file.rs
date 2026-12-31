//! Non-blocking regular-file opens for `pqvcs-sign` inputs.
//!
//! Opens target paths read-only with `O_NONBLOCK` on Unix (following symlinks,
//! since signing symlinks to regular files is supported) and validates
//! `is_file()` on the opened descriptor so FIFOs and other non-regular files
//! are rejected without blocking or TOCTOU races.

use std::fs::{self, File, Metadata};
use std::io;
use std::path::Path;

use pqvcs_kernel::artifact::MAX_SIGNATURE_FILE_LEN;
use pqvcs_kernel::ArtifactError;

use crate::error::ToolError;

/// Opens `path` read-only without blocking on Unix FIFOs and verifies that the
/// opened descriptor refers to a regular file, returning both the descriptor
/// and its metadata.
pub(crate) fn open_regular_file_with_metadata(path: &Path) -> Result<(File, Metadata), ToolError> {
    let file = match pqvcs_kernel::regular_file::open_read_only_nonblock(path) {
        Ok(file) => file,
        Err(source) => {
            if source.kind() == io::ErrorKind::PermissionDenied
                && fs::metadata(path).is_ok_and(|meta| !meta.is_file())
            {
                return Err(ToolError::NotRegularFile(path.to_path_buf()));
            }
            return Err(ToolError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let meta = file.metadata().map_err(|source| ToolError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ToolError::NotRegularFile(path.to_path_buf()));
    }
    Ok((file, meta))
}

/// Opens `path` read-only without blocking on Unix FIFOs and verifies that the
/// opened descriptor refers to a regular file, returning the descriptor, its
/// metadata, and whether `path` itself was a symlink (or Windows reparse point).
///
/// For non-symlink regular files this issues a single non-following open and a
/// single descriptor metadata query, avoiding an extra `symlink_metadata` stat.
pub(crate) fn open_regular_file_with_symlink_flag(
    path: &Path,
) -> Result<(File, Metadata, bool), ToolError> {
    match pqvcs_kernel::regular_file::open_with_metadata(path, false) {
        Ok((file, meta)) => Ok((file, meta, false)),
        Err(err) => {
            #[cfg(windows)]
            if err.kind() == io::ErrorKind::InvalidData {
                let (file, meta) = open_regular_file_with_metadata(path)?;
                return Ok((file, meta, true));
            }
            if err.kind() == io::ErrorKind::InvalidData {
                return Err(ToolError::NotRegularFile(path.to_path_buf()));
            }
            if err.kind() == io::ErrorKind::PermissionDenied
                && fs::metadata(path).is_ok_and(|meta| !meta.is_file())
            {
                return Err(ToolError::NotRegularFile(path.to_path_buf()));
            }
            #[cfg(unix)]
            if err.kind() != io::ErrorKind::NotFound
                && err.kind() != io::ErrorKind::PermissionDenied
                && fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
            {
                let (file, meta) = open_regular_file_with_metadata(path)?;
                return Ok((file, meta, true));
            }
            Err(ToolError::Io {
                path: path.to_path_buf(),
                source: err,
            })
        }
    }
}

/// Opens `path` read-only without blocking on Unix FIFOs and verifies that the
/// opened descriptor refers to a regular file.
pub(crate) fn open_regular_file(path: &Path) -> Result<File, ToolError> {
    open_regular_file_with_metadata(path).map(|(file, _)| file)
}

/// Reads a regular file up to `max_bytes`, preallocating from the already-queried
/// metadata length. Returns `Ok(None)` if the file exceeds `max_bytes`.
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, ToolError> {
    let (file, meta) = open_regular_file_with_metadata(path)?;
    pqvcs_kernel::regular_file::read_bounded_from_file(file, Some(meta.len()), max_bytes).map_err(
        |source| ToolError::Io {
            path: path.to_path_buf(),
            source,
        },
    )
}

/// Reads a regular Signature_File up to [`MAX_SIGNATURE_FILE_LEN`] bytes,
/// preallocating from the already-queried metadata length.
pub(crate) fn read_signature_regular_file(path: &Path) -> Result<Vec<u8>, ToolError> {
    match read_regular_file_bounded(path, MAX_SIGNATURE_FILE_LEN as u64)? {
        Some(bytes) => Ok(bytes),
        None => Err(ToolError::Verify(ArtifactError::TooLarge)),
    }
}
