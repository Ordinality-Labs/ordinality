//! Metadata-based fallback for `same_entry` when platform file IDs are
//! unavailable.

use std::fs;
use std::io;
use std::path::Path;

/// Compares `symlink_metadata` fields when a platform or filesystem cannot
/// provide stable file IDs.
pub(super) fn by_metadata(a: &Path, b: &Path) -> io::Result<bool> {
    let (a, b) = match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    Ok(a.file_type() == b.file_type()
        && a.len() == b.len()
        && a.modified().ok() == b.modified().ok()
        && a.created().ok() == b.created().ok())
}
