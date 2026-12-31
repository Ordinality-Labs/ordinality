//! Read-only-store tree materialization for `ord bisect`.
//!
//! Delegates tree materialization to the shared safe materializer in
//! [`pqvcs_cli_wc::wc::materialize`] so `ord bisect` and working-copy checkout
//! share one path-validation and symlink-safe traversal implementation without
//! creating `Change` objects, writing to `.ord/oplog`, writing to
//! `.ord/objects`, or touching `.ord/` or `.git/`.

use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::private_fs;
use pqvcs_cli_core::repo::{case_probe, normalization_probe};
use pqvcs_cli_wc::wc::portable::NameFolding;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::helpers::remove_dir_tree_no_follow;

const MAX_CREATE_ATTEMPTS: u8 = 16;

/// RAII temporary directory used by `ord bisect run --isolated`.
#[derive(Debug)]
pub(crate) struct IsolatedDir {
    path: PathBuf,
}

impl IsolatedDir {
    /// Creates a fresh private temporary directory (`0o700` on Unix) under the
    /// system temp directory.
    pub(crate) fn create() -> Result<Self, CliError> {
        Self::create_in(
            &std::env::temp_dir(),
            pqvcs_cli_engine::commands::bisect::fill_random_bytes,
        )
    }

    fn create_in(
        base_tmp: &Path,
        mut fill_random: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> Result<Self, CliError> {
        let mut last_path = base_tmp.to_path_buf();
        for _ in 0..MAX_CREATE_ATTEMPTS {
            let mut bytes = [0u8; 8];
            fill_random(&mut bytes).map_err(|source| CliError::Io {
                path: base_tmp.to_path_buf(),
                source,
            })?;
            let name = format!("ord-bisect-{}-{}", std::process::id(), hex::encode(bytes));
            let path = base_tmp.join(name);
            match private_fs::create_private_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    last_path = path;
                }
                Err(source) => {
                    return Err(CliError::Io { path, source });
                }
            }
        }
        Err(CliError::Io {
            path: last_path,
            source: io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not create a unique isolated bisect temporary directory",
            ),
        })
    }

    /// Returns the path of the isolated temporary directory.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Probes the filesystem volume hosting this isolated directory for case
    /// sensitivity and Unicode normalization folding.
    pub(crate) fn probe_name_folding(&self) -> Result<NameFolding, CliError> {
        let case = case_probe(&self.path)?;
        let normalization = normalization_probe(&self.path)?;
        Ok(NameFolding {
            case,
            normalization,
        })
    }
}

impl Drop for IsolatedDir {
    fn drop(&mut self) {
        let _ = remove_dir_tree_no_follow(&self.path);
    }
}

/// Applies the diff from `from_tree` to `to_tree` onto `root` without mutating
/// `.ord/oplog`, `.ord/objects`, `.ord/`, or `.git/`.
pub(crate) fn materialize_tree_diff(
    store: &dyn ObjectStore,
    root: &Path,
    from_tree: &ObjectId,
    to_tree: &ObjectId,
    folding: NameFolding,
) -> Result<(), CliError> {
    pqvcs_cli_wc::wc::materialize::materialize_tree_diff(store, root, from_tree, to_tree, folding)
}

/// Materializes all entries of `tree_id` into an empty directory `target_dir`.
pub(crate) fn materialize_tree_full(
    store: &dyn ObjectStore,
    target_dir: &Path,
    tree_id: &ObjectId,
    folding: NameFolding,
) -> Result<(), CliError> {
    pqvcs_cli_wc::wc::materialize::materialize_tree_full(store, target_dir, tree_id, folding)
}

#[cfg(test)]
mod tests;
