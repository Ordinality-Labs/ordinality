//! Read-only-store tree materialization for `ord bisect`.
//!
//! Delegates tree materialization to the shared safe materializer in
//! [`pqvcs_cli_wc::wc::materialize`] so `ord bisect` and working-copy checkout
//! share one path-validation and symlink-safe traversal implementation without
//! creating `Change` objects, writing to `.ord/oplog`, writing to
//! `.ord/objects`, or touching `.ord/` or `.git/`.

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::{case_probe, normalization_probe};
use pqvcs_cli_wc::wc::portable::NameFolding;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::helpers::remove_dir_tree_no_follow;

/// RAII temporary directory used by `ord bisect run --isolated`.
#[derive(Debug)]
pub(crate) struct IsolatedDir {
    path: PathBuf,
}

impl IsolatedDir {
    /// Creates a fresh temporary directory under the system temp directory.
    pub(crate) fn create() -> Result<Self, CliError> {
        let mut bytes = [0u8; 8];
        pqvcs_cli_engine::commands::bisect::fill_random_bytes(&mut bytes).map_err(|source| {
            CliError::Io {
                path: std::env::temp_dir(),
                source,
            }
        })?;
        let name = format!("ord-bisect-{}-{}", std::process::id(), hex::encode(bytes));
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(Self { path })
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
