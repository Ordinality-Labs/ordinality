//! Path-scoped tree splicing and repo-relative path normalization helpers for
//! `ord save`.

use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

pub(super) fn build_scoped_tree(
    repo: &Repo,
    store: &dyn ObjectStore,
    base_tree: &ObjectId,
    current_tree: &ObjectId,
    requested_paths: &[Vec<u8>],
) -> Result<ObjectId, CliError> {
    if requested_paths.is_empty() {
        return Ok(current_tree.clone());
    }
    let mut cache = TreeCache::new(store);
    let folding = repo.config().name_folding();
    let mut resolved = Vec::with_capacity(requested_paths.len());
    for path in requested_paths {
        resolved.push(super::super::restore_paths::resolve_restore_path(
            &mut cache,
            base_tree,
            current_tree,
            path,
            folding,
        )?);
    }
    super::super::restore_paths::apply_restore_paths(&mut cache, base_tree, current_tree, &resolved)
}

/// Converts user paths to repository-relative, `/`-separated byte paths.
/// Relative paths start at the command's working directory; `.` components
/// are removed and `..` components are resolved lexically without leaving
/// the repository. An empty result names the repository root.
pub fn paths_for_repo(
    repo: &Repo,
    cwd: &Path,
    paths: &[PathBuf],
) -> Result<Vec<Vec<u8>>, CliError> {
    crate::helpers::paths_for_repo(repo, cwd, paths)
}
