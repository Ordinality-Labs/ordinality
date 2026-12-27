//! Path-scoped tree splicing and repo-relative path normalization helpers for
//! `ord save`.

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

pub use pqvcs_cli_core::tree_path::paths_for_repo;
