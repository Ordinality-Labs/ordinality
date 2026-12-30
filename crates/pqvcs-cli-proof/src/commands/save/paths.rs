//! Path-scoped tree splicing and repo-relative path normalization helpers for
//! `ord save`.

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Tree;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

pub(super) fn empty_tree_id(repo: &Repo) -> Result<ObjectId, CliError> {
    let empty = Tree::empty().encode()?;
    Ok(ObjectId::of_encoded(repo.config().hash, &empty))
}

pub(super) fn build_scoped_tree(
    repo: &Repo,
    store: &dyn ObjectStore,
    base_tree: &ObjectId,
    current_tree: &ObjectId,
    requested_paths: &[Vec<u8>],
) -> Result<ObjectId, CliError> {
    build_scoped_tree_with_cache(repo, store, base_tree, current_tree, requested_paths)
        .map(|(tree, _)| tree)
}

pub(super) fn build_scoped_tree_with_cache<'a>(
    repo: &Repo,
    store: &'a dyn ObjectStore,
    base_tree: &ObjectId,
    current_tree: &ObjectId,
    requested_paths: &[Vec<u8>],
) -> Result<(ObjectId, Option<TreeCache<'a>>), CliError> {
    if requested_paths.is_empty() {
        return Ok((current_tree.clone(), None));
    }
    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);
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
    let tree = super::super::restore_paths::apply_restore_paths(
        &mut cache,
        base_tree,
        current_tree,
        &resolved,
    )?;
    Ok((tree, Some(cache)))
}

pub(super) fn trees_eq(
    repo: &Repo,
    store: &dyn ObjectStore,
    old: &ObjectId,
    new: &ObjectId,
) -> Result<bool, CliError> {
    pqvcs_cli_git::git::promisor::trees_promisor_equivalent(repo, store, old, new)
}

pub use pqvcs_cli_core::tree_path::paths_for_repo;
