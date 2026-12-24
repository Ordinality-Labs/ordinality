use std::collections::BTreeMap;

use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;

use super::{
    available_commit_tree, flatten_git_tree, load, GitTreeShape, LazyCatFile, ParsedGitTreeCache,
    TreeBudgetCache,
};
use crate::git::config::GitConfig;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;

fn checkout_entries(
    object_store: &dyn ObjectStore,
    tree: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let root: Tree = load(object_store, tree)?;
    let mut out = BTreeMap::new();
    pqvcs_cli_core::wc::tree::flatten(
        object_store,
        &root,
        &mut out,
        None,
        pqvcs_cli_core::wc::tree::EmptyDirs::Keep,
    )?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn checkout_tree_for_unborn(
    object_store: &dyn ObjectStore,
    cfg: &GitConfig,
    reader: &mut LazyCatFile<'_>,
    old_commit: Option<&GitId>,
    old_working_tree: &ObjectId,
    empty_tree: &ObjectId,
    budget_cache: &mut TreeBudgetCache,
    tree_cache: &mut ParsedGitTreeCache,
) -> Result<ObjectId, CliError> {
    let old_git_tree = match old_commit {
        None => None,
        Some(commit) => {
            let Some(tree) = available_commit_tree(reader.get_mut()?, commit)? else {
                return Ok(empty_tree.clone());
            };
            Some(tree)
        }
    };
    let mut hybrid = checkout_entries(object_store, old_working_tree)?;
    let mut old_shape = GitTreeShape::default();
    if let Some(tree) = old_git_tree.as_ref() {
        flatten_git_tree(
            reader.get_mut()?,
            cfg.object_format,
            tree,
            b"",
            true,
            budget_cache,
            tree_cache,
            &mut old_shape,
        )?;
    }
    for path in old_shape.leaves.keys() {
        hybrid.remove(path);
    }
    hybrid.retain(|_, entry| entry.kind != EntryKind::Directory);
    pqvcs_cli_core::wc::tree::build_tree(object_store, &hybrid)
}
