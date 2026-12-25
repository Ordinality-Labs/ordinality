//! Converts one Git commit's tree into any object store, for M9a rehearsal.
//!
//! The same conversion `ord` uses on import, but it writes only to the store
//! it is given (an in-memory overlay), records no mapping, ref or operation,
//! and never starts an attribute scratch directory.

use std::collections::HashSet;

use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use super::tree_cache::ParsedGitTreeCache;
use super::{AttrReuse, Conversion, TreeBudgetCache};
use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::convert::AttributeScratch;
use crate::git::objects::CatFile;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;

#[derive(Debug)]
/// A converted Git tree together with the Git tree it came from.
pub struct Converted {
    /// The Git tree ID.
    pub git_tree: GitId,
    /// The ord tree written to the target store.
    pub tree: ObjectId,
    /// Its `.gitattributes` files, to decide whether a later conversion may
    /// reuse subtrees.
    attribute_files: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Converts `git_tree` into `out`. With `parent` (a tree converted earlier
/// into the same store with equal attribute files) every unchanged subtree is
/// reused instead of converted again.
///
/// Refuses a tree whose attributes hand conversion to Git (`filter`, `ident`,
/// `working-tree-encoding`): that needs a scratch directory, and a rehearsal
/// writes nothing outside memory.
#[allow(clippy::too_many_arguments)]
pub fn convert_git_tree(
    out: &dyn ObjectStore,
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    reader: &mut CatFile,
    git_tree: &GitId,
    parent: Option<&Converted>,
    commit: &GitId,
) -> Result<Converted, CliError> {
    let attrs = Attributes::from_git_tree(repo, reader, git_tree, cfg)?;
    if attrs.has_delegated_rules() {
        return Err(CliError::GitData(
            "attributes delegate conversion to Git, which a rehearsal does not run",
        ));
    }
    let attribute_files = attrs.tree_files().to_vec();
    let reusable = parent.filter(|parent| parent.attribute_files == attribute_files);
    let mut budget_cache = TreeBudgetCache::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let mut scratch = AttributeScratch::new(repo, cfg);
    let changed_dirs = HashSet::new();
    let mut conversion = Conversion {
        repo,
        store: out,
        git,
        cfg,
        attrs: &attrs,
        attr_reuse: AttrReuse::Check {
            parent_attrs: None,
            changed_dirs: &changed_dirs,
            filter_policy: None,
        },
        reader,
        budget_cache: &mut budget_cache,
        tree_cache: &mut tree_cache,
        inherited: &[],
        scratch: &mut scratch,
        foreign: Vec::new(),
        warnings: Vec::new(),
        pending_smudge: Vec::new(),
        pending_trees: Vec::new(),
    };
    let tree = conversion.directory(
        git_tree,
        b"",
        reusable.map(|parent| &parent.git_tree),
        reusable.map(|parent| &parent.tree),
        commit,
    )?;
    Ok(Converted {
        git_tree: git_tree.clone(),
        tree,
        attribute_files,
    })
}
