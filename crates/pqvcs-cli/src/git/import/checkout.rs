use std::collections::BTreeSet;

use pqvcs_kernel::git::{parse_commit_body, GitId, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::KernelError;

use super::{
    attribute_probe_tree, available_commit_tree, checkout_entries, conflicts_with_target,
    entry_blocks_path, flatten_git_tree, object, print_warning, AttrReuse, Conversion,
    GitTreeShape, ProbeCache, TreeBudgetCache,
};
use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::convert::AttributeScratch;
use crate::git::objects::CatFile;
use crate::repo::Repo;
use crate::wc::state::Entry;

pub(super) struct CheckoutMove<'a> {
    pub(super) old_commit: Option<&'a GitId>,
    pub(super) new_commit: &'a GitId,
    pub(super) old_working_tree: &'a ObjectId,
    pub(super) fallback_tree: &'a ObjectId,
}

/// Builds the exact tree a Git checkout from `old_commit` to `new_commit`
/// leaves behind. Passing the old Git tree and working-copy tree to the
/// converter makes entries Git did not touch reuse the bytes they already had;
/// only entries whose raw Git object or mode changed are converted afresh.
/// Reusing either the whole target Revision or a whole fresh-checkout
/// conversion is wrong when conversion changes bytes at the Git boundary,
/// because checkout rewrites only changed entries.
#[allow(clippy::too_many_arguments)]
pub(super) fn checkout_tree_for_move(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    reader: &mut CatFile,
    empty_tree: &ObjectId,
    checkout: CheckoutMove<'_>,
    probe_cache: &mut ProbeCache,
    budget_cache: &mut TreeBudgetCache,
) -> Result<ObjectId, CliError> {
    let old_git_tree = match checkout.old_commit {
        None => None,
        Some(commit) => {
            let Some(tree) = available_commit_tree(reader, commit)? else {
                // Exact reconstruction needs the displaced tip's raw Git tree.
                // Git may have pruned it before ord first saw the move. Keep
                // the pre-overlay behavior for that degraded case rather than
                // blocking every later sync; the following snapshot reconciles
                // any line-ending differences it can observe.
                return Ok(checkout.fallback_tree.clone());
            };
            Some(tree)
        }
    };
    let body = object(reader, checkout.new_commit, GitObjectType::Commit)?;
    let parsed =
        parse_commit_body(checkout.new_commit.format(), &body).map_err(KernelError::from)?;
    let probe = attribute_probe_tree(
        repo,
        reader,
        cfg.object_format,
        &parsed.tree,
        old_git_tree.as_ref(),
        Some(checkout.old_working_tree),
        probe_cache,
    )?;
    let attr_tree = probe.unwrap_or_else(|| empty_tree.clone());
    let attrs = Attributes::from_tree(repo, &attr_tree, cfg)?;
    let mut conversion = Conversion {
        repo,
        git,
        cfg,
        attrs: &attrs,
        attr_reuse: AttrReuse::Ignore,
        reader,
        budget_cache,
        inherited: &[],
        scratch: AttributeScratch::new(repo, cfg),
        foreign: Vec::new(),
        warnings: Vec::new(),
    };
    let converted = conversion.directory(
        &parsed.tree,
        b"",
        old_git_tree.as_ref(),
        Some(checkout.old_working_tree),
        checkout.new_commit,
    )?;
    for warning in &conversion.warnings {
        print_warning(warning);
    }

    let converted_flat = checkout_entries(repo, &converted)?;
    let old_working_flat = checkout_entries(repo, checkout.old_working_tree)?;
    let mut hybrid = old_working_flat.clone();
    let mut old_shape = GitTreeShape::default();
    if let Some(tree) = old_git_tree.as_ref() {
        flatten_git_tree(
            reader,
            cfg.object_format,
            tree,
            b"",
            true,
            budget_cache,
            &mut old_shape,
        )?;
    }
    let mut new_shape = GitTreeShape::default();
    flatten_git_tree(
        reader,
        cfg.object_format,
        &parsed.tree,
        b"",
        true,
        budget_cache,
        &mut new_shape,
    )?;

    let mut paths = BTreeSet::new();
    paths.extend(old_shape.leaves.keys().cloned());
    paths.extend(new_shape.leaves.keys().cloned());
    let mut updated_target_paths = BTreeSet::new();
    for path in paths {
        if old_shape.leaves.get(&path) == new_shape.leaves.get(&path) {
            continue;
        }
        if new_shape.leaves.contains_key(&path) {
            updated_target_paths.insert(path.clone());
        }
        if let Some(entry) = converted_flat.get(&path) {
            hybrid.insert(path.clone(), entry.clone());
        } else {
            hybrid.remove(&path);
        }
    }

    let local_only: Vec<Vec<u8>> = old_working_flat
        .into_keys()
        .filter(|path| !old_shape.leaves.contains_key(path) && !new_shape.leaves.contains_key(path))
        .collect();
    for path in local_only {
        if conflicts_with_target(&path, &updated_target_paths) {
            hybrid.remove(&path);
        }
    }

    // Empty directories are target-state markers: they arise only where a Git
    // tree directory has no representable ord entries (for example because
    // every entry below it is foreign). Replace the old set with the target's
    // set, but do not represent one as empty when local entries below it mean
    // the checkout left it non-empty.
    hybrid.retain(|_, entry| entry.kind != EntryKind::Directory);
    for path in &new_shape.empty_dirs {
        if entry_blocks_path(&hybrid, path) {
            continue;
        }
        hybrid.insert(
            path.clone(),
            Entry {
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            },
        );
    }

    crate::wc::tree::build_tree(repo.store(), &hybrid)
}

pub(super) fn checkout_tree_for_unborn(
    repo: &Repo,
    cfg: &GitConfig,
    reader: &mut CatFile,
    old_commit: Option<&GitId>,
    old_working_tree: &ObjectId,
    empty_tree: &ObjectId,
    budget_cache: &mut TreeBudgetCache,
) -> Result<ObjectId, CliError> {
    let old_git_tree = match old_commit {
        None => None,
        Some(commit) => {
            let Some(tree) = available_commit_tree(reader, commit)? else {
                return Ok(empty_tree.clone());
            };
            Some(tree)
        }
    };
    let mut hybrid = checkout_entries(repo, old_working_tree)?;
    let mut old_shape = GitTreeShape::default();
    if let Some(tree) = old_git_tree.as_ref() {
        flatten_git_tree(
            reader,
            cfg.object_format,
            tree,
            b"",
            true,
            budget_cache,
            &mut old_shape,
        )?;
    }
    for path in old_shape.leaves.keys() {
        hybrid.remove(path);
    }
    hybrid.retain(|_, entry| entry.kind != EntryKind::Directory);
    crate::wc::tree::build_tree(repo.store(), &hybrid)
}
