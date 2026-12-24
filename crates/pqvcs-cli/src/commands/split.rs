//! `ord split [-r REV] [-m MSG] [--force] [-n|--dry-run] [PATHS...]` —
//! partition a revision into two sequential revisions where the first keeps
//! the original `ChangeId` with the selected paths and the second receives a
//! new `ChangeId` with the remaining changes.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::integrate::{
    dedup_preserving_order, descendants_of, ensure_no_existing_conflicts, load_change,
    parents_tree, reachable_children, resolve_single, rev_prefix, topo_sort,
};
use super::rebase::replay_revision;
use super::reshape::{change_prefix, run_reshape, run_reshape_dry_run, ReshapePlan};
use super::restore::{apply_restore_paths, resolve_restore_path};
use super::save::paths_for_repo;
use super::RunContext;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

/// Arguments of `ord split`.
#[derive(Debug, Args)]
pub struct SplitArgs {
    /// Revision to split (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Description for the first split revision.
    #[arg(short = 'm', long = "message", value_name = "TEXT")]
    pub message: Option<String>,
    /// Allow split during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what split would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Paths to place in the first revision (remaining changes go into the second revision).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Partitions a revision by path into two sequential revisions and replays
/// descendants onto the second revision.
pub fn split(args: &SplitArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return split_dry_run(args, ctx);
    }
    let key_store = KeyStore::device_default()?;
    run_reshape(ctx, &key_store, args.force, |repo, store, idx, view| {
        let repo_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
        compute_split(repo, store, idx, view, args, &repo_paths, false)
    })
}

fn split_dry_run(args: &SplitArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_reshape_dry_run(ctx, args.force, "ord split", |repo, store, idx, view| {
        let repo_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
        compute_split(repo, store, idx, view, args, &repo_paths, true)
    })
}

fn compute_split(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &SplitArgs,
    repo_paths: &[Vec<u8>],
    dry_run: bool,
) -> Result<ReshapePlan, CliError> {
    if repo_paths.is_empty() {
        return Err(CliError::Integrate(
            "split requires at least one path to place in the first revision".to_owned(),
        ));
    }

    let hash_alg = repo.config().hash;
    let old_wc_change = load_change(store, &view.working_copy)?;
    let rev_expr = args.revision.as_deref().unwrap_or("@");
    let target_id = resolve_single(repo, store, idx, view, rev_expr)?;
    let target_change = load_change(store, &target_id)?;

    let mut cache = TreeCache::new(store);
    let mut clean_trees: HashSet<ObjectId> = HashSet::new();
    ensure_no_existing_conflicts(
        &mut cache,
        &mut clean_trees,
        &target_id,
        &target_change,
        &view.working_copy,
        "split",
    )?;

    let children = reachable_children(store, view)?;
    let descendants = descendants_of([target_id.clone()], &children);
    let desc_order = topo_sort(store, &descendants)?;
    for desc_id in &desc_order {
        let desc_change = load_change(store, desc_id)?;
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            desc_id,
            &desc_change,
            &view.working_copy,
            "split",
        )?;
    }

    let parent_tree = parents_tree(
        &mut cache,
        hash_alg,
        &target_change.parents,
        ConflictOrigin::Rebase,
    )?
    .tree;

    let folding = repo.config().name_folding();
    let mut resolved = Vec::with_capacity(repo_paths.len());
    for path in repo_paths {
        resolved.push(resolve_restore_path(
            &mut cache,
            &parent_tree,
            &target_change.tree,
            path,
            folding,
        )?);
    }
    let first_tree = apply_restore_paths(&mut cache, &parent_tree, &target_change.tree, &resolved)?;
    if first_tree == parent_tree {
        return Err(CliError::Integrate(
            "selected paths have no changes in this revision".to_owned(),
        ));
    }
    if first_tree == target_change.tree {
        return Err(CliError::Integrate(
            "selected paths cover all changes in this revision; nothing remains for the second revision"
                .to_owned(),
        ));
    }

    let first_desc = match &args.message {
        Some(msg) => msg.as_bytes().to_vec(),
        None => target_change.description.clone(),
    };
    let second_desc = target_change.description.clone();
    let now = SystemClock.now();

    let first_change = Change {
        id: target_change.id,
        parents: target_change.parents.clone(),
        predecessors: vec![target_id.clone()],
        tree: first_tree,
        description: first_desc,
        time: now,
    };
    let first_id = store.put(&first_change.encode()?)?;

    let second_change_id = ChangeId::random()?;
    let second_change = Change {
        id: second_change_id,
        parents: vec![first_id.clone()],
        predecessors: vec![target_id.clone()],
        tree: target_change.tree.clone(),
        description: second_desc,
        time: now,
    };
    let second_id = store.put(&second_change.encode()?)?;

    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = vec![first_id.clone(), second_id.clone()];
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    rewritten.insert(target_id, second_id.clone());

    for desc_id in &desc_order {
        let desc_change = load_change(store, desc_id)?;
        let new_parents = dedup_preserving_order(
            desc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let (new_id, conflicts) = replay_revision(
            &mut cache,
            hash_alg,
            desc_id,
            &desc_change,
            new_parents,
            now,
        )?;
        rewritten.insert(desc_id.clone(), new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }

    let next_wc = rewritten
        .get(&view.working_copy)
        .cloned()
        .unwrap_or_else(|| view.working_copy.clone());
    let next_branches: Vec<(Vec<u8>, ObjectId)> = view
        .branches()
        .iter()
        .map(|(name, tip)| {
            let updated = rewritten.get(tip).cloned().unwrap_or_else(|| tip.clone());
            (name.clone(), updated)
        })
        .collect();
    let next_view = View::new_with_tags(next_wc.clone(), next_branches, view.tags().to_vec())?;
    let new_wc_change = load_change(store, &next_wc)?;

    let verb = if dry_run { "would split" } else { "split" };
    let summary = format!(
        "{verb} {} into {} ({}) and {} ({})",
        change_prefix(&target_change.id),
        change_prefix(&first_change.id),
        rev_prefix(&first_id),
        change_prefix(&second_change_id),
        rev_prefix(&second_id),
    );

    Ok(ReshapePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        summary,
        conflicted_revs,
    })
}
