//! `ord duplicate <REV>... [-d DEST...]` — replays selected revisions with
//! newly generated `ChangeId` values while leaving source revisions intact.

use std::collections::{HashMap, HashSet};

use clap::{ArgAction, Args};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::integrate::{
    after_snapshot, dedup_preserving_order, ensure_no_existing_conflicts, load_change,
    load_change_from, load_current_view, parents_tree, resolve_revisions, rev_prefix, topo_sort,
};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Arguments of `ord duplicate`.
#[derive(Debug, Args)]
pub struct DuplicateArgs {
    /// Revision(s) to duplicate.
    #[arg(value_name = "REV", required = true, num_args = 1..)]
    pub revisions: Vec<String>,
    /// Optional destination revision(s) to replay the duplicated revisions onto.
    #[arg(
        short = 'd',
        long = "destination",
        value_name = "DEST",
        num_args = 1..,
        action = ArgAction::Append
    )]
    pub destination: Vec<String>,
    /// Allow duplicate during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
}

struct DuplicatePlan {
    old_wc_tree: ObjectId,
    new_wc_tree: ObjectId,
    next_view: View,
    created: Vec<ObjectId>,
    summary_lines: Vec<String>,
    conflicted_paths: Vec<Vec<u8>>,
}

/// Duplicates selected revisions with fresh `ChangeId` values, optionally
/// replaying them onto `-d <dest>`, while leaving source revisions untouched.
pub fn duplicate(args: &DuplicateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;

    let (report, _) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let plan = compute_duplicate(&repo, &idx, args)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let needs_checkout = plan.old_wc_tree != plan.new_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &plan.old_wc_tree, &plan.new_wc_tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::DUPLICATE,
        &plan.next_view,
        &plan.created,
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        checkout::checkout(
            &repo,
            &mut idx,
            &signer,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
    }

    let mut out = String::new();
    for line in &plan.summary_lines {
        out.push_str(line);
        out.push('\n');
    }
    if !plan.conflicted_paths.is_empty() {
        out.push_str("conflicts:\n");
        for path in &plan.conflicted_paths {
            out.push_str(&format!("  {}\n", escape(path)));
        }
        out.push_str(
            "hint: run 'ord resolve --list' to inspect or 'ord resolve --take <side> <path>' to resolve\n",
        );
    }

    write_stdout(&out)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn compute_duplicate(
    repo: &Repo,
    idx: &OpIndex,
    args: &DuplicateArgs,
) -> Result<DuplicatePlan, CliError> {
    let view = load_current_view(repo, idx)?;
    let old_wc_change = load_change(repo, &view.working_copy)?;
    let targets = dedup_preserving_order(resolve_revisions(repo, idx, &args.revisions)?);
    if targets.is_empty() {
        return Err(CliError::Integrate(
            "duplicate requires at least one revision".to_owned(),
        ));
    }

    let hash_alg = repo.config().hash;
    let batch = repo.store().batch();
    let plan = {
        let mut cache = TreeCache::new(&batch);
        let mut clean_trees: HashSet<ObjectId> = HashSet::new();

        let destinations = if args.destination.is_empty() {
            None
        } else {
            let dests = dedup_preserving_order(resolve_revisions(repo, idx, &args.destination)?);
            if dests.is_empty() {
                return Err(CliError::Integrate(
                    "destination matched no revisions".to_owned(),
                ));
            }
            for dest_id in &dests {
                let dest_change = load_change_from(&batch, dest_id)?;
                ensure_no_existing_conflicts(
                    &mut cache,
                    &mut clean_trees,
                    dest_id,
                    &dest_change,
                    "duplicate onto",
                )?;
            }
            Some(dests)
        };

        let target_set: HashSet<ObjectId> = targets.iter().cloned().collect();
        let order = topo_sort(repo, &target_set)?;

        for rev_id in &order {
            let change = load_change_from(&batch, rev_id)?;
            ensure_no_existing_conflicts(
                &mut cache,
                &mut clean_trees,
                rev_id,
                &change,
                "duplicate",
            )?;
        }

        let now = SystemClock.now();
        let mut duplicated: HashMap<ObjectId, ObjectId> = HashMap::new();
        let mut created: Vec<ObjectId> = Vec::new();
        let mut summary_lines: Vec<String> = Vec::new();
        let mut conflicted_paths: Vec<Vec<u8>> = Vec::new();
        let mut last_tree = old_wc_change.tree.clone();

        for rev_id in &order {
            let old_change = load_change_from(&batch, rev_id)?;
            let is_root = !old_change.parents.iter().any(|p| target_set.contains(p));
            let new_parents = if is_root {
                match &destinations {
                    Some(dests) => dests.clone(),
                    None => old_change.parents.clone(),
                }
            } else {
                dedup_preserving_order(
                    old_change
                        .parents
                        .iter()
                        .map(|p| duplicated.get(p).cloned().unwrap_or_else(|| p.clone()))
                        .collect(),
                )
            };

            let old_parent_tree = parents_tree(
                &mut cache,
                hash_alg,
                &old_change.parents,
                ConflictOrigin::Rebase,
            )?
            .tree;
            let new_parent_res =
                parents_tree(&mut cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;
            let (new_tree, conflicts) = if old_parent_tree == new_parent_res.tree {
                (old_change.tree.clone(), new_parent_res.conflicts)
            } else {
                let merged = tree_merge::merge_trees_with_cache(
                    &mut cache,
                    hash_alg,
                    &old_parent_tree,
                    &new_parent_res.tree,
                    &old_change.tree,
                    ConflictOrigin::Rebase,
                )?;
                (merged.tree, merged.conflicts)
            };

            let new_change_id = ChangeId::random()?;
            let new_change = Change {
                id: new_change_id,
                parents: new_parents,
                predecessors: Vec::new(),
                tree: new_tree.clone(),
                description: old_change.description.clone(),
                time: now,
            };
            let new_id = batch.put(&new_change.encode()?)?;
            summary_lines.push(format!(
                "duplicated {} as {} ({})",
                rev_prefix(rev_id),
                new_change_id.render(),
                rev_prefix(&new_id)
            ));
            duplicated.insert(rev_id.clone(), new_id.clone());
            created.push(new_id);
            conflicted_paths.extend(conflicts);
            last_tree = new_tree;
        }

        let Some(last_created) = created.last().cloned() else {
            return Err(CliError::Integrate("nothing duplicated".to_owned()));
        };

        // Leave all existing branches untouched; point working_copy at the last
        // duplicated revision so conflicts appear in `ord resolve --list` and
        // `ord undo` restores the prior working copy and View in one step.
        let next_view =
            View::new_with_tags(last_created, view.branches().to_vec(), view.tags().to_vec())?;
        conflicted_paths.sort();
        conflicted_paths.dedup();

        DuplicatePlan {
            old_wc_tree: old_wc_change.tree,
            new_wc_tree: last_tree,
            next_view,
            created,
            summary_lines,
            conflicted_paths,
        }
    };

    batch.finish()?;
    Ok(plan)
}
