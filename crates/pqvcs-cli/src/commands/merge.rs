//! `ord merge <REV>... [-m MSG] [--no-ff]` — conflict-preserving multi-parent
//! merge creation (or fast-forward when applicable).

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::dry_run::{render_wc_diff, run_dry_run};
use super::integrate::{
    after_snapshot, dedup_preserving_order, empty_tree_id, ensure_no_existing_conflicts,
    load_change, load_current_view, merge_base_tree, resolve_revisions, rev_prefix,
};
use super::save::{
    attached_sync_point_branch, branch_to_move, id_prefix, print_snapshot_warnings, write_stdout,
};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Arguments of `ord merge`.
#[derive(Debug, Args)]
pub struct MergeArgs {
    /// Revision(s) to merge. Pass one revision to merge into the current line
    /// of work, or two or more revisions to create an explicit multi-parent merge.
    #[arg(value_name = "REV", required = true, num_args = 1..)]
    pub revisions: Vec<String>,
    /// Description for the merge revision.
    #[arg(short = 'm', long = "message", value_name = "TEXT")]
    pub message: Option<String>,
    /// Create a merge revision even when fast-forward is possible.
    #[arg(long)]
    pub no_ff: bool,
    /// Allow merge during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what merge would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

enum MergeOutcomePlan {
    UpToDate,
    Apply {
        old_wc_tree: ObjectId,
        new_wc_tree: ObjectId,
        next_view: Box<View>,
        created: Vec<ObjectId>,
        summary: String,
        conflicted_paths: Vec<Vec<u8>>,
    },
}

/// Merges two or more divergent revisions into a multi-parent `Change`,
/// preserving any conflicts as first-class tree entries.
pub fn merge(args: &MergeArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return merge_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;

    let (report, _) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let plan = (|| -> Result<MergeOutcomePlan, CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        let batch = repo.store().batch();
        let plan = compute_merge(&repo, &batch, &idx, &view, args, false)?;
        if matches!(plan, MergeOutcomePlan::Apply { .. }) {
            batch.finish()?;
        }
        Ok(plan)
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let MergeOutcomePlan::Apply {
        old_wc_tree,
        new_wc_tree,
        next_view,
        created,
        summary,
        conflicted_paths,
    } = plan
    else {
        return write_stdout("already up to date\n")
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    };

    let needs_checkout = old_wc_tree != new_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &old_wc_tree, &new_wc_tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::MERGE,
        &next_view,
        &created,
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        checkout::checkout(&repo, &mut idx, &signer, &old_wc_tree, &new_wc_tree).map_err(
            |source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            },
        )?;
    }

    let mut out = summary;
    if !conflicted_paths.is_empty() {
        out.push_str("conflicts:\n");
        for path in &conflicted_paths {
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

/// Read-only preview of `ord merge --dry-run`. Opens under the shared lock and
/// never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working
/// copy.
fn merge_dry_run(args: &MergeArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord merge", |state| {
        let view = state.effective_view()?;
        let plan = compute_merge(state.repo, state.overlay, state.idx, &view, args, true)?;
        let MergeOutcomePlan::Apply {
            old_wc_tree,
            new_wc_tree,
            summary,
            conflicted_paths,
            ..
        } = plan
        else {
            return write_stdout("already up to date\n");
        };

        let mut out = summary;
        if !conflicted_paths.is_empty() {
            out.push_str("conflicts:\n");
            for path in &conflicted_paths {
                out.push_str(&format!("  {}\n", escape(path)));
            }
        }
        out.push_str(&render_wc_diff(state.overlay, &old_wc_tree, &new_wc_tree)?);
        write_stdout(&out)
    })
}

fn compute_merge(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &MergeArgs,
    dry_run: bool,
) -> Result<MergeOutcomePlan, CliError> {
    let hash_alg = repo.config().hash;
    let wc_change = load_change(store, &view.working_copy)?;
    let resolved =
        dedup_preserving_order(resolve_revisions(repo, store, idx, view, &args.revisions)?);
    if resolved.is_empty() {
        return Err(CliError::Integrate(
            "merge requires at least one revision".to_owned(),
        ));
    }

    let attached = attached_sync_point_branch(repo, idx)?;
    let now = SystemClock.now();
    let mut cache = TreeCache::new(store);
    let mut clean_trees: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();

    // Determine the parent list to merge.
    let (parents, single_arg_mode) = if resolved.len() == 1 {
        let Some(theirs) = resolved.first().cloned() else {
            return Err(CliError::Integrate(
                "merge requires at least one revision".to_owned(),
            ));
        };
        let parent_tree = match wc_change.parents.first() {
            Some(p) => Some(load_change(store, p)?.tree),
            None => None,
        };
        let wc_clean = wc_change.description.is_empty()
            && wc_change.parents.len() == 1
            && match &parent_tree {
                Some(tree) => wc_change.tree == *tree,
                None => wc_change.tree == empty_tree_id(store)?,
            };
        let ours = if wc_clean {
            wc_change
                .parents
                .first()
                .cloned()
                .unwrap_or_else(|| view.working_copy.clone())
        } else {
            view.working_copy.clone()
        };
        (vec![ours, theirs], true)
    } else {
        (resolved, false)
    };

    // Fast-forward / up-to-date checks for 2-parent single-arg merges.
    if single_arg_mode {
        if let (Some(ours), Some(theirs)) = (parents.first(), parents.get(1)) {
            if ours == theirs {
                return Ok(MergeOutcomePlan::UpToDate);
            }
            if !args.no_ff {
                let ours_ancestors = revset::ancestors_of_with(store, [ours.clone()])?;
                if ours_ancestors.contains(theirs) {
                    return Ok(MergeOutcomePlan::UpToDate);
                }
                let theirs_ancestors = revset::ancestors_of_with(store, [theirs.clone()])?;
                if theirs_ancestors.contains(ours) {
                    let theirs_change = load_change(store, theirs)?;
                    ensure_no_existing_conflicts(
                        &mut cache,
                        &mut clean_trees,
                        theirs,
                        &theirs_change,
                        "merge",
                    )?;
                    let next_wc_change = Change {
                        id: ChangeId::random()?,
                        parents: vec![theirs.clone()],
                        predecessors: Vec::new(),
                        tree: theirs_change.tree.clone(),
                        description: Vec::new(),
                        time: now,
                    };
                    let next_wc_id = store.put(&next_wc_change.encode()?)?;
                    let mut branches = view.branches().to_vec();
                    if let Some(branch) = branch_to_move(view, Some(ours), attached.as_deref()) {
                        branches.retain(|(n, _)| n.as_slice() != branch.as_slice());
                        branches.push((branch, theirs.clone()));
                    }
                    let next_view =
                        View::new_with_tags(next_wc_id.clone(), branches, view.tags().to_vec())?;
                    let summary = if dry_run {
                        format!("would fast-forward to {}\n", rev_prefix(theirs))
                    } else {
                        format!("fast-forwarded to {}\n", rev_prefix(theirs))
                    };
                    return Ok(MergeOutcomePlan::Apply {
                        old_wc_tree: wc_change.tree,
                        new_wc_tree: theirs_change.tree,
                        next_view: Box::new(next_view),
                        created: vec![next_wc_id],
                        summary,
                        conflicted_paths: Vec::new(),
                    });
                }
            }
        }
    }

    let parents = dedup_preserving_order(parents);
    if parents.len() < 2 {
        return Err(CliError::Integrate(
            "merge requires at least two distinct revisions".to_owned(),
        ));
    }

    for parent_id in &parents {
        let change = load_change(store, parent_id)?;
        ensure_no_existing_conflicts(&mut cache, &mut clean_trees, parent_id, &change, "merge")?;
    }

    // Sequentially 3-way merge all parents.
    let Some(first_parent) = parents.first() else {
        return Err(CliError::Integrate(
            "merge requires at least two distinct revisions".to_owned(),
        ));
    };
    let mut acc_tree = load_change(store, first_parent)?.tree;
    let mut prev_rev = first_parent.clone();
    let mut conflicted_paths: Vec<Vec<u8>> = Vec::new();
    for next_parent in parents.iter().skip(1) {
        let base_tree = merge_base_tree(&mut cache, hash_alg, &prev_rev, next_parent)?;
        let next_tree = load_change(store, next_parent)?.tree;
        let merged = tree_merge::merge_trees_with_cache(
            &mut cache,
            hash_alg,
            &base_tree,
            &acc_tree,
            &next_tree,
            ConflictOrigin::Merge,
        )?;
        acc_tree = merged.tree;
        conflicted_paths.extend(merged.conflicts);
        prev_rev = next_parent.clone();
    }
    conflicted_paths.sort();
    conflicted_paths.dedup();

    let description = args.message.as_deref().unwrap_or("").as_bytes().to_vec();
    let merge_change = Change {
        id: ChangeId::random()?,
        parents: parents.clone(),
        predecessors: Vec::new(),
        tree: acc_tree.clone(),
        description: description.clone(),
        time: now,
    };
    let merge_id = store.put(&merge_change.encode()?)?;

    let next_wc_change = Change {
        id: ChangeId::random()?,
        parents: vec![merge_id.clone()],
        predecessors: Vec::new(),
        tree: acc_tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next_wc_id = store.put(&next_wc_change.encode()?)?;

    let mut branches = view.branches().to_vec();
    if let Some(branch) = branch_to_move(view, Some(first_parent), attached.as_deref()) {
        branches.retain(|(n, _)| n.as_slice() != branch.as_slice());
        branches.push((branch, merge_id.clone()));
    }
    let next_view = View::new_with_tags(next_wc_id.clone(), branches, view.tags().to_vec())?;

    let verb = if dry_run { "would merge" } else { "merged" };
    let mut summary = format!(
        "{verb} {} parents into {} ({})",
        parents.len(),
        merge_change.id.render(),
        rev_prefix(&merge_id)
    );
    if !description.is_empty() {
        summary.push_str(": ");
        summary.push_str(&escape(&description));
    }
    summary.push('\n');

    Ok(MergeOutcomePlan::Apply {
        old_wc_tree: wc_change.tree,
        new_wc_tree: acc_tree,
        next_view: Box::new(next_view),
        created: vec![merge_id, next_wc_id],
        summary,
        conflicted_paths,
    })
}
