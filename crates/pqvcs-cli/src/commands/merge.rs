//! `ord merge <REV>... [-m MSG] [--no-ff]` — conflict-preserving multi-parent
//! merge creation (or fast-forward when applicable).

use std::collections::HashSet;
use std::io::{self, IsTerminal};

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::dry_run::{render_wc_diff, run_dry_run};
use super::editor;
use super::integrate::{
    after_snapshot, dedup_preserving_order, empty_tree_id, ensure_no_existing_conflicts,
    format_conflict_summary, format_dry_run_conflicts, load_change, load_current_view,
    merge_base_tree, resolve_revisions, rev_prefix,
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
        conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    },
}

/// Merges two or more divergent revisions into a multi-parent `Change`,
/// preserving any conflicts as first-class tree entries.
pub fn merge(args: &MergeArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return merge_dry_run(args, ctx);
    }
    let key_store = KeyStore::device_default()?;
    merge_with_terminal(args, ctx, &key_store, io::stdin().is_terminal())
}

/// Test-only entrypoint allowing integration tests to exercise interactive TTY
/// prompting deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn merge_with_terminal_for_test(
    args: &MergeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
) -> Result<(), CliError> {
    merge_with_terminal(args, ctx, key_store, is_terminal)
}

fn merge_with_terminal(
    args: &MergeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
) -> Result<(), CliError> {
    if args.dry_run {
        return merge_dry_run(args, ctx);
    }
    let message = if args.message.is_none() && is_terminal {
        let prompt = {
            let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
            refuse_git_in_progress(&repo, args.force)?;
            let mut idx = super::open_index_write(&repo)?;
            let signer = current_signer(&repo, key_store, SystemClock.now())?;

            let (report, _) = super::prepare(&repo, &mut idx, &signer, key_store, &[])?;
            print_snapshot_warnings(&report);
            let snapshot_op = report.op.clone();

            match prepare_merge_prompt(&repo, &idx, args)
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
            {
                Some(template) => template,
                None => {
                    return apply_merge_locked(
                        &repo,
                        &mut idx,
                        &signer,
                        args,
                        None,
                        snapshot_op.as_ref(),
                    );
                }
            }
        };
        // `repo` and its write lock are dropped before spawning the editor.
        Some(editor::prompt_message(&prompt)?)
    } else {
        args.message.clone()
    };
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = current_signer(&repo, key_store, SystemClock.now())?;

    let (report, _) = super::prepare(&repo, &mut idx, &signer, key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    apply_merge_locked(
        &repo,
        &mut idx,
        &signer,
        args,
        message.as_deref(),
        snapshot_op.as_ref(),
    )
}

fn apply_merge_locked(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &crate::keys::Signer,
    args: &MergeArgs,
    message: Option<&str>,
    snapshot_op: Option<&ObjectId>,
) -> Result<(), CliError> {
    let plan = (|| -> Result<MergeOutcomePlan, CliError> {
        let view = load_current_view(repo.store(), idx)?;
        let batch = repo.store().batch();
        let plan = compute_merge(repo, &batch, idx, &view, args, message, false)?;
        if matches!(plan, MergeOutcomePlan::Apply { .. }) {
            batch.finish()?;
        }
        Ok(plan)
    })()
    .map_err(|e| after_snapshot(snapshot_op, e))?;

    let MergeOutcomePlan::Apply {
        old_wc_tree,
        new_wc_tree,
        next_view,
        created,
        summary,
        conflicted_revs,
    } = plan
    else {
        return write_stdout("already up to date\n").map_err(|e| after_snapshot(snapshot_op, e));
    };

    let needs_checkout = old_wc_tree != new_wc_tree;
    if needs_checkout {
        checkout::begin(repo, &old_wc_tree, &new_wc_tree)
            .map_err(|e| after_snapshot(snapshot_op, e))?;
    }

    let op = record(
        repo,
        idx,
        signer,
        op_type::MERGE,
        &next_view,
        &created,
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op, e))?;

    if needs_checkout {
        checkout::checkout(repo, idx, signer, &old_wc_tree, &new_wc_tree).map_err(|source| {
            CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            }
        })?;
    }

    let mut out = summary;
    if !conflicted_revs.is_empty() {
        out.push_str(&format_conflict_summary(
            &conflicted_revs,
            next_view.working_copy(repo.workspace())?,
        ));
    }

    write_stdout(&out)
        .and_then(|()| super::finish(repo, idx, signer))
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
        let plan = compute_merge(
            state.repo,
            state.overlay,
            state.idx,
            &view,
            args,
            args.message.as_deref(),
            true,
        )?;
        let MergeOutcomePlan::Apply {
            old_wc_tree,
            new_wc_tree,
            summary,
            conflicted_revs,
            ..
        } = plan
        else {
            return write_stdout("already up to date\n");
        };

        let mut out = summary;
        out.push_str(&format_dry_run_conflicts(&conflicted_revs));
        out.push_str(&render_wc_diff(state.overlay, &old_wc_tree, &new_wc_tree)?);
        write_stdout(&out)
    })
}

/// Checks whether a merge will create a real multi-parent merge commit and, if
/// so, builds the pre-filled editor comment template listing parents and any
/// conflicted paths. Returns `Ok(None)` for `UpToDate` or fast-forward cases.
fn prepare_merge_prompt(
    repo: &Repo,
    idx: &OpIndex,
    args: &MergeArgs,
) -> Result<Option<String>, CliError> {
    let view = load_current_view(repo.store(), idx)?;
    let wc_rev_id = view.working_copy(repo.workspace())?.clone();
    let wc_change = load_change(repo.store(), &wc_rev_id)?;
    let resolved = dedup_preserving_order(resolve_revisions(
        repo,
        repo.store(),
        idx,
        &view,
        &args.revisions,
    )?);
    if resolved.is_empty() {
        return Err(CliError::Integrate(
            "merge requires at least one revision".to_owned(),
        ));
    }

    let hash_alg = repo.config().hash;
    let batch = repo.store().batch();

    let out = {
        let mut cache = TreeCache::new(&batch);
        let mut clean_trees: HashSet<ObjectId> = HashSet::new();

        let (parents, single_arg_mode) =
            resolve_merge_parents(&batch, &wc_rev_id, &wc_change, resolved)?;

        if single_arg_mode {
            if let (Some(ours), Some(theirs)) = (parents.first(), parents.get(1)) {
                if ours == theirs {
                    return Ok(None);
                }
                if !args.no_ff {
                    let ours_ancestors = revset::ancestors_of_with(&batch, [ours.clone()])?;
                    if ours_ancestors.contains(theirs) {
                        return Ok(None);
                    }
                    let theirs_ancestors = revset::ancestors_of_with(&batch, [theirs.clone()])?;
                    if theirs_ancestors.contains(ours) {
                        return Ok(None);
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
            let change = load_change(&batch, parent_id)?;
            ensure_no_existing_conflicts(
                &mut cache,
                &mut clean_trees,
                parent_id,
                &change,
                &wc_rev_id,
                "merge",
            )?;
        }

        let (_, conflicted_paths) = merge_parent_trees(&mut cache, hash_alg, &parents)?;
        let mut out = String::from(
            "\n# Please enter the description for this merge. Lines starting\n\
             # with '#' will be ignored, and an empty message aborts the merge.\n#\n\
             # Merging parents:\n",
        );
        for parent_id in &parents {
            let change = load_change(&batch, parent_id)?;
            let change_prefix: String = change.id.render().chars().take(8).collect();
            out.push_str(&format!(
                "#   {} ({change_prefix})\n",
                rev_prefix(parent_id)
            ));
        }
        if !conflicted_paths.is_empty() {
            out.push_str("#\n# Conflicts:\n");
            for path in &conflicted_paths {
                out.push_str(&format!("#   {}\n", escape(path)));
            }
        }
        out
    };
    // Discard any staged preview trees; `compute_merge` writes and flushes its
    // own batch after the editor returns.
    drop(batch);
    Ok(Some(out))
}

fn resolve_merge_parents(
    store: &dyn ObjectStore,
    wc_rev_id: &ObjectId,
    wc_change: &Change,
    resolved: Vec<ObjectId>,
) -> Result<(Vec<ObjectId>, bool), CliError> {
    if resolved.len() == 1 {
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
                .unwrap_or_else(|| wc_rev_id.clone())
        } else {
            wc_rev_id.clone()
        };
        Ok((vec![ours, theirs], true))
    } else {
        Ok((resolved, false))
    }
}

fn merge_parent_trees(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    parents: &[ObjectId],
) -> Result<(ObjectId, Vec<Vec<u8>>), CliError> {
    let Some(first_parent) = parents.first() else {
        return Err(CliError::Integrate(
            "merge requires at least two distinct revisions".to_owned(),
        ));
    };
    let mut acc_tree = load_change(cache.store(), first_parent)?.tree;
    let mut prev_rev = first_parent.clone();
    let mut conflicted_paths: Vec<Vec<u8>> = Vec::new();
    for next_parent in parents.iter().skip(1) {
        let base_tree = merge_base_tree(cache, hash_alg, &prev_rev, next_parent)?;
        let next_tree = load_change(cache.store(), next_parent)?.tree;
        let merged = tree_merge::merge_trees_with_cache(
            cache,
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
    Ok((acc_tree, conflicted_paths))
}

fn compute_merge(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &MergeArgs,
    message: Option<&str>,
    dry_run: bool,
) -> Result<MergeOutcomePlan, CliError> {
    let hash_alg = repo.config().hash;
    let wc_rev_id = view.working_copy(repo.workspace())?.clone();
    let wc_change = load_change(store, &wc_rev_id)?;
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
    let mut clean_trees: HashSet<ObjectId> = HashSet::new();

    // Determine the parent list to merge.
    let (parents, single_arg_mode) =
        resolve_merge_parents(store, &wc_rev_id, &wc_change, resolved)?;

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
                        &wc_rev_id,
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
                    if let Some(branch) = branch_to_move(view, Some(ours), &attached) {
                        branches.retain(|(n, _)| n.as_slice() != branch.as_slice());
                        branches.push((branch, theirs.clone()));
                    }
                    let next_view = view
                        .with_workspace(repo.workspace().as_bytes().to_vec(), next_wc_id.clone())?
                        .with_branches(branches)?;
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
                        conflicted_revs: Vec::new(),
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
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            parent_id,
            &change,
            &wc_rev_id,
            "merge",
        )?;
    }

    // Sequentially 3-way merge all parents.
    let Some(first_parent) = parents.first() else {
        return Err(CliError::Integrate(
            "merge requires at least two distinct revisions".to_owned(),
        ));
    };
    let (acc_tree, conflicted_paths) = merge_parent_trees(&mut cache, hash_alg, &parents)?;

    let description = message.unwrap_or("").as_bytes().to_vec();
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
    if let Some(branch) = branch_to_move(view, Some(first_parent), &attached) {
        branches.retain(|(n, _)| n.as_slice() != branch.as_slice());
        branches.push((branch, merge_id.clone()));
    }
    let next_view = view
        .with_workspace(repo.workspace().as_bytes().to_vec(), next_wc_id.clone())?
        .with_branches(branches)?;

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

    let conflicted_revs = if conflicted_paths.is_empty() {
        Vec::new()
    } else {
        vec![(merge_id.clone(), conflicted_paths)]
    };

    Ok(MergeOutcomePlan::Apply {
        old_wc_tree: wc_change.tree,
        new_wc_tree: acc_tree,
        next_view: Box::new(next_view),
        created: vec![merge_id, next_wc_id],
        summary,
        conflicted_revs,
    })
}
