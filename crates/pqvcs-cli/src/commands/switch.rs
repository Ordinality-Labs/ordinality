//! `ord switch` (alias `ord checkout`): switch `View.working_copy` onto a target
//! branch or revision, check out files through `wc::checkout`, and update the
//! attached branch in colocated Git sync.

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::branch::{
    current_head_selection, find_branch_conflict, record_head_selection, validate_branch_name,
    HeadSelection,
};
use super::dry_run::{render_dry_run_preview, run_dry_run};
use super::integrate::{after_snapshot, load_change};
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use pqvcs_cli_wc::wc::checkout;

/// Arguments of `ord switch` (and `ord checkout`).
#[derive(Debug, Args)]
pub(crate) struct SwitchArgs {
    /// Target branch name or revision expression to switch to.
    pub target: String,
    /// Create a new branch with this name and switch to it.
    #[arg(short = 'c', long = "create", conflicts_with = "detach")]
    pub create: bool,
    /// Starting revision when creating a new branch with `--create` (defaults to `@-`).
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        requires = "create"
    )]
    pub revision: Option<String>,
    /// Switch to the target revision in detached state even if it names a branch.
    #[arg(long)]
    pub detach: bool,
    /// Proceed even if the working copy has unsaved edits or a Git operation is in progress.
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what switch would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

struct SwitchPlan {
    old_tree: ObjectId,
    target_rev: ObjectId,
    target_change: Change,
    branches: Vec<(Vec<u8>, ObjectId)>,
    selection: HeadSelection,
}

/// Switches the working copy onto a target branch or revision.
pub(crate) fn switch(args: &SwitchArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return switch_dry_run(args, ctx);
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let (view_id, view, prev_selection, plan) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "switch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let prev_selection = current_head_selection(&repo, &idx, &view, &view_id);
        let plan = plan_switch(&repo, repo.store(), &idx, &view, args)?;
        Ok((view_id, view, prev_selection, plan))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let now = SystemClock.now();
    let new_wc_change = Change {
        id: ChangeId::random()?,
        parents: vec![plan.target_rev.clone()],
        predecessors: vec![view.working_copy.clone()],
        tree: plan.target_change.tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let new_wc_rev = repo
        .store()
        .put(&new_wc_change.encode()?)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), CliError::from(e)))?;
    let next_view = View::new_with_tags(new_wc_rev.clone(), plan.branches, view.tags().to_vec())
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), CliError::from(e)))?;
    let next_view_id = repo
        .store()
        .put(&next_view.encode()?)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), CliError::from(e)))?;

    let needs_checkout = plan.old_tree != plan.target_change.tree;
    if needs_checkout {
        checkout::begin(&repo, &plan.old_tree, &plan.target_change.tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::SWITCH,
        &next_view,
        std::slice::from_ref(&new_wc_rev),
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    // Preserve previous view's head selection so `ord undo` restores it cleanly.
    if let Some(prev) = &prev_selection {
        let _ = record_head_selection(&repo, &view_id, prev);
    }
    let _ = record_head_selection(&repo, &next_view_id, &plan.selection);
    bridge.set_desired_head(plan.selection.to_desired_head());

    if needs_checkout {
        checkout::checkout(
            &repo,
            &mut idx,
            &signer,
            &plan.old_tree,
            &plan.target_change.tree,
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
    }

    let summary = format_switch_summary(
        &plan.selection,
        &plan.target_rev,
        &plan.target_change,
        args.create,
    );
    write_stdout(&summary)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn switch_dry_run(args: &SwitchArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord switch", |state| {
        let view = state.effective_view()?;
        let plan = plan_switch(state.repo, state.overlay, state.idx, &view, args)?;
        let header = match &plan.selection {
            HeadSelection::Attached(name) if args.create => format!(
                "would create and switch to branch {} ({} {})",
                escape(name),
                prefix(&plan.target_change.id.render(), CHANGE_PREFIX),
                hex_prefix(plan.target_rev.digest(), HEX_PREFIX),
            ),
            HeadSelection::Attached(name) => format!(
                "would switch to branch {} ({} {})",
                escape(name),
                prefix(&plan.target_change.id.render(), CHANGE_PREFIX),
                hex_prefix(plan.target_rev.digest(), HEX_PREFIX),
            ),
            HeadSelection::Detached => format!(
                "would switch to {} {} (detached)",
                prefix(&plan.target_change.id.render(), CHANGE_PREFIX),
                hex_prefix(plan.target_rev.digest(), HEX_PREFIX),
            ),
        };
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.old_tree,
            &plan.target_change.tree,
            ctx.presentation().style(),
        )?;
        write_stdout(&out)
    })
}

fn plan_switch(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &SwitchArgs,
) -> Result<SwitchPlan, CliError> {
    let current = load_change(store, &view.working_copy)?;
    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let parent_tree = match current.parents.first() {
        Some(parent) => load_change(store, parent)?.tree,
        None => empty_tree,
    };
    if current.tree != parent_tree && !args.force {
        return Err(CliError::Switch(
            "working copy has unsaved changes; run 'ord save', 'ord stash push', or pass --force to switch anyway"
                .to_owned(),
        ));
    }

    let mut branches = view.branches().to_vec();
    let (target_rev, selection) = if args.create {
        validate_branch_name(&args.target)?;
        let name_bytes = args.target.as_bytes();
        if view.branch(name_bytes).is_some() {
            return Err(CliError::Branch(format!(
                "branch '{}' already exists",
                escape(name_bytes)
            )));
        }
        if let Some(conflict) = find_branch_conflict(view.branches(), name_bytes) {
            return Err(CliError::Branch(format!(
                "cannot create branch '{}': conflicts with existing branch '{}'",
                escape(name_bytes),
                escape(conflict),
            )));
        }
        let rev_expr = args.revision.as_deref().unwrap_or("@-");
        let rev = revset::resolve_with(repo, store, idx, Some(view), rev_expr)?;
        if rev == view.working_copy {
            return Err(CliError::Branch(
                "cannot create a branch at the working-copy change '@'; save it first or pass -r <REV>"
                    .to_owned(),
            ));
        }
        branches.push((name_bytes.to_vec(), rev.clone()));
        (rev, HeadSelection::Attached(name_bytes.to_vec()))
    } else if !args.detach && view.branch(args.target.as_bytes()).is_some() {
        let name_bytes = args.target.as_bytes();
        let rev = view
            .branch(name_bytes)
            .cloned()
            .ok_or_else(|| CliError::UnknownRevision(args.target.clone()))?;
        (rev, HeadSelection::Attached(name_bytes.to_vec()))
    } else {
        let rev = revset::resolve_with(repo, store, idx, Some(view), &args.target)?;
        if rev == view.working_copy {
            return Err(CliError::Switch(
                "cannot switch to the working-copy change '@'; target a branch or saved revision"
                    .to_owned(),
            ));
        }
        (rev, HeadSelection::Detached)
    };

    let target_change = load_change(store, &target_rev)?;
    Ok(SwitchPlan {
        old_tree: current.tree,
        target_rev,
        target_change,
        branches,
        selection,
    })
}

fn format_switch_summary(
    selection: &HeadSelection,
    target_rev: &ObjectId,
    target_change: &Change,
    created: bool,
) -> String {
    match selection {
        HeadSelection::Attached(name) if created => format!(
            "switched to new branch {} ({} {})\n",
            escape(name),
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target_rev.digest(), HEX_PREFIX),
        ),
        HeadSelection::Attached(name) => format!(
            "switched to branch {} ({} {})\n",
            escape(name),
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target_rev.digest(), HEX_PREFIX),
        ),
        HeadSelection::Detached => format!(
            "switched to {} {} (detached)\n",
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target_rev.digest(), HEX_PREFIX),
        ),
    }
}
