//! `ord switch <target> [-c|--create] [--detach] [-r|--revision <REV>] [--carry | --discard] [-n|--dry-run] [-f|--force] [--json]`:
//! switch the active branch or detach HEAD, guarding unsaved working-copy
//! edits unless `--carry` or `--discard` is passed, checking out the target
//! tree crash-safely, updating `.ord/head`, and syncing colocated Git `HEAD`.

use std::fmt::Write as _;

use clap::Args;
use pqvcs_cli_git::git::remotes::{set_branch_upstream, validate_upstream, ResolvedUpstream};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::branch::{find_branch_conflict, validate_branch_name};
use super::dry_run::{render_dry_run_preview, run_dry_run};
use super::integrate::load_change;
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::RunContext;
use crate::bridge_context::{BridgeContext, DesiredHead};
use crate::display::escape;
use crate::error::CliError;
use crate::git::drift::ref_for_branch;
use crate::git::sync::{
    try_stage_save_export, PreparedExportCommit, StagedApplyOutcome, StagedSaveExport,
    StagedSaveExportOutcome,
};
use crate::head::{self, HeadTransition, LocalHead};
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::keys::SignerProvider;
use crate::ops::{OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store_and_context;
#[cfg(target_os = "linux")]
use crate::wc::state::WcState;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;
use pqvcs_cli_wc::wc::checkout::{
    execute_transaction_with_hooks, CheckoutTx, CheckoutTxHooks, ExtraPendingOp,
};

/// Arguments of `ord switch`.
#[derive(Debug, Args)]
pub struct SwitchArgs {
    /// Branch name to switch to (or create with `-c`), or revision to detach at with `--detach`.
    #[arg(value_name = "TARGET", required_unless_present = "detach")]
    pub target: Option<String>,
    /// Create a new branch named `<TARGET>` and switch to it.
    #[arg(short = 'c', long, conflicts_with = "detach")]
    pub create: bool,
    /// Detach HEAD at the target revision (defaults to `@-` when `<TARGET>` is omitted).
    #[arg(long, conflicts_with = "create")]
    pub detach: bool,
    /// Starting revision when creating a branch with `-c`/`--create` (defaults to `@-`).
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        requires = "create"
    )]
    pub revision: Option<String>,
    /// Configure upstream tracking for the newly created branch (requires `-c`/`--create`).
    #[arg(long, value_name = "UPSTREAM", requires = "create")]
    pub track: Option<String>,
    /// Carry unsaved working-copy edits onto the target branch or revision.
    #[arg(long, conflicts_with = "discard")]
    pub carry: bool,
    /// Discard unsaved working-copy edits into an unreferenced snapshot revision and switch cleanly.
    #[arg(long, conflicts_with = "carry")]
    pub discard: bool,
    /// Preview planned branch and working-copy changes without mutating `.ord/`, `.git/`, or the working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Allow switching during an active Git merge/rebase or to a branch checked out in another workspace.
    #[arg(short = 'f', long)]
    pub force: bool,
}

struct OrphanedSnapshot {
    change_id: ChangeId,
    revision: ObjectId,
}

struct SwitchPlan {
    current: Change,
    target_rev: ObjectId,
    target_change: Change,
    next_tree: ObjectId,
    next_branches: Vec<(Vec<u8>, ObjectId)>,
    next_head: LocalHead,
    created_branch: bool,
    upstream: Option<ResolvedUpstream>,
    carried_edits: bool,
    orphaned: Option<OrphanedSnapshot>,
    conflicts: Vec<Vec<u8>>,
}

/// Switches to an existing branch, creates and switches to a new branch, or
/// detaches HEAD at a revision.
pub fn switch(args: &SwitchArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return switch_dry_run(args, ctx);
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let mut bridge = super::prepare_before_snapshot(&repo, &mut idx, &signer, &signer)?;

    // Single working-copy scan: when neither `--carry` nor `--discard` is
    // passed, scan into an ephemeral overlay so a refused dirty switch exits
    // without writing objects, appending a snapshot, or mutating `.ord/`.
    let batch = repo.store().batch();
    let mut scan = if !args.carry && !args.discard {
        let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
        let scan =
            scan_revision_with_store_and_context(&repo, &idx, &[], &overlay, Some(&mut bridge))?;
        if let Some(view_id) = idx.current_view() {
            let effective_view = match &scan.changed {
                Some((view, _)) => view.clone(),
                None => load_view(&overlay, view_id)?,
            };
            let active_wc = repo.workspace_working_copy(&effective_view)?;
            let current = load_change(&overlay, active_wc)?;
            let parent_tree = parent_tree_of(&repo, &overlay, &current)?;
            if current.tree != parent_tree {
                return Err(dirty_switch_error(args));
            }
        }
        if scan.changed.is_some() {
            overlay.persist_into(&batch)?;
        }
        scan
    } else {
        scan_revision_with_store_and_context(&repo, &idx, &[], &batch, Some(&mut bridge))?
    };
    print_snapshot_warnings(ctx, &scan.report);

    let view = match &scan.changed {
        Some((snap_view, _)) => snap_view.clone(),
        None => {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "switch requires the init operation first",
                ))?;
            load_view(&batch, &view_id)?
        }
    };
    let plan = plan_switch(&repo, &batch, &idx, &view, args, true)?;
    let before_head = head::read(&repo)?;

    let next_wc = Change {
        id: ChangeId::random()?,
        parents: vec![plan.target_rev.clone()],
        predecessors: Vec::new(),
        tree: plan.next_tree.clone(),
        description: if plan.carried_edits {
            plan.current.description.clone()
        } else {
            Vec::new()
        },
        time: SystemClock.now(),
    };
    let next_wc_id = batch.put(&next_wc.encode()?)?;
    if let Some((ref snap_view, _)) = scan.changed {
        let _ = batch.put(&snap_view.encode()?)?;
    }
    let next_view = view.with_branches(plan.next_branches.clone())?;
    let next_view = repo.with_workspace_revision(&next_view, next_wc_id.clone())?;
    let _ = batch.put(&next_view.encode()?)?;

    let skip_checkout = plan.current.tree == plan.next_tree;
    if skip_checkout && (scan.changed.is_some() || scan.save_state()) {
        scan.persist_state(&repo)?;
    }

    let mut pending_ops = Vec::with_capacity(2);
    if let Some((ref snap_view, ref snap_rev)) = scan.changed {
        pending_ops.push(PendingOp {
            op_type: op_type::SNAPSHOT,
            view: snap_view,
            created: std::slice::from_ref(snap_rev),
            second_input: None,
        });
    }
    pending_ops.push(PendingOp {
        op_type: op_type::SWITCH,
        view: &next_view,
        created: std::slice::from_ref(&next_wc_id),
        second_input: None,
    });

    match &plan.next_head {
        LocalHead::Attached(name) => {
            bridge.set_desired_head(DesiredHead::Attached(ref_for_branch(name)));
        }
        LocalHead::Detached => {
            bridge.set_desired_head(DesiredHead::Detached);
        }
    }
    let (mut staged_export, git_unavailable) = match try_stage_save_export(
        &repo,
        &idx,
        &signer,
        &batch,
        &next_view,
        &scan.state,
        &mut bridge,
    )? {
        StagedSaveExportOutcome::Staged(staged) => (Some(staged), false),
        StagedSaveExportOutcome::Fallback => (None, false),
        StagedSaveExportOutcome::Unavailable => (None, true),
    };
    let operation_cursor = idx.ops().len().saturating_add(pending_ops.len());
    if let Some(staged) = &mut staged_export {
        staged.set_operation_cursor(operation_cursor);
    }

    let cached_trees = bridge.take_cached_trees();
    let mut export_hooks = SwitchExportHooks {
        signer: &signer,
        bridge: &mut bridge,
        next_view: &next_view,
        operation_cursor,
        staged_export,
        prepared_export: None,
        deferred_export_error: None,
    };

    let tx_res = execute_transaction_with_hooks(
        &repo,
        &mut idx,
        &signer,
        CheckoutTx {
            from: &plan.current.tree,
            to: &plan.next_tree,
            ops: &pending_ops,
            batch: Some(batch),
            wc_state: Some(scan.state),
            cached_trees,
            head_transition: Some(HeadTransition {
                before: before_head,
                next: plan.next_head.clone(),
            }),
            skip_checkout,
        },
        &mut export_hooks,
    )?;
    let staged_export = export_hooks.staged_export;
    let prepared_export = export_hooks.prepared_export;
    let deferred_export_error = export_hooks.deferred_export_error;

    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }

    let op = tx_res.op;
    let post = (|| -> Result<(), CliError> {
        if let Some(err) = deferred_export_error {
            return Err(err);
        }
        if !git_unavailable {
            match (staged_export, prepared_export) {
                (Some(staged), Some(prepared)) if skip_checkout => {
                    staged.finish_after_coalesced_oplog(
                        &repo,
                        &mut idx,
                        &signer,
                        &mut bridge,
                        prepared,
                    )?;
                }
                (Some(staged), Some(prepared)) => {
                    staged.finish_after_deferred_barrier(
                        &repo,
                        &mut idx,
                        &signer,
                        &mut bridge,
                        prepared,
                    )?;
                }
                (Some(staged), None) => {
                    staged.finish(&repo, &mut idx, &signer, &mut bridge)?;
                }
                (None, _) => {
                    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
                }
            }
        }
        if let (Some(upstream), LocalHead::Attached(branch_bytes)) =
            (&plan.upstream, &plan.next_head)
        {
            let branch_name = std::str::from_utf8(branch_bytes).map_err(|_| {
                CliError::Branch(
                    "branch name must be valid UTF-8 to configure upstream tracking".to_owned(),
                )
            })?;
            match crate::git::config::find_and_read(&repo)? {
                crate::git::config::FoundGitConfig::Ready(git, _) => {
                    set_branch_upstream(&git, branch_name, upstream)?;
                }
                crate::git::config::FoundGitConfig::Unavailable(reason) => {
                    return Err(CliError::Branch(format!(
                        "cannot configure upstream tracking: Git is unavailable ({})",
                        reason.0
                    )));
                }
            }
        }
        let output = render_switch_output(&plan, &op, &tx_res.report, ctx.is_json());
        write_stdout(ctx, &output)
    })();

    post.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
}

struct SwitchExportHooks<'a, S: SignerProvider + ?Sized> {
    signer: &'a S,
    bridge: &'a mut BridgeContext,
    next_view: &'a View,
    operation_cursor: usize,
    staged_export: Option<Box<StagedSaveExport>>,
    prepared_export: Option<PreparedExportCommit>,
    deferred_export_error: Option<CliError>,
}

impl<S: SignerProvider + ?Sized> CheckoutTxHooks for SwitchExportHooks<'_, S> {
    fn has_barrier1_work(&self) -> bool {
        self.staged_export.is_some()
    }

    #[cfg(target_os = "linux")]
    fn publish_barrier1_nosync(&mut self, repo: &Repo) -> Result<(), CliError> {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.publish_barrier1_nosync(repo)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn after_barrier1_linux(&mut self, repo: &Repo, used_syncfs: bool) -> Result<(), CliError> {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.after_barrier1_linux(repo, used_syncfs)?;
        }
        Ok(())
    }

    fn flush_barrier1_fallback(&mut self, repo: &Repo) -> Result<(), CliError> {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.flush_barrier1_fallback(repo)?;
        }
        Ok(())
    }

    fn before_oplog_commit_without_checkout(
        &mut self,
        repo: &Repo,
        idx: &mut OpIndex,
    ) -> Result<Option<ExtraPendingOp>, CliError> {
        let Some(staged) = self.staged_export.as_mut() else {
            return Ok(None);
        };
        if !staged.can_coalesce_with_save() {
            return Ok(None);
        }
        match staged.apply_before_oplog_commit(repo, idx, self.signer, self.bridge)? {
            StagedApplyOutcome::ReadyForOplog(prepared) => {
                let sync_id = prepared.sync_id.clone();
                self.prepared_export = Some(prepared);
                Ok(Some(ExtraPendingOp {
                    op_type: op_type::GIT_EXPORT,
                    view: self.next_view.clone(),
                    created: vec![sync_id],
                    second_input: None,
                }))
            }
            StagedApplyOutcome::FallbackToExport => {
                self.staged_export = None;
                Ok(None)
            }
            StagedApplyOutcome::DeferAfterSave => Ok(None),
            StagedApplyOutcome::ExportFailed(err) => {
                self.deferred_export_error = Some(err);
                self.staged_export = None;
                Ok(None)
            }
        }
    }

    fn before_oplog_sync(&mut self, repo: &Repo) -> Result<(), CliError> {
        if self.prepared_export.is_none()
            && let Some(staged) = self.staged_export.as_mut()
        {
            staged.write_marker_for_oplog(repo, self.operation_cursor)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn before_final_syncfs(
        &mut self,
        repo: &Repo,
        idx: &mut OpIndex,
        wc_state: &WcState,
    ) -> Result<(), CliError> {
        let Some(staged) = self.staged_export.as_mut() else {
            return Ok(());
        };
        match staged.apply_before_final_syncfs(repo, idx, self.signer, self.bridge, wc_state)? {
            StagedApplyOutcome::ReadyForOplog(prepared) => {
                self.prepared_export = Some(prepared);
            }
            StagedApplyOutcome::FallbackToExport => {
                self.staged_export = None;
            }
            StagedApplyOutcome::DeferAfterSave => {}
            StagedApplyOutcome::ExportFailed(err) => {
                self.deferred_export_error = Some(err);
                self.staged_export = None;
            }
        }
        Ok(())
    }
}

fn parent_tree_of(
    repo: &Repo,
    store: &dyn ObjectStore,
    change: &Change,
) -> Result<ObjectId, CliError> {
    match change.parents.first() {
        Some(parent) => Ok(load_change(store, parent)?.tree),
        None => Ok(ObjectId::of_encoded(
            repo.config().hash,
            &Tree::empty().encode()?,
        )),
    }
}

fn format_switch_carry_suggestion(args: &SwitchArgs) -> String {
    let mut cmd = String::from("ord switch");
    if args.detach {
        cmd.push_str(" --detach");
        if let Some(target) = args.target.as_deref() {
            cmd.push(' ');
            cmd.push_str(&escape(target.as_bytes()));
        }
    } else {
        if args.create {
            cmd.push_str(" -c");
        }
        if let Some(target) = args.target.as_deref() {
            cmd.push(' ');
            cmd.push_str(&escape(target.as_bytes()));
        }
        if let Some(rev) = args.revision.as_deref() {
            cmd.push_str(" -r ");
            cmd.push_str(&escape(rev.as_bytes()));
        }
        if let Some(upstream) = args.track.as_deref() {
            cmd.push_str(" --track ");
            cmd.push_str(&escape(upstream.as_bytes()));
        }
    }
    cmd.push_str(" --carry");
    cmd
}

fn dirty_switch_error(args: &SwitchArgs) -> CliError {
    let carry_cmd = format_switch_carry_suggestion(args);
    CliError::Switch(format!(
        "working copy has unsaved edits; files were kept unchanged; run 'ord save', 'ord stash push', '{carry_cmd}' (--carry) to carry edits, or pass --discard to abandon them"
    ))
}

fn switch_dry_run(args: &SwitchArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord switch", |state| {
        let view = state.effective_view()?;
        let plan = plan_switch(state.repo, state.overlay, state.idx, &view, args, false)?;
        if ctx.is_json() {
            let mut cache = TreeCache::new(state.overlay);
            let diff = cache.diff_trees(&plan.current.tree, &plan.next_tree)?;
            let mut changes = Vec::with_capacity(diff.len());
            for (path, entry) in &diff {
                let action = match (&entry.old, &entry.new) {
                    (Some(_), Some(_)) => "revert",
                    (Some(_), None) => "remove",
                    (None, Some(_)) => "restore",
                    (None, None) => continue,
                };
                changes.push(Json::Object(vec![
                    ("path", Json::text(escape(path))),
                    ("action", Json::text(action)),
                ]));
            }
            let mut fields = vec![
                ("dry_run", Json::Bool(true)),
                ("head", head_json(&plan.next_head)),
                ("created_branch", Json::Bool(plan.created_branch)),
                ("revision", Json::text(format_object_id(&plan.target_rev))),
                ("change_id", Json::text(plan.target_change.id.render())),
                ("carried_edits", Json::Bool(plan.carried_edits)),
                ("orphaned_change_id", orphaned_change_id_json(&plan)),
                ("orphaned_revision", orphaned_revision_json(&plan)),
                ("conflicts", conflicts_json(&plan.conflicts)),
                ("paths", Json::Array(changes)),
            ];
            if let Some(upstream) = &plan.upstream {
                fields.push(("upstream", Json::text(upstream.display.clone())));
            }
            let body = json::success("switch", Json::Object(fields));
            return write_stdout(ctx, &body);
        }

        let header = format_dry_run_header(&plan);
        let mut out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current.tree,
            &plan.next_tree,
            ctx.presentation().style(),
        )?;
        if plan.carried_edits {
            out.push_str("would carry unsaved edits onto target\n");
            if !plan.conflicts.is_empty() {
                let _ = writeln!(
                    out,
                    "would create {} {}",
                    plan.conflicts.len(),
                    if plan.conflicts.len() == 1 {
                        "conflict"
                    } else {
                        "conflicts"
                    },
                );
            }
        }
        if let Some(orphaned) = &plan.orphaned {
            let orphan_change_id = orphaned.change_id.render();
            let orphan_change = prefix(&orphan_change_id, CHANGE_PREFIX);
            let orphan_rev = hex_prefix(orphaned.revision.digest(), HEX_PREFIX);
            let _ = writeln!(
                out,
                "warning: would discard unsaved edits into snapshot {orphan_change} ({orphan_rev}); recover with 'ord undo' or 'ord restore --from {orphan_change}'"
            );
        }
        write_stdout(ctx, &out)
    })
}

fn plan_switch(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &SwitchArgs,
    persist_stats: bool,
) -> Result<SwitchPlan, CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let current = load_change(store, active_wc)?;
    let parent_tree = parent_tree_of(repo, store, &current)?;
    let has_unsaved_edits = current.tree != parent_tree;

    if has_unsaved_edits && !args.carry && !args.discard {
        return Err(dirty_switch_error(args));
    }

    let (target_rev, target_change, next_branches, next_head, created_branch, upstream) = if args
        .detach
    {
        let rev_expr = args.target.as_deref().unwrap_or("@-");
        let target_rev = revset::resolve_with(repo, store, idx, Some(view), rev_expr)?;
        if target_rev == *active_wc {
            return Err(CliError::Switch(
                    "cannot switch to the working-copy change '@'; save it first or target a saved revision such as '@-'"
                        .to_owned(),
                ));
        }
        let target_change = load_change(store, &target_rev)?;
        (
            target_rev,
            target_change,
            view.branches().to_vec(),
            LocalHead::Detached,
            false,
            None,
        )
    } else {
        let target_name = args
            .target
            .as_deref()
            .ok_or_else(|| CliError::Switch("switch requires a target branch name".to_owned()))?;
        let name_bytes = target_name.as_bytes();

        if args.create {
            validate_branch_name(target_name)?;
            if let Some(conflict) = find_branch_conflict(view.branches(), name_bytes) {
                return Err(CliError::Branch(format!(
                        "cannot create branch '{}': conflicts with existing branch '{}'; delete '{}' or choose a different name",
                        escape(name_bytes),
                        escape(conflict),
                        escape(conflict),
                    )));
            }
            if view.branch(name_bytes).is_some() {
                return Err(CliError::Switch(format!(
                    "branch '{}' already exists; run 'ord switch {}' to switch to it",
                    escape(name_bytes),
                    escape(name_bytes),
                )));
            }
            let upstream = match args.track.as_deref() {
                Some(upstream_spec) => {
                    if !crate::git::colocate::is_colocated(repo) {
                        return Err(CliError::Branch(
                                "cannot use '--track' in a standalone repository without Git colocation; run 'ord git colocate' first"
                                    .to_owned(),
                            ));
                    }
                    match crate::git::config::find_and_read_read_only(repo)? {
                        crate::git::config::FoundGitConfig::Ready(git, _) => {
                            Some(validate_upstream(&git, upstream_spec)?)
                        }
                        crate::git::config::FoundGitConfig::Unavailable(reason) => {
                            return Err(CliError::Branch(format!(
                                "cannot use '--track': Git is unavailable ({})",
                                reason.0
                            )));
                        }
                    }
                }
                None => None,
            };
            let start_expr = args.revision.as_deref().unwrap_or("@-");
            let target_rev = revset::resolve_with(repo, store, idx, Some(view), start_expr)?;
            if target_rev == *active_wc {
                return Err(CliError::Switch(
                        "cannot create a branch at the working-copy change '@'; save it first or pass '-r @-'"
                            .to_owned(),
                    ));
            }
            let target_change = load_change(store, &target_rev)?;
            let mut next_branches = view.branches().to_vec();
            next_branches.push((name_bytes.to_vec(), target_rev.clone()));
            (
                target_rev,
                target_change,
                next_branches,
                LocalHead::Attached(name_bytes.to_vec()),
                true,
                upstream,
            )
        } else {
            let Some(target_rev) = view.branch(name_bytes).cloned() else {
                return Err(CliError::Switch(format!(
                        "branch '{}' does not exist; pass --create (-c) to create it or --detach to switch to a revision",
                        escape(name_bytes),
                    )));
            };
            if !args.force {
                refuse_branch_checked_out_elsewhere(repo, store, view, name_bytes)?;
            }
            let target_change = load_change(store, &target_rev)?;
            (
                target_rev,
                target_change,
                view.branches().to_vec(),
                LocalHead::Attached(name_bytes.to_vec()),
                false,
                None,
            )
        }
    };

    let (next_tree, carried_edits, orphaned, conflicts) = if !has_unsaved_edits {
        (target_change.tree.clone(), false, None, Vec::new())
    } else if args.carry {
        if target_change.tree == parent_tree {
            (current.tree.clone(), true, None, Vec::new())
        } else {
            let mut cache = TreeCache::new(store);
            cache.load_local_stats(repo);
            let merged = tree_merge::merge_trees_with_cache(
                &mut cache,
                repo.config().hash,
                &parent_tree,
                &target_change.tree,
                &current.tree,
                ConflictOrigin::Rebase,
            )?;
            if persist_stats {
                cache.persist_local_stats(repo);
            }
            (merged.tree, true, None, merged.conflicts)
        }
    } else {
        (
            target_change.tree.clone(),
            false,
            Some(OrphanedSnapshot {
                change_id: current.id,
                revision: active_wc.clone(),
            }),
            Vec::new(),
        )
    };

    Ok(SwitchPlan {
        current,
        target_rev,
        target_change,
        next_tree,
        next_branches,
        next_head,
        created_branch,
        upstream,
        carried_edits,
        orphaned,
        conflicts,
    })
}

fn head_json(head: &LocalHead) -> Json {
    match head {
        LocalHead::Attached(name) => Json::Object(vec![
            ("state", Json::text("attached")),
            ("branch", Json::text(escape(name))),
        ]),
        LocalHead::Detached => Json::Object(vec![
            ("state", Json::text("detached")),
            ("branch", Json::Null),
        ]),
    }
}

fn orphaned_change_id_json(plan: &SwitchPlan) -> Json {
    match &plan.orphaned {
        Some(orphaned) => Json::text(orphaned.change_id.render()),
        None => Json::Null,
    }
}

fn orphaned_revision_json(plan: &SwitchPlan) -> Json {
    match &plan.orphaned {
        Some(orphaned) => Json::text(format_object_id(&orphaned.revision)),
        None => Json::Null,
    }
}

fn conflicts_json(conflicts: &[Vec<u8>]) -> Json {
    Json::Array(conflicts.iter().map(|p| Json::text(escape(p))).collect())
}

fn format_dry_run_header(plan: &SwitchPlan) -> String {
    let change_id = plan.target_change.id.render();
    let change = prefix(&change_id, CHANGE_PREFIX);
    let rev = hex_prefix(plan.target_rev.digest(), HEX_PREFIX);
    match &plan.next_head {
        LocalHead::Attached(name) if plan.created_branch => match &plan.upstream {
            Some(up) => format!(
                "would create and switch to branch {} at {change} {rev} (tracking {})",
                escape(name),
                up.display,
            ),
            None => format!(
                "would create and switch to branch {} at {change} {rev}",
                escape(name)
            ),
        },
        LocalHead::Attached(name) => {
            format!("would switch to branch {} at {change} {rev}", escape(name))
        }
        LocalHead::Detached => format!("would detach HEAD at {change} {rev}"),
    }
}

fn render_switch_output(
    plan: &SwitchPlan,
    op: &ObjectId,
    checkout_report: &checkout::CheckoutReport,
    as_json: bool,
) -> String {
    if as_json {
        let mut fields = vec![
            ("dry_run", Json::Bool(false)),
            ("head", head_json(&plan.next_head)),
            ("created_branch", Json::Bool(plan.created_branch)),
            ("revision", Json::text(format_object_id(&plan.target_rev))),
            ("change_id", Json::text(plan.target_change.id.render())),
            ("op_id", Json::text(format_object_id(op))),
            (
                "updated",
                Json::Number(u64::try_from(checkout_report.written.len()).unwrap_or(u64::MAX)),
            ),
            (
                "removed",
                Json::Number(u64::try_from(checkout_report.removed.len()).unwrap_or(u64::MAX)),
            ),
            ("carried_edits", Json::Bool(plan.carried_edits)),
            ("orphaned_change_id", orphaned_change_id_json(plan)),
            ("orphaned_revision", orphaned_revision_json(plan)),
            ("conflicts", conflicts_json(&plan.conflicts)),
        ];
        if let Some(upstream) = &plan.upstream {
            fields.push(("upstream", Json::text(upstream.display.clone())));
        }
        return json::success("switch", Json::Object(fields));
    }

    let change_id = plan.target_change.id.render();
    let change = prefix(&change_id, CHANGE_PREFIX);
    let rev = hex_prefix(plan.target_rev.digest(), HEX_PREFIX);
    let mut out = match &plan.next_head {
        LocalHead::Attached(name) if plan.created_branch => match &plan.upstream {
            Some(up) => format!(
                "switched to new branch {} ({change} {rev}), tracking {}\n",
                escape(name),
                up.display,
            ),
            None => format!("switched to new branch {} ({change} {rev})\n", escape(name)),
        },
        LocalHead::Attached(name) => {
            format!("switched to branch {} ({change} {rev})\n", escape(name))
        }
        LocalHead::Detached => {
            format!("HEAD is now detached at {change} {rev}\n")
        }
    };
    if plan.carried_edits && !plan.conflicts.is_empty() {
        let _ = writeln!(
            out,
            "{} conflicted {}; run 'ord resolve --list' to inspect",
            plan.conflicts.len(),
            if plan.conflicts.len() == 1 {
                "path"
            } else {
                "paths"
            },
        );
    }
    if let Some(orphaned) = &plan.orphaned {
        let orphan_change_id = orphaned.change_id.render();
        let orphan_change = prefix(&orphan_change_id, CHANGE_PREFIX);
        let orphan_rev = hex_prefix(orphaned.revision.digest(), HEX_PREFIX);
        let _ = writeln!(
            out,
            "warning: discarded unsaved edits were snapshotted in {orphan_change} ({orphan_rev}); recover with 'ord undo' or 'ord restore --from {orphan_change}'"
        );
    }
    out
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

/// Returns the name of another workspace whose `.ord/head` (or the primary
/// workspace's implicit `main` attachment) is attached to `branch`, if any.
pub(crate) fn branch_checked_out_elsewhere(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    branch: &[u8],
) -> Option<String> {
    let current_ws = repo.workspace_name();

    if current_ws != Repo::DEFAULT_WORKSPACE_NAME {
        let primary_attached = match pqvcs_cli_core::head::read_at_workspace_dir(repo.dir()) {
            Ok(Some(LocalHead::Attached(name))) => name == branch,
            Ok(Some(LocalHead::Detached)) => false,
            Ok(None) => {
                // Primary workspace without `.ord/head` implicitly follows `main`
                // when `main` exists and matches the primary working copy's parent.
                branch == b"main"
                    && view.branch(b"main").is_some_and(|main_tip| {
                        load_change(store, view.default_working_copy())
                            .ok()
                            .and_then(|c| c.parents.first().cloned())
                            .as_ref()
                            == Some(main_tip)
                    })
            }
            Err(_) => false,
        };
        if primary_attached {
            return Some(Repo::DEFAULT_WORKSPACE_NAME.to_owned());
        }
    }

    for (ws_name_bytes, _) in view.workspaces() {
        if ws_name_bytes.as_slice() == current_ws.as_bytes() {
            continue;
        }
        let Ok(ws_name) = std::str::from_utf8(ws_name_bytes) else {
            continue;
        };
        let Ok(Some(ws_root)) =
            pqvcs_cli_core::workspace_registry::read_workspace_root(repo.dir(), ws_name)
        else {
            continue;
        };
        let ws_ord = ws_root.join(".ord");
        if !ws_ord.is_dir() {
            continue;
        }
        if let Ok(Some(LocalHead::Attached(other_branch))) =
            pqvcs_cli_core::head::read_at_workspace_dir(&ws_ord)
            && other_branch.as_slice() == branch
        {
            return Some(escape(ws_name_bytes));
        }
    }
    None
}

/// Refuses attaching to `branch` if another workspace's `.ord/head` (or the
/// primary workspace's implicit `main` attachment) is already attached to it.
fn refuse_branch_checked_out_elsewhere(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    branch: &[u8],
) -> Result<(), CliError> {
    if let Some(other_ws) = branch_checked_out_elsewhere(repo, store, view, branch) {
        return Err(CliError::Switch(format!(
            "branch '{}' is already checked out in workspace '{}'; switch that workspace first, use '--detach', or pass '--force' to override",
            escape(branch),
            other_ws,
        )));
    }
    Ok(())
}
