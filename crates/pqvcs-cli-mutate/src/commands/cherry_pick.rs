//! `ord cherry-pick <REV>... [--no-commit] [--force] [--dry-run]` — replays
//! selected revisions linearly onto the active branch or working copy.

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::dry_run::{compute_wc_diff, render_wc_diff, run_dry_run, write_wc_diff_fields};
use super::integrate::{
    after_snapshot, dedup_preserving_order, ensure_no_existing_conflicts, format_conflict_summary,
    format_dry_run_conflicts, load_change, load_current_view, parents_tree, resolve_revisions,
    rev_prefix,
};
use super::merge::resolve_active_base;
use super::save::{
    attached_sync_point_branch, branch_to_move, id_prefix, print_snapshot_warnings, write_stdout,
};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::term::Style;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

/// Stable schema tag for `ord cherry-pick --json` payloads.
pub(crate) const CHERRY_PICK_JSON_SCHEMA: &str = "pqvcs/cherry-pick/v1";

/// Arguments of `ord cherry-pick`.
#[derive(Debug)]
pub struct CherryPickArgs {
    /// Revision(s) or revset(s) to cherry-pick linearly in argument order.
    pub revisions: Vec<String>,
    /// Apply changes to the working copy without creating new commits or advancing branches.
    pub no_commit: bool,
    /// Allow cherry-pick during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
    /// Show what cherry-pick would change without modifying the repository or working copy.
    pub dry_run: bool,
    /// Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`.
    pub no_reuse_resolutions: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CherryPickSummaryEntry {
    AppliedToWorkingCopy {
        dry_run: bool,
        source_rev_prefix: String,
    },
    CherryPicked {
        dry_run: bool,
        source_rev_prefix: String,
        new_change_id: String,
        new_rev_prefix: String,
    },
}

impl CherryPickSummaryEntry {
    fn render(&self, style: Style) -> String {
        match self {
            Self::AppliedToWorkingCopy {
                dry_run,
                source_rev_prefix,
            } => {
                let verb = if *dry_run {
                    style.header("would apply")
                } else {
                    style.ok("applied")
                };
                format!(
                    "{verb} {} into working copy",
                    style.revision_id_unique(source_rev_prefix),
                )
            }
            Self::CherryPicked {
                dry_run,
                source_rev_prefix,
                new_change_id,
                new_rev_prefix,
            } => {
                let verb = if *dry_run {
                    style.header("would cherry-pick")
                } else {
                    style.ok("cherry-picked")
                };
                format!(
                    "{verb} {} as {} ({})",
                    style.revision_id_unique(source_rev_prefix),
                    style.change_id_unique(new_change_id),
                    style.revision_id_unique(new_rev_prefix),
                )
            }
        }
    }
}

struct CherryPickPlan {
    old_wc_tree: ObjectId,
    new_wc_tree: ObjectId,
    next_view: View,
    next_wc: ObjectId,
    op_kind: u64,
    advanced_branch: Option<String>,
    created: Vec<ObjectId>,
    summary_entries: Vec<CherryPickSummaryEntry>,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    auto_resolved_paths: Vec<Vec<u8>>,
}

/// Replays one or more revisions linearly onto the active branch (or directly
/// into `@` with `--no-commit`), preserving conflicts as first-class tree entries.
pub fn cherry_pick(args: &CherryPickArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return cherry_pick_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let batch = repo.store().batch();
    let plan = (|| -> Result<CherryPickPlan, CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        let plan = compute_cherry_pick(&repo, &batch, &idx, &view, args, false)?;
        let _ = batch.put(&plan.next_view.encode()?)?;
        Ok(plan)
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let pending_op = PendingOp {
        op_type: plan.op_kind,
        view: &plan.next_view,
        created: &plan.created,
        second_input: None,
    };
    let tx_res = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        checkout::CheckoutTx {
            from: &plan.old_wc_tree,
            to: &plan.new_wc_tree,
            ops: std::slice::from_ref(&pending_op),
            batch: Some(batch),
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: plan.old_wc_tree == plan.new_wc_tree,
        },
    )
    .map_err(|error| match error {
        CliError::RecordedThenFailed { .. } => error,
        other => after_snapshot(snapshot_op.as_ref(), other),
    })?;
    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    let op = tx_res.op;

    if ctx.is_json() {
        let out = json::success_stream("cherry-pick", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", CHERRY_PICK_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_bool("no_commit", args.no_commit);
                obj.field_str("op_id", &op.render());
                obj.field_str("working_copy", &plan.next_wc.render());
                obj.field_opt_str("advanced_branch", plan.advanced_branch.as_deref());
                obj.field_array("created_revisions", |arr| {
                    for rev in &plan.created {
                        arr.str(&rev.render());
                    }
                });
                obj.field_array("summary", |arr| {
                    for entry in &plan.summary_entries {
                        arr.str(&entry.render(Style::plain()));
                    }
                });
                obj.field_array("conflicts", |arr| {
                    for (rev, paths) in &plan.conflicted_revs {
                        arr.object(|c| {
                            c.field_str("revision", &rev.render());
                            c.field_bool("is_working_copy", *rev == plan.next_wc);
                            c.field_array("paths", |p_arr| {
                                for p in paths {
                                    p_arr.str(&String::from_utf8_lossy(p));
                                }
                            });
                        });
                    }
                });
                obj.field_array("auto_resolved", |arr| {
                    for p in &plan.auto_resolved_paths {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
            });
        });
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    for entry in &plan.summary_entries {
        out.push_str(&entry.render(style));
        out.push('\n');
    }
    out.push_str(&super::rebase::format_auto_resolved_summary(
        &plan.auto_resolved_paths,
        false,
        style,
    ));
    if !plan.conflicted_revs.is_empty() {
        out.push_str(&format_conflict_summary(
            &plan.conflicted_revs,
            &plan.next_wc,
            style,
        ));
    }

    write_stdout(ctx, &out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord cherry-pick --dry-run`. Opens under the shared
/// lock and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or
/// the working copy.
fn cherry_pick_dry_run(args: &CherryPickArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord cherry-pick", |state| {
        let view = state.effective_view()?;
        let plan = compute_cherry_pick(state.repo, state.overlay, state.idx, &view, args, true)?;

        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &plan.old_wc_tree, &plan.new_wc_tree)?;
            let out = json::success_stream("cherry-pick", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", CHERRY_PICK_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_bool("no_commit", args.no_commit);
                    obj.field_opt_str("advanced_branch", plan.advanced_branch.as_deref());
                    obj.field_array("summary", |arr| {
                        for entry in &plan.summary_entries {
                            arr.str(&entry.render(Style::plain()));
                        }
                    });
                    obj.field_array("conflicts", |arr| {
                        for (rev, paths) in &plan.conflicted_revs {
                            arr.object(|c| {
                                c.field_str("revision", &rev.render());
                                c.field_array("paths", |p_arr| {
                                    for p in paths {
                                        p_arr.str(&String::from_utf8_lossy(p));
                                    }
                                });
                            });
                        }
                    });
                    obj.field_array("auto_resolved", |arr| {
                        for p in &plan.auto_resolved_paths {
                            arr.str(&String::from_utf8_lossy(p));
                        }
                    });
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }

        let style = ctx.presentation().style();
        let mut out = String::new();
        for entry in &plan.summary_entries {
            out.push_str(&entry.render(style));
            out.push('\n');
        }
        out.push_str(&super::rebase::format_auto_resolved_summary(
            &plan.auto_resolved_paths,
            true,
            style,
        ));
        out.push_str(&format_dry_run_conflicts(&plan.conflicted_revs, style));
        out.push_str(&render_wc_diff(
            state.overlay,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
            style,
        )?);
        write_stdout(ctx, &out)
    })
}

fn compute_cherry_pick(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &CherryPickArgs,
    dry_run: bool,
) -> Result<CherryPickPlan, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?.clone();
    let wc_change = load_change(store, &active_wc)?;
    let targets =
        dedup_preserving_order(resolve_revisions(repo, store, idx, view, &args.revisions)?);
    if targets.is_empty() {
        return Err(CliError::Integrate(
            "cherry-pick requires at least one revision".to_owned(),
        ));
    }

    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);

    for rev_id in &targets {
        let change = load_change(store, rev_id)?;
        ensure_no_existing_conflicts(&mut cache, rev_id, &change, &active_wc, "cherry-pick")?;
    }

    let now = SystemClock.now();

    let res_cache = open_resolution_cache_if_enabled(repo.dir(), args.no_reuse_resolutions);
    if args.no_commit {
        ensure_no_existing_conflicts(
            &mut cache,
            &active_wc,
            &wc_change,
            &active_wc,
            "cherry-pick onto",
        )?;

        let mut current_tree = wc_change.tree.clone();
        let mut summary_entries = Vec::with_capacity(targets.len());
        let mut all_conflicts: Vec<Vec<u8>> = Vec::new();
        let mut auto_resolved_paths: Vec<Vec<u8>> = Vec::new();

        for rev_id in &targets {
            let old_change = load_change(store, rev_id)?;
            let old_parent_tree = parents_tree(
                &mut cache,
                hash_alg,
                &old_change.parents,
                ConflictOrigin::Rebase,
            )?
            .tree;
            if old_parent_tree == current_tree {
                current_tree = old_change.tree.clone();
            } else {
                let merged = tree_merge::merge_trees_with_resolution_cache(
                    &mut cache,
                    hash_alg,
                    &old_parent_tree,
                    &current_tree,
                    &old_change.tree,
                    ConflictOrigin::Rebase,
                    res_cache.as_ref(),
                )?;
                current_tree = merged.tree;
                all_conflicts.extend(merged.conflicts);
                auto_resolved_paths.extend(merged.auto_resolved);
            }
            summary_entries.push(CherryPickSummaryEntry::AppliedToWorkingCopy {
                dry_run,
                source_rev_prefix: rev_prefix(rev_id),
            });
        }

        all_conflicts.sort();
        all_conflicts.dedup();
        auto_resolved_paths.sort();
        auto_resolved_paths.dedup();

        let updated_wc = Change {
            id: wc_change.id,
            parents: wc_change.parents.clone(),
            predecessors: vec![active_wc],
            tree: current_tree.clone(),
            description: wc_change.description.clone(),
            time: now,
        };
        let updated_wc_id = store.put(&updated_wc.encode()?)?;
        let next_view =
            view.with_workspace_revision(repo.workspace_name().as_bytes(), updated_wc_id.clone())?;
        let conflicted_revs = if all_conflicts.is_empty() {
            Vec::new()
        } else {
            vec![(updated_wc_id.clone(), all_conflicts)]
        };

        if !dry_run {
            cache.persist_local_stats(repo);
        }

        return Ok(CherryPickPlan {
            old_wc_tree: wc_change.tree,
            new_wc_tree: current_tree,
            next_view,
            next_wc: updated_wc_id.clone(),
            op_kind: op_type::RESTORE,
            advanced_branch: None,
            created: vec![updated_wc_id],
            summary_entries,
            conflicted_revs,
            auto_resolved_paths,
        });
    }

    let base_id = resolve_active_base(store, &active_wc, &wc_change)?;
    let base_change = load_change(store, &base_id)?;
    ensure_no_existing_conflicts(
        &mut cache,
        &base_id,
        &base_change,
        &active_wc,
        "cherry-pick onto",
    )?;

    let attached = attached_sync_point_branch(repo, idx)?;
    let mut current_base_id = base_id.clone();
    let mut current_base_tree = base_change.tree;
    let mut created: Vec<ObjectId> = Vec::with_capacity(targets.len().saturating_add(1));
    let mut summary_entries: Vec<CherryPickSummaryEntry> = Vec::with_capacity(targets.len());
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    let mut auto_resolved_paths: Vec<Vec<u8>> = Vec::new();

    for rev_id in &targets {
        let old_change = load_change(store, rev_id)?;
        let old_parent_tree = parents_tree(
            &mut cache,
            hash_alg,
            &old_change.parents,
            ConflictOrigin::Rebase,
        )?
        .tree;
        let (new_tree, conflicts) = if old_parent_tree == current_base_tree {
            (old_change.tree.clone(), Vec::new())
        } else {
            let merged = tree_merge::merge_trees_with_resolution_cache(
                &mut cache,
                hash_alg,
                &old_parent_tree,
                &current_base_tree,
                &old_change.tree,
                ConflictOrigin::Rebase,
                res_cache.as_ref(),
            )?;
            auto_resolved_paths.extend(merged.auto_resolved);
            (merged.tree, merged.conflicts)
        };

        let new_change_id = ChangeId::random()?;
        let new_change = Change {
            id: new_change_id,
            parents: vec![current_base_id],
            predecessors: Vec::new(),
            tree: new_tree.clone(),
            description: old_change.description.clone(),
            time: now,
        };
        let new_id = store.put(&new_change.encode()?)?;
        summary_entries.push(CherryPickSummaryEntry::CherryPicked {
            dry_run,
            source_rev_prefix: rev_prefix(rev_id),
            new_change_id: new_change_id.render(),
            new_rev_prefix: rev_prefix(&new_id),
        });
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id.clone(), conflicts));
        }
        current_base_id = new_id;
        current_base_tree = new_tree;
    }

    let last_picked = current_base_id;
    let next_wc_change = Change {
        id: ChangeId::random()?,
        parents: vec![last_picked.clone()],
        predecessors: Vec::new(),
        tree: current_base_tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next_wc_id = store.put(&next_wc_change.encode()?)?;
    created.push(next_wc_id.clone());

    let mut branches = view.branches().to_vec();
    let advanced_branch = if let Some(branch) = branch_to_move(view, Some(&base_id), &attached) {
        let rendered = String::from_utf8_lossy(&branch).into_owned();
        branches.retain(|(n, _)| n.as_slice() != branch.as_slice());
        branches.push((branch, last_picked));
        Some(rendered)
    } else {
        None
    };

    let next_view = view
        .with_branches(branches)?
        .with_workspace_revision(repo.workspace_name().as_bytes(), next_wc_id.clone())?;

    if !dry_run {
        cache.persist_local_stats(repo);
    }

    auto_resolved_paths.sort();
    auto_resolved_paths.dedup();
    Ok(CherryPickPlan {
        old_wc_tree: wc_change.tree,
        new_wc_tree: current_base_tree,
        next_view,
        next_wc: next_wc_id,
        op_kind: op_type::DUPLICATE,
        advanced_branch,
        created,
        summary_entries,
        conflicted_revs,
        auto_resolved_paths,
    })
}

#[cfg(test)]
mod tests;

impl clap::Args for CherryPickArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("revisions")
                .required(true)
                .value_name("REV")
                .num_args(1..)
                .help("Revision(s) or revset(s) to cherry-pick linearly in argument order"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_commit").long("no-commit").help("Apply changes to the working copy without creating new commits or advancing branches"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow cherry-pick during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what cherry-pick would change without modifying the repository or working copy"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_reuse_resolutions").long("no-reuse-resolutions").help("Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for CherryPickArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revisions: pqvcs_cli_runtime::cli_args::take_vec(matches, "revisions")?,
            no_commit: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_commit"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            no_reuse_resolutions: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "no_reuse_resolutions",
            ),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
