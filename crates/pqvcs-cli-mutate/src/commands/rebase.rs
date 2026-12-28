//! `ord rebase [-r REV | -s REV | -b REV] (-d DEST... | -A REV | -B REV)`
//! and `ord rebase -i [<BASE> | -s REV]` — conflict-preserving revision
//! rebasing, linear splicing, and atomic interactive plan execution.

pub(in crate::commands) mod interactive;
mod splice;
mod stack;
mod todo;

pub(crate) use stack::execute_stack_rebase;

use std::collections::{HashMap, HashSet};

use clap::{ArgAction, ArgGroup, Args};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::dry_run::{compute_wc_diff, render_wc_diff, run_dry_run, write_wc_diff_fields};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;
use pqvcs_cli_engine::commands::integrate::{
    after_snapshot, dedup_preserving_order, descendants_of, descendants_of_target_cached,
    ensure_no_existing_conflicts, format_conflict_summary, format_dry_run_conflicts, load_change,
    load_change_cached, load_current_view, parents_tree, reachable_children_cached,
    resolve_revisions, resolve_single, rev_prefix, topo_sort_cached,
};
use pqvcs_cli_wc::wc::resolution_cache::{open_resolution_cache_if_enabled, ResolutionCache};

/// Stable schema tag for `ord rebase --json` payloads.
pub(crate) const REBASE_JSON_SCHEMA: &str = "pqvcs/rebase/v1";

/// Arguments of `ord rebase`.
#[derive(Debug, Args)]
#[command(
    group(
        ArgGroup::new("selection")
            .args(["revision", "source", "branch"])
    ),
    group(
        ArgGroup::new("placement")
            .args(["destination", "insert_after", "insert_before"])
    ),
    group(
        ArgGroup::new("mode")
            .args([
                "destination",
                "insert_after",
                "insert_before",
                "interactive",
                "continue_rebase",
                "abort",
            ])
            .multiple(true)
            .required(true)
    )
)]
pub struct RebaseArgs {
    /// Rebase only this revision; its descendants are rebased onto its parents.
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Rebase this revision and all of its descendants.
    #[arg(short = 's', long = "source", value_name = "REV")]
    pub source: Option<String>,
    /// Rebase the whole branch containing this revision relative to the destination.
    #[arg(short = 'b', long = "branch", value_name = "REV")]
    pub branch: Option<String>,
    /// Destination revision(s) to rebase onto (may be repeated).
    #[arg(
        short = 'd',
        long = "destination",
        value_name = "DEST",
        num_args = 1..,
        action = ArgAction::Append
    )]
    pub destination: Vec<String>,
    /// Splice moved revision(s) immediately after REV, reparenting REV's children onto the moved tip.
    #[arg(short = 'A', long = "insert-after", value_name = "REV")]
    pub insert_after: Option<String>,
    /// Splice moved revision(s) immediately before REV, reparenting REV onto the moved tip.
    #[arg(short = 'B', long = "insert-before", value_name = "REV")]
    pub insert_before: Option<String>,
    /// Edit a linear stack plan interactively in your configured editor.
    #[arg(
        short = 'i',
        long = "interactive",
        conflicts_with_all = ["insert_after", "insert_before", "continue_rebase", "abort", "dry_run"]
    )]
    pub interactive: bool,
    /// Base revision for interactive rebase (`ord rebase -i <BASE>`).
    #[arg(value_name = "BASE", requires = "interactive")]
    pub base: Option<String>,
    /// Run a shell command after each rebased commit (may be repeated); pauses on failure.
    #[arg(long = "exec", value_name = "CMD", action = ArgAction::Append, conflicts_with_all = ["insert_after", "insert_before", "continue_rebase", "abort", "dry_run"])]
    pub exec: Vec<String>,
    /// Resume a paused interactive or `--exec` rebase after editing or resolving conflicts.
    #[arg(long = "continue", conflicts_with_all = ["abort", "destination", "insert_after", "insert_before", "revision", "source", "branch", "dry_run"])]
    pub continue_rebase: bool,
    /// Abort a paused interactive or `--exec` rebase and restore the original view.
    #[arg(long = "abort", conflicts_with_all = ["continue_rebase", "destination", "insert_after", "insert_before", "revision", "source", "branch", "dry_run"])]
    pub abort: bool,
    /// Allow rebase during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what rebase would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`.
    #[arg(long = "no-reuse-resolutions")]
    pub no_reuse_resolutions: bool,
}

pub(super) struct RebasePlan {
    old_wc_tree: ObjectId,
    new_wc_tree: ObjectId,
    next_view: View,
    created: Vec<ObjectId>,
    rebased_count: usize,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    auto_resolved_paths: Vec<Vec<u8>>,
}

/// Rebases revisions onto one or more destination revisions, splices them into
/// a linear stack, or executes an atomic interactive rebase plan, preserving
/// any conflicts as first-class tree entries.
pub fn rebase(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    rebase_with_terminal(args, ctx, ctx.stdin_is_terminal())
}

/// Test-only entrypoint allowing integration tests to drive `ord rebase -i`
/// deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn rebase_with_terminal_for_test(
    args: &RebaseArgs,
    ctx: &RunContext,
    is_terminal: bool,
) -> Result<(), CliError> {
    rebase_with_terminal(args, ctx, is_terminal)
}

fn rebase_with_terminal(
    args: &RebaseArgs,
    ctx: &RunContext,
    is_terminal: bool,
) -> Result<(), CliError> {
    if args.continue_rebase || args.abort || !args.exec.is_empty() {
        if !args.continue_rebase && !args.abort && args.destination.is_empty() {
            return Err(CliError::Integrate(
                "rebase requires at least one destination revision (-d/--destination)".to_owned(),
            ));
        }
        return super::rebase_interactive::run_interactive_rebase(args, ctx, is_terminal);
    }
    if args.interactive {
        if args.base.is_some() || args.destination.is_empty() {
            return interactive::rebase_interactive(args, ctx, is_terminal);
        }
        return super::rebase_interactive::run_interactive_rebase(args, ctx, is_terminal);
    }
    if args.dry_run {
        return rebase_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    if super::rebase_interactive::has_rebase_in_progress(&repo) {
        return Err(CliError::Integrate(
            "an interactive rebase is already in progress; run 'ord rebase --continue' or 'ord rebase --abort'"
                .to_owned(),
        ));
    }
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let Some(plan) = (|| -> Result<Option<RebasePlan>, CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        repo.with_store_batch(|batch| compute_rebase(&repo, batch, &idx, &view, args))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
    else {
        return emit_noop_rebase(ctx, snapshot_op.as_ref());
    };

    record_and_emit_rebase_plan(
        &repo,
        &mut idx,
        &signer,
        &mut bridge,
        snapshot_op.as_ref(),
        plan,
        ctx,
    )
}

pub(super) fn emit_noop_rebase(
    ctx: &RunContext,
    snapshot_op: Option<&ObjectId>,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let out = json::success_stream("rebase", 192, |w| {
            w.object(|obj| {
                obj.field_str("schema", REBASE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_bool("noop", true);
                obj.field_null("op_id");
                obj.field_u64("rebased_count", 0);
                obj.field_array("created_revisions", |_| {});
                obj.field_array("conflicts", |_| {});
                obj.field_array("auto_resolved", |_| {});
            });
        });
        return write_stdout(ctx, &out).map_err(|e| after_snapshot(snapshot_op, e));
    }
    write_stdout(ctx, "nothing to rebase\n").map_err(|e| after_snapshot(snapshot_op, e))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_and_emit_rebase_plan(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &LazySigner<'_>,
    bridge: &mut super::BridgeContext,
    snapshot_op: Option<&ObjectId>,
    plan: RebasePlan,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let batch = repo.store().batch();
    let _ = batch
        .put(&plan.next_view.encode()?)
        .map_err(|e| after_snapshot(snapshot_op, e.into()))?;
    let pending_op = PendingOp {
        op_type: op_type::REBASE,
        view: &plan.next_view,
        created: &plan.created,
        second_input: None,
    };
    let tx_res = checkout::execute_transaction(
        repo,
        idx,
        signer,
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
        other => after_snapshot(snapshot_op, other),
    })?;
    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    let op = tx_res.op;

    let next_wc = repo
        .workspace_working_copy(&plan.next_view)
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;

    if ctx.is_json() {
        let out = json::success_stream("rebase", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", REBASE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_bool("noop", false);
                obj.field_str("op_id", &op.render());
                obj.field_u64("rebased_count", plan.rebased_count as u64);
                obj.field_str("working_copy", &next_wc.render());
                obj.field_array("created_revisions", |arr| {
                    for rev in &plan.created {
                        arr.str(&rev.render());
                    }
                });
                obj.field_array("conflicts", |arr| {
                    for (rev, paths) in &plan.conflicted_revs {
                        arr.object(|c| {
                            c.field_str("revision", &rev.render());
                            c.field_bool("is_working_copy", rev == next_wc);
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
        return super::finish_with_context(repo, idx, signer, Some(bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let mut out = format!(
        "rebased {} {}\n",
        plan.rebased_count,
        if plan.rebased_count == 1 {
            "revision"
        } else {
            "revisions"
        }
    );
    for path in &plan.auto_resolved_paths {
        out.push_str(&format!(
            "auto-resolved {} from cache\n",
            crate::display::escape(path)
        ));
    }
    if !plan.conflicted_revs.is_empty() {
        out.push_str(&format_conflict_summary(
            &plan.conflicted_revs,
            next_wc,
            ctx.presentation().style(),
        ));
    }

    write_stdout(ctx, &out)
        .and_then(|()| super::finish_with_context(repo, idx, signer, Some(bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord rebase --dry-run`. Opens under the shared lock
/// and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the
/// working copy.
fn rebase_dry_run(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord rebase", |state| {
        let view = state.effective_view()?;
        let Some(plan) = compute_rebase(state.repo, state.overlay, state.idx, &view, args)? else {
            if ctx.is_json() {
                let out = json::success_stream("rebase", 192, |w| {
                    w.object(|obj| {
                        obj.field_str("schema", REBASE_JSON_SCHEMA);
                        obj.field_bool("dry_run", true);
                        obj.field_bool("noop", true);
                        obj.field_u64("rebased_count", 0);
                        obj.field_array("conflicts", |_| {});
                    });
                });
                return write_stdout(ctx, &out);
            }
            return write_stdout(ctx, "nothing to rebase\n");
        };

        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &plan.old_wc_tree, &plan.new_wc_tree)?;
            let out = json::success_stream("rebase", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", REBASE_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_bool("noop", false);
                    obj.field_u64("rebased_count", plan.rebased_count as u64);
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

        let mut out = format!(
            "would rebase {} {}\n",
            plan.rebased_count,
            if plan.rebased_count == 1 {
                "revision"
            } else {
                "revisions"
            }
        );
        let style = ctx.presentation().style();
        for path in &plan.auto_resolved_paths {
            out.push_str(&format!(
                "would auto-resolve {} from cache\n",
                crate::display::escape(path)
            ));
        }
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

fn compute_rebase(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &RebaseArgs,
) -> Result<Option<RebasePlan>, CliError> {
    if let Some(after_expr) = args.insert_after.as_deref() {
        let anchor = resolve_single(repo, store, idx, view, after_expr)?;
        return splice::compute_splice_rebase(
            repo,
            store,
            idx,
            view,
            args,
            splice::SplicePlacement::After(anchor),
        );
    }
    if let Some(before_expr) = args.insert_before.as_deref() {
        let anchor = resolve_single(repo, store, idx, view, before_expr)?;
        return splice::compute_splice_rebase(
            repo,
            store,
            idx,
            view,
            args,
            splice::SplicePlacement::Before(anchor),
        );
    }

    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let destinations = dedup_preserving_order(resolve_revisions(
        repo,
        store,
        idx,
        view,
        &args.destination,
    )?);
    if destinations.is_empty() {
        return Err(CliError::Integrate(
            "rebase requires -d/--destination, --insert-after, --insert-before, or -i/--interactive"
                .to_owned(),
        ));
    }
    let mut cache = TreeCache::new(store);

    for dest_id in &destinations {
        let dest_change = load_change_cached(store, dest_id, &mut changes)?;
        ensure_no_existing_conflicts(&mut cache, dest_id, dest_change, active_wc, "rebase onto")?;
    }

    let now = SystemClock.now();
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), args.no_reuse_resolutions);
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    let mut auto_resolved_paths: Vec<Vec<u8>> = Vec::new();

    if let Some(rev_expr) = args.revision.as_deref() {
        let target = resolve_single(repo, store, idx, view, rev_expr)?;
        if destinations.contains(&target) {
            return Err(CliError::Integrate(format!(
                "cannot rebase revision {} onto itself",
                rev_prefix(&target)
            )));
        }
        let target_change = load_change_cached(store, &target, &mut changes)?.clone();
        ensure_no_existing_conflicts(&mut cache, &target, &target_change, active_wc, "rebase")?;

        let descendants = descendants_of_target_cached(store, view, &target, &mut changes)?;
        let desc_order = topo_sort_cached(store, &descendants, &mut changes)?;
        for desc_id in &desc_order {
            let desc_change = load_change_cached(store, desc_id, &mut changes)?;
            ensure_no_existing_conflicts(&mut cache, desc_id, desc_change, active_wc, "rebase")?;
        }

        // Phase 1: rebase descendants of `target` onto `target`'s original parents.
        for desc_id in desc_order {
            let desc_change = load_change_cached(store, &desc_id, &mut changes)?;
            let mut new_parents = Vec::new();
            for p in &desc_change.parents {
                if *p == target {
                    new_parents.extend(target_change.parents.iter().cloned());
                } else {
                    new_parents.push(rewritten.get(p).cloned().unwrap_or_else(|| p.clone()));
                }
            }
            let new_parents = dedup_preserving_order(new_parents);
            let (new_id, conflicts, auto_resolved) = replay_revision_with_cache(
                &mut cache,
                hash_alg,
                &desc_id,
                desc_change,
                new_parents,
                now,
                res_cache.as_ref(),
            )?;
            rewritten.insert(desc_id, new_id.clone());
            created.push(new_id.clone());
            if !conflicts.is_empty() {
                conflicted_revs.push((new_id, conflicts));
            }
            auto_resolved_paths.extend(auto_resolved);
        }

        // Phase 2: rebase `target` itself onto the (possibly rewritten) destinations.
        let mapped_dests = dedup_preserving_order(
            destinations
                .iter()
                .map(|d| rewritten.get(d).cloned().unwrap_or_else(|| d.clone()))
                .collect(),
        );
        let (new_target_id, conflicts, auto_resolved) = replay_revision_with_cache(
            &mut cache,
            hash_alg,
            &target,
            &target_change,
            mapped_dests,
            now,
            res_cache.as_ref(),
        )?;
        rewritten.insert(target, new_target_id.clone());
        created.push(new_target_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_target_id, conflicts));
        }
        auto_resolved_paths.extend(auto_resolved);
    } else if let Some(src_expr) = args.source.as_deref() {
        let source = resolve_single(repo, store, idx, view, src_expr)?;
        let mut to_rebase = descendants_of_target_cached(store, view, &source, &mut changes)?;
        to_rebase.insert(source.clone());

        for d in &destinations {
            if to_rebase.contains(d) {
                return Err(CliError::Integrate(format!(
                    "cannot rebase revision {} onto its descendant {}",
                    rev_prefix(&source),
                    rev_prefix(d)
                )));
            }
        }

        let order = topo_sort_cached(store, &to_rebase, &mut changes)?;
        for rev_id in &order {
            let change = load_change_cached(store, rev_id, &mut changes)?;
            ensure_no_existing_conflicts(&mut cache, rev_id, change, active_wc, "rebase")?;
        }

        let mut roots = HashSet::new();
        roots.insert(source);
        replay_set(
            &mut cache,
            &mut changes,
            hash_alg,
            &order,
            &roots,
            &destinations,
            now,
            res_cache.as_ref(),
            &mut rewritten,
            &mut created,
            &mut conflicted_revs,
            &mut auto_resolved_paths,
        )?;
    } else {
        let branch_expr = args.branch.as_deref().unwrap_or("@");
        let branch_rev = resolve_single(repo, store, idx, view, branch_expr)?;
        let dest_ancestors =
            revset::ancestors_of_cached(store, destinations.clone(), &mut changes)?;
        let branch_ancestors =
            revset::ancestors_of_cached(store, [branch_rev.clone()], &mut changes)?;
        let branch_only: HashSet<ObjectId> = branch_ancestors
            .difference(&dest_ancestors)
            .cloned()
            .collect();
        if branch_only.is_empty() {
            return Ok(None);
        }

        let mut roots = HashSet::new();
        for rev_id in &branch_only {
            let change = load_change_cached(store, rev_id, &mut changes)?;
            if !change.parents.iter().any(|p| branch_only.contains(p)) {
                roots.insert(rev_id.clone());
            }
        }
        let mut to_rebase = if roots.len() == 1 {
            match roots.iter().next() {
                Some(only) => descendants_of_target_cached(store, view, only, &mut changes)?,
                None => HashSet::new(),
            }
        } else {
            let children = reachable_children_cached(store, view, &mut changes)?;
            descendants_of(roots.iter().cloned(), &children)
        };
        to_rebase.extend(branch_only);

        for d in &destinations {
            if to_rebase.contains(d) {
                return Err(CliError::Integrate(format!(
                    "cannot rebase branch {} onto its descendant {}",
                    rev_prefix(&branch_rev),
                    rev_prefix(d)
                )));
            }
        }

        let order = topo_sort_cached(store, &to_rebase, &mut changes)?;
        for rev_id in &order {
            let change = load_change_cached(store, rev_id, &mut changes)?;
            ensure_no_existing_conflicts(&mut cache, rev_id, change, active_wc, "rebase")?;
        }

        replay_set(
            &mut cache,
            &mut changes,
            hash_alg,
            &order,
            &roots,
            &destinations,
            now,
            res_cache.as_ref(),
            &mut rewritten,
            &mut created,
            &mut conflicted_revs,
            &mut auto_resolved_paths,
        )?;
    }

    auto_resolved_paths.sort();
    auto_resolved_paths.dedup();
    build_rebase_plan(
        repo,
        store,
        view,
        &rewritten,
        created,
        conflicted_revs,
        auto_resolved_paths,
    )
}

pub(super) fn build_rebase_plan(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    rewritten: &HashMap<ObjectId, ObjectId>,
    created: Vec<ObjectId>,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    auto_resolved_paths: Vec<Vec<u8>>,
) -> Result<Option<RebasePlan>, CliError> {
    let empty_fallbacks = HashMap::new();
    build_rebase_plan_with_fallbacks(
        repo,
        store,
        view,
        rewritten,
        &empty_fallbacks,
        None,
        created,
        conflicted_revs,
        auto_resolved_paths,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_rebase_plan_with_fallbacks(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    rewritten: &HashMap<ObjectId, ObjectId>,
    dropped_fallback: &HashMap<ObjectId, Option<ObjectId>>,
    wc_override: Option<ObjectId>,
    created: Vec<ObjectId>,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    auto_resolved_paths: Vec<Vec<u8>>,
) -> Result<Option<RebasePlan>, CliError> {
    if created.is_empty() {
        return Ok(None);
    }

    let active_ws_name = repo.workspace_name().as_bytes();
    let active_wc = repo.workspace_working_copy(view)?;
    let old_wc_change = load_change(store, active_wc)?;

    let next_view = if dropped_fallback.is_empty() && wc_override.is_none() {
        view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()))
    } else {
        let mut next_branches: Vec<(Vec<u8>, ObjectId)> = Vec::with_capacity(view.branches().len());
        for (name, tip) in view.branches() {
            if let Some(updated) = rewritten.get(tip) {
                next_branches.push((name.clone(), updated.clone()));
            } else if let Some(fallback) = dropped_fallback.get(tip) {
                if let Some(fb) = fallback {
                    next_branches.push((name.clone(), fb.clone()));
                }
            } else {
                next_branches.push((name.clone(), tip.clone()));
            }
        }

        let active_fallback = wc_override.as_ref().unwrap_or(active_wc);
        view.with_branches(next_branches)?
            .remap_workspaces(|ws_name, rev| {
                if let Some(wc) = wc_override.as_ref().filter(|_| ws_name == active_ws_name) {
                    wc.clone()
                } else if let Some(mapped) = rewritten.get(rev) {
                    mapped.clone()
                } else if let Some(fallback) = dropped_fallback.get(rev) {
                    fallback.clone().unwrap_or_else(|| active_fallback.clone())
                } else {
                    rev.clone()
                }
            })
    };
    let new_wc_change = load_change(store, repo.workspace_working_copy(&next_view)?)?;

    let rebased_count = created.len();
    Ok(Some(RebasePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        rebased_count,
        conflicted_revs,
        auto_resolved_paths,
    }))
}

#[allow(clippy::too_many_arguments)]
fn replay_set(
    cache: &mut TreeCache<'_>,
    changes: &mut HashMap<ObjectId, Change>,
    hash_alg: HashAlgorithm,
    order: &[ObjectId],
    roots: &HashSet<ObjectId>,
    destinations: &[ObjectId],
    now: u64,
    resolution_cache: Option<&ResolutionCache>,
    rewritten: &mut HashMap<ObjectId, ObjectId>,
    created: &mut Vec<ObjectId>,
    conflicted_revs: &mut Vec<(ObjectId, Vec<Vec<u8>>)>,
    auto_resolved_paths: &mut Vec<Vec<u8>>,
) -> Result<(), CliError> {
    for rev_id in order {
        let change = load_change_cached(cache.store(), rev_id, changes)?;
        let new_parents = if roots.contains(rev_id) {
            destinations.to_vec()
        } else {
            dedup_preserving_order(
                change
                    .parents
                    .iter()
                    .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                    .collect(),
            )
        };
        let (new_id, conflicts, auto_resolved) = replay_revision_with_cache(
            cache,
            hash_alg,
            rev_id,
            change,
            new_parents,
            now,
            resolution_cache,
        )?;
        rewritten.insert(rev_id.clone(), new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
        auto_resolved_paths.extend(auto_resolved);
    }
    Ok(())
}

pub(crate) fn replay_revision(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    old_id: &ObjectId,
    old_change: &Change,
    new_parents: Vec<ObjectId>,
    now: u64,
) -> Result<(ObjectId, Vec<Vec<u8>>), CliError> {
    let (new_id, conflicts, _) =
        replay_revision_with_cache(cache, hash_alg, old_id, old_change, new_parents, now, None)?;
    Ok((new_id, conflicts))
}

#[allow(clippy::type_complexity)]
pub(crate) fn replay_revision_with_cache(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    old_id: &ObjectId,
    old_change: &Change,
    new_parents: Vec<ObjectId>,
    now: u64,
    resolution_cache: Option<&ResolutionCache>,
) -> Result<(ObjectId, Vec<Vec<u8>>, Vec<Vec<u8>>), CliError> {
    let old_parent_tree =
        parents_tree(cache, hash_alg, &old_change.parents, ConflictOrigin::Rebase)?.tree;
    let new_parent_res = parents_tree(cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;
    let (new_tree, conflicts, auto_resolved) = if old_parent_tree == new_parent_res.tree {
        (
            old_change.tree.clone(),
            new_parent_res.conflicts,
            Vec::new(),
        )
    } else {
        let merged = tree_merge::merge_trees_with_resolution_cache(
            cache,
            hash_alg,
            &old_parent_tree,
            &new_parent_res.tree,
            &old_change.tree,
            ConflictOrigin::Rebase,
            resolution_cache,
        )?;
        (merged.tree, merged.conflicts, merged.auto_resolved)
    };

    let new_change = Change {
        id: old_change.id,
        parents: new_parents,
        predecessors: vec![old_id.clone()],
        tree: new_tree,
        description: old_change.description.clone(),
        time: now,
    };
    let new_id = cache.store().put(&new_change.encode()?)?;
    Ok((new_id, conflicts, auto_resolved))
}
