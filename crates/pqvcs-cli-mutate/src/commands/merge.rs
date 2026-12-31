//! `ord merge <REV>... [-m MSG] [--no-ff]` — conflict-preserving multi-parent
//! merge creation (or fast-forward when applicable).

use std::io::{self, BufRead};
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::dry_run::{compute_wc_diff, render_wc_diff, run_dry_run, write_wc_diff_fields};
use super::editor;
use super::integrate::{
    after_snapshot, dedup_preserving_order, empty_tree_id, ensure_no_existing_conflicts,
    format_conflict_summary, format_dry_run_conflicts, load_change, load_current_view,
    resolve_revisions, rev_prefix,
};
use super::merge_parent::merge_parent_trees;
use super::message::{self, MessageArgs};
use super::save::{
    attached_sync_point_branch, branch_to_move, id_prefix, print_snapshot_warnings, write_stdout,
};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::TreeCache;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

/// Stable schema tag for `ord merge --json` payloads.
pub(crate) const MERGE_JSON_SCHEMA: &str = "pqvcs/merge/v1";

/// Arguments of `ord merge`.
#[derive(Debug, Args)]
pub struct MergeArgs {
    /// Revision(s) to merge. Pass one revision to merge into the current line
    /// of work, or two or more revisions to create an explicit multi-parent merge.
    #[arg(
        value_name = "REV",
        required_unless_present = "from_rehearsal",
        conflicts_with_all = ["from_rehearsal", "wave", "strict_all_candidates"],
        num_args = 1..
    )]
    pub revisions: Vec<String>,
    /// Land a verified wave from a saved `ord rehearse plan --json` file.
    #[arg(
        long = "from-rehearsal",
        value_name = "PATH",
        requires = "wave",
        conflicts_with = "revisions"
    )]
    pub from_rehearsal: Option<PathBuf>,
    /// 1-indexed wave number to land from `--from-rehearsal`.
    #[arg(
        long = "wave",
        value_name = "N",
        requires = "from_rehearsal",
        conflicts_with = "revisions"
    )]
    pub wave: Option<usize>,
    /// Verify every candidate in the rehearsal plan for drift, not only the
    /// pinned base and target wave members.
    #[arg(
        long = "strict-all-candidates",
        requires = "from_rehearsal",
        conflicts_with = "revisions"
    )]
    pub strict_all_candidates: bool,
    /// Message input (`-m`/`--message`, `-F`/`--file`) and trailers (`--trailer`, `-s`/`--signoff`).
    #[command(flatten)]
    pub message: MessageArgs,
    /// Create a merge revision even when fast-forward is possible.
    #[arg(long)]
    pub no_ff: bool,
    /// Allow merge during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what merge would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`.
    #[arg(long = "no-reuse-resolutions")]
    pub no_reuse_resolutions: bool,
}

#[cfg(any(test, debug_assertions))]
pub use super::merge_wave::merge_rehearsal_wave_with_terminal_for_test;
pub use super::merge_wave::{merge_rehearsal_wave, RehearsalWaveMerge};

pub(super) enum MergeOutcomePlan {
    UpToDate,
    Apply {
        old_wc_tree: ObjectId,
        new_wc_tree: ObjectId,
        next_view: Box<View>,
        created: Vec<ObjectId>,
        summary: String,
        conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
        auto_resolved_paths: Vec<Vec<u8>>,
    },
}

/// Merges two or more divergent revisions into a multi-parent `Change`,
/// preserving any conflicts as first-class tree entries.
pub fn merge(args: &MergeArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.from_rehearsal.is_some() {
        return Err(CliError::Rehearse(
            "merge --from-rehearsal must be invoked through the CLI rehearsal bridge".to_owned(),
        ));
    }
    let stdin = io::stdin();
    let mut input = stdin.lock();
    if args.dry_run {
        return merge_dry_run(args, ctx, &mut input);
    }
    let key_store = crate::keys::device_key_store()?;
    merge_with_terminal_and_input(
        args,
        ctx,
        &key_store,
        ctx.stdin_is_interactive(),
        &mut input,
    )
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
    let mut empty: &[u8] = &[];
    merge_with_terminal_and_input(args, ctx, key_store, is_terminal, &mut empty)
}

fn merge_with_terminal_and_input(
    args: &MergeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    args.message.validate(false, "")?;
    if args.dry_run {
        return merge_dry_run(args, ctx, input);
    }
    let explicit_message = message::read_message_source(&args.message, ctx, input)?;
    let message = if explicit_message.is_none() && ctx.is_interactive(is_terminal) && !ctx.is_json()
    {
        let prompt = {
            let repo = ctx.open_repo(LockMode::Read)?;
            super::bisect::refuse_bisect_in_progress(&repo)?;
            refuse_git_in_progress(&repo, args.force)?;
            let _ = message::resolve_trailers(&args.message, &repo)?;
            let idx = super::open_index_read_only(&repo)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let simulated_view = if idx.current_view().is_some() {
                let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
                scan.changed.map(|(view, _)| view)
            } else {
                None
            };
            let view = match simulated_view {
                Some(view) => view,
                None => load_current_view(&overlay, &idx)?,
            };

            match prepare_merge_prompt(&repo, &overlay, &idx, &view, args)? {
                Some(template) => Some((
                    editor::resolve_interactive_editor_for_repo(
                        &repo,
                        ctx,
                        is_terminal,
                        "ord merge",
                        "pass '-m <MESSAGE>' or '-F <PATH>' to provide a merge message without launching an editor",
                    )?,
                    template,
                )),
                None => None,
            }
        };
        // `repo` and its read lock are dropped before spawning the editor.
        match prompt {
            Some((editor_spec, template)) => {
                Some(editor::prompt_message_with(&editor_spec, &template)?)
            }
            None => None,
        }
    } else {
        explicit_message
    };
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer =
        LazySigner::new(&repo, key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    apply_merge_locked(
        &repo,
        &mut idx,
        &signer,
        args,
        message.as_deref(),
        snapshot_op.as_ref(),
        ctx,
        &mut bridge,
        ctx.is_json(),
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_merge_locked(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &LazySigner<'_>,
    args: &MergeArgs,
    message: Option<&str>,
    snapshot_op: Option<&ObjectId>,
    ctx: &RunContext,
    bridge: &mut super::BridgeContext,
    as_json: bool,
) -> Result<(), CliError> {
    let plan = (|| -> Result<MergeOutcomePlan, CliError> {
        let view = load_current_view(repo.store(), idx)?;
        repo.with_store_batch(|batch| compute_merge(repo, batch, idx, &view, args, message, false))
    })()
    .map_err(|e| after_snapshot(snapshot_op, e))?;

    apply_merge_plan_locked(repo, idx, signer, plan, snapshot_op, ctx, bridge, as_json)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_merge_plan_locked(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &LazySigner<'_>,
    plan: MergeOutcomePlan,
    snapshot_op: Option<&ObjectId>,
    ctx: &RunContext,
    bridge: &mut super::BridgeContext,
    as_json: bool,
) -> Result<(), CliError> {
    let MergeOutcomePlan::Apply {
        old_wc_tree,
        new_wc_tree,
        next_view,
        created,
        summary,
        conflicted_revs,
        auto_resolved_paths,
    } = plan
    else {
        if as_json {
            let out = json::success_stream("merge", 192, |w| {
                w.object(|obj| {
                    obj.field_str("schema", MERGE_JSON_SCHEMA);
                    obj.field_bool("dry_run", false);
                    obj.field_bool("up_to_date", true);
                    obj.field_null("op_id");
                    obj.field_array("created_revisions", |_| {});
                    obj.field_array("conflicts", |_| {});
                    obj.field_array("auto_resolved", |_| {});
                });
            });
            return write_stdout(ctx, &out).map_err(|e| after_snapshot(snapshot_op, e));
        }
        return write_stdout(ctx, "already up to date\n")
            .map_err(|e| after_snapshot(snapshot_op, e));
    };

    let batch = repo.store().batch();
    let _ = batch
        .put(&next_view.encode()?)
        .map_err(|e| after_snapshot(snapshot_op, e.into()))?;
    let pending_op = PendingOp {
        op_type: op_type::MERGE,
        view: &next_view,
        created: &created,
        second_input: None,
    };
    let tx_res = checkout::execute_transaction(
        repo,
        idx,
        signer,
        checkout::CheckoutTx {
            from: &old_wc_tree,
            to: &new_wc_tree,
            ops: std::slice::from_ref(&pending_op),
            batch: Some(batch),
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: old_wc_tree == new_wc_tree,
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

    let next_wc =
        repo.workspace_working_copy(&next_view)
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;

    if as_json {
        let out = json::success_stream("merge", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", MERGE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_bool("up_to_date", false);
                obj.field_str("op_id", &op.render());
                obj.field_str("working_copy", &next_wc.render());
                obj.field_str("summary", summary.trim_end());
                obj.field_array("created_revisions", |arr| {
                    for rev in &created {
                        arr.str(&rev.render());
                    }
                });
                obj.field_array("conflicts", |arr| {
                    for (rev, paths) in &conflicted_revs {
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
                    for p in &auto_resolved_paths {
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

    let style = ctx.presentation().style();
    let mut out = summary;
    out.push_str(&super::rebase::format_auto_resolved_summary(
        &auto_resolved_paths,
        false,
        style,
    ));
    if !conflicted_revs.is_empty() {
        out.push_str(&format_conflict_summary(&conflicted_revs, next_wc, style));
    }

    write_stdout(ctx, &out)
        .and_then(|()| super::finish_with_context(repo, idx, signer, Some(bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord merge --dry-run`. Opens under the shared lock and
/// never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working
/// copy.
fn merge_dry_run(
    args: &MergeArgs,
    ctx: &RunContext,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    args.message.validate(false, "")?;
    let explicit_message = message::read_message_source(&args.message, ctx, input)?;
    run_dry_run(ctx, args.force, "ord merge", |state| {
        let view = state.effective_view()?;
        let plan = compute_merge(
            state.repo,
            state.overlay,
            state.idx,
            &view,
            args,
            explicit_message.as_deref(),
            true,
        )?;
        render_merge_dry_run(ctx, state.overlay, plan)
    })
}

pub(super) fn render_merge_dry_run(
    ctx: &RunContext,
    overlay: &dyn ObjectStore,
    plan: MergeOutcomePlan,
) -> Result<(), CliError> {
    let MergeOutcomePlan::Apply {
        old_wc_tree,
        new_wc_tree,
        summary,
        conflicted_revs,
        auto_resolved_paths,
        ..
    } = plan
    else {
        if ctx.is_json() {
            let out = json::success_stream("merge", 192, |w| {
                w.object(|obj| {
                    obj.field_str("schema", MERGE_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_bool("up_to_date", true);
                    obj.field_array("conflicts", |_| {});
                    obj.field_array("auto_resolved", |_| {});
                });
            });
            return write_stdout(ctx, &out);
        }
        return write_stdout(ctx, "already up to date\n");
    };

    if ctx.is_json() {
        let wc_diff = compute_wc_diff(overlay, &old_wc_tree, &new_wc_tree)?;
        let out = json::success_stream("merge", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", MERGE_JSON_SCHEMA);
                obj.field_bool("dry_run", true);
                obj.field_bool("up_to_date", false);
                obj.field_str("summary", summary.trim_end());
                obj.field_array("conflicts", |arr| {
                    for (rev, paths) in &conflicted_revs {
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
                    for p in &auto_resolved_paths {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                write_wc_diff_fields(obj, &wc_diff);
            });
        });
        return write_stdout(ctx, &out);
    }

    let mut out = summary;
    let style = ctx.presentation().style();
    out.push_str(&super::rebase::format_auto_resolved_summary(
        &auto_resolved_paths,
        true,
        style,
    ));
    out.push_str(&format_dry_run_conflicts(&conflicted_revs, style));
    out.push_str(&render_wc_diff(overlay, &old_wc_tree, &new_wc_tree, style)?);
    write_stdout(ctx, &out)
}

/// Checks whether a merge will create a real multi-parent merge commit and, if
/// so, builds the pre-filled editor comment template listing parents and any
/// conflicted paths. Returns `Ok(None)` for `UpToDate` or fast-forward cases.
///
/// Runs purely against `store` (typically an in-memory [`ScanOverlayStore`]) so
/// no objects are persisted to `.ord/objects`.
fn prepare_merge_prompt(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &MergeArgs,
) -> Result<Option<String>, CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let wc_change = load_change(store, active_wc)?;
    let resolved =
        dedup_preserving_order(resolve_revisions(repo, store, idx, view, &args.revisions)?);
    if resolved.is_empty() {
        return Err(CliError::Integrate(
            "merge requires at least one revision".to_owned(),
        ));
    }

    let hash_alg = repo.config().hash;
    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);
    cache.load_commit_graph(repo);

    let (parents, single_arg_mode) = resolve_merge_parents(store, active_wc, &wc_change, resolved)?;

    if single_arg_mode && let (Some(ours), Some(theirs)) = (parents.first(), parents.get(1)) {
        if ours == theirs {
            return Ok(None);
        }
        if !args.no_ff {
            let ours_ancestors = revset::ancestors_of_with(store, [ours.clone()])?;
            if ours_ancestors.contains(theirs) {
                return Ok(None);
            }
            let theirs_ancestors = revset::ancestors_of_with(store, [theirs.clone()])?;
            if theirs_ancestors.contains(ours) {
                return Ok(None);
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
        ensure_no_existing_conflicts(&mut cache, parent_id, &change, active_wc, "merge")?;
    }

    let res_cache = open_resolution_cache_if_enabled(repo.dir(), args.no_reuse_resolutions);
    let (_, conflicted_paths, _) =
        merge_parent_trees(&mut cache, hash_alg, &parents, res_cache.as_ref())?;
    let mut out = String::from(
        "\n# Please enter the description for this merge. Lines starting\n\
         # with '#' will be ignored, and an empty message aborts the merge.\n#\n\
         # Merging parents:\n",
    );
    for parent_id in &parents {
        let change = load_change(store, parent_id)?;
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
    Ok(Some(out))
}

pub(super) fn resolve_active_base(
    store: &dyn ObjectStore,
    active_wc: &ObjectId,
    wc_change: &Change,
) -> Result<ObjectId, CliError> {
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
    if wc_clean {
        Ok(wc_change
            .parents
            .first()
            .cloned()
            .unwrap_or_else(|| active_wc.clone()))
    } else {
        Ok(active_wc.clone())
    }
}

fn resolve_merge_parents(
    store: &dyn ObjectStore,
    active_wc: &ObjectId,
    wc_change: &Change,
    resolved: Vec<ObjectId>,
) -> Result<(Vec<ObjectId>, bool), CliError> {
    if resolved.len() == 1 {
        let Some(theirs) = resolved.first().cloned() else {
            return Err(CliError::Integrate(
                "merge requires at least one revision".to_owned(),
            ));
        };
        let ours = resolve_active_base(store, active_wc, wc_change)?;
        Ok((vec![ours, theirs], true))
    } else {
        Ok((resolved, false))
    }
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
    let active_wc = repo.workspace_working_copy(view)?;
    let wc_change = load_change(store, active_wc)?;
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
    cache.load_local_stats(repo);
    cache.load_commit_graph(repo);

    // Determine the parent list to merge.
    let (parents, single_arg_mode) = resolve_merge_parents(store, active_wc, &wc_change, resolved)?;

    // Fast-forward / up-to-date checks for 2-parent single-arg merges.
    if single_arg_mode && let (Some(ours), Some(theirs)) = (parents.first(), parents.get(1)) {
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
                    theirs,
                    &theirs_change,
                    active_wc,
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
                let next_view = repo
                    .with_workspace_revision(&view.with_branches(branches)?, next_wc_id.clone())?;
                let summary = if dry_run {
                    format!("would fast-forward to {}\n", rev_prefix(theirs))
                } else {
                    cache.persist_local_stats(repo);
                    format!("fast-forwarded to {}\n", rev_prefix(theirs))
                };
                return Ok(MergeOutcomePlan::Apply {
                    old_wc_tree: wc_change.tree,
                    new_wc_tree: theirs_change.tree,
                    next_view: Box::new(next_view),
                    created: vec![next_wc_id],
                    summary,
                    conflicted_revs: Vec::new(),
                    auto_resolved_paths: Vec::new(),
                });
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
        ensure_no_existing_conflicts(&mut cache, parent_id, &change, active_wc, "merge")?;
    }

    // Sequentially 3-way merge all parents.
    let Some(first_parent) = parents.first() else {
        return Err(CliError::Integrate(
            "merge requires at least two distinct revisions".to_owned(),
        ));
    };
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), args.no_reuse_resolutions);
    let (acc_tree, conflicted_paths, auto_resolved_paths) =
        merge_parent_trees(&mut cache, hash_alg, &parents, res_cache.as_ref())?;

    let trailers = message::resolve_trailers(&args.message, repo)?;
    let description = message::compose_message(message.unwrap_or(""), &trailers).into_bytes();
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
    let next_view =
        repo.with_workspace_revision(&view.with_branches(branches)?, next_wc_id.clone())?;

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

    if !dry_run {
        cache.persist_local_stats(repo);
    }

    Ok(MergeOutcomePlan::Apply {
        old_wc_tree: wc_change.tree,
        new_wc_tree: acc_tree,
        next_view: Box::new(next_view),
        created: vec![merge_id, next_wc_id],
        summary,
        conflicted_revs,
        auto_resolved_paths,
    })
}
