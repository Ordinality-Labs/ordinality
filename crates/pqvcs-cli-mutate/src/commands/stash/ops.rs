//! Mutating `ord stash` operations: `push`, `apply`, `pop`, and `drop`.

use std::fmt::Write as _;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::dry_run::{render_dry_run_preview, run_dry_run};
use super::super::integrate::{after_snapshot, load_change};
use super::super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::super::restore::{apply_restore_paths, resolve_restore_path};
use super::super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::super::shelve_store::{delete_shelf, shelf_exists};
use super::super::undo::refuse_git_in_progress;
use super::super::RunContext;
use super::{
    active_stashes, encode_stash_description, parse_stash_description, resolve_stash,
    validate_stash_name, ResolvedStash, StashApplyArgs, StashDropArgs, StashPopArgs, StashPushArgs,
};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

struct PushPlan {
    current: Change,
    stash_tree: ObjectId,
    restore_target_tree: ObjectId,
}

fn check_name_available(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    name: &str,
) -> Result<(), CliError> {
    for entry in active_stashes(idx) {
        let change = load_change(store, &entry.revision)?;
        let (existing, _) = parse_stash_description(&change.description);
        if existing == Some(name) {
            return Err(CliError::Stash(format!(
                "stash '{}' already exists; drop it first or choose a different name",
                escape(name.as_bytes())
            )));
        }
    }
    if shelf_exists(repo, name)? {
        return Err(CliError::Stash(format!(
            "legacy shelf '{}' already exists; drop it first or choose a different name",
            escape(name.as_bytes())
        )));
    }
    Ok(())
}

fn plan_push(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    paths: &[Vec<u8>],
) -> Result<PushPlan, CliError> {
    let current = load_change(store, &view.working_copy)?;
    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let base_tree = match current.parents.first() {
        Some(parent) => load_change(store, parent)?.tree,
        None => empty_tree,
    };

    if paths.is_empty() {
        if current.tree == base_tree {
            return Err(CliError::Stash("no local changes to stash".to_owned()));
        }
        return Ok(PushPlan {
            stash_tree: current.tree.clone(),
            restore_target_tree: base_tree,
            current,
        });
    }

    let mut cache = TreeCache::new(store);
    let folding = repo.config().name_folding();
    let mut resolved_paths = Vec::with_capacity(paths.len());
    for path in paths {
        resolved_paths.push(resolve_restore_path(
            &mut cache,
            &current.tree,
            &base_tree,
            path,
            folding,
        )?);
    }

    let stash_tree = apply_restore_paths(&mut cache, &base_tree, &current.tree, &resolved_paths)?;
    if stash_tree == base_tree {
        return Err(CliError::Stash("no local changes to stash".to_owned()));
    }
    let restore_target_tree =
        apply_restore_paths(&mut cache, &current.tree, &base_tree, &resolved_paths)?;

    Ok(PushPlan {
        current,
        stash_tree,
        restore_target_tree,
    })
}

pub(super) fn push(args: &StashPushArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(name) = &args.name {
        validate_stash_name(name)?;
    }
    if args.dry_run {
        return push_dry_run(args, ctx);
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    let (report, mut bridge) = super::super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, plan) = (|| -> Result<_, CliError> {
        if let Some(name) = &args.name {
            check_name_available(&repo, repo.store(), &idx, name)?;
        }
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let plan = repo.with_store_batch(|batch| plan_push(&repo, batch, &view, &paths))?;
        Ok((view, plan))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let now = SystemClock.now();
    let description = encode_stash_description(args.name.as_deref(), args.message.as_deref());
    let stashed_change = Change {
        id: ChangeId::random()?,
        parents: plan.current.parents.clone(),
        predecessors: Vec::new(),
        tree: plan.stash_tree.clone(),
        description,
        time: now,
    };
    let new_wc_change = Change {
        id: ChangeId::random()?,
        parents: plan.current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: plan.restore_target_tree.clone(),
        description: if args.paths.is_empty() {
            Vec::new()
        } else {
            plan.current.description.clone()
        },
        time: now,
    };

    let (stashed_rev, new_wc_rev, next_view) = repo
        .with_store_batch(|batch| {
            let stashed_rev = batch.put(&stashed_change.encode()?)?;
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = View::new_with_workspaces(
                view.working_copy.clone(),
                view.branches().to_vec(),
                view.tags().to_vec(),
                view.workspaces().to_vec(),
            )?
            .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
            Ok((stashed_rev, new_wc_rev, next_view))
        })
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    checkout::begin(&repo, &plan.current.tree, &plan.restore_target_tree)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::STASH_PUSH,
        &next_view,
        &[stashed_rev.clone(), new_wc_rev],
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let (_, wc_state) = checkout::checkout_with_state(
        &repo,
        &mut idx,
        &signer,
        &plan.current.tree,
        &plan.restore_target_tree,
        bridge.take_wc_state(),
    )
    .map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })?;
    bridge.set_wc_state(wc_state);

    let print_res = if ctx.is_json() {
        let msg_text = args.message.as_deref().unwrap_or("");
        json::print_success_stream(ctx, "stash push", |w| {
            w.object(|obj| {
                obj.field_bool("dry_run", false);
                obj.field_str("op_id", &op.render());
                obj.field_str("revision", &stashed_rev.render());
                obj.field_str("change_id", &stashed_change.id.render());
                obj.field_str("name", args.name.as_deref().unwrap_or("stash@{0}"));
                obj.field_str("message", &escape(msg_text.as_bytes()));
                obj.field_u64("time", now);
            });
        })
    } else {
        let mut out = format!(
            "stashed {} {}",
            prefix(&stashed_change.id.render(), CHANGE_PREFIX),
            hex_prefix(stashed_rev.digest(), HEX_PREFIX),
        );
        if let Some(name) = &args.name {
            let _ = write!(out, " ({})", escape(name.as_bytes()));
        }
        if let Some(msg) = &args.message
            && !msg.is_empty()
        {
            out.push_str(": ");
            out.push_str(&escape(msg.as_bytes()));
        }
        out.push('\n');
        write_stdout(ctx, &out)
    };

    print_res
        .and_then(|()| {
            super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        })
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn push_dry_run(args: &StashPushArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord stash push", |state| {
        if let Some(name) = &args.name {
            check_name_available(state.repo, state.overlay, state.idx, name)?;
        }
        let paths = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let view = state.effective_view()?;
        let plan = plan_push(state.repo, state.overlay, &view, &paths)?;
        if ctx.is_json() {
            let msg_text = args.message.as_deref().unwrap_or("");
            return json::print_success_stream(ctx, "stash push", |w| {
                w.object(|obj| {
                    obj.field_bool("dry_run", true);
                    obj.field_str("name", args.name.as_deref().unwrap_or("stash@{0}"));
                    obj.field_str("message", &escape(msg_text.as_bytes()));
                    obj.field_str("stash_tree", &plan.stash_tree.render());
                    obj.field_str("restore_target_tree", &plan.restore_target_tree.render());
                });
            });
        }
        let header = match &args.name {
            Some(name) => format!(
                "would stash {} and restore working copy",
                escape(name.as_bytes())
            ),
            None => "would stash working copy changes and restore working copy".to_owned(),
        };
        let preview = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current.tree,
            &plan.restore_target_tree,
            ctx.presentation().style(),
        )?;
        write_stdout(ctx, &preview)
    })
}

struct ApplyPlan {
    resolved: ResolvedStash,
    current_wc: Change,
    merged_tree: ObjectId,
    conflicts: Vec<Vec<u8>>,
}

fn plan_apply_or_pop(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    selector: Option<&str>,
) -> Result<ApplyPlan, CliError> {
    let resolved = resolve_stash(repo, store, idx, selector)?;
    let current_wc = load_change(store, &view.working_copy)?;
    let (base_tree, stash_tree) = match &resolved {
        ResolvedStash::Oplog { change, .. } => {
            let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
            let base = match change.parents.first() {
                Some(parent) => load_change(store, parent)?.tree,
                None => empty_tree,
            };
            (base, change.tree.clone())
        }
        ResolvedStash::Legacy(shelf) => (shelf.base_tree.clone(), shelf.shelf_tree.clone()),
    };

    let (merged_tree, conflicts) = if current_wc.tree == base_tree {
        (stash_tree, Vec::new())
    } else {
        let mut cache = TreeCache::new(store);
        let merged = tree_merge::merge_trees_with_cache(
            &mut cache,
            repo.config().hash,
            &base_tree,
            &current_wc.tree,
            &stash_tree,
            ConflictOrigin::Rebase,
        )?;
        (merged.tree, merged.conflicts)
    };

    Ok(ApplyPlan {
        resolved,
        current_wc,
        merged_tree,
        conflicts,
    })
}

pub(super) fn apply(args: &StashApplyArgs, ctx: &RunContext) -> Result<(), CliError> {
    apply_or_pop(args.stash.as_deref(), args.force, args.dry_run, false, ctx)
}

pub(super) fn pop(args: &StashPopArgs, ctx: &RunContext) -> Result<(), CliError> {
    apply_or_pop(args.stash.as_deref(), args.force, args.dry_run, true, ctx)
}

fn apply_or_pop(
    selector: Option<&str>,
    force: bool,
    dry_run: bool,
    drop_on_clean: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let cmd_name = if drop_on_clean {
        "stash pop"
    } else {
        "stash apply"
    };
    if dry_run {
        return apply_or_pop_dry_run(selector, force, drop_on_clean, cmd_name, ctx);
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, plan) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let plan =
            repo.with_store_batch(|batch| plan_apply_or_pop(&repo, batch, &idx, &view, selector))?;
        Ok((view, plan))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let has_conflicts = !plan.conflicts.is_empty();
    let will_drop_oplog =
        drop_on_clean && !has_conflicts && matches!(plan.resolved, ResolvedStash::Oplog { .. });
    let will_drop_legacy =
        drop_on_clean && !has_conflicts && matches!(plan.resolved, ResolvedStash::Legacy(_));
    let needs_checkout = plan.current_wc.tree != plan.merged_tree;
    let should_record_op = will_drop_oplog || needs_checkout;

    let mut recorded_op: Option<ObjectId> = None;
    if should_record_op {
        let new_wc_change = Change {
            id: plan.current_wc.id,
            parents: plan.current_wc.parents.clone(),
            predecessors: vec![view.working_copy.clone()],
            tree: plan.merged_tree.clone(),
            description: plan.current_wc.description.clone(),
            time: SystemClock.now(),
        };
        let (new_wc_rev, next_view) = repo
            .with_store_batch(|batch| {
                let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
                let next_view = View::new_with_workspaces(
                    view.working_copy.clone(),
                    view.branches().to_vec(),
                    view.tags().to_vec(),
                    view.workspaces().to_vec(),
                )?
                .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
                Ok((new_wc_rev, next_view))
            })
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

        if needs_checkout {
            checkout::begin(&repo, &plan.current_wc.tree, &plan.merged_tree)
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        }

        let resolved_signer = signer
            .resolve()
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        let (op_kind, second_input) = match (&plan.resolved, will_drop_oplog) {
            (ResolvedStash::Oplog { entry, .. }, true) => (op_type::STASH_POP, Some(&entry.op_id)),
            _ => (op_type::RESTORE, None),
        };
        let op = record(
            &repo,
            &mut idx,
            resolved_signer,
            op_kind,
            &next_view,
            std::slice::from_ref(&new_wc_rev),
            second_input,
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

        if needs_checkout {
            let (_, wc_state) = checkout::checkout_with_state(
                &repo,
                &mut idx,
                &signer,
                &plan.current_wc.tree,
                &plan.merged_tree,
                bridge.take_wc_state(),
            )
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
            bridge.set_wc_state(wc_state);
        }
        recorded_op = Some(op);
    }

    if will_drop_legacy && let ResolvedStash::Legacy(shelf) = &plan.resolved {
        delete_shelf(&repo, &shelf.name)?;
    }

    let dropped = will_drop_oplog || will_drop_legacy;
    let conflict_strings: Vec<String> = plan.conflicts.iter().map(|p| escape(p)).collect();

    let print_res = if ctx.is_json() {
        json::print_success_stream(ctx, cmd_name, |w| {
            w.object(|obj| {
                obj.field_bool("dry_run", false);
                obj.field_str("name", &plan.resolved.json_name());
                obj.field_bool("dropped", dropped);
                obj.field_bool("legacy", matches!(plan.resolved, ResolvedStash::Legacy(_)));
                obj.field_str("merged_tree", &plan.merged_tree.render());
                if let Some(op) = &recorded_op {
                    obj.field_str("op_id", &op.render());
                }
                obj.field_array("conflicts", |arr| {
                    for path in &conflict_strings {
                        arr.str(path);
                    }
                });
            });
        })
    } else {
        let mut out = String::new();
        let verb = if dropped { "popped" } else { "applied" };
        match &plan.resolved {
            ResolvedStash::Oplog {
                index,
                entry,
                change,
                name,
                message,
            } => {
                if let Some(n) = name {
                    let _ = write!(
                        out,
                        "{verb} stash@{{{index}}} [{}] ({} {})",
                        escape(n.as_bytes()),
                        prefix(&change.id.render(), CHANGE_PREFIX),
                        hex_prefix(entry.revision.digest(), HEX_PREFIX),
                    );
                } else {
                    let _ = write!(
                        out,
                        "{verb} stash@{{{index}}} ({} {})",
                        prefix(&change.id.render(), CHANGE_PREFIX),
                        hex_prefix(entry.revision.digest(), HEX_PREFIX),
                    );
                }
                if !message.is_empty() {
                    out.push_str(": ");
                    out.push_str(&escape(message));
                }
                out.push('\n');
            }
            ResolvedStash::Legacy(shelf) => {
                let _ = writeln!(out, "{verb} legacy shelf {}", escape(shelf.name.as_bytes()));
            }
        }
        if !conflict_strings.is_empty() {
            let _ = writeln!(
                out,
                "conflicts in {} {}:",
                conflict_strings.len(),
                if conflict_strings.len() == 1 {
                    "path"
                } else {
                    "paths"
                },
            );
            for path in &conflict_strings {
                let _ = writeln!(out, "  {path}");
            }
            if drop_on_clean {
                let hint = plan.resolved.drop_selector_hint();
                let _ = writeln!(
                    out,
                    "kept {} because conflicts occurred; run 'ord resolve' and then 'ord stash drop {hint}'",
                    plan.resolved.display_label(),
                );
            } else {
                let _ = writeln!(out, "run 'ord resolve --list' to inspect conflicts");
            }
        }
        write_stdout(ctx, &out)
    };

    let finish_res = print_res.and_then(|()| {
        super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
    });
    match (finish_res, recorded_op) {
        (Ok(()), _) => Ok(()),
        (Err(source), Some(op)) => Err(CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        }),
        (Err(source), None) => Err(source),
    }
}

fn apply_or_pop_dry_run(
    selector: Option<&str>,
    force: bool,
    drop_on_clean: bool,
    cmd_name: &'static str,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let label = if drop_on_clean {
        "ord stash pop"
    } else {
        "ord stash apply"
    };
    run_dry_run(ctx, force, label, |state| {
        let view = state.effective_view()?;
        let plan = plan_apply_or_pop(state.repo, state.overlay, state.idx, &view, selector)?;
        let would_drop = drop_on_clean && plan.conflicts.is_empty();
        let conflict_strings: Vec<String> = plan.conflicts.iter().map(|p| escape(p)).collect();

        if ctx.is_json() {
            return json::print_success_stream(ctx, cmd_name, |w| {
                w.object(|obj| {
                    obj.field_bool("dry_run", true);
                    obj.field_str("name", &plan.resolved.json_name());
                    obj.field_bool("dropped", false);
                    obj.field_bool("would_drop", would_drop);
                    obj.field_bool("legacy", matches!(plan.resolved, ResolvedStash::Legacy(_)));
                    obj.field_str("merged_tree", &plan.merged_tree.render());
                    obj.field_array("conflicts", |arr| {
                        for path in &conflict_strings {
                            arr.str(path);
                        }
                    });
                });
            });
        }

        let header = match &plan.resolved {
            ResolvedStash::Oplog {
                index,
                entry,
                change,
                message,
                ..
            } => {
                let action = if would_drop {
                    "would pop"
                } else if drop_on_clean {
                    "would apply (would keep due to conflicts)"
                } else {
                    "would apply"
                };
                let mut h = format!(
                    "{action} stash@{{{index}}} ({} {})",
                    prefix(&change.id.render(), CHANGE_PREFIX),
                    hex_prefix(entry.revision.digest(), HEX_PREFIX),
                );
                if !message.is_empty() {
                    h.push_str(": ");
                    h.push_str(&escape(message));
                }
                h
            }
            ResolvedStash::Legacy(shelf) => {
                if would_drop {
                    format!("would pop legacy shelf {}", escape(shelf.name.as_bytes()))
                } else if drop_on_clean {
                    format!(
                        "would apply legacy shelf {} (would keep due to conflicts)",
                        escape(shelf.name.as_bytes())
                    )
                } else {
                    format!("would apply legacy shelf {}", escape(shelf.name.as_bytes()))
                }
            }
        };
        let mut out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current_wc.tree,
            &plan.merged_tree,
            ctx.presentation().style(),
        )?;
        if !conflict_strings.is_empty() {
            let _ = writeln!(
                out,
                "would create {} {}",
                conflict_strings.len(),
                if conflict_strings.len() == 1 {
                    "conflict"
                } else {
                    "conflicts"
                },
            );
        }
        write_stdout(ctx, &out)
    })
}

pub(super) fn drop_stash(args: &StashDropArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return drop_dry_run(args, ctx);
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) =
        super::super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, resolved) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let resolved = resolve_stash(&repo, repo.store(), &idx, args.stash.as_deref())?;
        Ok((view, resolved))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    match resolved {
        ResolvedStash::Oplog {
            index, entry, name, ..
        } => {
            let resolved_signer = signer
                .resolve()
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
            let op = record(
                &repo,
                &mut idx,
                resolved_signer,
                op_type::STASH_DROP,
                &view,
                &[],
                Some(&entry.op_id),
            )
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

            let print_res = if ctx.is_json() {
                let display_name = name.clone().unwrap_or_else(|| format!("stash@{{{index}}}"));
                json::print_success_stream(ctx, "stash drop", |w| {
                    w.object(|obj| {
                        obj.field_bool("dry_run", false);
                        obj.field_str("name", &display_name);
                        obj.field_bool("dropped", true);
                        obj.field_bool("legacy", false);
                        obj.field_str("op_id", &op.render());
                    });
                })
            } else {
                let text = match &name {
                    Some(n) => format!(
                        "dropped stash@{{{index}}} [{}] ({})\n",
                        escape(n.as_bytes()),
                        hex_prefix(entry.revision.digest(), HEX_PREFIX),
                    ),
                    None => format!(
                        "dropped stash@{{{index}}} ({})\n",
                        hex_prefix(entry.revision.digest(), HEX_PREFIX),
                    ),
                };
                write_stdout(ctx, &text)
            };
            print_res
                .and_then(|()| {
                    super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
                })
                .map_err(|source| CliError::RecordedThenFailed {
                    op: id_prefix(&op),
                    source: Box::new(source),
                })
        }
        ResolvedStash::Legacy(shelf) => {
            delete_shelf(&repo, &shelf.name)?;
            let print_res = if ctx.is_json() {
                json::print_success_stream(ctx, "stash drop", |w| {
                    w.object(|obj| {
                        obj.field_bool("dry_run", false);
                        obj.field_str("name", &shelf.name);
                        obj.field_bool("dropped", true);
                        obj.field_bool("legacy", true);
                    });
                })
            } else {
                write_stdout(
                    ctx,
                    &format!("dropped legacy shelf {}\n", escape(shelf.name.as_bytes())),
                )
            };
            print_res.and_then(|()| {
                super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            })
        }
    }
}

fn drop_dry_run(args: &StashDropArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    refuse_git_in_progress(&repo, args.force)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let resolved = resolve_stash(&repo, repo.store(), &idx, args.stash.as_deref())?;

    if ctx.is_json() {
        return json::print_success_stream(ctx, "stash drop", |w| {
            w.object(|obj| {
                obj.field_bool("dry_run", true);
                obj.field_str("name", &resolved.json_name());
                obj.field_bool("dropped", false);
                obj.field_bool("legacy", matches!(resolved, ResolvedStash::Legacy(_)));
            });
        });
    }
    let text = match &resolved {
        ResolvedStash::Oplog {
            index, entry, name, ..
        } => match name {
            Some(n) => format!(
                "would drop stash@{{{index}}} [{}] ({})\n",
                escape(n.as_bytes()),
                hex_prefix(entry.revision.digest(), HEX_PREFIX),
            ),
            None => format!(
                "would drop stash@{{{index}}} ({})\n",
                hex_prefix(entry.revision.digest(), HEX_PREFIX),
            ),
        },
        ResolvedStash::Legacy(shelf) => format!(
            "would drop legacy shelf {}\n",
            escape(shelf.name.as_bytes())
        ),
    };
    write_stdout(ctx, &text)
}
