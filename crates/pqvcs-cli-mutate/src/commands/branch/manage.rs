//! `ord branch {rename, track, untrack}` handlers and shared colocated Git
//! tracking helpers.

use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::remotes::{
    clear_branch_upstream, read_branch_tracking_config, record_tracking_transitions,
    rename_branch_tracking_config, set_branch_upstream, validate_upstream, BranchTrackingConfig,
    BranchTrackingTransition, ResolvedUpstream,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::KernelError;

use super::{
    effective_active_branch, find_branch_conflict_excluding, format_object_id, load_change,
    validate_branch_name, BranchDeleteArgs, BranchRenameArgs, BranchTrackArgs, BranchUntrackArgs,
};
use crate::bridge_context::DesiredHead;
use crate::commands::edit::branch_checked_out_elsewhere;
use crate::commands::integrate::after_snapshot;
use crate::commands::save::{id_prefix, print_snapshot_warnings};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::drift::ref_for_branch;
use crate::head::{self, LocalHead};
use crate::helpers::load_view;
use crate::json;
use crate::ops::record;
use crate::repo::{LockMode, Repo};

pub(super) fn open_colocated_git_for_tracking(repo: &Repo, action: &str) -> Result<Git, CliError> {
    if !crate::git::colocate::is_colocated(repo) {
        return Err(CliError::Branch(format!(
            "cannot {action} in a standalone repository without Git colocation; run 'ord git colocate' first"
        )));
    }
    match crate::git::config::find_and_read(repo)? {
        crate::git::config::FoundGitConfig::Ready(git, _) => Ok(git),
        crate::git::config::FoundGitConfig::Unavailable(reason) => Err(CliError::Branch(format!(
            "cannot {action}: Git is unavailable ({})",
            reason.0
        ))),
    }
}

pub(super) fn validate_colocated_track(
    repo: &Repo,
    upstream: &str,
    action: &str,
) -> Result<(Git, ResolvedUpstream), CliError> {
    let git = open_colocated_git_for_tracking(repo, action)?;
    let resolved = validate_upstream(&git, upstream)?;
    Ok((git, resolved))
}

pub(super) fn rename(args: &BranchRenameArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (explicit_old, new_name) = match args.second.as_deref() {
        Some(new_name) => (Some(args.first.as_str()), new_name),
        None => (None, args.first.as_str()),
    };
    validate_branch_name(new_name)?;

    if args.dry_run {
        let repo = ctx.open_repo(LockMode::Read)?;
        let idx = crate::commands::open_index_read_only(&repo)?;
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "branch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let active = effective_active_branch(&repo, repo.store(), &idx, &view)?;

        let old_bytes: Vec<u8> = match explicit_old {
            Some(old) => old.as_bytes().to_vec(),
            None => active.clone().ok_or_else(|| {
                CliError::Branch(
                    "cannot rename active branch while HEAD is detached; specify '<old> <new>' explicitly"
                        .to_owned(),
                )
            })?,
        };
        let new_bytes = new_name.as_bytes();
        if old_bytes.as_slice() == new_bytes {
            return Err(CliError::Branch(format!(
                "cannot rename branch '{}' to itself",
                escape(&old_bytes)
            )));
        }
        let Some(target_rev) = view.branch(&old_bytes).cloned() else {
            return Err(CliError::entity_not_found(
                crate::error::EntityKind::Branch,
                &old_bytes,
                view.branches().iter().map(|(k, _)| k.as_slice()),
            ));
        };
        if let Some(conflict) =
            find_branch_conflict_excluding(view.branches(), new_bytes, &old_bytes)
        {
            return Err(CliError::Branch(format!(
                "cannot rename branch '{}' to '{}': conflicts with existing branch '{}'; delete '{}' or choose a different name",
                escape(&old_bytes),
                escape(new_bytes),
                escape(conflict),
                escape(conflict),
            )));
        }
        let overwrote = view.branch(new_bytes).is_some();
        if overwrote && !args.force {
            return Err(CliError::Branch(format!(
                "branch '{}' already exists; pass --force to overwrite it",
                escape(new_bytes)
            )));
        }
        if !args.force
            && let Some(other_ws) =
                branch_checked_out_elsewhere(&repo, repo.store(), &view, &old_bytes)
        {
            return Err(CliError::Branch(format!(
                "branch '{}' is checked out in workspace '{}'; switch that workspace first or pass '--force' to override",
                escape(&old_bytes),
                other_ws,
            )));
        }

        let was_active = active.as_deref() == Some(old_bytes.as_slice());
        let before_head = head::read(&repo)?;
        let moved_head = was_active
            || matches!(
                &before_head,
                Some(LocalHead::Attached(current)) if current.as_slice() == old_bytes.as_slice()
            );
        let target_change = load_change(repo.store(), &target_rev)?;
        let migrated_upstream = if crate::git::colocate::is_colocated(&repo)
            && let Ok(old_str) = std::str::from_utf8(&old_bytes)
            && let Ok(crate::git::config::FoundGitConfig::Ready(git, _)) =
                crate::git::config::find_and_read_read_only(&repo)
        {
            read_branch_tracking_config(&git, old_str)
                .map(|cfg| !cfg.is_empty())
                .unwrap_or(false)
        } else {
            false
        };
        return emit_rename_output(
            ctx,
            &old_bytes,
            new_bytes,
            &target_rev,
            &target_change,
            moved_head,
            overwrote,
            migrated_upstream,
            None,
            true,
        );
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) =
        crate::commands::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (old_name, target_rev, target_change, was_active, overwrote, before_head, next_view) =
        (|| -> Result<_, CliError> {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "branch requires the init operation first",
                ))?;
            let view = load_view(repo.store(), &view_id)?;
            let active = effective_active_branch(&repo, repo.store(), &idx, &view)?;

            let old_bytes: Vec<u8> = match explicit_old {
                Some(old) => old.as_bytes().to_vec(),
                None => active.clone().ok_or_else(|| {
                    CliError::Branch(
                        "cannot rename active branch while HEAD is detached; specify '<old> <new>' explicitly"
                            .to_owned(),
                    )
                })?,
            };
            let new_bytes = new_name.as_bytes();
            if old_bytes.as_slice() == new_bytes {
                return Err(CliError::Branch(format!(
                    "cannot rename branch '{}' to itself",
                    escape(&old_bytes)
                )));
            }
            let Some(target_rev) = view.branch(&old_bytes).cloned() else {
                return Err(CliError::entity_not_found(
                    crate::error::EntityKind::Branch,
                    &old_bytes,
                    view.branches().iter().map(|(k, _)| k.as_slice()),
                ));
            };
            if let Some(conflict) =
                find_branch_conflict_excluding(view.branches(), new_bytes, &old_bytes)
            {
                return Err(CliError::Branch(format!(
                    "cannot rename branch '{}' to '{}': conflicts with existing branch '{}'; delete '{}' or choose a different name",
                    escape(&old_bytes),
                    escape(new_bytes),
                    escape(conflict),
                    escape(conflict),
                )));
            }
            let overwrote = view.branch(new_bytes).is_some();
            if overwrote && !args.force {
                return Err(CliError::Branch(format!(
                    "branch '{}' already exists; pass --force to overwrite it",
                    escape(new_bytes)
                )));
            }
            if !args.force
                && let Some(other_ws) =
                    branch_checked_out_elsewhere(&repo, repo.store(), &view, &old_bytes)
            {
                return Err(CliError::Branch(format!(
                    "branch '{}' is checked out in workspace '{}'; switch that workspace first or pass '--force' to override",
                    escape(&old_bytes),
                    other_ws,
                )));
            }

            let was_active = active.as_deref() == Some(old_bytes.as_slice());
            let before_head = head::read(&repo)?;
            let mut branches = view.branches().to_vec();
            branches.retain(|(existing, _)| {
                existing.as_slice() != old_bytes.as_slice() && existing.as_slice() != new_bytes
            });
            branches.push((new_bytes.to_vec(), target_rev.clone()));
            let next_view = view.with_branches(branches)?;
            let target_change = load_change(repo.store(), &target_rev)?;
            Ok((
                old_bytes,
                target_rev,
                target_change,
                was_active,
                overwrote,
                before_head,
                next_view,
            ))
        })()
        .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;

    let new_bytes = new_name.as_bytes();
    let moved_head = was_active
        || matches!(
            &before_head,
            Some(LocalHead::Attached(current)) if current.as_slice() == old_name.as_slice()
        );

    let post = (|| -> Result<(), CliError> {
        if moved_head {
            head::write_transition(
                &repo,
                &op,
                before_head,
                &LocalHead::Attached(new_bytes.to_vec()),
            )?;
            bridge.set_desired_head(DesiredHead::Attached(ref_for_branch(new_bytes)));
        }
        crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;

        let migrated_upstream = if crate::git::colocate::is_colocated(&repo)
            && let Ok(old_str) = std::str::from_utf8(&old_name)
            && let crate::git::config::FoundGitConfig::Ready(git, _) =
                crate::git::config::find_and_read(&repo)?
        {
            let old_before = read_branch_tracking_config(&git, old_str)?;
            let new_before = read_branch_tracking_config(&git, new_name)?;
            let migrated = rename_branch_tracking_config(&git, old_str, new_name, overwrote)?;
            let old_after = read_branch_tracking_config(&git, old_str)?;
            let new_after = read_branch_tracking_config(&git, new_name)?;
            let mut transitions = Vec::new();
            if old_before != old_after {
                transitions.push(BranchTrackingTransition {
                    branch: old_str.to_owned(),
                    before: old_before,
                    after: old_after,
                });
            }
            if new_before != new_after {
                transitions.push(BranchTrackingTransition {
                    branch: new_name.to_owned(),
                    before: new_before,
                    after: new_after,
                });
            }
            if !transitions.is_empty() {
                record_tracking_transitions(&repo, &op, &transitions)?;
            }
            migrated
        } else {
            false
        };

        emit_rename_output(
            ctx,
            &old_name,
            new_bytes,
            &target_rev,
            &target_change,
            moved_head,
            overwrote,
            migrated_upstream,
            Some(&op),
            false,
        )
    })();
    post.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_rename_output(
    ctx: &RunContext,
    old_name: &[u8],
    new_bytes: &[u8],
    target_rev: &pqvcs_kernel::hash::ObjectId,
    target_change: &pqvcs_kernel::history::Change,
    moved_head: bool,
    overwrote: bool,
    migrated_upstream: bool,
    op: Option<&pqvcs_kernel::hash::ObjectId>,
    dry_run: bool,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let op_str = op.map(format_object_id);
        json::print_success_stream(ctx, "branch rename", |w| {
            w.object(|o| {
                o.field_bool("dry_run", dry_run);
                o.field_str("old_name", &escape(old_name));
                o.field_str("new_name", &escape(new_bytes));
                o.field_str("revision", &format_object_id(target_rev));
                o.field_str("change_id", &target_change.id.render());
                o.field_bool("active", moved_head);
                o.field_bool("overwrote", overwrote);
                o.field_bool("migrated_upstream", migrated_upstream);
                o.field_opt_str("op_id", op_str.as_deref());
            });
        })
    } else {
        let style = ctx.presentation().style();
        let verb = if dry_run { "would rename" } else { "renamed" };
        let output = format!(
            "{} branch {} -> {}\n",
            style.ok(verb),
            style.branch_badge(&escape(old_name)),
            style.branch_badge(&escape(new_bytes)),
        );
        ctx.print_human(&output)
    }
}

pub(super) fn track(args: &BranchTrackArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let (git, resolved) =
        validate_colocated_track(&repo, &args.upstream, "configure upstream tracking")?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) =
        crate::commands::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (view, branch_name, before) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "branch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let branch_name =
            resolve_target_branch(&repo, &idx, &view, args.branch.as_deref(), "track")?;
        let before = read_branch_tracking_config(&git, &branch_name)?;
        Ok((view, branch_name, before))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::BRANCH,
        &view,
        &[],
        None,
    )?;

    let post = (|| -> Result<(), CliError> {
        crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
        set_branch_upstream(&git, &branch_name, &resolved)?;
        let after = BranchTrackingConfig {
            remote: Some(resolved.remote.clone()),
            merge: Some(resolved.merge.clone()),
        };
        record_tracking_transitions(
            &repo,
            &op,
            &[BranchTrackingTransition {
                branch: branch_name.clone(),
                before,
                after,
            }],
        )?;

        if ctx.is_json() {
            json::print_success_stream(ctx, "branch track", |w| {
                w.object(|o| {
                    o.field_str("branch", &escape(branch_name.as_bytes()));
                    o.field_str("upstream", &resolved.display);
                    o.field_str("remote", &resolved.remote);
                    o.field_str("merge", &resolved.merge);
                    o.field_str("op_id", &format_object_id(&op));
                });
            })
        } else {
            let style = ctx.presentation().style();
            let output = format!(
                "{} branch {} to track {}\n",
                style.ok("configured"),
                style.branch_badge(&escape(branch_name.as_bytes())),
                resolved.display,
            );
            ctx.print_human(&output)
        }
    })();
    post.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
}

pub(super) fn untrack(args: &BranchUntrackArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let git = open_colocated_git_for_tracking(&repo, "clear upstream tracking")?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) =
        crate::commands::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (view, branch_name, before) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "branch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let branch_name =
            resolve_target_branch(&repo, &idx, &view, args.branch.as_deref(), "untrack")?;
        let before = read_branch_tracking_config(&git, &branch_name)?;
        Ok((view, branch_name, before))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::BRANCH,
        &view,
        &[],
        None,
    )?;

    let post = (|| -> Result<(), CliError> {
        crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
        let cleared = clear_branch_upstream(&git, &branch_name)?;
        if cleared || !before.is_empty() {
            record_tracking_transitions(
                &repo,
                &op,
                &[BranchTrackingTransition {
                    branch: branch_name.clone(),
                    before,
                    after: BranchTrackingConfig::default(),
                }],
            )?;
        }

        if ctx.is_json() {
            json::print_success_stream(ctx, "branch untrack", |w| {
                w.object(|o| {
                    o.field_str("branch", &escape(branch_name.as_bytes()));
                    o.field_bool("cleared", cleared);
                    o.field_str("op_id", &format_object_id(&op));
                });
            })
        } else {
            let style = ctx.presentation().style();
            let output = if cleared {
                format!(
                    "{} upstream tracking for branch {}\n",
                    style.ok("cleared"),
                    style.branch_badge(&escape(branch_name.as_bytes())),
                )
            } else {
                format!(
                    "branch {} has no upstream tracking configured\n",
                    style.branch_badge(&escape(branch_name.as_bytes())),
                )
            };
            ctx.print_human(&output)
        }
    })();
    post.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
}

fn resolve_target_branch(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    view: &pqvcs_kernel::history::View,
    explicit: Option<&str>,
    verb: &str,
) -> Result<String, CliError> {
    let branch_bytes = match explicit {
        Some(name) => name.as_bytes().to_vec(),
        None => effective_active_branch(repo, repo.store(), idx, view)?.ok_or_else(|| {
            CliError::Branch(format!(
                "no active branch to {verb} while HEAD is detached; specify '<branch>' explicitly"
            ))
        })?,
    };
    if view.branch(&branch_bytes).is_none() {
        return Err(CliError::entity_not_found(
            crate::error::EntityKind::Branch,
            &branch_bytes,
            view.branches().iter().map(|(k, _)| k.as_slice()),
        ));
    }
    String::from_utf8(branch_bytes).map_err(|_| {
        CliError::Branch(
            "branch name must be valid UTF-8 to configure upstream tracking".to_owned(),
        )
    })
}

pub(super) fn delete(args: &BranchDeleteArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        let repo = ctx.open_repo(LockMode::Read)?;
        let idx = crate::commands::open_index_read_only(&repo)?;
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "branch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;

        let name_bytes = args.name.as_bytes();
        let Some(previous) = view.branch(name_bytes).cloned() else {
            return Err(CliError::entity_not_found(
                crate::error::EntityKind::Branch,
                name_bytes,
                view.branches().iter().map(|(k, _)| k.as_slice()),
            ));
        };

        let active = effective_active_branch(&repo, repo.store(), &idx, &view)?;
        let was_active = active.as_deref() == Some(name_bytes);
        if was_active && !args.force {
            return Err(CliError::Branch(format!(
                "cannot delete the currently active branch '{}'; switch to another branch, detach first, or pass --force",
                escape(name_bytes)
            )));
        }
        let before_head = head::read(&repo)?;
        let detached_head = was_active
            || matches!(
                &before_head,
                Some(LocalHead::Attached(current)) if current.as_slice() == name_bytes
            );
        return emit_delete_output(ctx, name_bytes, &previous, detached_head, None, true);
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) =
        crate::commands::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (previous, was_active, before_head, next_view) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "branch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;

        let name_bytes = args.name.as_bytes();
        let Some(previous) = view.branch(name_bytes).cloned() else {
            return Err(CliError::entity_not_found(
                crate::error::EntityKind::Branch,
                name_bytes,
                view.branches().iter().map(|(k, _)| k.as_slice()),
            ));
        };

        let active = effective_active_branch(&repo, repo.store(), &idx, &view)?;
        let was_active = active.as_deref() == Some(name_bytes);
        if was_active && !args.force {
            return Err(CliError::Branch(format!(
                "cannot delete the currently active branch '{}'; switch to another branch, detach first, or pass --force",
                escape(name_bytes)
            )));
        }
        let before_head = head::read(&repo)?;

        let mut branches = view.branches().to_vec();
        branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
        let next_view = view.with_branches(branches)?;
        Ok((previous, was_active, before_head, next_view))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;

    let name_bytes = args.name.as_bytes();
    let detached_head = was_active
        || matches!(
            &before_head,
            Some(LocalHead::Attached(current)) if current.as_slice() == name_bytes
        );

    let post = (|| -> Result<(), CliError> {
        if detached_head {
            head::write_transition(&repo, &op, before_head, &LocalHead::Detached)?;
        }
        crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
        emit_delete_output(ctx, name_bytes, &previous, detached_head, Some(&op), false)
    })();
    post.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
}

fn emit_delete_output(
    ctx: &RunContext,
    name_bytes: &[u8],
    previous: &ObjectId,
    detached_head: bool,
    op: Option<&ObjectId>,
    dry_run: bool,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let op_str = op.map(format_object_id);
        json::print_success_stream(ctx, "branch delete", |w| {
            w.object(|o| {
                o.field_bool("dry_run", dry_run);
                o.field_str("name", &escape(name_bytes));
                o.field_str("previous_revision", &format_object_id(previous));
                o.field_bool("detached_head", detached_head);
                o.field_opt_str("op_id", op_str.as_deref());
            });
        })
    } else {
        let style = ctx.presentation().style();
        let verb = if dry_run { "would delete" } else { "deleted" };
        let output = if detached_head {
            let head_note = if dry_run {
                "HEAD would be detached"
            } else {
                "HEAD is now detached"
            };
            format!(
                "{} branch {} ({})\n",
                style.ok(verb),
                style.branch_badge(&escape(name_bytes)),
                style.warning(head_note),
            )
        } else {
            format!(
                "{} branch {}\n",
                style.ok(verb),
                style.branch_badge(&escape(name_bytes)),
            )
        };
        ctx.print_human(&output)
    }
}
