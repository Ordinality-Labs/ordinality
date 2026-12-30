//! `ord branch {rename, track, untrack}` handlers and shared colocated Git
//! tracking helpers.

use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::remotes::{
    clear_branch_upstream, read_branch_tracking_config, record_tracking_transitions,
    rename_branch_tracking_config, set_branch_upstream, validate_upstream, BranchTrackingConfig,
    BranchTrackingTransition, ResolvedUpstream,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::KernelError;

use super::{
    effective_active_branch, find_branch_conflict_excluding, format_object_id, load_change,
    validate_branch_name, BranchRenameArgs, BranchTrackArgs, BranchUntrackArgs,
};
use crate::bridge_context::DesiredHead;
use crate::commands::integrate::after_snapshot;
use crate::commands::save::{id_prefix, print_snapshot_warnings, write_stdout};
use crate::commands::switch::branch_checked_out_elsewhere;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::drift::ref_for_branch;
use crate::head::{self, LocalHead};
use crate::helpers::load_view;
use crate::json::{self, Json};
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
                return Err(CliError::Branch(format!(
                    "branch '{}' does not exist",
                    escape(&old_bytes)
                )));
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

        if ctx.is_json() {
            let output = json::success(
                "branch rename",
                Json::Object(vec![
                    ("old_name", Json::text(escape(&old_name))),
                    ("new_name", Json::text(escape(new_bytes))),
                    ("revision", Json::text(format_object_id(&target_rev))),
                    ("change_id", Json::text(target_change.id.render())),
                    ("active", Json::Bool(moved_head)),
                    ("overwrote", Json::Bool(overwrote)),
                    ("migrated_upstream", Json::Bool(migrated_upstream)),
                    ("op_id", Json::text(format_object_id(&op))),
                ]),
            );
            write_stdout(ctx, &output)
        } else {
            let style = ctx.presentation().style();
            let output = format!(
                "{} branch {} -> {}\n",
                style.ok("renamed"),
                style.branch_badge(&escape(&old_name)),
                style.branch_badge(&escape(new_bytes)),
            );
            ctx.print_human(&output)
        }
    })();
    post.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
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
            let output = json::success(
                "branch track",
                Json::Object(vec![
                    ("branch", Json::text(escape(branch_name.as_bytes()))),
                    ("upstream", Json::text(resolved.display)),
                    ("remote", Json::text(resolved.remote)),
                    ("merge", Json::text(resolved.merge)),
                    ("op_id", Json::text(format_object_id(&op))),
                ]),
            );
            write_stdout(ctx, &output)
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
            let output = json::success(
                "branch untrack",
                Json::Object(vec![
                    ("branch", Json::text(escape(branch_name.as_bytes()))),
                    ("cleared", Json::Bool(cleared)),
                    ("op_id", Json::text(format_object_id(&op))),
                ]),
            );
            write_stdout(ctx, &output)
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
        return Err(CliError::Branch(format!(
            "branch '{}' does not exist",
            escape(&branch_bytes)
        )));
    }
    String::from_utf8(branch_bytes).map_err(|_| {
        CliError::Branch(
            "branch name must be valid UTF-8 to configure upstream tracking".to_owned(),
        )
    })
}
