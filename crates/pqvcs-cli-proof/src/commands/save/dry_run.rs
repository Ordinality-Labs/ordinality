//! Read-only `--dry-run` preview for `ord save`.
//!
//! Opens the repository under [`LockMode::Read`], checks active bisect state,
//! scans unsaved working-copy edits into an ephemeral [`ScanOverlayStore`],
//! builds the scoped tree (for both normal saves and `--amend`), and reports
//! the planned diff, target branch movement, and snapshot warnings without
//! persisting any objects, writing draft files, running hooks, or minting
//! agent proof warrants.

use std::fmt::Write as _;
use std::io::BufRead;

use pqvcs_cli_engine::commands::integrate::{format_dry_run_conflicts, load_change};
use pqvcs_cli_engine::commands::message;
use pqvcs_cli_engine::commands::undo_helpers::warn_dry_run_preflight;
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::KernelError;

use super::super::RunContext;
use super::amend::stage_amend_with_replay;
use super::paths::build_scoped_tree;
use super::template::diff_trees;
use super::{
    attached_sync_point_branch, branch_to_move, empty_tree_id, paths_for_repo,
    print_snapshot_warnings, write_stdout, SaveArgs, CHANGE_PREFIX_CHARS, SAVE_JSON_SCHEMA,
};
use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::repo::LockMode;

/// Validates that `--no-rebase` is only used together with `--amend`.
pub(super) fn validate_no_rebase(args: &SaveArgs) -> Result<(), CliError> {
    if args.no_rebase && !args.amend {
        return Err(CliError::InvalidUsage(
            "--no-rebase requires --amend".to_owned(),
        ));
    }
    Ok(())
}

/// Executes `ord save --dry-run` under [`LockMode::Read`].
pub(super) fn save_dry_run(
    args: &SaveArgs,
    ctx: &RunContext,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    validate_no_rebase(args)?;
    let fixup_target = super::fixup::validate_fixup_args(args)?;
    args.message.validate(args.patch, "ord save -p/--patch")?;
    let explicit_message = message::read_message_source(&args.message, ctx, input)?;
    let repo = ctx.open_repo(LockMode::Read)?;
    super::super::bisect::refuse_bisect_in_progress(&repo)?;
    let trailers = message::resolve_trailers(&args.message, &repo)?;
    let idx = super::super::open_index_read_only(&repo)?;
    if !ctx.is_json() {
        warn_dry_run_preflight(&repo, &idx, "ord save", ctx)?;
    }

    let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
    let save_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = crate::wc::scan::scan_revision_with_store(&repo, &idx, &include, &overlay)?;
    if !ctx.is_json() {
        print_snapshot_warnings(ctx, &scan.report);
    }

    let (view, working_copy_rev, current) = match &scan.changed {
        Some((snap_view, snap_rev)) => (
            snap_view.clone(),
            snap_rev.clone(),
            load_change(&overlay, snap_rev)?,
        ),
        None => {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "save needs the init operation first",
                ))?;
            let view = load_view(&overlay, &view_id)?;
            let working_copy_rev = repo.workspace_working_copy(&view)?.clone();
            let current = load_change(&overlay, &working_copy_rev)?;
            (view, working_copy_rev, current)
        }
    };

    let empty_tree = empty_tree_id(&repo)?;
    let attached = attached_sync_point_branch(&repo, &idx)?;

    let (
        action,
        verb,
        saved_change_id,
        diff,
        description,
        target_branch,
        moved_branches,
        replayed_descendants,
        conflicted_revs,
    ) = if args.amend {
        let prev_rev = current
            .parents
            .first()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "cannot amend: no parent revision (@-) to amend",
            ))?;
        let prev_change = load_change(&overlay, &prev_rev)?;
        let amended_tree = build_scoped_tree(
            &repo,
            &overlay,
            &prev_change.tree,
            &current.tree,
            &save_paths,
        )?;
        let description = match &explicit_message {
            Some(msg) => message::compose_message(msg, &trailers).into_bytes(),
            None if !trailers.is_empty() => {
                let prev = String::from_utf8_lossy(&prev_change.description);
                message::compose_message(&prev, &trailers).into_bytes()
            }
            None => prev_change.description.clone(),
        };
        let unchanged = pqvcs_cli_git::git::promisor::trees_promisor_equivalent(
            &repo,
            &overlay,
            &prev_change.tree,
            &amended_tree,
        )? && description == prev_change.description;
        if unchanged && !args.allow_empty {
            return Err(CliError::NothingToSave);
        }
        let grandparent_tree = prev_change
            .parents
            .first()
            .map(|gp| Ok::<_, CliError>(load_change(&overlay, gp)?.tree))
            .transpose()?;
        let diff = diff_trees(
            &repo,
            &overlay,
            grandparent_tree.as_ref(),
            &amended_tree,
            &empty_tree,
        )?;
        let target_branch = branch_to_move(&view, Some(&prev_rev), &attached);
        let res_cache =
            pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled(repo.dir(), false);
        let staged = stage_amend_with_replay(
            &repo,
            &overlay,
            &view,
            &working_copy_rev,
            &prev_rev,
            &prev_change,
            amended_tree,
            &current.tree,
            description.clone(),
            &attached,
            args.no_rebase,
            SystemClock.now(),
            res_cache.as_ref(),
        )?;
        (
            "amend",
            "would amend",
            prev_change.id,
            diff,
            description,
            target_branch,
            staged.moved_branches,
            staged.replayed_revisions.len(),
            staged.conflicted_revs,
        )
    } else {
        let parent_tree = current
            .parents
            .first()
            .map(|p| Ok::<_, CliError>(load_change(&overlay, p)?.tree))
            .transpose()?;
        let base_tree = parent_tree.as_ref().unwrap_or(&empty_tree);
        let saved_tree = build_scoped_tree(&repo, &overlay, base_tree, &current.tree, &save_paths)?;
        if pqvcs_cli_git::git::promisor::trees_promisor_equivalent(
            &repo,
            &overlay,
            base_tree,
            &saved_tree,
        )? && !args.allow_empty
        {
            return Err(CliError::NothingToSave);
        }
        let diff = diff_trees(&repo, &overlay, Some(base_tree), &saved_tree, &empty_tree)?;
        let description = if let Some((kind, rev_expr)) = fixup_target {
            let header =
                super::fixup::resolve_target_header(&repo, &overlay, &idx, &view, kind, rev_expr)?;
            super::fixup::compose_fixup_message(&header, explicit_message.as_deref(), &trailers)
                .into_bytes()
        } else {
            match &explicit_message {
                Some(msg) => message::compose_message(msg, &trailers).into_bytes(),
                None if !trailers.is_empty() => {
                    message::compose_message("", &trailers).into_bytes()
                }
                None => Vec::new(),
            }
        };
        let target_branch = branch_to_move(&view, current.parents.first(), &attached);
        let moved_branches = target_branch.iter().cloned().collect();
        (
            "save",
            "would save",
            current.id,
            diff,
            description,
            target_branch,
            moved_branches,
            0,
            Vec::new(),
        )
    };

    if ctx.is_json() {
        let out = json::success_stream("save", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", SAVE_JSON_SCHEMA);
                obj.field_bool("dry_run", true);
                obj.field_null("op_id");
                obj.field_str("action", action);
                obj.field_str("change_id", &saved_change_id.render());
                obj.field_str("description", &String::from_utf8_lossy(&description));
                match &target_branch {
                    Some(name) => obj.field_str("target_branch", &String::from_utf8_lossy(name)),
                    None => obj.field_null("target_branch"),
                }
                obj.field_object("summary", |sum| {
                    sum.field_u64("added", diff.added.len() as u64);
                    sum.field_u64("modified", diff.modified.len() as u64);
                    sum.field_u64("deleted", diff.deleted.len() as u64);
                });
                obj.field_array("added", |arr| {
                    for p in &diff.added {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_array("modified", |arr| {
                    for p in &diff.modified {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_array("deleted", |arr| {
                    for p in &diff.deleted {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_array("warnings", |arr| {
                    for warning in &scan.report.warnings {
                        arr.str(&warning.to_string());
                    }
                });
                obj.field_u64("replayed_descendants", replayed_descendants as u64);
                obj.field_array("moved_branches", |arr| {
                    for name in &moved_branches {
                        arr.str(&String::from_utf8_lossy(name));
                    }
                });
                obj.field_array("conflicts", |arr| {
                    for (_, paths) in &conflicted_revs {
                        arr.object(|item| {
                            item.field_null("revision");
                            item.field_array("paths", |p_arr| {
                                for p in paths {
                                    p_arr.str(&utf8_or_escape(p));
                                }
                            });
                        });
                    }
                });
            });
        });
        return write_stdout(ctx, &out);
    }

    let style = ctx.presentation().style();
    let short_id: String = saved_change_id
        .render()
        .chars()
        .take(CHANGE_PREFIX_CHARS)
        .collect();
    let mut out = format!(
        "{} {} ({}, {}, {})",
        style.header(verb),
        style.change_id_unique(&short_id),
        style.added(&format!("{} added", diff.added.len())),
        style.modified(&format!("{} modified", diff.modified.len())),
        style.deleted(&format!("{} deleted", diff.deleted.len())),
    );
    if !description.is_empty() {
        out.push_str(": ");
        out.push_str(&escape(&description));
    }
    out.push('\n');
    if replayed_descendants > 0 {
        let line = format!(
            "would replay {} {}",
            replayed_descendants,
            if replayed_descendants == 1 {
                "descendant"
            } else {
                "descendants"
            }
        );
        let _ = writeln!(out, "{}", style.dim(&line));
    }
    for name in &moved_branches {
        let _ = writeln!(out, "would move branch {}", escape(name));
    }
    for path in &diff.added {
        let _ = writeln!(out, "{} {}", style.added("A"), escape(path));
    }
    for path in &diff.modified {
        let _ = writeln!(out, "{} {}", style.modified("M"), escape(path));
    }
    for path in &diff.deleted {
        let _ = writeln!(out, "{} {}", style.deleted("D"), escape(path));
    }
    if !conflicted_revs.is_empty() {
        out.push_str(&format_dry_run_conflicts(&conflicted_revs, style));
    }
    ctx.print_human(&out)
}
