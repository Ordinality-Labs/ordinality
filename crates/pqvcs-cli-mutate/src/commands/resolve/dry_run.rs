//! Read-only `--dry-run` preview for `ord resolve --take` and `--mark-resolved`.
//!
//! Runs inside [`super::super::dry_run::run_dry_run`] under [`LockMode::Read`],
//! validates conflict sides and on-disk markers, stages the resolution and
//! descendant replays in an ephemeral `ScanOverlayStore`, captures any
//! descendant replay conflicts, and renders the working-copy path diff without
//! mutating `.ord/` or the working copy.

use std::collections::BTreeSet;
use std::path::PathBuf;

use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_cli_wc::wc::scan::scan_revision_with_store_and_rules;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::dry_run::{compute_wc_diff, render_wc_diff, run_dry_run};
use super::super::integrate::{format_dry_run_conflicts, rev_prefix};
use super::super::save::{paths_for_repo, write_stdout};
use super::super::RunContext;
use super::{
    apply_conflict_side, apply_disk_state, check_disk_markers, conflict_entries, json_output,
    load_conflict_in, load_revision_by_id_in, load_target_revision_in, not_conflicted_error,
    resolve_conflict_path, rewrite_and_replay_in, select_side, ResolutionMode,
};
use crate::display::escape;
use crate::error::CliError;
use crate::wc::state::WcState;
use crate::wc::tree::build_tree;

/// Executes `ord resolve --dry-run` for `--take` or `--mark-resolved`.
pub(super) fn apply_resolution_dry_run(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    force: bool,
    all: bool,
    raw_paths: &[PathBuf],
    mode: ResolutionMode,
    as_json: bool,
) -> Result<(), CliError> {
    if all && !raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--all cannot be combined with explicit path arguments".to_owned(),
        ));
    }
    if !all && raw_paths.is_empty() {
        let flag = match mode {
            ResolutionMode::Take(_) => "--take",
            ResolutionMode::MarkResolved { .. } => "--mark-resolved",
        };
        return Err(CliError::Resolve(format!(
            "{flag} requires at least one conflicted path (or pass --all)"
        )));
    }

    run_dry_run(ctx, force, "ord resolve", |state| {
        let paths = if all {
            Vec::new()
        } else {
            paths_for_repo(state.repo, ctx.work_dir(), raw_paths)?
        };

        let persisted_view_id =
            state
                .idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "resolve needs the init operation first",
                ))?;
        let persisted_view = View::decode(&state.repo.store().get(&persisted_view_id)?)
            .map_err(KernelError::from)?;
        let pre_target = load_target_revision_in(
            state.repo,
            state.overlay,
            state.idx,
            &persisted_view,
            rev_expr,
        )?;
        if !pre_target.is_wc && matches!(mode, ResolutionMode::MarkResolved { .. }) {
            let prefix = rev_prefix(&pre_target.rev_id);
            return Err(CliError::Resolve(format!(
                "--mark-resolved only applies to the working copy (@); for revision {prefix}, use 'ord resolve -r {prefix} --take <side> <path>' or 'ord resolve -r {prefix} --tool <tool> <path>'"
            )));
        }

        let pre_conflicts = conflict_entries(&pre_target.flat);
        let folding = state.repo.config().name_folding();
        let resolved_paths = if all {
            if pre_conflicts.is_empty() {
                return Err(CliError::Resolve(
                    "there are no conflicted paths to resolve".to_owned(),
                ));
            }
            pre_conflicts.keys().cloned().collect::<Vec<_>>()
        } else {
            let mut out = Vec::with_capacity(paths.len());
            let mut seen = BTreeSet::new();
            for req in &paths {
                let resolved = resolve_conflict_path(&pre_conflicts, req, folding)?;
                if seen.insert(resolved.clone()) {
                    out.push(resolved);
                }
            }
            out
        };

        match mode {
            ResolutionMode::MarkResolved {
                allow_markers: false,
            } => {
                for path in &resolved_paths {
                    check_disk_markers(state.repo, path)?;
                }
            }
            ResolutionMode::Take(side_arg) => {
                for path in &resolved_paths {
                    let entry = pre_conflicts
                        .get(path)
                        .ok_or_else(|| not_conflicted_error(path, &pre_conflicts))?;
                    let conflict = load_conflict_in(state.overlay, &entry.target)?;
                    let _ = select_side(&conflict, side_arg, path)?;
                }
            }
            ResolutionMode::MarkResolved {
                allow_markers: true,
            } => {}
        }

        let target = if pre_target.is_wc {
            let scan = scan_revision_with_store_and_rules(
                state.repo,
                state.idx,
                &[],
                &resolved_paths,
                state.overlay,
                None,
                GitWcRules::default(),
                None,
            )?;
            let post_scan_view = match scan.changed {
                Some((snap_view, _)) => snap_view,
                None => persisted_view,
            };
            load_target_revision_in(state.repo, state.overlay, state.idx, &post_scan_view, None)?
        } else {
            let effective_view = state.effective_view()?;
            load_revision_by_id_in(
                state.repo,
                state.overlay,
                effective_view,
                &pre_target.rev_id,
            )?
        };

        let conflicts = conflict_entries(&target.flat);
        let wc_state = match mode {
            ResolutionMode::MarkResolved { .. } => WcState::load(state.repo)?,
            ResolutionMode::Take(_) => WcState::default(),
        };

        let mut target_flat = target.flat;
        let mut resolved_details = Vec::with_capacity(resolved_paths.len());
        for path in &resolved_paths {
            let entry = conflicts
                .get(path)
                .ok_or_else(|| not_conflicted_error(path, &conflicts))?;
            let how = match mode {
                ResolutionMode::Take(side_arg) => {
                    let conflict = load_conflict_in(state.overlay, &entry.target)?;
                    let side = select_side(&conflict, side_arg, path)?;
                    apply_conflict_side(state.overlay, &mut target_flat, path, side)?;
                    format!("took {}", side_arg.label_for_origin(conflict.origin))
                }
                ResolutionMode::MarkResolved { allow_markers } => {
                    let conflict = load_conflict_in(state.overlay, &entry.target)?;
                    apply_disk_state(
                        state.repo,
                        state.overlay,
                        &mut target_flat,
                        path,
                        &conflict,
                        &wc_state,
                        allow_markers,
                    )?;
                    "marked resolved".to_owned()
                }
            };
            resolved_details.push((path.clone(), how));
        }

        let target_tree = build_tree(state.overlay, &target_flat)?;
        let rewrite = rewrite_and_replay_in(
            state.repo,
            state.overlay,
            &target.view,
            &target.rev_id,
            &target.change,
            target_tree,
        )?;
        let replayed_descendants = rewrite.created.len().saturating_sub(1);

        if as_json {
            let wc_diff =
                compute_wc_diff(state.overlay, &rewrite.old_wc_tree, &rewrite.new_wc_tree)?;
            let out = json_output::format_apply_dry_run_json(
                mode,
                &pre_target.rev_id,
                pre_target.is_wc,
                &rewrite.resolved_id,
                &rewrite.created,
                replayed_descendants,
                &rewrite.conflicted_revs,
                &resolved_details,
                &rewrite.auto_resolved_paths,
                &wc_diff,
            );
            return write_stdout(ctx, &out);
        }

        let mut out = String::new();
        for (path, how) in &resolved_details {
            out.push_str(&format!("would resolve {} ({how})\n", escape(path)));
        }
        if replayed_descendants > 0 {
            out.push_str(&format!(
                "would replay {} {}\n",
                replayed_descendants,
                if replayed_descendants == 1 {
                    "descendant"
                } else {
                    "descendants"
                }
            ));
        }
        let style = ctx.presentation().style();
        out.push_str(&super::super::rebase::format_auto_resolved_summary(
            &rewrite.auto_resolved_paths,
            true,
            style,
        ));
        out.push_str(&format_dry_run_conflicts(&rewrite.conflicted_revs, style));
        out.push_str(&render_wc_diff(
            state.overlay,
            &rewrite.old_wc_tree,
            &rewrite.new_wc_tree,
            style,
        )?);
        write_stdout(ctx, &out)
    })
}
