//! `ord redo [--force] [-n|--dry-run] [--stat] [-p|--patch]` — reverse the latest active undo.

use super::diff::PatchRenderMode;
use crate::commands::dry_run::{
    compute_wc_diff, render_dry_run_preview, render_tree_diff_preview, run_dry_run,
    write_wc_diff_fields,
};
use crate::commands::save::write_stdout;
use crate::commands::undo::{
    apply_undo_operation, redo_target_label, working_copy_tree, UndoTargetKind, REDO_JSON_SCHEMA,
};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;

/// Arguments of `ord redo`.
#[derive(Debug)]
pub struct RedoArgs {
    /// Allow redo during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
    /// Show what redo would change without modifying the repository or working copy.
    pub dry_run: bool,
    /// Show per-file diffstat for the redo preview or summary.
    pub stat: bool,
    /// Show unified patches for the redo preview or summary.
    pub patch: bool,
}

/// Reverses the latest active `ord undo` operation, restoring its prior view
/// and working-copy files.
pub fn redo(args: &RedoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return redo_dry_run(args, ctx);
    }
    apply_undo_operation(
        UndoTargetKind::Redo,
        false,
        args.force,
        args.stat,
        args.patch,
        ctx.is_json(),
        ctx,
    )
}

/// Read-only preview of `ord redo --dry-run`. Opens under the shared lock and
/// never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working
/// copy.
fn redo_dry_run(args: &RedoArgs, ctx: &RunContext) -> Result<(), CliError> {
    let active_run = crate::commands::undo::active_agent_run_bytes(ctx)?;
    run_dry_run(ctx, args.force, "ord redo", |state| {
        // Real `ord redo` snapshots unsaved working-copy edits before looking
        // up `redo_target()`, which supersedes any earlier undo.
        if state.simulated_view.is_some() {
            return Err(CliError::NothingToRedo);
        }
        let target = match active_run.as_ref() {
            Some(run) => state.idx.redo_target_for_run(run),
            None => state.idx.redo_target(),
        }
        .cloned()
        .ok_or(CliError::NothingToRedo)?;
        let before = target.input_view.clone().ok_or(CliError::NothingToRedo)?;
        let to_view = load_view(state.overlay, &before)?;
        let from_view = state.effective_view()?;
        let from = working_copy_tree(state.repo, state.overlay, &from_view)?;
        let to = working_copy_tree(state.repo, state.overlay, &to_view)?;
        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &from, &to)?;
            let out = json::success_stream("redo", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", REDO_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_str("target_op_id", &target.op_id.render());
                    obj.field_str(
                        "target_op_type",
                        &pqvcs_cli_engine::commands::log_helpers::type_name(target.op_type),
                    );
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }
        let (target_id, target_type) = redo_target_label(state.idx, &target);
        let header = format!("would redo {target_id} ({target_type})");
        let style = ctx.presentation().style();
        let mut out = render_dry_run_preview(state.overlay, &header, &from, &to, style)?;
        if args.stat || args.patch {
            out.push_str(&render_tree_diff_preview(
                state.overlay,
                &from,
                &to,
                args.stat,
                args.patch,
                style,
                PatchRenderMode::from_context(ctx),
            )?);
        }
        ctx.print_human(&out)
    })
}

impl clap::Args for RedoArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .short('f')
                .long("force")
                .help(
                    "Allow redo during an active Git operation (overrides the Git-operation guard)",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help(
                    "Show what redo would change without modifying the repository or working copy",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-file diffstat for the redo preview or summary"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .help("Show unified patches for the redo preview or summary"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RedoArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
