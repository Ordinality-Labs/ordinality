//! Read-only checkpoint inspection (`ord agent checkpoint show` and `ord agent checkpoint diff`).
//!
//! Runs strictly under `LockMode::Read` and never mutates `.ord/` or the working copy.
//! When diffing an active run against an omitted `<to>`, unsaved working-copy edits are
//! scanned into an ephemeral [`ScanOverlayStore`].

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use pqvcs_cli_core::workspace_registry;
use pqvcs_cli_engine::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::diff::{
    render_agent_diff, write_diff_files, write_diff_summary, FileDiff, PatchRenderMode,
};
use super::super::metadata::read_run_metadata;
use super::super::workspace_view::{resolve_run_workspace, view_workspace_tree_cached};
use super::super::{classify_run_status_with_open, run_end, RunStatus, DEFAULT_CONTEXT_LINES};
use super::{
    read_run_checkpoints, resolve_target_run, resolve_verified_checkpoint,
    write_checkpoint_json_fields, AgentCheckpointDiffArgs, AgentCheckpointShowArgs,
};
use crate::commands::diff::{collect_matching_paths, diff_path_entries, resolve_changed_filter};
use crate::commands::save::{id_prefix, paths_for_repo};
use crate::commands::{log, open_index_read_only, RunContext};
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::helpers::corrupt;
use crate::json;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::portable::NameFolding;
use crate::wc::scan::scan_revision_with_store_for_status;
use crate::wc::tree::TreeCache;

const SECONDARY_WORKSPACE_LOCK_TIMEOUT: Duration = Duration::from_millis(250);

/// Inspects metadata and optional diff for a single recorded checkpoint under `LockMode::Read`.
pub(super) fn agent_checkpoint_show(
    args: &AgentCheckpointShowArgs,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let start = resolve_target_run(&idx, args.run.as_deref(), ctx)?;
    let end = run_end(&idx, start);
    let target_run = start
        .run
        .as_deref()
        .and_then(|r| <[u8; 16]>::try_from(r).ok())
        .ok_or_else(|| CliError::UnknownRun(args.run.clone().unwrap_or_default()))?;
    let run_hex = hex::encode(target_run);

    let checkpoints = read_run_checkpoints(&repo, &target_run);
    let resolved = resolve_verified_checkpoint(
        &checkpoints,
        &args.name,
        &idx,
        start,
        end,
        &target_run,
        &run_hex,
    )?;

    let (previous_checkpoint, base_view_id) = if let Some(prev_entry) = resolved
        .index
        .checked_sub(1)
        .and_then(|i| checkpoints.get(i))
    {
        let prev_resolved = resolve_verified_checkpoint(
            &checkpoints,
            &prev_entry.name,
            &idx,
            start,
            end,
            &target_run,
            &run_hex,
        )?;
        (Some(prev_resolved.entry.name), prev_resolved.entry.view_id)
    } else {
        let start_view = start
            .input_view
            .as_ref()
            .ok_or_else(|| corrupt(start.position))?
            .clone();
        (None, start_view)
    };

    let diffs = if args.stat || args.patch {
        let metadata = read_run_metadata(&repo, &target_run);
        let workspace_bytes = resolve_run_workspace(repo.store(), &idx, start, end, &metadata)?;
        let mut view_trees = HashMap::new();
        let before_tree = view_workspace_tree_cached(
            repo.store(),
            &base_view_id,
            &workspace_bytes,
            &mut view_trees,
        )?;
        let after_tree = view_workspace_tree_cached(
            repo.store(),
            &resolved.entry.view_id,
            &workspace_bytes,
            &mut view_trees,
        )?;
        Some(compute_tree_diffs(
            repo.store(),
            &before_tree,
            &after_tree,
            &[],
            repo.config().name_folding(),
            args.patch,
        )?)
    } else {
        None
    };

    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent checkpoint show", |w| {
            w.object(|obj| {
                obj.field_str("run_id", &run_hex);
                write_checkpoint_json_fields(obj, &resolved.entry);
                let prev_escaped = previous_checkpoint
                    .as_deref()
                    .map(|p| escape_cow(p.as_bytes()));
                obj.field_opt_str("previous_checkpoint", prev_escaped.as_deref());
                obj.field_str("base_view_id", &base_view_id.render());
                if let Some(diffs) = &diffs {
                    obj.field_array("files", |arr| write_diff_files(arr, diffs, args.patch));
                    obj.field_object("summary", |summary| write_diff_summary(summary, diffs));
                }
            });
        });
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let patch_mode = PatchRenderMode::from_context(ctx);
    let now_ms = SystemClock.now();
    let mut out = String::new();

    let _ = writeln!(
        out,
        "{} {}",
        style.header("checkpoint:"),
        style.branch_badge(&escape(resolved.entry.name.as_bytes())),
    );
    let _ = writeln!(
        out,
        "{}        {}",
        style.header("run:"),
        style.change_id_unique(&run_hex),
    );
    let _ = writeln!(
        out,
        "{}         {}",
        style.header("op:"),
        style.revision_id_unique(&id_prefix(&resolved.entry.op_id)),
    );
    let _ = writeln!(
        out,
        "{}       {}",
        style.header("view:"),
        style.revision_id_unique(&id_prefix(&resolved.entry.view_id)),
    );
    let _ = writeln!(
        out,
        "{}    {}",
        style.header("created:"),
        style.timestamp(&crate::term::format_timestamp(
            resolved.entry.created_at,
            presentation.time,
            now_ms,
        )),
    );
    if let Some(msg) = resolved.entry.message.as_deref() {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("message:"),
            escape(msg.as_bytes()),
        );
    }
    match previous_checkpoint.as_deref() {
        Some(prev) => {
            let _ = writeln!(
                out,
                "{}       {}",
                style.header("base:"),
                style.branch_badge(&escape(prev.as_bytes())),
            );
        }
        None => {
            let _ = writeln!(
                out,
                "{}       {}",
                style.header("base:"),
                style.dim("run start")
            );
        }
    }

    if let Some(diffs) = &diffs {
        if args.stat {
            let _ = writeln!(out);
            out.push_str(&render_agent_diff(diffs, true, style, patch_mode));
        }
        if args.patch {
            let rendered_patch = render_agent_diff(diffs, false, style, patch_mode);
            if !rendered_patch.is_empty() {
                let _ = writeln!(out);
                out.push_str(&rendered_patch);
            } else if !args.stat {
                let _ = writeln!(out);
                let _ = writeln!(out, "{}", style.dim("no changes"));
            }
        }
    }

    log::print_paged(&out, ctx)
}

/// Diffs between two checkpoints or from a checkpoint to live working copy / run end.
pub(super) fn agent_checkpoint_diff(
    args: &AgentCheckpointDiffArgs,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let start = resolve_target_run(&idx, args.run.as_deref(), ctx)?;
    let end = run_end(&idx, start);
    let target_run = start
        .run
        .as_deref()
        .and_then(|r| <[u8; 16]>::try_from(r).ok())
        .ok_or_else(|| CliError::UnknownRun(args.run.clone().unwrap_or_default()))?;
    let run_hex = hex::encode(target_run);

    let checkpoints = read_run_checkpoints(&repo, &target_run);
    let from_cp = resolve_verified_checkpoint(
        &checkpoints,
        &args.from,
        &idx,
        start,
        end,
        &target_run,
        &run_hex,
    )?;

    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let folding = repo.config().name_folding();
    let include_patch = !args.stat;

    let metadata = read_run_metadata(&repo, &target_run);
    let workspace_bytes = resolve_run_workspace(repo.store(), &idx, start, end, &metadata)?;
    let workspace_name = String::from_utf8_lossy(&workspace_bytes).into_owned();

    let (to_name, to_kind, to_view_id, diffs) = if let Some(to_arg) = args.to.as_deref() {
        let to_cp = resolve_verified_checkpoint(
            &checkpoints,
            to_arg,
            &idx,
            start,
            end,
            &target_run,
            &run_hex,
        )?;
        let mut view_trees = HashMap::new();
        let before_tree = view_workspace_tree_cached(
            repo.store(),
            &from_cp.entry.view_id,
            &workspace_bytes,
            &mut view_trees,
        )?;
        let after_tree = view_workspace_tree_cached(
            repo.store(),
            &to_cp.entry.view_id,
            &workspace_bytes,
            &mut view_trees,
        )?;
        let diffs = compute_tree_diffs(
            repo.store(),
            &before_tree,
            &after_tree,
            &include,
            folding,
            include_patch,
        )?;
        (
            Some(to_cp.entry.name),
            "checkpoint",
            Some(to_cp.entry.view_id),
            diffs,
        )
    } else {
        let is_open = idx.run_is_open(&start.op_id);
        let status = classify_run_status_with_open(&repo, start, end, is_open)?;
        if status == RunStatus::Active {
            let opened_ws = open_workspace_for_scan(&repo, &workspace_name)?;
            let target_repo = opened_ws.as_deref().unwrap_or(&repo);
            let overlay = ScanOverlayStore::new(target_repo.store(), target_repo.config().hash);
            let scan = scan_revision_with_store_for_status(target_repo, &idx, &overlay)?;
            let mut view_trees = HashMap::new();
            let before_tree = view_workspace_tree_cached(
                &overlay,
                &from_cp.entry.view_id,
                &workspace_bytes,
                &mut view_trees,
            )?;
            let after_tree = resolve_live_scanned_tree(
                target_repo,
                &idx,
                &overlay,
                scan.changed.as_ref().map(|(view, _)| view),
                &end.output_view,
                &workspace_bytes,
                &mut view_trees,
            )?;
            let diffs = compute_tree_diffs(
                &overlay,
                &before_tree,
                &after_tree,
                &include,
                folding,
                include_patch,
            )?;
            (None, "working_copy", None, diffs)
        } else {
            let mut view_trees = HashMap::new();
            let before_tree = view_workspace_tree_cached(
                repo.store(),
                &from_cp.entry.view_id,
                &workspace_bytes,
                &mut view_trees,
            )?;
            let after_tree = view_workspace_tree_cached(
                repo.store(),
                &end.output_view,
                &workspace_bytes,
                &mut view_trees,
            )?;
            let diffs = compute_tree_diffs(
                repo.store(),
                &before_tree,
                &after_tree,
                &include,
                folding,
                include_patch,
            )?;
            (None, "run_end", Some(end.output_view.clone()), diffs)
        }
    };

    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent checkpoint diff", |w| {
            w.object(|obj| {
                obj.field_str("run_id", &run_hex);
                let from_escaped = escape_cow(from_cp.entry.name.as_bytes());
                obj.field_str("from", &from_escaped);
                obj.field_str("from_view_id", &from_cp.entry.view_id.render());
                let to_escaped = to_name.as_deref().map(|t| escape_cow(t.as_bytes()));
                obj.field_opt_str("to", to_escaped.as_deref());
                obj.field_str("to_kind", to_kind);
                let to_view_str = to_view_id.as_ref().map(ObjectId::render);
                obj.field_opt_str("to_view_id", to_view_str.as_deref());
                obj.field_array("files", |arr| write_diff_files(arr, &diffs, include_patch));
                obj.field_object("summary", |summary| write_diff_summary(summary, &diffs));
            });
        });
    }

    let out = render_agent_diff(
        &diffs,
        args.stat,
        ctx.presentation().style(),
        PatchRenderMode::from_context(ctx),
    );
    log::print_paged(&out, ctx)
}

/// Computes per-file diffs between `before_tree` and `after_tree`, optionally filtered by `include`.
fn compute_tree_diffs(
    store: &dyn ObjectStore,
    before_tree: &ObjectId,
    after_tree: &ObjectId,
    include: &[Vec<u8>],
    folding: NameFolding,
    include_patch: bool,
) -> Result<Vec<FileDiff>, CliError> {
    if before_tree == after_tree {
        return Ok(Vec::new());
    }
    let mut tree_cache = TreeCache::new(store);
    let mut changed = BTreeSet::new();
    tree_cache.diff_paths_into(before_tree, after_tree, &mut changed)?;
    if changed.is_empty() {
        return Ok(Vec::new());
    }

    let selected = if include.is_empty() {
        changed
    } else {
        let mut matched = BTreeSet::new();
        for filter in include {
            if let Some(prefix) = resolve_changed_filter(&changed, filter, folding)? {
                collect_matching_paths(&changed, &prefix, &mut matched);
            }
        }
        matched
    };

    let mut out = Vec::with_capacity(selected.len());
    for path in &selected {
        let before = tree_cache.flat_entry_at(before_tree, path)?;
        let after = tree_cache.flat_entry_at(after_tree, path)?;
        if before == after {
            continue;
        }
        out.push(diff_path_entries(
            store,
            path,
            before.as_ref(),
            after.as_ref(),
            DEFAULT_CONTEXT_LINES,
            include_patch,
        )?);
    }
    Ok(out)
}

fn resolve_live_scanned_tree(
    target_repo: &Repo,
    idx: &OpIndex,
    overlay: &ScanOverlayStore<'_>,
    scanned_view: Option<&pqvcs_kernel::history::View>,
    fallback_view_id: &ObjectId,
    workspace_bytes: &[u8],
    view_trees: &mut HashMap<(ObjectId, Vec<u8>), ObjectId>,
) -> Result<ObjectId, CliError> {
    if let Some(new_view) = scanned_view {
        let wc_id = target_repo.workspace_working_copy(new_view)?;
        return Ok(Change::decode(&overlay.get(wc_id)?)
            .map_err(KernelError::from)?
            .tree);
    }
    let view_id = idx.current_view().unwrap_or(fallback_view_id);
    view_workspace_tree_cached(overlay, view_id, workspace_bytes, view_trees)
}

/// Opens a registered secondary workspace under `LockMode::Read` when `workspace_name`
/// differs from `primary_repo.workspace_name()`.
fn open_workspace_for_scan(
    primary_repo: &Repo,
    workspace_name: &str,
) -> Result<Option<Box<Repo>>, CliError> {
    if workspace_name == primary_repo.workspace_name() {
        return Ok(None);
    }
    let root = workspace_registry::read_workspace_root(primary_repo.dir(), workspace_name)
        .map_err(|err| {
            CliError::InvalidUsage(format!(
                "cannot resolve workspace '{}': {err}",
                escape(workspace_name.as_bytes())
            ))
        })?
        .ok_or_else(|| {
            CliError::InvalidUsage(format!(
                "workspace '{}' root is not registered",
                escape(workspace_name.as_bytes())
            ))
        })?;
    if !root.is_dir() {
        return Err(CliError::InvalidUsage(format!(
            "workspace '{}' root '{}' does not exist",
            escape(workspace_name.as_bytes()),
            root.display()
        )));
    }
    let ws_repo = Repo::open_with_options(
        &root,
        LockMode::Read,
        Some(SECONDARY_WORKSPACE_LOCK_TIMEOUT),
        Some("agent checkpoint diff"),
    )?;
    if !same_primary_dir(ws_repo.dir(), primary_repo.dir()) {
        return Err(CliError::InvalidUsage(format!(
            "workspace '{}' root '{}' points to a different repository",
            escape(workspace_name.as_bytes()),
            root.display()
        )));
    }
    Ok(Some(Box::new(ws_repo)))
}

fn same_primary_dir(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}
