//! `ord restore [--from R] [--force] [P...]` (Requirement 11.5).

use std::io::{self, BufRead};
use std::path::PathBuf;

use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

pub(crate) use pqvcs_cli_engine::commands::restore_paths::{
    apply_restore_paths, resolve_restore_path, resolve_restore_paths, RestoreResolver,
};

use super::editor::resolve_interactive_editor_for_repo;
use super::file_diff::hunk_select::{
    build_candidates, materialize_remaining_tree, materialize_selected_tree, prompt_select_hunks,
    resolve_hunk_syntax_for_repo, HunkSelection, SelectedFile,
};
use super::file_diff::hunk_spec::{render_selection_diff_preview, select_tree_hunks};

use crate::commands::dry_run::{
    compute_wc_diff, render_dry_run_preview, run_dry_run, write_wc_diff_fields,
};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::ops::{OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::Style;
use crate::wc::checkout::{self, CheckoutReport, CheckoutTx};
use crate::wc::scan::scan_revision_with_store_and_context;
use crate::wc::tree::{CachedTrees, TreeCache, TreeStatsIndex, TreeStatsRecord};

use super::integrate::load_change;
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::RunContext;

/// Stable schema tag for `ord restore --json` payloads.
pub(crate) const RESTORE_JSON_SCHEMA: &str = "pqvcs/restore/v1";

/// Arguments of `ord restore`.
#[derive(Debug)]
pub struct RestoreArgs {
    /// The revision to take files from (default `@-`, the parent).
    pub from: Option<String>,
    /// Allow restore during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
    /// Show what restore would change without modifying the repository or working copy.
    pub dry_run: bool,
    /// Interactively select individual diff hunks to restore.
    pub patch: bool,
    /// Non-interactively select hunks to restore (`<path>:<indices>`, e.g. `src/lib.rs:1,3`).
    pub hunks: Vec<String>,
    /// Expected working-copy tree hash (or prefix); fails with refresh hint if stale.
    pub expected_tree: Option<String>,
    /// The paths to restore (default: every path).
    pub paths: Vec<PathBuf>,
}

struct RestorePlan {
    current: Change,
    target_tree: ObjectId,
    resolved_paths: Vec<Vec<u8>>,
    source_label: String,
    dirty_stats: Vec<(ObjectId, TreeStatsRecord)>,
    preview_diff: Option<String>,
    cached_trees: Option<CachedTrees>,
}

/// Takes paths from another revision and checks them out.
pub fn restore(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    restore_with_terminal_and_input(args, ctx, ctx.stdin_is_interactive(), &mut input)
}

/// Test-only entrypoint allowing integration tests to drive interactive
/// `ord restore -p` deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn restore_with_terminal_and_input_for_test<R: BufRead>(
    args: &RestoreArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    restore_with_terminal_and_input(args, ctx, is_terminal, input)
}

fn restore_with_terminal_and_input(
    args: &RestoreArgs,
    ctx: &RunContext,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if args.patch {
        ctx.require_interactive_patch(
            "ord restore",
            is_terminal,
            "omit '-p'/'--patch' or pass explicit file paths to restore non-interactively",
        )?;
    }
    let interactive: Option<(HunkSelection, ObjectId, String)> = if args.patch {
        let (candidates, expected_wc_tree, source_label, editor, syntax_mode) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            super::bisect::refuse_bisect_in_progress(&repo)?;
            super::undo::refuse_git_in_progress(&repo, args.force)?;
            let idx = super::open_index_read_only(&repo)?;
            let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let simulated_view = if idx.current_view().is_some() {
                let scan = crate::wc::scan::scan_revision_with_store(&repo, &idx, &[], &overlay)?;
                scan.changed.map(|(view, _)| view)
            } else {
                None
            };
            let view = match simulated_view {
                Some(v) => v,
                None => {
                    let view_id = idx
                        .current_view()
                        .cloned()
                        .ok_or(KernelError::InvalidParams(
                            "restore needs the init operation first",
                        ))?;
                    load_view(&overlay, &view_id)?
                }
            };
            let active_wc = repo.workspace_working_copy(&view)?;
            let current = load_change(&overlay, active_wc)?;
            let (source_tree, source_label) = resolve_restore_source(
                &repo,
                &overlay,
                &idx,
                &view,
                &current,
                args.from.as_deref(),
            )?;
            let candidates = build_candidates(
                &overlay,
                &current.tree,
                &source_tree,
                &paths,
                repo.config().name_folding(),
            )?;
            if candidates.is_empty() {
                return write_stdout(ctx, "no changes to restore\n");
            }
            let editor = resolve_interactive_editor_for_repo(
                &repo,
                ctx,
                is_terminal,
                "ord restore -p/--patch",
                "omit '-p'/'--patch' or pass explicit file paths to restore non-interactively",
            );
            let syntax_mode = resolve_hunk_syntax_for_repo(&repo, ctx)?;
            (candidates, current.tree, source_label, editor, syntax_mode)
        };
        // `repo` and its read lock are dropped before interactive hunk prompting.
        let mut out_writer = ctx.stdout_writer();
        let selection = prompt_select_hunks(
            &candidates,
            "Restore",
            input,
            &mut out_writer,
            ctx.presentation().style(),
            syntax_mode,
            &editor,
        )?;
        if !selection.has_accepted() {
            return write_stdout(ctx, "no hunks selected to restore\n");
        }
        Some((selection, expected_wc_tree, source_label))
    } else {
        None
    };

    if args.dry_run {
        return restore_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    if let Some(from_expr) = args.from.as_deref()
        && let Some(view_id) = idx.current_view()
    {
        let current_view = load_view(repo.store(), view_id)?;
        if let Ok(source_revision) =
            revset::resolve_with(&repo, repo.store(), &idx, Some(&current_view), from_expr)
            && source_revision == *repo.workspace_working_copy(&current_view)?
        {
            return Err(CliError::RestoreFromWorkingCopy);
        }
    }
    let mut bridge =
        super::prepare_before_snapshot_allowing_rebase(&repo, &mut idx, &signer, &signer)?;
    let batch = repo.store().batch();
    let mut scan =
        scan_revision_with_store_and_context(&repo, &idx, &[], &batch, Some(&mut bridge))?;
    print_snapshot_warnings(ctx, &scan.report);

    let view = match &scan.changed {
        Some((snap_view, _)) => snap_view.clone(),
        None => {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "restore needs the init operation first",
                ))?;
            load_view(&batch, &view_id)?
        }
    };
    let incoming_trees = bridge.take_cached_trees();
    let plan = if let Some((selection, expected_wc_tree, source_label)) = interactive {
        let active_wc = repo.workspace_working_copy(&view)?;
        let current = load_change(&batch, active_wc)?;
        if current.tree != expected_wc_tree {
            return Err(CliError::Integrate(
                "working copy changed during interactive hunk selection; please retry".to_owned(),
            ));
        }
        let mut cache = match incoming_trees {
            Some(cached) => TreeCache::with_cached_trees(&batch, cached),
            None => TreeCache::new(&batch),
        };
        cache.load_local_stats(&repo);
        let target_tree = materialize_selected_tree(
            &mut cache,
            &batch,
            repo.config().hash,
            &current.tree,
            &selection,
        )?;
        cache.persist_local_stats(&repo);
        let resolved_paths: Vec<Vec<u8>> = selection
            .files
            .iter()
            .filter_map(|f| match f {
                SelectedFile::TextHunks { path, accepted, .. } if !accepted.is_empty() => {
                    Some(path.clone())
                }
                SelectedFile::WholeFile {
                    path,
                    accepted: true,
                    ..
                } => Some(path.clone()),
                _ => None,
            })
            .collect();
        RestorePlan {
            current,
            target_tree,
            resolved_paths,
            source_label,
            dirty_stats: Vec::new(),
            preview_diff: None,
            cached_trees: Some(cache.into_cached_trees()),
        }
    } else if !args.hunks.is_empty() {
        plan_restore_hunks(
            &repo,
            &batch,
            &idx,
            &view,
            args,
            &paths,
            false,
            incoming_trees,
        )?
    } else {
        plan_restore(
            &repo,
            &batch,
            &idx,
            &view,
            args.from.as_deref(),
            &paths,
            incoming_trees,
        )?
    };

    let active_wc = repo.workspace_working_copy(&view)?.clone();
    let restored_change = Change {
        id: plan.current.id,
        parents: plan.current.parents.clone(),
        predecessors: vec![active_wc],
        tree: plan.target_tree.clone(),
        description: plan.current.description.clone(),
        time: SystemClock.now(),
    };
    let restored = batch.put(&restored_change.encode()?)?;
    if let Some((ref snap_view, _)) = scan.changed {
        let _ = batch.put(&snap_view.encode()?)?;
    }
    let next_view =
        view.with_workspace_revision(repo.workspace_name().as_bytes(), restored.clone())?;
    let _ = batch.put(&next_view.encode()?)?;

    let skip_checkout = plan.current.tree == plan.target_tree;
    if skip_checkout && (scan.changed.is_some() || scan.save_state()) {
        scan.persist_state(&repo)?;
    }

    let mut pending_ops = Vec::with_capacity(2);
    if let Some((ref snap_view, ref snap_rev)) = scan.changed {
        let snap_created = if scan.created.is_empty() {
            std::slice::from_ref(snap_rev)
        } else {
            scan.created.as_slice()
        };
        pending_ops.push(PendingOp {
            op_type: op_type::SNAPSHOT,
            view: snap_view,
            created: snap_created,
            second_input: None,
        });
    }
    pending_ops.push(PendingOp {
        op_type: op_type::RESTORE,
        view: &next_view,
        created: std::slice::from_ref(&restored),
        second_input: None,
    });

    let tx_res = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        CheckoutTx {
            from: &plan.current.tree,
            to: &plan.target_tree,
            ops: &pending_ops,
            batch: Some(batch),
            wc_state: Some(scan.state),
            cached_trees: plan.cached_trees,
            head_transition: None,
            skip_checkout,
        },
    )?;
    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    TreeStatsIndex::persist_records(&repo, &plan.dirty_stats);
    let op = tx_res.op;
    let report = tx_res.report;
    if ctx.is_json() {
        let from_label = args.from.as_deref().unwrap_or(&plan.source_label);
        let out = json::success_stream("restore", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", RESTORE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_str("op_id", &op.render());
                obj.field_str("from", from_label);
                obj.field_str("working_copy", &restored.render());
                obj.field_array("paths", |arr| {
                    for p in &plan.resolved_paths {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_object("checkout", |co| {
                    co.field_u64("written", report.written.len() as u64);
                    co.field_u64("removed", report.removed.len() as u64);
                    co.field_u64("rescued", report.rescued.len() as u64);
                    co.field_u64("unmaterialized", report.unmaterialized.len() as u64);
                    co.field_u64("pending", report.pending.len() as u64);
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
    let text = render_restore(&plan.resolved_paths, &report, ctx.presentation().style());
    write_stdout(ctx, &text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord restore --dry-run`. Opens under the shared lock
/// and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the
/// working copy.
fn restore_dry_run(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord restore", |state| {
        let paths = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let view = state.effective_view()?;
        let plan = if !args.hunks.is_empty() {
            plan_restore_hunks(
                state.repo,
                state.overlay,
                state.idx,
                &view,
                args,
                &paths,
                true,
                None,
            )?
        } else {
            plan_restore(
                state.repo,
                state.overlay,
                state.idx,
                &view,
                args.from.as_deref(),
                &paths,
                None,
            )?
        };
        if ctx.is_json() {
            let from_label = args.from.as_deref().unwrap_or(&plan.source_label);
            let wc_diff = compute_wc_diff(state.overlay, &plan.current.tree, &plan.target_tree)?;
            let out = json::success_stream("restore", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", RESTORE_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_str("from", from_label);
                    obj.field_array("paths", |arr| {
                        for p in &plan.resolved_paths {
                            arr.str(&String::from_utf8_lossy(p));
                        }
                    });
                    if let Some(preview) = plan.preview_diff.as_deref() {
                        obj.field_str("preview_diff", preview);
                    }
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }
        let header = if plan.resolved_paths.is_empty() {
            format!("would restore all paths from {}", plan.source_label)
        } else {
            format!(
                "would restore {} {} from {}",
                plan.resolved_paths.len(),
                if plan.resolved_paths.len() == 1 {
                    "path"
                } else {
                    "paths"
                },
                plan.source_label,
            )
        };
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current.tree,
            &plan.target_tree,
            ctx.presentation().style(),
        )?;
        write_stdout(ctx, &out)
    })
}

fn resolve_restore_source(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    current: &Change,
    from: Option<&str>,
) -> Result<(ObjectId, String), CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    match from {
        Some(from_expr) => {
            let source_revision = revset::resolve_with(repo, store, idx, Some(view), from_expr)?;
            if source_revision == *active_wc {
                return Err(CliError::RestoreFromWorkingCopy);
            }
            Ok((
                load_change(store, &source_revision)?.tree,
                escape(from_expr.as_bytes()),
            ))
        }
        None if current.parents.is_empty() => Ok((
            super::integrate::empty_tree_id(store)?,
            "empty tree".to_owned(),
        )),
        None => {
            let source_revision = revset::resolve_with(repo, store, idx, Some(view), "@-")?;
            if source_revision == *active_wc {
                return Err(CliError::RestoreFromWorkingCopy);
            }
            Ok((load_change(store, &source_revision)?.tree, "@-".to_owned()))
        }
    }
}

fn plan_restore(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    from: Option<&str>,
    paths: &[Vec<u8>],
    cached_trees: Option<CachedTrees>,
) -> Result<RestorePlan, CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let current = load_change(store, active_wc)?;
    let (source_tree, source_label) =
        resolve_restore_source(repo, store, idx, view, &current, from)?;

    let (target_tree, resolved_paths, dirty_stats, cached_trees) = if paths.is_empty() {
        (source_tree, Vec::new(), Vec::new(), cached_trees)
    } else {
        let mut cache = match cached_trees {
            Some(cached) => TreeCache::with_cached_trees(store, cached),
            None => TreeCache::new(store),
        };
        cache.load_local_stats(repo);
        let folding = repo.config().name_folding();
        let mut resolver = RestoreResolver::new();
        let resolved_paths = resolve_restore_paths(
            &mut resolver,
            &mut cache,
            &current.tree,
            &source_tree,
            paths,
            folding,
        )?;
        let target_tree =
            apply_restore_paths(&mut cache, &current.tree, &source_tree, &resolved_paths)?;
        let dirty_stats = cache.take_dirty_records();
        (
            target_tree,
            resolved_paths,
            dirty_stats,
            Some(cache.into_cached_trees()),
        )
    };
    Ok(RestorePlan {
        current,
        target_tree,
        resolved_paths,
        source_label,
        dirty_stats,
        preview_diff: None,
        cached_trees,
    })
}

#[allow(clippy::too_many_arguments)]
fn plan_restore_hunks(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &RestoreArgs,
    paths: &[Vec<u8>],
    dry_run: bool,
    cached_trees: Option<CachedTrees>,
) -> Result<RestorePlan, CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let current = load_change(store, active_wc)?;
    let (source_tree, source_label) =
        resolve_restore_source(repo, store, idx, view, &current, args.from.as_deref())?;
    let selection = select_tree_hunks(
        store,
        &source_tree,
        &current.tree,
        paths,
        repo.config().name_folding(),
        &args.hunks,
        args.expected_tree.as_deref(),
        "no hunks selected to restore",
    )?;
    let mut cache = match cached_trees {
        Some(cached) => TreeCache::with_cached_trees(store, cached),
        None => TreeCache::new(store),
    };
    cache.load_local_stats(repo);
    let target_tree = materialize_remaining_tree(
        &mut cache,
        store,
        repo.config().hash,
        &current.tree,
        &selection,
    )?;
    let resolved_paths: Vec<Vec<u8>> = selection
        .files
        .iter()
        .filter_map(|f| match f {
            SelectedFile::TextHunks { path, accepted, .. } if !accepted.is_empty() => {
                Some(path.clone())
            }
            SelectedFile::WholeFile {
                path,
                accepted: true,
                ..
            } => Some(path.clone()),
            _ => None,
        })
        .collect();
    let preview_diff = dry_run.then(|| render_selection_diff_preview(&selection));
    let dirty_stats = cache.take_dirty_records();
    Ok(RestorePlan {
        current,
        target_tree,
        resolved_paths,
        source_label,
        dirty_stats,
        preview_diff,
        cached_trees: Some(cache.into_cached_trees()),
    })
}

fn render_restore(paths: &[Vec<u8>], report: &CheckoutReport, style: Style) -> String {
    let mut out = String::new();
    if paths.is_empty() {
        out.push_str(&format!("{} all paths\n", style.ok("restored")));
    } else {
        for path in paths {
            if path.is_empty() {
                out.push_str(&format!("{} {}\n", style.ok("restored"), style.path(".")));
            } else {
                out.push_str(&format!(
                    "{} {}\n",
                    style.ok("restored"),
                    style.path(&escape(path)),
                ));
            }
        }
    }
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        out.push_str(&format!(
            "{} {} files into {}\n",
            style.warning("rescued"),
            rescue.paths.len(),
            style.change_id_unique(&change),
        ));
    }
    for path in &report.unmaterialized {
        out.push_str(&format!(
            "{} {}\n",
            style.warning("unmaterialized"),
            style.path(&escape(path)),
        ));
    }
    for path in &report.pending {
        out.push_str(&format!(
            "{} {}\n",
            style.dim("pending"),
            style.path(&escape(path)),
        ));
    }
    out
}

impl clap::Args for RestoreArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("from")
                .long("from")
                .value_name("FROM")
                .help("The revision to take files from (default `@-`, the parent)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow restore during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what restore would change without modifying the repository or working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .conflicts_with("hunks")
                .help("Interactively select individual diff hunks to restore"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("hunks").long("hunk").action(clap::ArgAction::Append).value_name("SPEC").help("Non-interactively select hunks to restore (`<path>:<indices>`, e.g. `src/lib.rs:1,3`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("expected_tree")
                .long("expected-tree")
                .value_name("TREE")
                .help(
                    "Expected working-copy tree hash (or prefix); fails with refresh hint if stale",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATHS")
                .help("The paths to restore (default: every path)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RestoreArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            from: pqvcs_cli_runtime::cli_args::take_opt(matches, "from")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
            hunks: pqvcs_cli_runtime::cli_args::take_vec(matches, "hunks")?,
            expected_tree: pqvcs_cli_runtime::cli_args::take_opt(matches, "expected_tree")?,
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
