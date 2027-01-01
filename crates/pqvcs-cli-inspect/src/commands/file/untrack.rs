//! `ord file untrack <PATH>... [--dry-run]`: stop tracking ignored files in `@`
//! and `WcState` without deleting them from disk.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use crate::wc::scan::{scan_revision_with_store, scan_revision_with_store_and_context};
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::load_view;
use pqvcs_cli_core::ops::PendingOp;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::tree_path;
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{flatten, EmptyDirs, TreeCache, TreePatch, TreeStatsIndex};
use pqvcs_cli_wc::wc::checkout::{self, CheckoutTx};
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::integrate::load_change;
use super::super::save::{id_prefix, print_snapshot_warnings};
use super::super::RunContext;
use super::ignore_load::load_ignore_rules_for_paths;
use super::{bytes_to_json_str, join_names};
use crate::json;

/// Arguments of `ord file untrack`.
#[derive(Debug)]
pub struct FileUntrackArgs {
    /// Preview which tracked ignored paths would be untracked without modifying the repository.
    pub dry_run: bool,
    /// Tracked ignored paths (files or directories) to stop tracking while keeping them on disk.
    pub paths: Vec<PathBuf>,
}

/// Stops tracking ignored paths in `@` and `WcState` while keeping files intact on disk.
pub fn untrack(args: &FileUntrackArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return untrack_dry_run(args, ctx);
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    pqvcs_cli_engine::commands::refuse_working_copy_mutation_in_progress(&repo)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let folding = repo.config().name_folding();
    let requested = normalize_requested_paths(&repo, ctx, &args.paths, folding)?;

    let mut bridge = pqvcs_cli_engine::commands::prepare_before_snapshot_allowing_rebase(
        &repo, &mut idx, &signer, &signer,
    )?;
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_context(&repo, &idx, &[], &batch, Some(&mut bridge))?;
    print_snapshot_warnings(ctx, &scan.report);

    let view = match &scan.changed {
        Some((snap_view, _)) => snap_view.clone(),
        None => {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "file untrack needs the init operation first",
                ))?;
            load_view(&batch, &view_id)?
        }
    };
    let active_wc = repo.workspace_working_copy(&view)?.clone();
    let current = load_change(&batch, &active_wc)?;

    let target_paths =
        resolve_and_validate_untrack_paths(&repo, &batch, &current.tree, &requested, folding)?;

    let patches: Vec<(Vec<u8>, TreePatch)> = target_paths
        .iter()
        .map(|p| (p.clone(), TreePatch::Remove))
        .collect();
    let mut tree_cache = TreeCache::new(&batch);
    tree_cache.load_local_stats(&repo);
    let new_tree = tree_cache.splice_into(&batch, &current.tree, &patches)?;
    let new_tree_stats = tree_cache.cached_root_stats(&new_tree);
    let dirty_records = tree_cache.take_dirty_records();
    drop(tree_cache);

    let next_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![active_wc],
        tree: new_tree.clone(),
        description: current.description.clone(),
        time: SystemClock.now(),
    };
    let next_rev = batch.put(&next_change.encode()?)?;
    if let Some((ref snap_view, _)) = scan.changed {
        let _ = batch.put(&snap_view.encode()?)?;
    }
    let next_view =
        view.with_workspace_revision(repo.workspace_name().as_bytes(), next_rev.clone())?;
    let _ = batch.put(&next_view.encode()?)?;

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
        created: std::slice::from_ref(&next_rev),
        second_input: None,
    });

    let mut wc_state = scan.state;
    let tx_res = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        CheckoutTx {
            from: &current.tree,
            to: &new_tree,
            ops: &pending_ops,
            batch: Some(batch),
            wc_state: None,
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: true,
        },
    )?;
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    TreeStatsIndex::persist_records(&repo, &dirty_records);
    let op = tx_res.op;

    // Update WcState after the oplog is durable so subsequent scans see the
    // paths as untracked without touching files on disk.
    let was_synced = wc_state.base_tree.as_ref() == Some(&current.tree);
    let has_empty_dirs = wc_state.has_empty_dirs();
    if was_synced {
        let flags =
            wc_state.apply_delta_and_update_summary_flags(&[], &target_paths, has_empty_dirs);
        wc_state.set_base_tree_with_stats(Some(new_tree), flags, new_tree_stats);
    } else {
        wc_state.records.apply_delta(&[], &target_paths);
        wc_state.set_base_tree(None, 0);
    }
    wc_state
        .save(&repo)
        .and_then(|()| {
            bridge.set_wc_state(wc_state);
            super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        })
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;

    emit_untrack_output(ctx, false, Some(&op), Some(&next_rev), &target_paths).map_err(|source| {
        CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        }
    })
}

fn untrack_dry_run(args: &FileUntrackArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    pqvcs_cli_engine::commands::refuse_working_copy_mutation_in_progress(&repo)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let folding = repo.config().name_folding();
    let requested = normalize_requested_paths(&repo, ctx, &args.paths, folding)?;

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let view = if idx.current_view().is_some() {
        let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
        match scan.changed {
            Some((v, _)) => v,
            None => {
                let view_id = idx
                    .current_view()
                    .cloned()
                    .ok_or(KernelError::InvalidParams(
                        "file untrack needs the init operation first",
                    ))?;
                load_view(&overlay, &view_id)?
            }
        }
    } else {
        return Err(
            KernelError::InvalidParams("file untrack needs the init operation first").into(),
        );
    };
    let active_wc = repo.workspace_working_copy(&view)?;
    let current = load_change(&overlay, active_wc)?;
    let target_paths =
        resolve_and_validate_untrack_paths(&repo, &overlay, &current.tree, &requested, folding)?;

    emit_untrack_output(ctx, true, None, None, &target_paths)
}

fn normalize_requested_paths(
    repo: &Repo,
    ctx: &RunContext,
    paths: &[PathBuf],
    folding: NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|p| {
            Ok(join_names(&tree_path::repo_names(
                repo.root(),
                ctx.work_dir(),
                p,
                folding,
            )?))
        })
        .collect()
}

fn resolve_and_validate_untrack_paths(
    repo: &Repo,
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    requested: &[Vec<u8>],
    folding: NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    let tree_bytes = store.get(tree_id)?;
    let tree = Tree::decode(&tree_bytes).map_err(KernelError::from)?;
    let mut entries: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    flatten(store, &tree, &mut entries, None, EmptyDirs::Omit)?;

    let strict = NameFolding::default();
    let mut resolved = BTreeSet::new();
    for filter in requested {
        if filter.is_empty() {
            return Err(CliError::InvalidUsage(
                "cannot untrack the repository root; specify tracked ignored file or directory paths"
                    .to_owned(),
            ));
        }
        let Some(matched_prefix) =
            tree_path::resolve_path_filter(entries.keys().map(Vec::as_slice), filter, folding)?
        else {
            return Err(CliError::PathNotFound(filter.clone()));
        };
        let mut count = 0usize;
        for path in entries.keys() {
            if tree_path::path_matches_prefix(path, &matched_prefix, strict) {
                resolved.insert(path.clone());
                count = count.saturating_add(1);
            }
        }
        if count == 0 {
            return Err(CliError::PathNotFound(filter.clone()));
        }
    }

    let targets: Vec<Vec<u8>> = resolved.into_iter().collect();
    let rules = load_ignore_rules_for_paths(repo, &targets)?;
    let mut not_ignored = Vec::new();
    for path in &targets {
        if !rules.is_ignored(path, false) {
            not_ignored.push(escape(path));
        }
    }
    if !not_ignored.is_empty() {
        return Err(CliError::InvalidUsage(format!(
            "cannot untrack path(s) not matched by any ignore rule: {}; add a matching pattern to .gitignore or .git/info/exclude first",
            not_ignored.join(", ")
        )));
    }
    Ok(targets)
}

fn emit_untrack_output(
    ctx: &RunContext,
    dry_run: bool,
    op: Option<&ObjectId>,
    working_copy: Option<&ObjectId>,
    paths: &[Vec<u8>],
) -> Result<(), CliError> {
    if ctx.is_json() {
        return json::print_success_stream(ctx, "file untrack", |w| {
            w.object(|data| {
                data.field_bool("dry_run", dry_run);
                if let Some(op_id) = op {
                    data.field_str("op_id", &op_id.render());
                } else {
                    data.field_null("op_id");
                }
                if let Some(wc) = working_copy {
                    data.field_str("working_copy", &wc.render());
                } else {
                    data.field_null("working_copy");
                }
                data.field_array("paths", |arr| {
                    for p in paths {
                        arr.str(&bytes_to_json_str(p));
                    }
                });
            });
        });
    }

    let mut out = String::new();
    if dry_run {
        for p in paths {
            let _ = writeln!(out, "would untrack {}", escape(p));
        }
    } else {
        for p in paths {
            let _ = writeln!(out, "untracked {} (kept on disk)", escape(p));
        }
        if let Some(op_id) = op {
            let _ = writeln!(out, "operation {}", id_prefix(op_id));
        }
    }
    ctx.print_human(&out)
}

impl clap::Args for FileUntrackArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview which tracked ignored paths would be untracked without modifying the repository"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::paths("paths").required(true).num_args(1..).value_name("PATH").help("Tracked ignored paths (files or directories) to stop tracking while keeping them on disk"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for FileUntrackArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
