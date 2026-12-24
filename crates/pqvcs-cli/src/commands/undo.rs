//! `ord undo [--op X] [--force]` (Requirement 12). `ord undo --run` is in
//! [`undo_run`](super::undo_run).

use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::integrate::after_snapshot;
use super::save::{id_prefix, write_stdout};
use crate::commands::dry_run::{
    compute_wc_diff, render_dry_run_preview, run_dry_run, write_wc_diff_fields,
};
use crate::commands::{prepare, prepare_for_recovery, RunContext};
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::keys::LazySigner;
use crate::op_resolve::resolve_op;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;

/// Stable schema tag for `ord undo --json` payloads.
pub(crate) const UNDO_JSON_SCHEMA: &str = "pqvcs/undo/v1";

/// Arguments of `ord undo`, shared with `ord undo --run` and `ord undo --op <OP> --selective`.
#[derive(Debug, Args)]
pub struct UndoArgs {
    /// Undo this Operation (an Op_ID prefix) instead of the latest one.
    #[arg(long, conflicts_with = "run")]
    pub op: Option<String>,
    /// Undo only the target operation's file changes via 3-way merge, keeping newer operations.
    #[arg(
        long,
        requires = "op",
        conflicts_with = "run",
        group = "confirmable_undo"
    )]
    pub selective: bool,
    /// Undo one agent run's file changes (a Run_ID prefix).
    #[arg(long, group = "confirmable_undo")]
    pub run: Option<String>,
    /// Apply an undo by agent run or selective undo without asking.
    #[arg(short = 'y', long, requires = "confirmable_undo")]
    pub yes: bool,
    /// Allow undo during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what undo would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Emit machine-readable JSON under the ordinality.cli.v1 envelope.
    #[arg(long)]
    pub json: bool,
    /// Exclude these file or directory paths when undoing an agent run.
    #[arg(
        long = "exclude",
        value_name = "PATH",
        requires = "run",
        conflicts_with = "op"
    )]
    pub exclude: Vec<PathBuf>,
    /// Undo only these file or directory paths from the agent run.
    #[arg(value_name = "PATH", requires = "run", conflicts_with = "op")]
    pub paths: Vec<PathBuf>,
}

pub(crate) fn refuse_git_in_progress(repo: &Repo, force: bool) -> Result<(), CliError> {
    if force || !crate::git::colocate::is_colocated(repo) {
        return Ok(());
    }
    let dot_git = crate::git::colocate::validate_dot_git(repo.root())?;
    if let Some(operation) = crate::git::index::in_progress(&dot_git)? {
        return Err(CliError::GitInProgress(operation));
    }
    Ok(())
}

/// Emits read-only warnings on stderr when real `commands::prepare` would
/// recover an interrupted checkout/export or import colocated Git ref drift
/// before snapshotting.
pub(crate) fn warn_dry_run_preflight(
    repo: &Repo,
    idx: &OpIndex,
    command: &str,
) -> Result<(), CliError> {
    if checkout::marker_path(repo).exists() {
        eprintln!(
            "ord: warning: an interrupted checkout is pending; real '{command}' will recover it before snapshotting"
        );
    }
    if crate::git::colocate::is_colocated(repo) {
        if repo
            .dir()
            .join("git")
            .join(crate::git::sync::MARKER)
            .exists()
        {
            eprintln!(
                "ord: warning: an interrupted Git export is pending; real '{command}' will recover it before snapshotting"
            );
        }
        if crate::git::import::has_pending_import(repo, idx)? {
            eprintln!(
                "ord: warning: colocated Git refs have changed since the last sync; real '{command}' will import them before snapshotting"
            );
        }
    }
    Ok(())
}

/// Which operation `apply_undo_operation` should target.
pub(crate) enum UndoTargetKind<'a> {
    /// Latest undoable operation (`ord undo`).
    LatestUndo,
    /// Explicit operation prefix (`ord undo --op <prefix>`).
    OpPrefix(&'a str),
    /// Latest active undo operation (`ord redo`).
    Redo,
}

/// Undoes the latest Operation, or the one `--op` names.
pub fn undo(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.selective {
        return super::undo_selective::undo_selective(args, ctx);
    }
    if args.dry_run {
        return undo_dry_run(args, ctx);
    }
    let kind = match args.op.as_deref() {
        Some(prefix) => UndoTargetKind::OpPrefix(prefix),
        None => UndoTargetKind::LatestUndo,
    };
    apply_undo_operation(kind, args.force, args.json, ctx)
}

/// Shared execution path for `ord undo`, `ord undo --op`, and `ord redo`.
pub(crate) fn apply_undo_operation(
    kind: UndoTargetKind<'_>,
    force: bool,
    as_json: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;

    // Every writing command starts with `prepare`; `ord undo` uses recovery
    // preparation so an unexportable pending Git export cannot block recovery.
    let (report, mut bridge) = match kind {
        UndoTargetKind::LatestUndo | UndoTargetKind::OpPrefix(_) => {
            prepare_for_recovery(&repo, &mut idx, &signer, &key_store, &[])?
        }
        UndoTargetKind::Redo => prepare(&repo, &mut idx, &signer, &key_store, &[])?,
    };
    for warning in &report.warnings {
        eprintln!("ord: warning: {warning}");
    }

    // `prepare` may have appended a Snapshot; a failure before the undo/redo
    // itself is appended must still name it (Requirement 18.4).
    let (target, view, from, to) = (|| -> Result<_, CliError> {
        let (target, nothing_err) = match kind {
            UndoTargetKind::OpPrefix(prefix) => {
                (resolve_op(&idx, prefix)?, CliError::NothingToUndo)
            }
            UndoTargetKind::LatestUndo => (
                idx.undo_target().cloned().ok_or(CliError::NothingToUndo)?,
                CliError::NothingToUndo,
            ),
            UndoTargetKind::Redo => (
                idx.redo_target().cloned().ok_or(CliError::NothingToRedo)?,
                CliError::NothingToRedo,
            ),
        };
        let before = target.input_view.clone().ok_or(nothing_err)?;
        let view = load_view(repo.store(), &before)?;
        let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
        let current_view = load_view(repo.store(), &current)?;
        let from = working_copy_tree(repo.store(), &current_view)?;
        let to = working_copy_tree(repo.store(), &view)?;
        checkout::begin(&repo, &from, &to)?;
        Ok((target, view, from, to))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::UNDO,
        &view,
        &[],
        Some(&target.op_id),
    )?;
    let is_redo = matches!(kind, UndoTargetKind::Redo);
    checkout::checkout_with_state(&repo, &mut idx, &signer, &from, &to, bridge.take_wc_state())
        .and_then(|(checkout_report, wc_state)| {
            bridge.set_wc_state(wc_state);
            super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
            if as_json {
                let (cmd, schema) = if is_redo {
                    ("redo", super::redo::REDO_JSON_SCHEMA)
                } else {
                    ("undo", UNDO_JSON_SCHEMA)
                };
                let out = json::success_stream(cmd, 384, |w| {
                    w.object(|obj| {
                        obj.field_str("schema", schema);
                        if !is_redo {
                            obj.field_str("mode", "op");
                        }
                        obj.field_bool("dry_run", false);
                        obj.field_str("op_id", &op.render());
                        obj.field_str("target_op_id", &target.op_id.render());
                        obj.field_str("target_op_type", &super::log::type_name(target.op_type));
                        obj.field_str("working_copy", &view.working_copy.render());
                        obj.field_object("checkout", |co| {
                            co.field_u64("written", checkout_report.written.len() as u64);
                            co.field_u64("removed", checkout_report.removed.len() as u64);
                            co.field_u64("rescued", checkout_report.rescued.len() as u64);
                            co.field_u64(
                                "unmaterialized",
                                checkout_report.unmaterialized.len() as u64,
                            );
                            co.field_u64("pending", checkout_report.pending.len() as u64);
                        });
                    });
                });
                write_stdout(&out)?;
            }
            Ok(())
        })
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord undo [--op <prefix>] --dry-run`. Opens under the
/// shared lock and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`,
/// or the working copy.
fn undo_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord undo", |state| {
        let (header, target_op, target_op_type, from_view, to_view) =
            match (&args.op, state.simulated_view.clone()) {
                (None, Some(sim_view)) => {
                    let recorded_current = state
                        .idx
                        .current_view()
                        .cloned()
                        .ok_or(CliError::NothingToUndo)?;
                    let to_view = load_view(state.overlay, &recorded_current)?;
                    (
                        "would undo unsaved working-copy changes (snapshot)".to_owned(),
                        None,
                        "snapshot".to_owned(),
                        sim_view,
                        to_view,
                    )
                }
                (Some(prefix), sim_view) => {
                    let target = resolve_op(state.idx, prefix)?;
                    let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
                    let to_view = load_view(state.overlay, &before)?;
                    let from_view = match sim_view {
                        Some(view) => view,
                        None => {
                            let current = state
                                .idx
                                .current_view()
                                .cloned()
                                .ok_or(CliError::NothingToUndo)?;
                            load_view(state.overlay, &current)?
                        }
                    };
                    let op_type_str = super::log::type_name(target.op_type);
                    (
                        format!("would undo {} ({})", id_prefix(&target.op_id), op_type_str,),
                        Some(target.op_id),
                        op_type_str,
                        from_view,
                        to_view,
                    )
                }
                (None, None) => {
                    let target = state
                        .idx
                        .undo_target()
                        .cloned()
                        .ok_or(CliError::NothingToUndo)?;
                    let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
                    let to_view = load_view(state.overlay, &before)?;
                    let current = state
                        .idx
                        .current_view()
                        .cloned()
                        .ok_or(CliError::NothingToUndo)?;
                    let from_view = load_view(state.overlay, &current)?;
                    let op_type_str = super::log::type_name(target.op_type);
                    (
                        format!("would undo {} ({})", id_prefix(&target.op_id), op_type_str,),
                        Some(target.op_id),
                        op_type_str,
                        from_view,
                        to_view,
                    )
                }
            };

        let from = working_copy_tree(state.overlay, &from_view)?;
        let to = working_copy_tree(state.overlay, &to_view)?;
        if args.json {
            let wc_diff = compute_wc_diff(state.overlay, &from, &to)?;
            let out = json::success_stream("undo", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", UNDO_JSON_SCHEMA);
                    obj.field_str("mode", "op");
                    obj.field_bool("dry_run", true);
                    match &target_op {
                        Some(id) => obj.field_str("target_op_id", &id.render()),
                        None => obj.field_null("target_op_id"),
                    }
                    obj.field_str("target_op_type", &target_op_type);
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(&out);
        }
        let out = render_dry_run_preview(state.overlay, &header, &from, &to)?;
        crate::term::print_human(&out, ctx.presentation())
    })
}

pub(crate) fn working_copy_tree(
    store: &dyn ObjectStore,
    view: &View,
) -> Result<ObjectId, CliError> {
    let bytes = store.get(&view.working_copy)?;
    let change = Change::decode(&bytes).map_err(KernelError::from)?;
    Ok(change.tree)
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    #[test]
    fn failure_after_a_snapshot_names_it() {
        let snapshot = ObjectId::of_encoded(HashAlgorithm::Sha384, b"snapshot");
        let error = after_snapshot(Some(&snapshot), CliError::NothingToUndo);
        match error {
            CliError::RecordedThenFailed { op, source } => {
                assert_eq!(op, id_prefix(&snapshot));
                assert!(matches!(*source, CliError::NothingToUndo));
            }
            other => panic!("expected RecordedThenFailed, got {other:?}"),
        }
    }

    #[test]
    fn failure_without_a_snapshot_is_unchanged() {
        let error = after_snapshot(None, CliError::NothingToUndo);
        assert!(matches!(error, CliError::NothingToUndo));
    }

    #[test]
    fn undo_dry_run_skips_untouched_sibling_directories() {
        use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
        use pqvcs_kernel::store::MemoryStore;

        struct CountingStore<'a> {
            inner: &'a dyn ObjectStore,
            gets: std::cell::RefCell<Vec<ObjectId>>,
        }

        impl ObjectStore for CountingStore<'_> {
            fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
                self.inner.put(encoded)
            }

            fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
                self.gets.borrow_mut().push(id.clone());
                self.inner.get(id)
            }

            fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
                self.inner.contains(id)
            }
        }

        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let blob = |s: &[u8]| {
            let obj = pqvcs_kernel::object::Blob {
                content: s.to_vec(),
            };
            store.put(&obj.encode().unwrap()).unwrap()
        };
        let put_tree = |entries: Vec<TreeEntry>| {
            store
                .put(&Tree::new(entries).unwrap().encode().unwrap())
                .unwrap()
        };

        let untouched = put_tree(vec![TreeEntry {
            name: b"keep.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"keep"),
        }]);
        let touched_from = put_tree(vec![
            TreeEntry {
                name: b"edit.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v2"),
            },
            TreeEntry {
                name: b"added.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"added"),
            },
        ]);
        let touched_to = put_tree(vec![
            TreeEntry {
                name: b"edit.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v1"),
            },
            TreeEntry {
                name: b"removed.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"removed"),
            },
        ]);
        let from_root = put_tree(vec![
            TreeEntry {
                name: b"touched".to_vec(),
                kind: EntryKind::Directory,
                target: touched_from,
            },
            TreeEntry {
                name: b"untouched".to_vec(),
                kind: EntryKind::Directory,
                target: untouched.clone(),
            },
        ]);
        let to_root = put_tree(vec![
            TreeEntry {
                name: b"touched".to_vec(),
                kind: EntryKind::Directory,
                target: touched_to,
            },
            TreeEntry {
                name: b"untouched".to_vec(),
                kind: EntryKind::Directory,
                target: untouched.clone(),
            },
        ]);

        let counting = CountingStore {
            inner: &store,
            gets: std::cell::RefCell::new(Vec::new()),
        };
        let rendered =
            render_dry_run_preview(&counting, "would undo test", &from_root, &to_root).unwrap();
        assert_eq!(
            rendered,
            "would undo test\n\
             remove touched/added.txt\n\
             revert touched/edit.txt\n\
             restore touched/removed.txt\n\
             3 paths to change: 1 revert, 1 remove, 1 restore\n"
        );
        assert!(
            !counting.gets.borrow().contains(&untouched),
            "untouched sibling directory must not be decoded during undo --dry-run"
        );
    }
}
