//! `ord undo [--op X] [--with-snapshot] [--force]` and `ord redo [--force]`
//! (Requirement 12). `ord undo --run` is in [`undo_run`](super::undo_run).

use std::env;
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

use crate::commands::log::{hex_prefix, type_name};
use crate::commands::prepare;
use crate::commands::save::write_stdout;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;

/// Hex digits shown for an Op_ID prefix in stdout summaries.
const SUMMARY_HEX_PREFIX: usize = 12;

/// Arguments of `ord undo`, shared with `ord undo --run`.
#[derive(Debug, Args)]
pub struct UndoArgs {
    /// Undo this Operation (an Op_ID prefix) instead of the latest one.
    #[arg(long, conflicts_with = "run")]
    pub op: Option<String>,
    /// Undo one agent run's file changes (a Run_ID prefix).
    #[arg(long)]
    pub run: Option<String>,
    /// Apply an undo by agent run without asking.
    #[arg(long, requires = "run")]
    pub yes: bool,
    /// Also undo the immediately preceding snapshot when undoing a save.
    #[arg(long, conflicts_with_all = ["op", "run"])]
    pub with_snapshot: bool,
    /// Allow undo during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,
}

/// Arguments of `ord redo`.
#[derive(Debug, Args)]
pub struct RedoArgs {
    /// Allow redo during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,
}

pub(crate) fn refuse_git_in_progress(repo: &Repo, force: bool) -> Result<(), CliError> {
    if force || !crate::git::colocate::is_colocated(repo) {
        return Ok(());
    }
    if let Some(operation) = crate::git::index::in_progress(&repo.root().join(".git"))? {
        return Err(CliError::GitInProgress(operation));
    }
    Ok(())
}

/// Undoes the latest Operation, or the one `--op` names.
pub fn undo(args: &UndoArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;

    // Every writing command starts with `prepare`.
    let report = prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    for warning in &report.warnings {
        eprintln!("ord: warning: {warning}");
    }

    // `prepare` may have appended a Snapshot; a failure before the undo
    // itself is appended must still name it (Requirement 18.4).
    let (target, view, from, to, has_preceding_snapshot) = (|| -> Result<_, CliError> {
        let (target, has_preceding_snapshot) = match &args.op {
            Some(prefix) => (resolve_op(&idx, prefix)?, false),
            None => {
                let base = idx.undo_target().cloned().ok_or(CliError::NothingToUndo)?;
                match idx.paired_snapshot(&base).cloned() {
                    Some(snapshot) if args.with_snapshot => (snapshot, false),
                    Some(_) => (base, true),
                    None => (base, false),
                }
            }
        };
        let before = target.input_view.clone().ok_or(CliError::NothingToUndo)?;
        let view = load_view(&repo, &before)?;
        let current = idx.current_view().cloned().ok_or(CliError::NothingToUndo)?;
        let current_view = load_view(&repo, &current)?;
        let from = working_copy_tree(&repo, &current_view)?;
        let to = working_copy_tree(&repo, &view)?;
        checkout::begin(&repo, &from, &to)?;
        Ok((target, view, from, to, has_preceding_snapshot))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::UNDO,
        &view,
        &[],
        Some(&target.op_id),
    )?;
    let summary = undo_summary(&target, from != to, has_preceding_snapshot);
    checkout::checkout(&repo, &mut idx, &signer, &from, &to)
        .and_then(|_| super::finish(&repo, &mut idx, &signer))
        .and_then(|()| write_stdout(&summary))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Redoes the latest active undo Operation.
pub fn redo(args: &RedoArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;

    // Every writing command starts with `prepare`.
    let report = prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    for warning in &report.warnings {
        eprintln!("ord: warning: {warning}");
    }

    // `prepare` may have appended a Snapshot; a failure before the redo
    // itself is appended must still name it (Requirement 18.4).
    let (target, redone, view, from, to) = (|| -> Result<_, CliError> {
        let target = idx.redo_target().cloned().ok_or(CliError::NothingToRedo)?;
        let redone = target
            .second_input
            .as_ref()
            .and_then(|id| idx.by_id(id))
            .cloned()
            .unwrap_or_else(|| target.clone());
        let before = target.input_view.clone().ok_or(CliError::NothingToRedo)?;
        let view = load_view(&repo, &before)?;
        let current = idx.current_view().cloned().ok_or(CliError::NothingToRedo)?;
        let current_view = load_view(&repo, &current)?;
        let from = working_copy_tree(&repo, &current_view)?;
        let to = working_copy_tree(&repo, &view)?;
        checkout::begin(&repo, &from, &to)?;
        Ok((target, redone, view, from, to))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::UNDO,
        &view,
        &[],
        Some(&target.op_id),
    )?;
    let summary = redo_summary(&redone, from != to);
    checkout::checkout(&repo, &mut idx, &signer, &from, &to)
        .and_then(|_| super::finish(&repo, &mut idx, &signer))
        .and_then(|()| write_stdout(&summary))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn undo_summary(target: &IndexedOp, files_changed: bool, has_preceding_snapshot: bool) -> String {
    let kind = type_name(target.op_type);
    let prefix = hex_prefix(target.op_id.digest(), SUMMARY_HEX_PREFIX);
    if files_changed {
        format!("undid {kind} {prefix} (working-copy files updated)\n")
    } else if has_preceding_snapshot {
        format!(
            "undid {kind} {prefix} (working-copy files unchanged; run 'ord undo' again to revert files on disk)\n"
        )
    } else {
        format!("undid {kind} {prefix} (working-copy files unchanged)\n")
    }
}

fn redo_summary(redone: &IndexedOp, files_changed: bool) -> String {
    let kind = type_name(redone.op_type);
    let prefix = hex_prefix(redone.op_id.digest(), SUMMARY_HEX_PREFIX);
    if files_changed {
        format!("redid {kind} {prefix} (working-copy files updated)\n")
    } else {
        format!("redid {kind} {prefix} (working-copy files unchanged)\n")
    }
}

/// The Operation named by an Op_ID digest prefix: lowercase hex, at least six
/// digits, optionally after the Repository's hash name and a colon.
fn resolve_op(idx: &OpIndex, prefix: &str) -> Result<IndexedOp, CliError> {
    let unknown = || CliError::Kernel(KernelError::InvalidParams("unknown operation"));
    let digits = match prefix.split_once(':') {
        Some((name, digits)) => {
            let matches = idx
                .ops()
                .first()
                .is_some_and(|op| op.op_id.alg().name() == name);
            if !matches {
                return Err(unknown());
            }
            digits
        }
        None => prefix,
    };
    let hex_digits = digits
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if digits.len() < 6 || !hex_digits {
        return Err(unknown());
    }
    let matches: Vec<&IndexedOp> = idx
        .ops()
        .iter()
        .filter(|op| hex::encode(op.op_id.digest()).starts_with(digits))
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(unknown()),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous operation",
        ))),
    }
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    let bytes = repo.store().get(id)?;
    View::decode(&bytes)
        .map_err(KernelError::from)
        .map_err(CliError::from)
}

fn working_copy_tree(repo: &Repo, view: &View) -> Result<ObjectId, CliError> {
    let bytes = repo.store().get(&view.working_copy)?;
    let change = Change::decode(&bytes).map_err(KernelError::from)?;
    Ok(change.tree)
}

/// The short form errors print for an Operation ID.
fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

/// An error from before the undo was appended, naming the Snapshot `prepare`
/// recorded, if any (Requirement 18.4).
fn after_snapshot(snapshot: Option<&ObjectId>, error: CliError) -> CliError {
    match snapshot {
        Some(op) => CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(error),
        },
        None => error,
    }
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
}
