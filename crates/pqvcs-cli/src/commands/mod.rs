//! One module per command (design.md, "CLI: commands"). Each command's
//! arguments are defined next to it, so `main.rs` only dispatches.

pub mod agent;
pub mod git;
pub mod hosted;
pub mod init;
pub mod log;
pub mod proof_create;
pub mod proof_show;
pub mod proof_verify;
pub mod resolve;
pub mod restore;
pub mod save;
pub mod status;
pub(crate) mod tree_path;
pub mod undo;
pub mod undo_run;
pub mod verify;
pub mod version;
pub mod who;

use std::collections::HashSet;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::error::CliError;
use crate::git::mapping::{self, Mapping};
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc;
use crate::wc::scan::{PreparedSnapshot, SnapshotReport};

/// What every writing command does before its own work, in this order
/// (M3 design.md, "Architecture"): retry Pending_Paths, resume a pending
/// Checkout, resume a colocated Git export, close dead Agent_Runs (signed by
/// the Device_Key from `key_store`), import from colocated Git, then Snapshot.
/// `include` is `ord save --include`'s paths, relative to the root and
/// `/`-separated, and empty for every other command.
pub fn prepare(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    key_store: &KeyStore,
    include: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    prepare_with_state(repo, idx, signer, key_store, include).map(|prepared| prepared.report)
}

/// [`prepare`], threading the loaded [`WcState`](crate::wc::state::WcState)
/// from `retry_pending` into `snapshot_with_state` (invalidating it if any
/// intermediate step mutates repository or working-copy state) and returning
/// the active `WcState` and flattened working-copy entries alongside the
/// [`SnapshotReport`].
pub(crate) fn prepare_with_state(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    key_store: &KeyStore,
    include: &[Vec<u8>],
) -> Result<PreparedSnapshot, CliError> {
    crate::keys::ensure_key_store_outside_repo(repo.root(), key_store)?;
    let (_, mut wc_state) = wc::checkout::retry_pending_with_state(repo, idx, signer)?;
    if wc::checkout::resume_report(repo, idx, signer)?.is_some() {
        wc_state = None;
    }
    let colocated = has_colocated_git(repo);
    if colocated {
        let ops_before = idx.ops().len();
        if crate::git::sync::resume_export_changed(repo, idx, signer)?
            || idx.ops().len() != ops_before
        {
            wc_state = None;
        }
    }
    let ops_before = idx.ops().len();
    if agent::close_dead_runs_changed(repo, idx, key_store, signer)?
        || idx.ops().len() != ops_before
    {
        wc_state = None;
    }
    if colocated {
        let ops_before = idx.ops().len();
        crate::git::sync::import_before_snapshot(repo, idx, signer)?;
        if idx.ops().len() != ops_before {
            wc_state = None;
        }
    }
    wc::scan::snapshot_with_state(repo, idx, signer, include, wc_state)
}

/// Whether the Bridge runs for this Repository (Requirement 4.8).
fn has_colocated_git(repo: &Repo) -> bool {
    crate::git::colocate::is_colocated(repo)
}

fn load_object<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

/// Whether any Revision reachable from the View, apart from the working-copy
/// change itself, has no mapped Git commit. Mapped revisions end the walk,
/// matching export's ancestry search.
fn mapping_lacks_exportable_revision(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    view: &View,
) -> Result<bool, CliError> {
    let working: Change = load_object(repo, &view.working_copy)?;
    let mut work: Vec<ObjectId> = working.parents.clone();
    work.extend(view.branches().iter().map(|(_, revision)| revision.clone()));
    let mut seen = HashSet::new();
    while let Some(revision) = work.pop() {
        if !seen.insert(revision.clone()) {
            continue;
        }
        if idx
            .creator(&revision)
            .is_some_and(|operation| operation.undone)
        {
            continue;
        }
        if mapping.git_for_revision(&revision).is_some() {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

/// Whether this successful writing command needs a Git export: the first
/// sync, a View different from the last Git sync boundary, or an Exportable
/// Revision missing from the mapping.
fn export_needed(repo: &Repo, idx: &OpIndex, mapping: &Mapping) -> Result<bool, CliError> {
    if mapping.sync_point().is_none() {
        return Ok(true);
    }
    let current_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    let changed_since_import = idx
        .ops()
        .iter()
        .rev()
        .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .is_none_or(|op| op.output_view != *current_id);
    if changed_since_import {
        return Ok(true);
    }
    if crate::git::sync::marks_need_update(repo)? {
        return Ok(true);
    }
    let view: View = load_object(repo, current_id)?;
    mapping_lacks_exportable_revision(repo, idx, mapping, &view)
}

/// Completes a successful writing command while its repository lock is held:
/// export to colocated Git when the View, skip-worktree marks, or exportable
/// revision set requires it. Read-only commands never call this hook.
pub fn finish(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    if !has_colocated_git(repo) {
        return Ok(());
    }
    let mapping = mapping::load(repo, idx)?;
    if export_needed(repo, idx, &mapping)? {
        crate::git::sync::export(repo, idx, signer, &mapping)?;
    }
    Ok(())
}

/// Runs an explicit Git export for `ord git sync`, bypassing the fast-path
/// View/mapping gate so deferred ref updates retry once a blocking Git
/// operation finishes.
pub fn finish_sync(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    if !has_colocated_git(repo) {
        return Ok(());
    }
    let mapping = mapping::load(repo, idx)?;
    crate::git::sync::export(repo, idx, signer, &mapping)
}
