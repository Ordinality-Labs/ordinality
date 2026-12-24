//! Shared command lifecycle hooks and cross-command primitives for `pqvcs-cli`.

pub mod agent_scope;
pub(crate) mod auto_pack;
/// Active-bisect guard and random-bytes helper shared by CLI command crates.
pub mod bisect {
    use crate::error::CliError;
    use crate::repo::Repo;

    /// Refuses a mutating command while `.ord/bisect-state.json` exists.
    pub fn refuse_bisect_in_progress(repo: &Repo) -> Result<(), CliError> {
        if repo.dir().join("bisect-state.json").exists() {
            return Err(CliError::BisectInProgress);
        }
        Ok(())
    }

    /// Fills `buf` with OS-provided cryptographic random bytes.
    pub fn fill_random_bytes(buf: &mut [u8]) -> Result<(), std::io::Error> {
        getrandom::fill(buf)
            .map_err(|e| std::io::Error::other(format!("random source failed: {e}")))
    }
}
#[cfg(test)]
pub(crate) use diff_core as diff;
pub mod diff_core;
pub mod difftool;
pub mod dry_run;
pub mod editor;
pub mod ext_tool;
pub mod file_diff;
pub mod file_search;
pub mod git_notices;
pub mod integrate;
pub mod log_graph;
pub mod log_helpers;
pub mod mergetool;
pub mod restore_paths;
pub mod save;
pub mod shelve_store;
pub mod undo;
pub mod undo_engine;
pub mod undo_revision;
pub mod undo_selective;

use std::collections::HashSet;
use std::sync::OnceLock;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

pub use crate::bridge_context::BridgeContext;
use crate::error::CliError;
use crate::git::import::ImportSummary;
use crate::git::mapping::{self, Mapping};
use crate::git::sync::ExportSummary;
use crate::git::GitUnavailablePolicy;
use crate::keys::SignerProvider;
use crate::ops::OpIndex;
pub use crate::ops::{open_index_read_only, open_index_write};
use crate::repo::Repo;
use crate::wc;
use crate::wc::scan::SnapshotReport;
pub use pqvcs_cli_runtime::{OutputBuffer, RunContext};

/// Callback hook for closing dead agent runs during pre-snapshot recovery,
/// injected by the CLI facade from `pqvcs-cli-agent` so `pqvcs-cli-engine`
/// does not depend on `pqvcs-cli-agent`.
pub type DeadRunCloser =
    fn(&Repo, &mut OpIndex, &KeyStore, &dyn SignerProvider) -> Result<(), CliError>;

static DEAD_RUN_CLOSER: OnceLock<DeadRunCloser> = OnceLock::new();

/// Registers the process-wide dead-run cleanup callback used by [`prepare`]
/// and [`prepare_before_snapshot`]. Subsequent calls are harmless no-ops.
pub fn register_dead_run_closer(closer: DeadRunCloser) {
    let _ = DEAD_RUN_CLOSER.set(closer);
}

fn close_dead_runs_via_hook(
    repo: &Repo,
    idx: &mut OpIndex,
    key_store: &KeyStore,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    if let Some(closer) = DEAD_RUN_CLOSER.get() {
        closer(repo, idx, key_store, &DynSignerAdapter(signer))?;
    }
    Ok(())
}

struct DynSignerAdapter<'a, S: SignerProvider + ?Sized>(&'a S);

impl<S: SignerProvider + ?Sized> SignerProvider for DynSignerAdapter<'_, S> {
    fn resolve(&self) -> Result<&crate::keys::Signer, CliError> {
        self.0.resolve()
    }

    fn verified_key_store(&self) -> Option<pqvcs_cli_core::keys::VerifiedKeyStore<'_>> {
        self.0.verified_key_store()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportResumePolicy {
    Strict,
    AllowRecoverySupersede,
}

/// Pre-snapshot recovery and colocated Git import run before scanning the
/// working copy (M3 design.md, "Architecture"): verify the key store is
/// outside the repository, retry Pending_Paths, resume a pending Checkout,
/// resume a colocated Git export, close dead Agent_Runs (signed by the
/// Device_Key from `key_store`), and import from colocated Git.
pub fn prepare_before_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
) -> Result<BridgeContext, CliError> {
    prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::Strict,
        GitUnavailablePolicy::WarnAndContinue,
        close_dead_runs_via_hook,
    )
    .map(|(_, ctx)| ctx)
}

fn prepare_before_snapshot_with_policy<S, F>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &S,
    key_store: &KeyStore,
    resume_policy: ExportResumePolicy,
    unavailable_policy: GitUnavailablePolicy,
    close_dead_runs: F,
) -> Result<(ImportSummary, BridgeContext), CliError>
where
    S: SignerProvider + ?Sized,
    F: FnOnce(&Repo, &mut OpIndex, &KeyStore, &S) -> Result<(), CliError>,
{
    let verified: Option<pqvcs_cli_core::keys::VerifiedKeyStore<'_>> = signer.verified_key_store();
    if !verified.is_some_and(|verified| verified.matches(repo.root(), key_store)) {
        crate::keys::ensure_key_store_outside_repo(repo.root(), key_store)?;
    }
    let (_, mut cached_state) = wc::checkout::retry_pending_with_state(repo, idx, signer)?;
    if wc::checkout::resume_report(repo, idx, signer)?.is_some() {
        cached_state = None;
    }
    let mut ctx = BridgeContext::default();
    let colocated = ctx.is_colocated(repo);
    if colocated {
        let ops_before = idx.ops().len();
        match resume_policy {
            ExportResumePolicy::Strict => {
                crate::git::sync::resume_export_with_context_and_unavailable_policy(
                    repo,
                    idx,
                    signer,
                    &mut ctx,
                    unavailable_policy,
                )?;
            }
            ExportResumePolicy::AllowRecoverySupersede => {
                crate::git::sync::resume_export_for_recovery_with_context(
                    repo, idx, signer, &mut ctx,
                )?;
            }
        }
        if idx.ops().len() != ops_before {
            cached_state = None;
        }
    }
    let ops_before = idx.ops().len();
    close_dead_runs(repo, idx, key_store, signer)?;
    if idx.ops().len() != ops_before {
        cached_state = None;
    }
    if let Some(state) = cached_state {
        ctx.set_wc_state(state);
    }
    let summary = if colocated {
        let ops_before = idx.ops().len();
        let summary = crate::git::sync::import_before_snapshot_with_context_and_policy(
            repo,
            idx,
            signer,
            &mut ctx,
            unavailable_policy,
        )?;
        if idx.ops().len() != ops_before || !summary.is_empty() {
            ctx.invalidate_wc_state();
        }
        summary
    } else {
        ImportSummary::default()
    };
    Ok((summary, ctx))
}

/// What every writing command does before its own work, in this order
/// (M3 design.md, "Architecture"): retry Pending_Paths, resume a pending
/// Checkout, resume a colocated Git export, close dead Agent_Runs (signed by
/// the Device_Key from `key_store`), import from colocated Git, then Snapshot.
/// `include` is `ord save --include`'s paths, relative to the root and
/// `/`-separated, and empty for every other command.
pub fn prepare(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let mut ctx = prepare_before_snapshot(repo, idx, signer, key_store)?;
    let report = wc::scan::snapshot_with_context(repo, idx, signer, include, &mut ctx)?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], tailored for `ord status`:
/// skips the snapshot's `portability_warnings` pass because `collect_status`
/// computes full-repository portability warnings once over the working-copy
/// tree.
pub fn prepare_for_status(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let mut ctx = prepare_before_snapshot(repo, idx, signer, key_store)?;
    let report = wc::scan::snapshot_with_context_options(repo, idx, signer, &[], &mut ctx, false)?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], but allows recovery commands
/// (`ord undo`, `ord tag delete`) to proceed when a pending Git export is
/// blocked by an unexportable reference conflict so their replacement export
/// can supersede it.
pub fn prepare_for_recovery(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let (_, mut ctx) = prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::AllowRecoverySupersede,
        GitUnavailablePolicy::WarnAndContinue,
        close_dead_runs_via_hook,
    )?;
    let report = wc::scan::snapshot_with_context(repo, idx, signer, include, &mut ctx)?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], returning the Git import
/// summary for `ord git sync`.
pub fn prepare_sync(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(SnapshotReport, ImportSummary, BridgeContext), CliError> {
    let (import_summary, mut ctx) = prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::Strict,
        unavailable_policy,
        close_dead_runs_via_hook,
    )?;
    let snapshot = wc::scan::snapshot_with_context(repo, idx, signer, &[], &mut ctx)?;
    Ok((snapshot, import_summary, ctx))
}

/// Whether the Bridge runs for this Repository (Requirement 4.8).
pub fn has_colocated_git(repo: &Repo) -> bool {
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
    let working: Change = load_object(repo, repo.workspace_working_copy(view)?)?;
    let mut work: Vec<ObjectId> = working.parents.clone();
    work.extend(view.branches().iter().map(|(_, revision)| revision.clone()));
    work.extend(view.tags().iter().map(|(_, revision)| revision.clone()));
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
fn export_needed(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<bool, CliError> {
    let has_pending = match ctx.as_deref_mut() {
        Some(ctx) => ctx.export_pending(repo),
        None => crate::git::sync::has_pending_export(repo),
    };
    if mapping.sync_point().is_none() || has_pending {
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
    let wc_state = ctx.as_deref().and_then(BridgeContext::wc_state);
    let bridge_marked = ctx.as_deref().and_then(BridgeContext::bridge_marked);
    if crate::git::sync::marks_need_update_with_cache(repo, wc_state, bridge_marked)? {
        return Ok(true);
    }
    if ctx
        .as_deref()
        .and_then(BridgeContext::desired_head)
        .is_some()
    {
        return Ok(true);
    }
    let view: View = load_object(repo, current_id)?;
    mapping_lacks_exportable_revision(repo, idx, mapping, &view)
}

/// Completes a successful writing command while its repository lock is held:
/// export to colocated Git when the View, skip-worktree marks, or exportable
/// revision set requires it. Read-only commands never call this hook.
pub fn finish(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    finish_with_context(repo, idx, signer, None)
}

/// Same as [`finish`], reusing cached [`Mapping`], `WcState`, and
/// `bridge_marked` state from `ctx` when still valid.
pub fn finish_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mut ctx: Option<&mut BridgeContext>,
) -> Result<(), CliError> {
    let colocated = match ctx.as_deref_mut() {
        Some(ctx) => ctx.is_colocated(repo),
        None => has_colocated_git(repo),
    };
    if !colocated {
        return Ok(());
    }
    let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
    let mapping = match cached_mapping {
        Some(mapping) => mapping,
        None => mapping::load(repo, idx)?,
    };
    if export_needed(repo, idx, &mapping, ctx.as_deref_mut())? {
        if let Some(ctx) = ctx.as_deref_mut() {
            ctx.invalidate_export_pending();
        }
        crate::git::sync::export_with_context(repo, idx, signer, &mapping, ctx.as_deref_mut())?;
        if let Some(ctx) = ctx {
            ctx.invalidate_after_export();
        }
    } else if let Some(ctx) = ctx {
        ctx.set_mapping(idx, mapping);
    }
    Ok(())
}

/// Runs an explicit Git export for `ord git sync`, bypassing the fast-path
/// View/mapping gate so deferred ref updates retry once a blocking Git
/// operation finishes, reusing cached [`BridgeContext`] state when valid.
pub fn finish_sync_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mut ctx: Option<&mut BridgeContext>,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<ExportSummary, CliError> {
    let colocated = match ctx.as_deref_mut() {
        Some(ctx) => ctx.is_colocated(repo),
        None => has_colocated_git(repo),
    };
    if !colocated {
        return Err(CliError::NotColocated);
    }
    let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
    let mapping = match cached_mapping {
        Some(mapping) => mapping,
        None => mapping::load(repo, idx)?,
    };
    if let Some(ctx) = ctx.as_deref_mut() {
        ctx.invalidate_export_pending();
    }
    let summary = crate::git::sync::export_with_context_and_policy(
        repo,
        idx,
        signer,
        &mapping,
        ctx.as_deref_mut(),
        unavailable_policy,
    )?;
    if let Some(ctx) = ctx {
        ctx.invalidate_after_export();
    }
    Ok(summary)
}
