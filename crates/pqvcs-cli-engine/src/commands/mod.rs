//! Shared command lifecycle hooks and cross-command primitives for `pqvcs-cli`.

pub mod agent_scope;
pub mod apply_core;
pub(crate) mod auto_pack;
mod bridge_finish;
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

use std::sync::OnceLock;

use pqvcs_keystore::KeyStore;

pub use self::bridge_finish::{
    finish, finish_sync_with_context, finish_with_context, has_colocated_git,
};
pub use crate::bridge_context::BridgeContext;
use crate::error::CliError;
use crate::git::import::ImportSummary;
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
