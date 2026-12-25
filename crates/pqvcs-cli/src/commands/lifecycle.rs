//! Pre-command preparation lifecycle hooks shared by writing CLI commands.

use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_keystore::KeyStore;

use super::agent;
use crate::bridge_context::BridgeContext;
use crate::error::CliError;
use crate::git::import::ImportSummary;
use crate::git::GitUnavailablePolicy;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc;
use crate::wc::scan::SnapshotReport;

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
    )
    .map(|(_, ctx)| ctx)
}

fn prepare_before_snapshot_with_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &KeyStore,
    resume_policy: ExportResumePolicy,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(ImportSummary, BridgeContext), CliError> {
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
    agent::close_dead_runs(repo, idx, key_store, signer)?;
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
pub(crate) fn prepare_for_status(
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
pub(crate) fn prepare_for_recovery(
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
    )?;
    let report = wc::scan::snapshot_with_context(repo, idx, signer, include, &mut ctx)?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], returning the Git import
/// summary for `ord git sync`.
pub(crate) fn prepare_sync(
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
    )?;
    let snapshot = wc::scan::snapshot_with_context(repo, idx, signer, &[], &mut ctx)?;
    Ok((snapshot, import_summary, ctx))
}
