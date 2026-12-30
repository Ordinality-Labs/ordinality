//! Staged colocated Git import handle and post-commit finalization.

use pqvcs_cli_bridge_api::{
    BridgeContext, GitUnavailablePolicy, ImportSummary, StagedImport, StagedImportCommit,
    StagedImportOutcome,
};
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::drift::Parked;
use super::super::refs::GitState;
use super::{copy_state, head, print_parked, ref_state_cache, stage_import_impl, ImportOutcome};
use crate::bridge_context::BridgeContextGitExt;

pub(super) struct StagedImportData {
    pub(super) view: View,
    pub(super) view_id: ObjectId,
    pub(super) sync_id: ObjectId,
    pub(super) wc_state: Option<WcState>,
    pub(super) summary: ImportSummary,
    pub(super) observed: GitState,
    pub(super) parked: Vec<Parked>,
    pub(super) adopted_git_head: bool,
    pub(super) git: Git,
    pub(super) cfg: GitConfig,
}

pub(super) enum StageImportResult {
    NotColocated,
    Unavailable,
    AlreadySynced(GitState),
    Staged(Box<StagedImportData>),
}

#[derive(Debug)]
struct GitStagedImportCommit {
    view: View,
    observed: GitState,
    parked: Vec<Parked>,
    adopted_git_head: bool,
    git: Git,
    cfg: GitConfig,
}

impl StagedImportCommit for GitStagedImportCommit {
    fn finish_after_commit(
        self: Box<Self>,
        repo: &Repo,
        idx: &OpIndex,
        import_op_id: &ObjectId,
        ctx: &mut BridgeContext,
    ) -> Result<(), CliError> {
        finish_import_side_effects(
            repo,
            idx,
            import_op_id,
            &self.view,
            &self.observed,
            &self.parked,
            self.adopted_git_head,
            None,
            self.git,
            self.cfg,
            true,
            Some(ctx),
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finish_import_side_effects(
    repo: &Repo,
    idx: &OpIndex,
    op_id: &ObjectId,
    view: &View,
    observed: &GitState,
    parked: &[Parked],
    adopted_git_head: bool,
    wc_state: Option<WcState>,
    git: Git,
    cfg: GitConfig,
    reconcile_and_refresh: bool,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<(), CliError> {
    if reconcile_and_refresh {
        head::reconcile_local_head_after_import(
            repo,
            op_id,
            &observed.head,
            view,
            adopted_git_head,
        )?;
    }
    if let Some(wc_state) = wc_state {
        wc_state.save(repo)?;
        if let Some(ctx) = ctx.as_deref_mut() {
            ctx.set_wc_state(wc_state);
        }
    }
    for entry in parked {
        print_parked(repo, entry)?;
    }
    if reconcile_and_refresh {
        ref_state_cache::refresh_after_write(
            repo,
            idx,
            git.git_dir(),
            git.common_dir(),
            cfg.object_format,
            Some(&observed.raw_tag_oids),
        );
    }
    if let Some(ctx) = ctx {
        ctx.invalidate_mapping();
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(copy_state(observed));
    }
    Ok(())
}

pub(super) fn into_bridge_staged(data: StagedImportData, ctx: &mut BridgeContext) -> StagedImport {
    // Seed `git` and `cfg` in `ctx` so `git_wc_rules` during the immediately
    // following working-copy scan reuses them without re-spawning Git.
    ctx.set_git(data.git.clone());
    ctx.set_config(data.cfg.clone());
    let commit = GitStagedImportCommit {
        view: data.view.clone(),
        observed: data.observed,
        parked: data.parked,
        adopted_git_head: data.adopted_git_head,
        git: data.git,
        cfg: data.cfg,
    };
    StagedImport::new(
        data.view,
        data.view_id,
        data.sync_id,
        data.wc_state,
        data.summary,
        Box::new(commit),
    )
}

pub(super) fn import_impl(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    baseline: Option<&GitSyncRecord>,
    publish: Option<&GitSyncRecord>,
    mut ctx: Option<&mut BridgeContext>,
    policy: GitUnavailablePolicy,
) -> Result<ImportOutcome, CliError> {
    let batch = repo.store().batch();
    let data = match stage_import_impl(
        repo,
        idx,
        &batch,
        baseline,
        publish,
        ctx.as_deref_mut(),
        policy,
    )? {
        StageImportResult::NotColocated => return Ok(ImportOutcome::NotColocated),
        StageImportResult::Unavailable => return Ok(ImportOutcome::Unavailable),
        StageImportResult::AlreadySynced(state) => {
            return Ok(ImportOutcome::Synced(state, ImportSummary::default()));
        }
        StageImportResult::Staged(data) => *data,
    };
    batch.finish()?;
    let op_id = record(
        repo,
        idx,
        signer.resolve()?,
        op_type::GIT_IMPORT,
        &data.view,
        std::slice::from_ref(&data.sync_id),
        None,
    )?;
    finish_import_side_effects(
        repo,
        idx,
        &op_id,
        &data.view,
        &data.observed,
        &data.parked,
        data.adopted_git_head,
        data.wc_state,
        data.git,
        data.cfg,
        publish.is_none() && baseline.is_none(),
        ctx,
    )?;
    Ok(ImportOutcome::Synced(data.observed, data.summary))
}

pub(crate) fn stage_import_with_context_and_policy(
    repo: &Repo,
    idx: &OpIndex,
    object_store: &dyn ObjectStore,
    ctx: &mut BridgeContext,
    policy: GitUnavailablePolicy,
) -> Result<StagedImportOutcome, CliError> {
    match stage_import_impl(repo, idx, object_store, None, None, Some(ctx), policy)? {
        StageImportResult::NotColocated | StageImportResult::AlreadySynced(_) => {
            Ok(StagedImportOutcome::NoOp(ImportSummary::default()))
        }
        StageImportResult::Unavailable => Ok(StagedImportOutcome::NoOp(ImportSummary {
            unavailable: true,
            ..ImportSummary::default()
        })),
        StageImportResult::Staged(data) => Ok(StagedImportOutcome::Staged(Box::new(
            into_bridge_staged(*data, ctx),
        ))),
    }
}

/// Imports against a transient recovery baseline; the baseline only decides
/// which Git values count as drift while the recorded Sync_Point stays actual.
pub(crate) fn import_with_baseline(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    baseline: Option<&GitSyncRecord>,
    ctx: Option<&mut BridgeContext>,
) -> Result<(), CliError> {
    import_impl(
        repo,
        idx,
        signer,
        baseline,
        None,
        ctx,
        GitUnavailablePolicy::WarnAndContinue,
    )?;
    Ok(())
}
