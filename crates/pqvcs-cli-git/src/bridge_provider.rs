//! [`pqvcs_cli_bridge_api::BridgeProvider`] implementation backed by
//! `pqvcs-cli-git`.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use pqvcs_cli_bridge_api::{
    BridgeContext, BridgeProvider, ColocateAfterInitOutcome, ExportResumePolicy, ExportSummary,
    GitMappingView, GitProofError, GitProofObservation, GitPublicationCapture,
    GitUnavailablePolicy, HookStage, ImportSummary, OrphanGitSnapshot, PreflightGitHandle,
    RehearseGitAccess, SignerKind, StagedSaveExportOutcome, StatusGitObservation,
    StatusSubmoduleItem, VerifyBridgeWalk, WorktreeSetupOutcome,
};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{Config, Repo};
use pqvcs_cli_core::wc::state::{FlatEntries, WcState};
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::{FsStoreBatch, ObjectStore};
use pqvcs_kernel::KernelError;

use crate::bridge_context::{git_wc_rules, git_wc_rules_read_only, BridgeContextGitExt};
use crate::git::colocate;
use crate::git::config::{self, FoundGitConfig};
use crate::git::drift;
use crate::git::import;
use crate::git::index;
use crate::git::mapping::{self, Mapping};
use crate::git::sync;
use crate::hooks;

mod inspect_impl;
mod mutate_impl;
mod pr_impl;
mod proof_impl;
mod rehearse_impl;

#[derive(Debug)]
struct GitBridgeProvider;

static GIT_BRIDGE_PROVIDER: GitBridgeProvider = GitBridgeProvider;

/// Registers `pqvcs-cli-git`'s [`BridgeProvider`] implementation with
/// `pqvcs-cli-bridge-api`. Subsequent calls are harmless no-ops.
pub fn register_bridge_provider() {
    pqvcs_cli_bridge_api::register_bridge_provider(&GIT_BRIDGE_PROVIDER);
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
    working_copy: Option<&Change>,
) -> Result<bool, CliError> {
    let loaded_working;
    let working = match working_copy {
        Some(change) => change,
        None => {
            loaded_working = load_object(repo, repo.workspace_working_copy(view)?)?;
            &loaded_working
        }
    };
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

/// Fast-path check that avoids loading `.ord/git/mapping-cache` or decoding
/// `View`/`Change` when cheap preconditions prove no Git export is needed.
fn can_skip_export_without_mapping(
    repo: &Repo,
    idx: &OpIndex,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<bool, CliError> {
    let Some(ctx_ref) = ctx.as_deref() else {
        return Ok(false);
    };
    if ctx_ref.sync_point(idx).is_none() || ctx_ref.desired_head().is_some() {
        return Ok(false);
    }
    let current_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    let exported_current_view = idx
        .ops()
        .iter()
        .rev()
        .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .is_some_and(|op| op.op_type == op_type::GIT_EXPORT && op.output_view == *current_id);
    if !exported_current_view {
        return Ok(false);
    }
    if ctx.as_deref_mut().is_some_and(|c| c.export_pending(repo)) {
        return Ok(false);
    }
    let wc_state = ctx.as_deref().and_then(BridgeContext::wc_state);
    let bridge_marked = ctx.as_deref().and_then(BridgeContext::bridge_marked);
    Ok(!sync::marks_need_update_with_cache(
        repo,
        wc_state,
        bridge_marked,
    )?)
}

fn load_mapping_with_context(
    repo: &Repo,
    idx: &OpIndex,
    ctx: Option<&mut BridgeContext>,
) -> Result<Mapping, CliError> {
    let config_format = match ctx {
        Some(ctx) => ctx.bridge_config(repo)?.map(|bridge| bridge.object_format),
        None => colocate::read_config(repo)?.map(|bridge| bridge.object_format),
    };
    mapping::load_with_format(repo, idx, config_format)
}

fn export_needed(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<bool, CliError> {
    let has_pending = match ctx.as_deref_mut() {
        Some(ctx) => ctx.export_pending(repo),
        None => sync::has_pending_export(repo),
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
    if sync::marks_need_update_with_cache(repo, wc_state, bridge_marked)? {
        return Ok(true);
    }
    if ctx
        .as_deref()
        .and_then(BridgeContext::desired_head)
        .is_some()
    {
        return Ok(true);
    }
    if let Some((view, working_copy)) = ctx.as_deref().and_then(|c| c.view_change(current_id)) {
        return mapping_lacks_exportable_revision(repo, idx, mapping, view, Some(working_copy));
    }
    let view: View = load_object(repo, current_id)?;
    mapping_lacks_exportable_revision(repo, idx, mapping, &view, None)
}

impl BridgeProvider for GitBridgeProvider {
    fn is_colocated(&self, repo: &Repo, ctx: Option<&mut BridgeContext>) -> bool {
        match ctx {
            Some(ctx) => ctx.is_colocated(repo),
            None => colocate::is_colocated(repo),
        }
    }

    fn git_wc_rules(
        &self,
        repo: &Repo,
        ctx: Option<&mut BridgeContext>,
    ) -> Result<GitWcRules, CliError> {
        git_wc_rules(repo, ctx)
    }

    fn git_wc_rules_read_only(&self, repo: &Repo) -> Result<GitWcRules, CliError> {
        git_wc_rules_read_only(repo)
    }

    fn resume_export(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        ctx: &mut BridgeContext,
        resume_policy: ExportResumePolicy,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<(), CliError> {
        match resume_policy {
            ExportResumePolicy::Strict => {
                sync::resume_export_with_context_and_unavailable_policy(
                    repo,
                    idx,
                    signer,
                    ctx,
                    unavailable_policy,
                )?;
            }
            ExportResumePolicy::AllowRecoverySupersede => {
                sync::resume_export_for_recovery_with_context(repo, idx, signer, ctx)?;
            }
        }
        Ok(())
    }

    fn import_before_snapshot(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        ctx: &mut BridgeContext,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<ImportSummary, CliError> {
        sync::import_before_snapshot_with_context_and_policy(
            repo,
            idx,
            signer,
            ctx,
            unavailable_policy,
        )
    }

    fn finish_with_context(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        mut ctx: Option<&mut BridgeContext>,
    ) -> Result<(), CliError> {
        let colocated = match ctx.as_deref_mut() {
            Some(ctx) => ctx.is_colocated(repo),
            None => colocate::is_colocated(repo),
        };
        if !colocated {
            return Ok(());
        }
        let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
        if cached_mapping.is_none()
            && can_skip_export_without_mapping(repo, idx, ctx.as_deref_mut())?
        {
            return Ok(());
        }
        let mapping = match cached_mapping {
            Some(mapping) => mapping,
            None => load_mapping_with_context(repo, idx, ctx.as_deref_mut())?,
        };
        if export_needed(repo, idx, &mapping, ctx.as_deref_mut())? {
            if let Some(ctx) = ctx.as_deref_mut() {
                ctx.invalidate_export_pending();
            }
            sync::export_with_context(repo, idx, signer, &mapping, ctx.as_deref_mut())?;
            if let Some(ctx) = ctx {
                ctx.invalidate_after_export();
            }
        } else if let Some(ctx) = ctx {
            ctx.set_mapping(idx, mapping);
        }
        Ok(())
    }

    fn finish_sync_with_context(
        &self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        mut ctx: Option<&mut BridgeContext>,
        unavailable_policy: GitUnavailablePolicy,
    ) -> Result<ExportSummary, CliError> {
        let colocated = match ctx.as_deref_mut() {
            Some(ctx) => ctx.is_colocated(repo),
            None => colocate::is_colocated(repo),
        };
        if !colocated {
            return Err(CliError::NotColocated);
        }
        let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
        let mapping = match cached_mapping {
            Some(mapping) => mapping,
            None => load_mapping_with_context(repo, idx, ctx.as_deref_mut())?,
        };
        if let Some(ctx) = ctx.as_deref_mut() {
            ctx.invalidate_export_pending();
        }
        let summary = sync::export_with_context_and_policy(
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

    fn refuse_git_in_progress(&self, repo: &Repo, force: bool) -> Result<(), CliError> {
        if force || !colocate::is_colocated(repo) {
            return Ok(());
        }
        let dot_git = colocate::validate_dot_git(repo.root())?;
        if let Some(operation) = index::in_progress(&dot_git)? {
            return Err(CliError::GitInProgress(operation));
        }
        Ok(())
    }

    fn has_git_in_progress(&self, repo: &Repo) -> Result<bool, CliError> {
        if !colocate::is_colocated(repo) {
            return Ok(false);
        }
        let git_dir = colocate::resolve_git_dirs(repo.root())?.git_dir;
        Ok(index::in_progress(&git_dir)?.is_some())
    }

    fn has_pending_export(&self, repo: &Repo) -> bool {
        sync::has_pending_export(repo)
    }

    fn has_pending_import(&self, repo: &Repo, idx: &OpIndex) -> Result<bool, CliError> {
        import::has_pending_import(repo, idx)
    }

    fn read_colocated_git_editor(&self, repo: &Repo) -> Option<String> {
        if !colocate::is_colocated(repo) {
            return None;
        }
        let Ok(FoundGitConfig::Ready(_, git_config)) = config::find_and_read_read_only(repo) else {
            return None;
        };
        let bytes = git_config.editor?;
        String::from_utf8(bytes).ok()
    }

    fn current_remote_branches(
        &self,
        repo: &Repo,
        store: &dyn ObjectStore,
        idx: &OpIndex,
    ) -> Result<BTreeMap<Vec<u8>, ObjectId>, CliError> {
        let Some(latest_sync_id) = idx.git_syncs().last() else {
            return Ok(BTreeMap::new());
        };
        let latest_sync =
            GitSyncRecord::decode(&store.get(latest_sync_id)?).map_err(KernelError::from)?;
        if !latest_sync
            .refs()
            .iter()
            .any(|(name, _)| drift::remote_branch_for_ref(name).is_some())
        {
            return Ok(BTreeMap::new());
        }
        Ok(mapping::load(repo, idx)?.remote_branches())
    }

    // --- Hooks ---

    fn has_pre_save_hooks(
        &self,
        repo_root: &Path,
        config: &Config,
        colocated: bool,
    ) -> Result<bool, CliError> {
        hooks::has_pre_save_hooks(repo_root, config, colocated)
    }

    fn has_save_hooks(
        &self,
        repo_root: &Path,
        config: &Config,
        colocated: bool,
    ) -> Result<bool, CliError> {
        hooks::has_save_hooks(repo_root, config, colocated)
    }

    fn has_post_save_hooks(&self, repo_root: &Path, config: &Config) -> Result<bool, CliError> {
        hooks::has_post_save_hooks(repo_root, config)
    }

    fn warn_skipped_tracked_hook(&self, repo_root: &Path, config: &Config, stage: HookStage) {
        hooks::warn_skipped_tracked_hook(repo_root, config, stage);
    }

    fn run_pre_save(
        &self,
        repo_root: &Path,
        config: &Config,
        colocated: bool,
        signer_kind: SignerKind,
    ) -> Result<(), CliError> {
        hooks::run_pre_save(repo_root, config, colocated, signer_kind)
    }

    fn run_prepare_commit_msg(
        &self,
        repo_root: &Path,
        config: &Config,
        colocated: bool,
        signer_kind: SignerKind,
        message: &str,
        source: Option<&str>,
    ) -> Result<String, CliError> {
        hooks::run_prepare_commit_msg(repo_root, config, colocated, signer_kind, message, source)
    }

    fn run_commit_msg(
        &self,
        repo_root: &Path,
        config: &Config,
        colocated: bool,
        signer_kind: SignerKind,
        message: &str,
    ) -> Result<String, CliError> {
        hooks::run_commit_msg(repo_root, config, colocated, signer_kind, message)
    }

    fn run_post_save(
        &self,
        repo_root: &Path,
        config: &Config,
        signer_kind: SignerKind,
    ) -> Result<(), CliError> {
        hooks::run_post_save(repo_root, config, signer_kind)
    }

    // --- Proof & staged save ---

    fn try_stage_save_export(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        signer: &dyn SignerProvider,
        batch: &FsStoreBatch,
        next_view: &View,
        wc_state: &WcState,
        bridge: &mut BridgeContext,
    ) -> Result<StagedSaveExportOutcome, CliError> {
        proof_impl::try_stage_save_export(repo, idx, signer, batch, next_view, wc_state, bridge)
    }

    fn observe_git_for_proof(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        bridge: Option<&mut BridgeContext>,
    ) -> Result<GitProofObservation, GitProofError> {
        proof_impl::observe_git_for_proof(repo, idx, bridge)
    }

    fn capture_git_publication(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        before_branch: &[u8],
        before_head: &[u8],
        ordinal_head: &[u8; 48],
        bridge: Option<&mut BridgeContext>,
    ) -> Result<GitPublicationCapture, GitProofError> {
        proof_impl::capture_git_publication(
            repo,
            idx,
            before_branch,
            before_head,
            ordinal_head,
            bridge,
        )
    }

    // --- Rehearse & PR / forge remotes ---

    fn open_rehearse_git(&self, repo: &Repo) -> RehearseGitAccess {
        rehearse_impl::open_rehearse_git(repo)
    }

    fn resolve_push_remote(&self, repo: &Repo, explicit: Option<&str>) -> Result<String, CliError> {
        rehearse_impl::resolve_push_remote(repo, explicit)
    }

    fn current_attached_branch(&self, repo: &Repo) -> Result<Option<String>, CliError> {
        rehearse_impl::current_attached_branch(repo)
    }

    fn resolve_remote_trunk(&self, repo: &Repo, remote: &str) -> Result<Option<String>, CliError> {
        rehearse_impl::resolve_remote_trunk(repo, remote)
    }

    fn git_remote_url(&self, repo: &Repo, remote: &str) -> Result<String, CliError> {
        rehearse_impl::git_remote_url(repo, remote)
    }

    fn git_rev_parse_branch_head(
        &self,
        repo: &Repo,
        branch: &str,
    ) -> Result<Option<String>, CliError> {
        rehearse_impl::git_rev_parse_branch_head(repo, branch)
    }

    fn collect_stack_branches(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        remote: &str,
        include_trunk: bool,
    ) -> Result<Vec<String>, CliError> {
        rehearse_impl::collect_stack_branches(repo, idx, remote, include_trunk)
    }

    fn git_push_branches(
        &self,
        repo_root: &Path,
        remote: &str,
        branches: &[String],
    ) -> Result<(), CliError> {
        rehearse_impl::git_push_branches(repo_root, remote, branches)
    }

    fn branches_needing_export(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        branches: &[String],
    ) -> Result<Vec<String>, CliError> {
        pr_impl::branches_needing_export(repo, idx, branches)
    }

    fn git_fetch_prune(
        &self,
        repo_root: &Path,
        remote: &str,
        branch: &str,
    ) -> Result<(), CliError> {
        pr_impl::git_fetch_prune(repo_root, remote, branch)
    }

    fn git_fast_forward_local_trunk(&self, repo_root: &Path, remote: &str, trunk: &str) {
        pr_impl::git_fast_forward_local_trunk(repo_root, remote, trunk);
    }

    // --- Mutate (`init`, `workspace`) ---

    fn preflight_init(&self, root: &Path) -> Result<Option<Box<dyn PreflightGitHandle>>, CliError> {
        mutate_impl::preflight_init(root)
    }

    fn colocate_after_init(
        &self,
        repo: &Repo,
        preflight: Option<Box<dyn PreflightGitHandle>>,
        ctx: &mut BridgeContext,
    ) -> Result<ColocateAfterInitOutcome, CliError> {
        mutate_impl::colocate_after_init(repo, preflight, ctx)
    }

    fn format_colocation_interop_notices(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        ctx: &BridgeContext,
    ) -> Result<String, CliError> {
        mutate_impl::format_colocation_interop_notices(repo, idx, ctx)
    }

    fn attach_or_create_git_worktree(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        ws_root: &Path,
        base_rev: Option<&ObjectId>,
    ) -> Result<WorktreeSetupOutcome, CliError> {
        mutate_impl::attach_or_create_git_worktree(repo, idx, ws_root, base_rev)
    }

    fn remove_git_worktree(&self, primary_root: &Path, ws_root: &Path) {
        mutate_impl::remove_git_worktree(primary_root, ws_root);
    }

    fn observe_branch_upstreams(
        &self,
        repo: &Repo,
    ) -> std::collections::HashMap<Vec<u8>, pqvcs_cli_bridge_api::inspect::StatusUpstream> {
        mutate_impl::observe_branch_upstreams(repo)
    }

    // --- Inspect (`status`, `log`, `file`, `who`, `doctor`, `orphan`, `verify`) ---

    fn read_colocate_object_format(&self, repo: &Repo) -> Result<Option<ObjectFormat>, CliError> {
        inspect_impl::read_colocate_object_format(repo)
    }

    fn stale_git_warning(&self, repo: &Repo, idx: &OpIndex) -> Option<&'static str> {
        inspect_impl::stale_git_warning(repo, idx)
    }

    fn stale_git_warning_with_mapping(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        mapping: Option<&dyn GitMappingView>,
        format: ObjectFormat,
    ) -> Option<&'static str> {
        inspect_impl::stale_git_warning_with_mapping(repo, idx, mapping, format)
    }

    fn load_mapping_read_only(
        &self,
        repo: &Repo,
        store: &dyn ObjectStore,
        idx: &OpIndex,
        config_format: Option<Option<ObjectFormat>>,
    ) -> Result<Box<dyn GitMappingView>, CliError> {
        inspect_impl::load_mapping_read_only(repo, store, idx, config_format)
    }

    fn load_mapping_and_git_operations(
        &self,
        repo: &Repo,
        store: &dyn ObjectStore,
        idx: &OpIndex,
    ) -> Result<pqvcs_cli_bridge_api::inspect::GitMappingAndOps, CliError> {
        inspect_impl::load_mapping_and_git_operations(repo, store, idx)
    }

    fn observe_status_git(
        &self,
        repo: &Repo,
        idx: &OpIndex,
        ctx: &mut BridgeContext,
    ) -> Result<Option<StatusGitObservation>, CliError> {
        inspect_impl::observe_status_git(repo, idx, ctx)
    }

    fn status_submodule_report(
        &self,
        store: &dyn ObjectStore,
        repo_root: &Path,
        entries: &FlatEntries,
    ) -> Result<Vec<StatusSubmoduleItem>, CliError> {
        inspect_impl::status_submodule_report(store, repo_root, entries)
    }

    fn find_git_version(&self, dir: &Path) -> Result<String, String> {
        inspect_impl::find_git_version(dir)
    }

    fn validate_dot_git_dir(&self, root: &Path) -> Result<PathBuf, CliError> {
        inspect_impl::validate_dot_git_dir(root)
    }

    fn orphan_git_snapshot(
        &self,
        repo: &Repo,
        idx: &OpIndex,
    ) -> Result<OrphanGitSnapshot, CliError> {
        inspect_impl::orphan_git_snapshot(repo, idx)
    }

    fn verify_git_bridge(
        &self,
        repo: &Repo,
        walk: &VerifyBridgeWalk<'_>,
    ) -> Result<Option<(usize, String)>, CliError> {
        inspect_impl::verify_git_bridge(repo, walk)
    }
}
