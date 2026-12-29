//! Pre-save hook change computation for `ord save`.

use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::super::file_diff::hunk_select::{materialize_selected_tree, HunkSelection};
use super::super::integrate::load_change;
use super::super::RunContext;
use super::paths::{build_scoped_tree, paths_for_repo};
use super::{empty_tree_id, SaveArgs};
use crate::error::CliError;
use crate::helpers::load_view;
use crate::keys::{ensure_key_store_outside_repo, VerifiedKeyStore};
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

/// Computes optional `PreSaveChanges` from already-computed trees when pre-save
/// hooks are active and `--no-verify` was not passed.
pub(super) fn pre_save_changes_for_trees(
    repo: &Repo,
    store: &dyn ObjectStore,
    base_tree: &ObjectId,
    candidate_tree: &ObjectId,
    empty_tree: &ObjectId,
    colocated: bool,
    no_verify: bool,
) -> Result<Option<crate::hooks::PreSaveChanges>, CliError> {
    if no_verify || !crate::hooks::has_pre_save_hooks(repo.root(), repo.config(), colocated)? {
        return Ok(None);
    }
    let need_staged = colocated && repo.config().git_pre_commit_enabled();
    Ok(Some(crate::hooks::PreSaveChanges::from_tree_diff(
        store,
        Some(base_tree),
        candidate_tree,
        empty_tree,
        need_staged,
    )?))
}

/// Computes optional `PreSaveChanges` for the non-editor save path when
/// pre-save hooks are active.
pub(super) fn maybe_compute_pre_save_changes(
    repo: &Repo,
    ctx: &RunContext,
    args: &SaveArgs,
    hunk_selection: Option<&HunkSelection>,
    colocated: bool,
) -> Result<Option<crate::hooks::PreSaveChanges>, CliError> {
    if !crate::hooks::has_pre_save_hooks(repo.root(), repo.config(), colocated)? {
        return Ok(None);
    }
    compute_pre_save_changes(repo, ctx, args, hunk_selection, colocated).map(Some)
}

/// Computes the candidate save tree diff against the base tree using a
/// read-only overlay store so `pre-save` hooks receive `ORD_CHANGED_FILES_FILE`
/// and (in colocated repos) a synthetic temporary `GIT_INDEX_FILE` before any
/// write lock is held or `.ord/` mutation occurs.
fn compute_pre_save_changes(
    repo: &Repo,
    ctx: &RunContext,
    args: &SaveArgs,
    hunk_selection: Option<&HunkSelection>,
    colocated: bool,
) -> Result<crate::hooks::PreSaveChanges, CliError> {
    let idx = super::super::open_index_read_only(repo)?;
    let view_id = idx.current_view().cloned();
    let include = paths_for_repo(repo, ctx.work_dir(), &args.include)?;
    let save_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = crate::wc::scan::scan_revision_with_store(repo, &idx, &include, &overlay)?;

    let current = match &scan.changed {
        Some((_, snap_rev)) => load_change(&overlay, snap_rev)?,
        None => {
            let view_id = view_id.ok_or(KernelError::InvalidParams(
                "save needs the init operation first",
            ))?;
            let view = load_view(&overlay, &view_id)?;
            load_change(&overlay, repo.workspace_working_copy(&view)?)?
        }
    };
    let empty_tree = empty_tree_id(repo)?;
    let base_tree = if args.amend {
        let prev_rev = current.parents.first().ok_or(KernelError::InvalidParams(
            "cannot amend: no parent revision (@-) to amend",
        ))?;
        load_change(&overlay, prev_rev)?.tree
    } else {
        match current.parents.first() {
            Some(parent) => load_change(&overlay, parent)?.tree,
            None => empty_tree.clone(),
        }
    };
    let candidate_tree = if let Some(sel) = hunk_selection {
        let mut cache = TreeCache::new(&overlay);
        cache.load_local_stats(repo);
        materialize_selected_tree(&mut cache, &overlay, repo.config().hash, &base_tree, sel)?
    } else {
        build_scoped_tree(repo, &overlay, &base_tree, &current.tree, &save_paths)?
    };
    let need_staged = colocated && repo.config().git_pre_commit_enabled();
    crate::hooks::PreSaveChanges::from_tree_diff(
        &overlay,
        Some(&base_tree),
        &candidate_tree,
        &empty_tree,
        need_staged,
    )
}

pub(super) fn resolve_signer_kind<'a>(
    ctx: &RunContext,
    repo: &Repo,
    key_store: &'a KeyStore,
) -> Result<(crate::hooks::SignerKind, VerifiedKeyStore<'a>), CliError> {
    resolve_signer_kind_with_cached(ctx, repo, key_store, None)
}

pub(super) fn resolve_signer_kind_with_cached<'a>(
    ctx: &RunContext,
    repo: &Repo,
    key_store: &'a KeyStore,
    cached: Option<VerifiedKeyStore<'a>>,
) -> Result<(crate::hooks::SignerKind, VerifiedKeyStore<'a>), CliError> {
    use crate::hooks::SignerKind;
    let verified = match cached {
        Some(verified) => {
            verified.ensure_for_repo(repo.root())?;
            verified
        }
        None => ensure_key_store_outside_repo(repo.root(), key_store)?,
    };
    let signer = ctx.lazy_signer_from_verified(repo, verified.clone(), SystemClock.now())?;
    let kind = if signer.is_agent() {
        SignerKind::Agent
    } else {
        SignerKind::Device
    };
    Ok((kind, verified))
}

pub(super) fn run_post_save_hooks(
    ctx: &RunContext,
    repo_root: &std::path::Path,
    config: &crate::repo::Config,
    signer_kind: crate::hooks::SignerKind,
) {
    match crate::hooks::has_post_save_hooks(repo_root, config) {
        Ok(true) => {
            if let Err(err) = crate::hooks::run_post_save(repo_root, config, signer_kind) {
                ctx.write_warning(&err.to_string());
            }
        }
        Ok(false) => {
            crate::hooks::warn_skipped_tracked_hook(
                repo_root,
                config,
                crate::hooks::HookStage::PostSave,
            );
        }
        Err(err) => {
            ctx.write_warning(&err.to_string());
        }
    }
}
