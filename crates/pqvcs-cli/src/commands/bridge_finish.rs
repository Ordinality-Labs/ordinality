//! Colocated Git export / finish hooks shared by writing commands.

use std::collections::HashSet;

use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::bridge_context::BridgeContext;
use crate::error::CliError;
use crate::git::mapping::{self, Mapping};
use crate::git::sync::ExportSummary;
use crate::git::GitUnavailablePolicy;
use crate::ops::OpIndex;
use crate::repo::Repo;

/// Whether the Bridge runs for this Repository (Requirement 4.8).
pub(super) fn has_colocated_git(repo: &Repo) -> bool {
    crate::git::colocate::is_colocated(repo)
}

pub(super) fn load_object<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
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

/// Same as [`finish`], reusing cached [`Mapping`], [`WcState`], and
/// `bridge_marked` state from `ctx` when still valid.
pub(crate) fn finish_with_context(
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
pub(crate) fn finish_sync_with_context(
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
