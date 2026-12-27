//! Read-only detection of colocated Git drift from the last recorded sync point.

use std::collections::HashSet;

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState};
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;

use super::fast_files::{
    fast_files_state_with_mapping, load_cached_sync_point_with_bridge, resolve_fast_state,
    state_is_stale, FastFilesRead,
};
use super::ref_state_cache;
use super::{head_commit, load, sync_refs};
use crate::bridge_context::{set_mapping_or_sync_point, BridgeContext, BridgeContextGitExt};
use crate::git::binary::Git;
use crate::git::colocate;
use crate::git::config::{self, FoundGitConfig};
use crate::git::mapping::{self, Mapping};
use crate::git::refs::GitState;

pub(super) fn sync_head_commit(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    sync: &GitSyncRecord,
    sync_override: Option<&GitSyncRecord>,
) -> Result<Option<GitId>, CliError> {
    let ws_name = repo.workspace_name().as_bytes();
    let Some(ws_head) = sync.head_for_workspace(ws_name) else {
        return Ok(None);
    };
    let refs = sync_refs(sync);
    if let Some(id) = head_commit(ws_head, &refs) {
        return Ok(Some(id));
    }
    if sync_override.is_none()
        && matches!(ws_head, HeadState::Attached(name) if !refs.contains_key(name))
        && let Some(op) = idx
            .ops()
            .iter()
            .rev()
            .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
    {
        let view: View = load(repo.store(), &op.output_view)?;
        let wc_id = repo
            .workspace_working_copy(&view)
            .unwrap_or(&view.working_copy);
        let working: Change = load(repo.store(), wc_id)?;
        return Ok(working
            .parents
            .first()
            .and_then(|rev| mapping.git_for_revision(rev))
            .cloned());
    }
    Ok(None)
}

pub(super) fn same_state(repo: &Repo, state: &GitState, sync: &GitSyncRecord) -> bool {
    sync.head_for_workspace(repo.workspace_name().as_bytes()) == Some(&state.head)
        && state.refs.len() == sync.refs().len()
        && state
            .refs
            .iter()
            .zip(sync.refs())
            .all(|((name, id), (sync_name, sync_id))| name == sync_name && id == sync_id)
}

fn state_values(state: &GitState) -> Vec<GitId> {
    let mut values: Vec<GitId> = state.refs.values().cloned().collect();
    if let Some(head) = state.head_commit().cloned() {
        values.push(head);
    }
    values.sort();
    values.dedup();
    values
}

pub(super) fn changed_values(
    ws_name: &[u8],
    state: &GitState,
    sync: Option<&GitSyncRecord>,
) -> Vec<GitId> {
    let Some(sync) = sync else {
        return state_values(state);
    };
    let old_refs = sync_refs(sync);
    let mut names: HashSet<&[u8]> = state.refs.keys().map(Vec::as_slice).collect();
    names.extend(old_refs.keys().map(Vec::as_slice));
    let mut values = Vec::new();
    for name in names {
        if state.refs.get(name) != old_refs.get(name)
            && let Some(id) = state.refs.get(name)
        {
            values.push(id.clone());
        }
    }
    let ws_sync_head = sync.head_for_workspace(ws_name);
    let old_head = ws_sync_head.and_then(|head| head_commit(head, &old_refs));
    let new_head = state.head_commit().cloned();
    if ws_sync_head != Some(&state.head) || new_head != old_head {
        values.extend(new_head);
    }
    values.sort();
    values.dedup();
    values
}

pub(super) fn same_state_for_sync(
    repo: &Repo,
    idx: &OpIndex,
    mapping: Option<&Mapping>,
    state: &GitState,
    sync: &GitSyncRecord,
    sync_override: Option<&GitSyncRecord>,
    allow_write: bool,
) -> Result<bool, CliError> {
    if !same_state(repo, state, sync) {
        return Ok(false);
    }
    if state.head_commit.is_some() {
        let loaded;
        let mapping = match mapping {
            Some(mapping) => mapping,
            None => {
                loaded = if allow_write {
                    mapping::load(repo, idx)?
                } else {
                    mapping::load_read_only(repo, idx)?
                };
                &loaded
            }
        };
        let old_head = sync_head_commit(repo, idx, mapping, sync, sync_override)?;
        return Ok(old_head == state.head_commit);
    }
    Ok(true)
}

/// Reports whether colocated Git refs or `HEAD` have drifted from the last
/// recorded sync point and would be imported by `commands::prepare`.
///
/// Strictly read-only: never invokes mutating Git commands or writes to `.ord/`.
/// Returns `Ok(false)` if the repository is not colocated or if Git is
/// unavailable or refuses ownership.
pub fn has_pending_import(repo: &Repo, idx: &OpIndex) -> Result<bool, CliError> {
    has_pending_import_inner(repo, idx, None, None)
}

/// Like [`has_pending_import`], but reuses an already-loaded [`Mapping`]
/// instead of reading `.ord/git/mapping-cache` again.
#[doc(hidden)]
pub fn has_pending_import_with_mapping(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
) -> Result<bool, CliError> {
    has_pending_import_inner(repo, idx, Some(mapping), None)
}

/// Strictly read-only colocated Git drift check that reuses and populates
/// [`BridgeContext`] on the clean fast path.
///
/// Returns `Ok(true)` if Git refs or `HEAD` have drifted from the last sync
/// point, if `.ord/git/config-cache` is missing or stale (so the write path
/// can refresh and persist it), or if Git is unavailable / refuses ownership
/// (so write-path warning behavior remains identical).
pub fn has_pending_import_with_context(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &mut BridgeContext,
) -> Result<bool, CliError> {
    if !ctx.is_colocated(repo) {
        return Ok(false);
    }
    if ctx.git().is_none() || ctx.config().is_none() {
        let Some((git, cfg)) = config::find_warm_cached(repo)? else {
            return Ok(true);
        };
        ctx.set_git(git);
        ctx.set_config(cfg);
    }
    let git_dirs = ctx.resolved_git_dirs(repo)?;
    let bridge_config = ctx.bridge_config(repo)?;
    let mut mapping = ctx.take_mapping(idx);
    let mut cached_sync: Option<GitSyncRecord> = None;
    if mapping.is_none() {
        if idx.git_sync_entries().is_empty() {
            mapping = Some(Mapping::empty());
        } else {
            match load_cached_sync_point_with_bridge(repo, idx, bridge_config)? {
                Some(sync) => cached_sync = Some(sync),
                None => mapping = Some(mapping::load_read_only(repo, idx)?),
            }
        }
    }
    let effective_sync = mapping
        .as_ref()
        .and_then(Mapping::sync_point)
        .or(cached_sync.as_ref());
    let mut fast_state = None;
    let mut fast_fallback = None;
    if let Some(bridge) = bridge_config {
        match fast_files_state_with_mapping(
            repo,
            &git_dirs.git_dir,
            &git_dirs.common_dir,
            bridge.object_format,
            mapping.as_ref(),
            effective_sync,
        ) {
            FastFilesRead::State(state) => {
                if effective_sync.is_some_and(|sync| same_state(repo, &state, sync)) {
                    set_mapping_or_sync_point(ctx, idx, mapping, cached_sync);
                    ctx.set_git_state(state);
                    return Ok(false);
                }
                fast_state = Some((
                    git_dirs.git_dir,
                    git_dirs.common_dir,
                    bridge.object_format,
                    state,
                ));
            }
            FastFilesRead::Fallback {
                git_dir,
                common_dir,
                format,
            } => {
                fast_fallback = Some((git_dir, common_dir, format));
            }
            FastFilesRead::Skipped => {}
        }
    }
    let found = match (ctx.take_git(), ctx.take_config()) {
        (Some(git), Some(cfg)) => Ok(FoundGitConfig::Ready(git, Box::new(cfg))),
        (Some(git), None) => {
            config::read_uncached(&git).map(|cfg| FoundGitConfig::Ready(git, Box::new(cfg)))
        }
        (None, Some(cfg)) => Ok(match Git::find(repo.root()) {
            Ok(git) => FoundGitConfig::Ready(git, Box::new(cfg)),
            Err(unavailable) => FoundGitConfig::Unavailable(unavailable),
        }),
        (None, None) => config::find_and_read_read_only(repo),
    };
    let (git, cfg) = match found {
        Ok(FoundGitConfig::Ready(git, cfg)) => (git, *cfg),
        Ok(FoundGitConfig::Unavailable(_)) | Err(CliError::GitOwnershipRefused(_)) => {
            return Ok(true);
        }
        Err(error) => return Err(error),
    };
    let state = resolve_fast_state(
        &git,
        &cfg,
        mapping.as_ref(),
        effective_sync,
        fast_state,
        fast_fallback,
    )?;
    if let Some(sync) = effective_sync
        && same_state_for_sync(repo, idx, mapping.as_ref(), &state, sync, None, false)?
    {
        set_mapping_or_sync_point(ctx, idx, mapping, cached_sync);
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(state);
        return Ok(false);
    }
    if effective_sync.is_none()
        && state.refs.is_empty()
        && matches!(state.head, HeadState::Unborn(_))
    {
        if let Some(mapping) = mapping {
            ctx.set_mapping(idx, mapping);
        }
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(state);
        return Ok(false);
    }
    Ok(true)
}

fn has_pending_import_inner(
    repo: &Repo,
    idx: &OpIndex,
    existing_mapping: Option<&Mapping>,
    existing_bridge: Option<colocate::BridgeConfig>,
) -> Result<bool, CliError> {
    let bridge = match existing_bridge {
        Some(bridge) => bridge,
        None => match colocate::read_config(repo)? {
            Some(bridge) => bridge,
            None => return Ok(false),
        },
    };
    let git_dirs = colocate::resolve_git_dirs(repo.root())?;
    let mut loaded_mapping: Option<Mapping> = None;
    let mut cached_sync: Option<GitSyncRecord> = None;
    if existing_mapping.is_none() && !idx.git_sync_entries().is_empty() {
        match mapping::load_cached_sync_point_with_format(repo, idx, Some(bridge.object_format))? {
            Some(sync) => cached_sync = Some(sync),
            None => {
                loaded_mapping = Some(mapping::load_read_only_with_format(
                    repo,
                    idx,
                    Some(bridge.object_format),
                )?);
            }
        }
    }
    let mapping_ref = existing_mapping.or(loaded_mapping.as_ref());
    let effective_sync = mapping_ref
        .and_then(Mapping::sync_point)
        .or(cached_sync.as_ref());
    if let Some((_, latest_sync_id)) = idx.git_sync_entries().last()
        && ref_state_cache::validate(
            repo,
            latest_sync_id,
            bridge.object_format,
            &git_dirs.git_dir,
            &git_dirs.common_dir,
        )
    {
        return Ok(false);
    }
    let mut fast_fallback = None;
    match fast_files_state_with_mapping(
        repo,
        &git_dirs.git_dir,
        &git_dirs.common_dir,
        bridge.object_format,
        mapping_ref,
        effective_sync,
    ) {
        FastFilesRead::State(state) => {
            return Ok(state_is_stale(repo, &state, effective_sync));
        }
        FastFilesRead::Fallback {
            git_dir,
            common_dir,
            format,
        } => {
            fast_fallback = Some((git_dir, common_dir, format));
        }
        FastFilesRead::Skipped => {}
    }
    let (git, cfg) = match config::find_and_read_read_only(repo) {
        Ok(FoundGitConfig::Ready(git, cfg)) => (git, *cfg),
        Ok(FoundGitConfig::Unavailable(_)) | Err(CliError::GitOwnershipRefused(_)) => {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let state = resolve_fast_state(&git, &cfg, mapping_ref, effective_sync, None, fast_fallback)?;
    if let Some(sync) = effective_sync
        && same_state_for_sync(repo, idx, mapping_ref, &state, sync, None, false)?
    {
        return Ok(false);
    }
    Ok(!(effective_sync.is_none()
        && state.refs.is_empty()
        && matches!(state.head, HeadState::Unborn(_))))
}

const STALE_GIT_WARNING: &str =
    "colocated Git state has moved since the last sync; run 'ord git sync' to update";

/// Returns a warning message when colocated `.git` `HEAD` or managed refs
/// moved past the last recorded `GitSyncRecord`, without mutating the repo.
pub fn stale_git_warning(repo: &Repo, idx: &OpIndex) -> Option<&'static str> {
    matches!(has_pending_import(repo, idx), Ok(true)).then_some(STALE_GIT_WARNING)
}

/// Like [`stale_git_warning`], reusing an already-read
/// [`BridgeConfig`](colocate::BridgeConfig) and an optional already-loaded
/// [`Mapping`] so callers do not re-read `.ord/git/config` or
/// `.ord/git/mapping-cache`.
pub fn stale_git_warning_with_bridge(
    repo: &Repo,
    idx: &OpIndex,
    mapping: Option<&Mapping>,
    bridge: colocate::BridgeConfig,
) -> Option<&'static str> {
    matches!(
        has_pending_import_inner(repo, idx, mapping, Some(bridge)),
        Ok(true)
    )
    .then_some(STALE_GIT_WARNING)
}

/// Like [`stale_git_warning`], reusing an already-loaded [`Mapping`].
pub fn stale_git_warning_with_mapping(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
) -> Option<&'static str> {
    matches!(
        has_pending_import_with_mapping(repo, idx, mapping),
        Ok(true)
    )
    .then_some(STALE_GIT_WARNING)
}
