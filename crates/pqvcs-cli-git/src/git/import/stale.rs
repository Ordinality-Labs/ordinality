//! Read-only detection of colocated Git drift from the last recorded sync point.

use std::collections::{HashMap, HashSet};

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitObjectType, GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;

use super::fast_files::{
    fast_files_state_with_mapping, resolve_fast_state, state_is_stale, FastFilesRead,
};
use super::ref_state_cache;
use super::{head_commit, load, sync_refs};
use crate::git::colocate;
use crate::git::config::{self, FoundGitConfig};
use crate::git::mapping::{self, Mapping};
use crate::git::refs::GitState;
use crate::git::tag_oid_cache::TagOidCache;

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
            .unwrap_or_else(|_| view.default_working_copy());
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

pub(super) fn tag_objects_match_state(
    repo: &Repo,
    idx: &OpIndex,
    state: &GitState,
    allow_write: bool,
) -> bool {
    let has_tag_refs = state
        .refs
        .keys()
        .any(|name| name.starts_with(b"refs/tags/"));
    if state.raw_tag_oids.is_empty() && !has_tag_refs {
        return true;
    }
    let Some(view_id) = idx.current_view() else {
        return state.raw_tag_oids.is_empty();
    };
    let Ok(view) = super::load::<View>(repo.store(), view_id) else {
        return false;
    };
    if state.raw_tag_oids.is_empty() && view.tag_objects().is_empty() {
        return true;
    }

    let mut tag_oid_cache = TagOidCache::load(repo);
    let mut raw_misses: Vec<(&ObjectId, &GitId)> = Vec::new();
    let mut demotion_misses: Vec<(&ObjectId, ObjectFormat)> = Vec::new();

    for (ref_name, raw_git_id) in &state.raw_tag_oids {
        let Some(tag_name) = ref_name.strip_prefix(b"refs/tags/") else {
            continue;
        };
        let Some(tag_obj_id) = view.tag_object(tag_name) else {
            return false;
        };
        if let Some(cached) = tag_oid_cache.get(tag_obj_id, raw_git_id.format()) {
            if cached.raw_tag_git_id.as_ref() != Some(raw_git_id) {
                return false;
            }
        } else {
            raw_misses.push((tag_obj_id, raw_git_id));
        }
    }

    for (tag_name, tag_obj_id) in view.tag_objects() {
        let mut ref_name = Vec::with_capacity(b"refs/tags/".len().saturating_add(tag_name.len()));
        ref_name.extend_from_slice(b"refs/tags/");
        ref_name.extend_from_slice(tag_name);
        if state.raw_tag_oids.contains_key(&ref_name) {
            continue;
        }
        let Some(ref_git_id) = state.refs.get(&ref_name) else {
            continue;
        };
        let format = ref_git_id.format();
        if let Some(cached) = tag_oid_cache.get(tag_obj_id, format) {
            if cached.has_git_tag_body {
                return false;
            }
        } else {
            demotion_misses.push((tag_obj_id, format));
        }
    }

    if raw_misses.is_empty() && demotion_misses.is_empty() {
        return true;
    }

    let mut seen_ids: HashSet<&ObjectId> =
        HashSet::with_capacity(raw_misses.len().saturating_add(demotion_misses.len()));
    let mut unique_ids: Vec<&ObjectId> =
        Vec::with_capacity(raw_misses.len().saturating_add(demotion_misses.len()));
    for &(tag_obj_id, _) in &raw_misses {
        if seen_ids.insert(tag_obj_id) {
            unique_ids.push(tag_obj_id);
        }
    }
    for &(tag_obj_id, _) in &demotion_misses {
        if seen_ids.insert(tag_obj_id) {
            unique_ids.push(tag_obj_id);
        }
    }

    #[cfg(debug_assertions)]
    crate::git::tag_oid_cache::record_stale_tag_batch_read(unique_ids.len());
    let Ok(blobs) = repo.store().get_batch(&unique_ids) else {
        return false;
    };
    if blobs.len() != unique_ids.len() {
        return false;
    }

    let mut loaded: HashMap<&ObjectId, Tag> = HashMap::with_capacity(unique_ids.len());
    for (tag_obj_id, bytes) in unique_ids.into_iter().zip(blobs) {
        let Ok(tag_obj) = Tag::decode(&bytes) else {
            return false;
        };
        loaded.insert(tag_obj_id, tag_obj);
    }

    let mut matched = true;
    for (tag_obj_id, raw_git_id) in raw_misses {
        let Some(tag_obj) = loaded.get(tag_obj_id) else {
            return false;
        };
        let format = raw_git_id.format();
        if allow_write {
            let entry = TagOidCache::derive(format, tag_obj);
            if entry.raw_tag_git_id.as_ref() != Some(raw_git_id) {
                matched = false;
            }
            tag_oid_cache.insert(tag_obj_id.clone(), format, entry);
        } else {
            let matches_raw = tag_obj.git_tag_body.as_deref().is_some_and(|body| {
                pqvcs_kernel::git::git_object_id(format, GitObjectType::Tag, body) == *raw_git_id
            });
            if !matches_raw {
                return false;
            }
        }
    }

    for (tag_obj_id, format) in demotion_misses {
        let Some(tag_obj) = loaded.get(tag_obj_id) else {
            return false;
        };
        if tag_obj.git_tag_body.is_some() {
            matched = false;
        }
        if allow_write {
            let entry = TagOidCache::derive(format, tag_obj);
            tag_oid_cache.insert(tag_obj_id.clone(), format, entry);
        } else if !matched {
            return false;
        }
    }

    if allow_write {
        tag_oid_cache.save_best_effort(repo);
    }
    matched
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
    if !tag_objects_match_state(repo, idx, state, allow_write) {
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
    if existing_mapping.is_none() && idx.last_git_sync().is_some() {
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
    if let Some(latest_sync_id) = idx.last_git_sync()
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
        &git_dirs,
        bridge.object_format,
        None,
        mapping_ref,
        effective_sync,
    ) {
        FastFilesRead::State { state, .. } => {
            return Ok(state_is_stale(repo, idx, &state, effective_sync));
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
