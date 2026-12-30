use std::collections::HashSet;

use pqvcs_cli_core::wc::portable::{fold_key, NameFolding};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::colocate::ResolvedGitDirs;
use super::super::refs::files_name_folding;
use super::super::MAX_GIT_CONFIG_BYTES;
use super::stale::tag_objects_match_state;
use super::{
    config, refs, same_state, CliError, Git, GitConfig, GitState, GitSyncRecord, HeadState,
    Mapping, ObjectFormat, OpIndex, RefStorage, Repo,
};

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum FastFilesRead {
    State {
        state: GitState,
        ignorecase: Option<bool>,
    },
    Fallback {
        git_dir: std::path::PathBuf,
        common_dir: std::path::PathBuf,
        format: ObjectFormat,
    },
    Skipped,
}

fn config_looks_like_files_backend(common_dir: &std::path::Path) -> bool {
    if common_dir.join("reftable").exists() {
        return false;
    }
    let Ok(BoundedFile::Bytes(config)) =
        read_bounded(&common_dir.join("config"), MAX_GIT_CONFIG_BYTES)
    else {
        return false;
    };
    let lower = config.to_ascii_lowercase();
    !(lower
        .windows(b"refstorage".len())
        .any(|w| w == b"refstorage")
        && lower.windows(b"reftable".len()).any(|w| w == b"reftable"))
}

/// Returns `true` when `state` (scanned with `ignorecase = false`) is
/// guaranteed to be identical under `ignorecase = true`: no two refs fold to
/// the same case-folded key, and an unborn symbolic `HEAD` has no case-folded
/// match in `state.refs`.
fn state_is_ignorecase_invariant(state: &GitState) -> bool {
    let mut folded = HashSet::with_capacity(state.refs.len());
    for name in state.refs.keys() {
        if !folded.insert(fold_key(name)) {
            return false;
        }
    }
    if let HeadState::Unborn(target) = &state.head
        && folded.contains(&fold_key(target))
    {
        return false;
    }
    true
}

#[doc(hidden)]
pub fn fast_files_state_with_mapping(
    repo: &Repo,
    git_dirs: &ResolvedGitDirs,
    format: pqvcs_kernel::git::ObjectFormat,
    cached_config: Option<&GitConfig>,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
) -> FastFilesRead {
    let loaded_config;
    let authoritative_cfg = match cached_config {
        Some(cfg) => Some(cfg),
        None => match config::read_cached_config_after_dot_git_check(repo, git_dirs) {
            Ok(Some((cfg, _hint))) => {
                loaded_config = cfg;
                Some(&loaded_config)
            }
            Ok(None) => None,
            Err(_) => return FastFilesRead::Skipped,
        },
    };
    // Folding follows the authoritative Git config: a `core.ignorecase` /
    // normalization setting that disagrees with Ord's config must not change how
    // the fast scan matches ref names, or it would disagree with the slow path.
    let folding = authoritative_cfg.map_or_else(NameFolding::default, files_name_folding);
    let ignorecase = match authoritative_cfg {
        Some(cfg) => {
            if !matches!(cfg.ref_storage, RefStorage::Files) || cfg.object_format != format {
                return FastFilesRead::Skipped;
            }
            Some(cfg.ignorecase)
        }
        None => {
            if !config_looks_like_files_backend(&git_dirs.common_dir) {
                return FastFilesRead::Skipped;
            }
            None
        }
    };
    match refs::read_files_state_fast(
        &git_dirs.git_dir,
        &git_dirs.common_dir,
        format,
        folding,
        mapping,
        sync_point,
    ) {
        Ok(Some(state)) => {
            if ignorecase.is_none() && !state_is_ignorecase_invariant(&state) {
                return FastFilesRead::Skipped;
            }
            FastFilesRead::State { state, ignorecase }
        }
        Ok(None) => FastFilesRead::Fallback {
            git_dir: git_dirs.git_dir.clone(),
            common_dir: git_dirs.common_dir.clone(),
            format,
        },
        Err(_) => FastFilesRead::Skipped,
    }
}

pub(super) fn same_git_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    a == b
        || std::fs::canonicalize(a)
            .ok()
            .zip(std::fs::canonicalize(b).ok())
            .is_some_and(|(ca, cb)| ca == cb)
}

pub(super) fn resolve_fast_state(
    git: &Git,
    cfg: &GitConfig,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
    fast_state: Option<FastStateEntry>,
    fast_fallback: Option<FastFallbackEntry>,
) -> Result<GitState, CliError> {
    let state = match fast_state {
        Some((git_dir, common_dir, format, fast_ignorecase, state))
            if matches!(cfg.ref_storage, RefStorage::Files)
                && format == cfg.object_format
                && fast_ignorecase.is_none_or(|flag| flag == cfg.ignorecase)
                && same_git_dir(git.git_dir(), &git_dir)
                && same_git_dir(git.common_dir(), &common_dir) =>
        {
            state
        }
        _ if matches!(cfg.ref_storage, RefStorage::Files)
            && fast_fallback
                .as_ref()
                .is_some_and(|(git_dir, common_dir, format)| {
                    cfg.object_format == *format
                        && same_git_dir(git.git_dir(), git_dir)
                        && same_git_dir(git.common_dir(), common_dir)
                }) =>
        {
            refs::read_state_fallback(git.git_dir(), cfg, git)?
        }
        _ => refs::read_state_with_known_commits(git.git_dir(), cfg, git, mapping, sync_point)?,
    };
    super::super::tag::warn_skipped_non_commit_tags(&state.skipped_non_commit_tags);
    Ok(state)
}

pub(super) fn state_is_stale(
    repo: &Repo,
    idx: &OpIndex,
    state: &GitState,
    sync: Option<&GitSyncRecord>,
) -> bool {
    if let Some(sync) = sync {
        !same_state(repo, state, sync) || !tag_objects_match_state(repo, idx, state)
    } else {
        !(state.refs.is_empty() && matches!(state.head, HeadState::Unborn(_)))
    }
}

pub(super) fn copy_state(state: &GitState) -> GitState {
    GitState {
        head: state.head.clone(),
        head_commit: state.head_commit.clone(),
        refs: state.refs.clone(),
        raw_tag_oids: state.raw_tag_oids.clone(),
        skipped_non_commit_tags: state.skipped_non_commit_tags.clone(),
    }
}

pub(super) fn load_mapping_with_bridge(
    repo: &Repo,
    idx: &OpIndex,
    bridge_config: Option<super::super::colocate::BridgeConfig>,
) -> Result<Mapping, CliError> {
    match bridge_config {
        Some(bridge) => {
            super::super::mapping::load_with_format(repo, idx, Some(bridge.object_format))
        }
        None => super::super::mapping::load(repo, idx),
    }
}

pub(super) fn load_cached_sync_point_with_bridge(
    repo: &Repo,
    idx: &OpIndex,
    bridge_config: Option<super::super::colocate::BridgeConfig>,
) -> Result<Option<GitSyncRecord>, CliError> {
    match bridge_config {
        Some(bridge) => super::super::mapping::load_cached_sync_point_with_format(
            repo,
            idx,
            Some(bridge.object_format),
        ),
        None => super::super::mapping::load_cached_sync_point(repo, idx),
    }
}

pub(super) type FastStateEntry = (
    std::path::PathBuf,
    std::path::PathBuf,
    ObjectFormat,
    Option<bool>,
    GitState,
);
pub(super) type FastFallbackEntry = (std::path::PathBuf, std::path::PathBuf, ObjectFormat);

pub(super) enum FastImportAttempt {
    Synced(GitState),
    Continue {
        state: Option<FastStateEntry>,
        fallback: Option<FastFallbackEntry>,
    },
}

#[allow(clippy::too_many_arguments)]
pub(super) fn try_fast_import(
    repo: &Repo,
    idx: &OpIndex,
    git_dirs: ResolvedGitDirs,
    format: ObjectFormat,
    has_publish: bool,
    cached_config: Option<&GitConfig>,
    mapping: Option<&Mapping>,
    effective_sync: Option<&GitSyncRecord>,
) -> FastImportAttempt {
    if !has_publish
        && let Some(sync) = effective_sync
        && let Some((_, latest_sync_id)) = idx.git_sync_entries().last()
        && let Some(raw_tag_oids) = super::ref_state_cache::validate_with_raw_tags(
            repo,
            latest_sync_id,
            format,
            &git_dirs.git_dir,
            &git_dirs.common_dir,
        )
        && let Some(state) = super::super::sync::state::state_from_sync_with_raw_tags(
            repo.workspace_name().as_bytes(),
            sync,
            raw_tag_oids,
        )
    {
        return FastImportAttempt::Synced(state);
    }
    match fast_files_state_with_mapping(
        repo,
        &git_dirs,
        format,
        cached_config,
        mapping,
        effective_sync,
    ) {
        FastFilesRead::State { state, ignorecase } => {
            if state.raw_tag_oids.is_empty()
                && effective_sync.is_some_and(|sync| same_state(repo, &state, sync))
                && tag_objects_match_state(repo, idx, &state)
            {
                if !has_publish {
                    super::ref_state_cache::refresh_after_write(
                        repo,
                        idx,
                        &git_dirs.git_dir,
                        &git_dirs.common_dir,
                        format,
                        Some(&state.raw_tag_oids),
                    );
                }
                return FastImportAttempt::Synced(state);
            }
            FastImportAttempt::Continue {
                state: Some((
                    git_dirs.git_dir,
                    git_dirs.common_dir,
                    format,
                    ignorecase,
                    state,
                )),
                fallback: None,
            }
        }
        FastFilesRead::Fallback {
            git_dir,
            common_dir,
            format,
        } => FastImportAttempt::Continue {
            state: None,
            fallback: Some((git_dir, common_dir, format)),
        },
        FastFilesRead::Skipped => FastImportAttempt::Continue {
            state: None,
            fallback: None,
        },
    }
}

/// Resolves colocated [`GitState`] for read-only status observation without
/// writing or refreshing `.ord/git/ref-state-cache`.
///
/// Validates `.ord/git/ref-state-cache` in O(D) directory `stat` calls when
/// using the files ref backend and reconstructs `GitState` from the cached
/// `GitSyncRecord` on a hit; falls back to `refs::read_state_with_mapping` on
/// any miss, corrupt cache, `reftable` config, or missing sync point / head.
#[doc(hidden)]
pub fn observe_git_state(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    config: &GitConfig,
    bridge: &mut crate::bridge_context::BridgeContext,
    git_dirs: &super::super::colocate::ResolvedGitDirs,
) -> Result<GitState, CliError> {
    use crate::bridge_context::BridgeContextGitExt;

    if matches!(config.ref_storage, RefStorage::Files)
        && let Ok(Some(bridge_cfg)) = bridge.bridge_config(repo)
        && let Some((_, latest_sync_id)) = idx.git_sync_entries().last()
        && let Some(raw_tag_oids) = super::ref_state_cache::validate_with_raw_tags(
            repo,
            latest_sync_id,
            bridge_cfg.object_format,
            &git_dirs.git_dir,
            &git_dirs.common_dir,
        )
    {
        let loaded_sync = if bridge.sync_point(idx).is_some() {
            None
        } else {
            super::super::mapping::load_cached_sync_point_with_format(
                repo,
                idx,
                Some(bridge_cfg.object_format),
            )?
        };
        if let Some(sync) = bridge.sync_point(idx).or(loaded_sync.as_ref())
            && let Some(state) = super::super::sync::state::state_from_sync_with_raw_tags(
                repo.workspace_name().as_bytes(),
                sync,
                raw_tag_oids,
            )
        {
            if let Some(sync) = loaded_sync {
                bridge.set_sync_point(idx, sync);
            }
            bridge.set_git_state(state.clone());
            return Ok(state);
        }
    }
    if bridge.mapping(idx).is_none() {
        let loaded = super::super::mapping::load(repo, idx)?;
        bridge.set_mapping(idx, loaded);
    }
    let state = refs::read_state_with_mapping(git.git_dir(), config, git, bridge.mapping(idx))?;
    bridge.set_git_state(state.clone());
    Ok(state)
}

#[cfg(test)]
mod tests;
