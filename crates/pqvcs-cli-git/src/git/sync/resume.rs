//! Resuming interrupted Git exports and pending Git index updates.

use std::collections::BTreeSet;

use pqvcs_kernel::git::{GitId, GitObjectType, GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;

use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::objects::{check_object_type, CatFile, CatFileCheck};
use super::super::refs::{GitState, HeadUpdate, RefUpdate};
use super::super::{index, refs, GitUnavailablePolicy};
use super::{
    apply_refs_and_head, before_raw_ref, copy_state, detect_interference_for_workspace,
    export_operation_sync, head_commit, head_matches_before_during_recovery,
    import_interference_if_needed, load, marker_observed_state, marker_path, parse_marker,
    perform_index_update_with_barrier, planned_interference, planned_raw_ref, print_warning,
    record_export_operation, remove_marker, resolve_git_and_config, same_git_state,
    state_from_sync, sync_ref_map, write_marker, Interference, Marker,
};
use crate::bridge_context::BridgeContextGitExt;

#[doc(hidden)]
pub fn marker_exists(repo: &Repo) -> bool {
    marker_path(repo).is_file()
}

/// Whether `.ord/git/export-pending` is currently present on disk.
pub fn has_pending_export(repo: &Repo) -> bool {
    marker_exists(repo)
}

/// Validates `.ord/git/export-pending` strictly read-only (`Ok(false)` absent,
/// `Ok(true)` valid, `Err(CliError::CorruptLocalMetadata)` malformed).
///
/// Works in non-colocated repositories and environments without Git by reading
/// `.ord/git/config` when present and falling back to trying both Git object
/// formats (`Sha1`, then `Sha256`) without invoking Git.
pub fn validate_marker(repo: &Repo) -> Result<bool, CliError> {
    let parsed = match super::super::colocate::read_config(repo) {
        Ok(Some(bridge)) => parse_marker(repo, bridge.object_format),
        Ok(None) | Err(_) => match parse_marker(repo, pqvcs_kernel::git::ObjectFormat::Sha1) {
            Err(CliError::GitData(_)) => {
                parse_marker(repo, pqvcs_kernel::git::ObjectFormat::Sha256)
            }
            other => other,
        },
    };
    match parsed {
        Ok(_) => Ok(true),
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(false)
        }
        Err(CliError::GitData(reason)) => Err(CliError::corrupt_local_metadata(
            super::marker_path(repo),
            reason,
        )),
        Err(err) => Err(err),
    }
}

fn is_supersedeable_ref_conflict(error: &CliError) -> bool {
    match error {
        CliError::GitBusy => true,
        CliError::Git { stderr, .. } => {
            stderr.contains("exists; cannot create") || stderr.contains("blocking reference")
        }
        _ => false,
    }
}

/// Resumes an interrupted export or pending Git index update before import.
pub fn resume_export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        signer,
        false,
        GitUnavailablePolicy::WarnAndContinue,
        None,
    )
}

/// Resumes an interrupted export or pending Git index update before import
/// using an explicit Git unavailability policy.
pub fn resume_export_with_unavailable_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(), CliError> {
    resume_export_with_policy(repo, idx, signer, false, unavailable_policy, None)
}

/// Same as [`resume_export`], reusing and invalidating cached colocated probe
/// state on `ctx`.
pub fn resume_export_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: &mut crate::bridge_context::BridgeContext,
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        signer,
        false,
        GitUnavailablePolicy::WarnAndContinue,
        Some(ctx),
    )
}

/// Same as [`resume_export_with_context`], using an explicit Git unavailability
/// policy.
pub fn resume_export_with_context_and_unavailable_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: &mut crate::bridge_context::BridgeContext,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(), CliError> {
    resume_export_with_policy(repo, idx, signer, false, unavailable_policy, Some(ctx))
}

/// Resumes an interrupted export for a recovery command (`ord undo`,
/// `ord tag delete`). If the pending export cannot apply due to an unexportable
/// reference conflict, warns and leaves `.ord/git/export-pending` on disk so
/// the recovery command's replacement export can supersede and clear it.
pub fn resume_export_for_recovery(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        signer,
        true,
        GitUnavailablePolicy::WarnAndContinue,
        None,
    )
}

/// Same as [`resume_export_for_recovery`], reusing and invalidating cached
/// colocated probe state on `ctx`.
pub fn resume_export_for_recovery_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: &mut crate::bridge_context::BridgeContext,
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        signer,
        true,
        GitUnavailablePolicy::WarnAndContinue,
        Some(ctx),
    )
}

fn resume_export_with_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    allow_supersede_ref_conflict: bool,
    unavailable_policy: GitUnavailablePolicy,
    mut ctx: Option<&mut crate::bridge_context::BridgeContext>,
) -> Result<(), CliError> {
    let has_marker = match ctx.as_deref_mut() {
        Some(ctx) => ctx.export_pending(repo),
        None => marker_exists(repo),
    };
    if !has_marker {
        return Ok(());
    }
    if let Some(ctx) = ctx.as_deref_mut() {
        ctx.invalidate_export_pending();
    }
    match ctx.as_deref_mut() {
        Some(ctx) => {
            ctx.validated_dot_git(repo)?;
        }
        None => {
            super::super::colocate::validate_dot_git(repo.root())?;
        }
    }
    let Some((git, cfg)) = resolve_git_and_config(repo, ctx.as_deref_mut(), unavailable_policy)?
    else {
        return Ok(());
    };
    let mut marker = parse_marker(repo, cfg.object_format)?;
    let planned: GitSyncRecord = load(repo, &marker.sync)?;
    let previous = marker
        .from
        .as_ref()
        .map(|id| load::<GitSyncRecord>(repo, id))
        .transpose()?;
    // Replaying the mapping validates that every commit record the marker's
    // operation will name is still decodable before refs are touched.
    let _mapping = super::super::mapping::load(repo, idx)?;
    let ws_name = repo.workspace_name().as_bytes();
    if marker.exported.is_none()
        && marker
            .operation_cursor
            .is_some_and(|cursor| idx.ops().len() < cursor)
    {
        if let Some(operation) = index::in_progress(git.git_dir())? {
            print_warning(&format!(
                "left the interrupted Git export unfinished while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
            ));
            if let Some(ctx) = ctx {
                ctx.set_git(git);
                ctx.set_config(cfg);
            }
            return Ok(());
        }
        rollback_uncommitted_export(ws_name, &cfg, &git, &marker, &planned)?;
        remove_marker(repo)?;
        super::super::import::ref_state_cache::refresh_after_write(
            repo,
            idx,
            git.git_dir(),
            git.common_dir(),
            cfg.object_format,
            None,
        );
        if let Some(ctx) = ctx {
            ctx.invalidate_after_export();
            ctx.set_git(git);
            ctx.set_config(cfg);
        }
        return Ok(());
    }
    let recorded_sync = export_recorded_sync(idx, &marker);
    let recorded = recorded_sync.is_some();
    if marker.exported.is_none()
        && let Some(sync) = recorded_sync
    {
        marker.exported = Some(sync);
        write_marker(repo, &marker)?;
    }
    let interference_previous =
        recovery_interference_baseline(repo, idx, &marker, previous.as_ref(), &planned)?;
    let mut final_raw_tag_oids = None;
    let interference = if !recorded {
        if let Some(operation) = index::in_progress(git.git_dir())? {
            print_warning(&format!(
                "left the interrupted Git export unfinished while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
            ));
            if let Some(ctx) = ctx {
                ctx.set_git(git);
                ctx.set_config(cfg);
            }
            return Ok(());
        }
        for warning in
            super::super::export::rehydrate_commits(repo, &git, &cfg, &_mapping, &planned.commits)?
        {
            print_warning(&warning);
        }
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        match finish_interrupted_refs(
            ws_name,
            &cfg,
            &git,
            &current,
            previous.as_ref(),
            &marker,
            &planned,
        ) {
            Ok(interference) => interference,
            Err(error) if allow_supersede_ref_conflict && is_supersedeable_ref_conflict(&error) => {
                print_warning(&format!(
                    "deferred blocked pending Git export ({error}); continuing recovery so the replacement export can supersede it"
                ));
                if let Some(ctx) = ctx {
                    ctx.set_git(git);
                    ctx.set_config(cfg);
                }
                return Ok(());
            }
            Err(error) => return Err(error),
        }
    } else {
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        let interference = if interference_previous.reconciled {
            if let Some(baseline) = interference_previous.sync.as_ref() {
                planned_interference(ws_name, baseline, &current)
            } else {
                detect_interference_for_workspace(ws_name, &current, None, &marker, &planned)
            }
        } else {
            detect_interference_for_workspace(
                ws_name,
                &current,
                interference_previous.sync.as_ref(),
                &marker,
                &planned,
            )
        };
        final_raw_tag_oids = Some(current.raw_tag_oids);
        interference
    };

    let old_commit = if let Some(commit) = &marker.before_head_commit {
        commit.clone()
    } else {
        previous.as_ref().and_then(|sync| {
            head_commit(
                sync.head_for_workspace(ws_name).unwrap_or(&sync.head),
                &sync_ref_map(sync),
            )
        })
    };
    let pending = matches!(
        perform_index_update_with_barrier(
            repo,
            idx,
            signer,
            &git,
            &cfg,
            old_commit.as_ref(),
            &_mapping,
            &planned,
            &mut marker,
            None,
            false,
            None,
            None,
            None,
        )?,
        super::IndexUpdateOutcome::Pending
    );

    if !recorded {
        let actual_state = refs::read_state(git.git_dir(), &cfg, &git)?;
        final_raw_tag_oids = Some(actual_state.raw_tag_oids.clone());
        marker.exported = Some(record_export_operation(
            repo,
            idx,
            signer,
            cfg.object_format,
            copy_state(&actual_state),
            &planned.commits,
            marker.operation_cursor,
        )?);
    }
    if interference.any() {
        idx.note_git_recovery_interference();
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        let source = if interference_previous.reconciled {
            interference_previous
                .sync
                .as_ref()
                .and_then(|sync| state_from_sync(ws_name, sync))
        } else {
            marker_observed_state(&marker).or_else(|| {
                interference_previous
                    .sync
                    .as_ref()
                    .and_then(|sync| state_from_sync(ws_name, sync))
            })
        };
        import_interference_if_needed(
            repo,
            idx,
            signer,
            &git,
            &cfg,
            source.as_ref(),
            &current,
            &interference,
        )?;
        final_raw_tag_oids = Some(current.raw_tag_oids);
    }
    if pending {
        write_marker(repo, &marker)?;
    } else {
        remove_marker(repo)?;
        super::super::import::ref_state_cache::refresh_after_write(
            repo,
            idx,
            git.git_dir(),
            git.common_dir(),
            cfg.object_format,
            final_raw_tag_oids.as_ref(),
        );
    }
    if let Some(ctx) = ctx {
        ctx.invalidate_after_export();
        ctx.set_git(git);
        ctx.set_config(cfg);
    }
    Ok(())
}

fn object_exists(
    git: &Git,
    cfg: &GitConfig,
    reader: &mut Option<CatFile>,
    checker: &mut Option<CatFileCheck>,
    id: &GitId,
    expected: GitObjectType,
) -> Result<bool, CliError> {
    Ok(check_object_type(git, cfg, reader, checker, id)? == Some(expected))
}

/// Finishes the interrupted export's transaction under the compare-and-swap
/// it started with: a ref or `HEAD` is set to its planned value only while it
/// still holds the value the export observed, including absence, and only if
/// the target object exists in Git.
fn finish_interrupted_refs(
    ws_name: &[u8],
    cfg: &GitConfig,
    git: &Git,
    current: &GitState,
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Result<Interference, CliError> {
    let interference =
        detect_interference_for_workspace(ws_name, current, previous, marker, planned);
    for name in &interference.refs {
        print_warning(&format!(
            "left {} unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
            escape(name)
        ));
    }
    if interference.head {
        print_warning(
            "left HEAD unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
        );
    }
    let planned_refs = sync_ref_map(planned);
    let (mut reader, mut checker) = (None, None);
    let mut updates = Vec::new();
    let mut barrier_refs: BTreeSet<Vec<u8>> = BTreeSet::new();
    if let Some(before_refs) = &marker.before_refs {
        for (name, before_peeled) in before_refs {
            let target = planned_raw_ref(marker, &planned_refs, name);
            let target_oid = target.as_ref().map(|(id, _)| id);
            let before = before_raw_ref(marker, name, before_peeled.as_ref());
            let now = current.raw_ref_oid(name).cloned();
            if now.as_ref() == target_oid {
                if before.as_ref() != target_oid {
                    barrier_refs.insert(name.clone());
                }
                continue;
            }
            if now == before {
                if let Some((target_id, expected_type)) = &target
                    && !object_exists(
                        git,
                        cfg,
                        &mut reader,
                        &mut checker,
                        target_id,
                        *expected_type,
                    )?
                {
                    let kind = if *expected_type == GitObjectType::Tag {
                        "tag"
                    } else {
                        "commit"
                    };
                    print_warning(&format!(
                        "left {} unchanged during export recovery: target {kind} {} is missing from Git; run 'ord git sync'",
                        escape(name),
                        hex::encode(target_id.bytes())
                    ));
                    continue;
                }
                updates.push(RefUpdate {
                    name: name.clone(),
                    old: now,
                    new: target.map(|(id, _)| id),
                });
            }
        }
        for name in planned_refs.keys() {
            if !before_refs.contains_key(name)
                && current.raw_ref_oid(name)
                    == planned_raw_ref(marker, &planned_refs, name)
                        .as_ref()
                        .map(|(id, _)| id)
            {
                barrier_refs.insert(name.clone());
            }
        }
    } else {
        // Legacy markers carry no observed refs; use the previous Sync_Point.
        let previous_refs = previous.map(sync_ref_map).unwrap_or_default();
        let mut names: BTreeSet<_> = previous_refs.keys().cloned().collect();
        names.extend(planned_refs.keys().cloned());
        for name in names {
            let before = previous_refs.get(&name).cloned();
            let target = planned_raw_ref(marker, &planned_refs, &name);
            let target_peeled = planned_refs.get(&name).cloned();
            let now = current.refs.get(&name).cloned();
            if now == target_peeled
                && current.raw_ref_oid(&name) == target.as_ref().map(|(id, _)| id)
            {
                if before != target_peeled || (previous.is_none() && target_peeled.is_some()) {
                    barrier_refs.insert(name);
                }
                continue;
            }
            if previous.is_none() || now == before || now == target_peeled {
                if let Some((target_id, expected_type)) = &target
                    && !object_exists(
                        git,
                        cfg,
                        &mut reader,
                        &mut checker,
                        target_id,
                        *expected_type,
                    )?
                {
                    let kind = if *expected_type == GitObjectType::Tag {
                        "tag"
                    } else {
                        "commit"
                    };
                    print_warning(&format!(
                        "left {} unchanged during export recovery: target {kind} {} is missing from Git; run 'ord git sync'",
                        escape(&name),
                        hex::encode(target_id.bytes())
                    ));
                    continue;
                }
                updates.push(RefUpdate {
                    old: current.raw_ref_oid(&name).cloned(),
                    name,
                    new: target.map(|(id, _)| id),
                });
            }
        }
    }

    // An attached HEAD moves only onto a ref that holds its planned commit,
    // never onto one Git moved while the export was interrupted. A detached
    // HEAD moves only to a commit present in Git.
    let planned_head = planned.head_for_workspace(ws_name).unwrap_or(&planned.head);
    let head_ref_ready = match planned_head {
        HeadState::Attached(name) => {
            updates.iter().any(|update| update.name == *name)
                || current.refs.get(name) == planned_refs.get(name)
        }
        HeadState::Detached(id) => object_exists(
            git,
            cfg,
            &mut reader,
            &mut checker,
            id,
            GitObjectType::Commit,
        )?,
        HeadState::Unborn(_) => true,
    };
    drop((reader, checker));
    let mut head_update = None;
    let mut barrier_head = false;
    if current.head != *planned_head {
        let before_head = marker
            .before_head
            .as_ref()
            .or_else(|| previous.and_then(|sync| sync.head_for_workspace(ws_name)));
        let can_replay = head_ref_ready
            && before_head.is_none_or(|before| {
                head_matches_before_during_recovery(&current.head, before, &planned_refs)
            });
        if can_replay {
            head_update = Some(HeadUpdate {
                new: planned_head.clone(),
                old: current.head.clone(),
            });
        }
    } else {
        let head_was_planned = marker.before_head.as_ref().map_or_else(
            || {
                previous.is_none()
                    || previous
                        .is_some_and(|sync| sync.head_for_workspace(ws_name) != Some(planned_head))
            },
            |before_head| before_head != planned_head,
        );
        if head_was_planned {
            barrier_head = true;
        }
    }
    refs::flush_barriers(cfg, git, &barrier_refs, barrier_head)?;
    apply_refs_and_head(cfg, git, &updates, head_update).map_err(|error| error.into_cli())?;
    Ok(interference)
}

/// Rolls back Git refs and `HEAD` moved by an interrupted coalesced save whose
/// `operation_cursor` was never reached in `.ord/oplog`. Only refs/HEAD that
/// match `planned` (i.e. were moved by the uncommitted save) are restored to
/// `before_refs` / `before_head`; any independent external Git changes are left
/// untouched.
fn rollback_uncommitted_export(
    ws_name: &[u8],
    cfg: &super::super::config::GitConfig,
    git: &super::super::binary::Git,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Result<(), CliError> {
    let current = refs::read_state(git.git_dir(), cfg, git)?;
    let planned_refs = sync_ref_map(planned);
    let mut updates = Vec::new();
    if let Some(before_refs) = &marker.before_refs {
        for (name, before_peeled) in before_refs {
            let before = before_raw_ref(marker, name, before_peeled.as_ref());
            let target = planned_raw_ref(marker, &planned_refs, name).map(|(id, _)| id);
            let now = current.raw_ref_oid(name).cloned();
            if now != before && now == target {
                updates.push(RefUpdate {
                    name: name.clone(),
                    old: now,
                    new: before,
                });
            }
        }
    }
    let planned_head = planned.head_for_workspace(ws_name).unwrap_or(&planned.head);
    let head_update = marker.before_head.as_ref().and_then(|before_head| {
        if current.head == *before_head {
            return None;
        }
        // Deleting a newly created branch already turns an attached HEAD on
        // that branch back into an unborn HEAD on the same branch name.
        if let (HeadState::Attached(cur_name), HeadState::Unborn(before_name)) =
            (&current.head, before_head)
            && cur_name == before_name
        {
            return None;
        }
        if current.head == *planned_head {
            Some(HeadUpdate {
                new: before_head.clone(),
                old: current.head.clone(),
            })
        } else {
            None
        }
    });
    if !updates.is_empty() || head_update.is_some() {
        apply_refs_and_head(cfg, git, &updates, head_update).map_err(|error| error.into_cli())?;
    }
    index::recover_interrupted_index_update(git.git_dir())?;
    Ok(())
}

fn operation_recorded_sync(idx: &OpIndex, marker: &Marker) -> Option<ObjectId> {
    if let Some(cursor) = marker.operation_cursor {
        return idx
            .ops()
            .iter()
            .skip(cursor)
            .filter(|op| op.op_type == op_type::GIT_EXPORT)
            .find_map(|op| export_operation_sync(idx, op.position));
    }
    if marker.before_refs.is_some() {
        return None;
    }
    match (idx.git_syncs().last(), &marker.from) {
        (None, _) => None,
        (Some(latest), None) => Some(latest.clone()),
        (Some(latest), Some(from)) if latest != from => Some(latest.clone()),
        _ => None,
    }
}

/// The sync record of the marker's export Operation when it is in the log, so
/// its refs and `HEAD` are done. Markers without `exported` fall back to the
/// log check.
fn export_recorded_sync(idx: &OpIndex, marker: &Marker) -> Option<ObjectId> {
    marker
        .exported
        .clone()
        .or_else(|| operation_recorded_sync(idx, marker))
}

struct RecoveryBaseline {
    sync: Option<GitSyncRecord>,
    reconciled: bool,
}

/// The baseline for interference not yet reconciled with the View. While only
/// the index is pending, every sync after `exported` is a recovery import;
/// using its published state (or `exported` itself when it already matches
/// `planned`) keeps post-export Git edits from being compared with the
/// export's original pre-transaction state again.
fn recovery_interference_baseline(
    repo: &Repo,
    idx: &OpIndex,
    marker: &Marker,
    previous: Option<&GitSyncRecord>,
    planned: &GitSyncRecord,
) -> Result<RecoveryBaseline, CliError> {
    if let Some(exported) = &marker.exported {
        if let Some(latest) = idx.git_syncs().last()
            && latest != exported
        {
            return load(repo, latest).map(|sync| RecoveryBaseline {
                sync: Some(sync),
                reconciled: true,
            });
        }
        let exported_sync: GitSyncRecord = load(repo, exported)?;
        let ws_name = repo.workspace_name().as_bytes();
        if let (Some(exported_state), Some(planned_state)) = (
            state_from_sync(ws_name, &exported_sync),
            state_from_sync(ws_name, planned),
        ) && same_git_state(&exported_state, &planned_state)
        {
            return Ok(RecoveryBaseline {
                sync: Some(exported_sync),
                reconciled: true,
            });
        }
    }
    Ok(RecoveryBaseline {
        sync: previous.cloned(),
        reconciled: false,
    })
}
