//! Resuming interrupted Git exports and pending Git index updates.

use std::collections::BTreeMap;

use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;

use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;

use super::super::index::{CaptureOutcome, ResetOutcome, ResetTarget};
use super::super::mapping::Mapping;
use super::super::refs::{GitState, HeadUpdate, RefUpdate};
use super::super::{index, refs, GitUnavailablePolicy};
use super::{
    apply_refs_and_head, before_raw_ref, copy_state, detect_interference_for_workspace,
    export_operation_sync, finish_interrupted_refs, head_commit, import_interference_if_needed,
    load, marker_observed_state, marker_path, parse_marker, perform_index_update_with_barrier,
    planned_interference, planned_raw_ref, print_warning, record_export_operation, remove_marker,
    resolve_commit_tree, resolve_git_and_config, retry, same_git_state, state_from_sync,
    sync_ref_map, write_marker, Marker,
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
    if matches!(
        std::fs::symlink_metadata(super::marker_path(repo)),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(false);
    }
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
        let rollback_outcome =
            rollback_uncommitted_export(repo, ws_name, &cfg, &git, &_mapping, &marker, &planned)?;
        if matches!(rollback_outcome, RollbackOutcome::Pending) {
            if let Some(ctx) = ctx {
                ctx.invalidate_after_export();
                ctx.set_git(git);
                ctx.set_config(cfg);
            }
            return Ok(());
        }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RollbackOutcome {
    Complete,
    Pending,
}

/// Rolls back Git refs, `HEAD`, and `.git/index` moved by an interrupted
/// coalesced save or switch whose `operation_cursor` was never reached in
/// `.ord/oplog`. Only refs/`HEAD` that match `planned` (i.e. were moved by the
/// uncommitted export) are restored to `before_refs` / `before_head`, and
/// `.git/index` is only reset back to `before_head_commit` when it still holds
/// the aborted export tree; any independent external Git changes are left
/// untouched.
fn rollback_uncommitted_export(
    repo: &Repo,
    ws_name: &[u8],
    cfg: &super::super::config::GitConfig,
    git: &super::super::binary::Git,
    mapping: &Mapping,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Result<RollbackOutcome, CliError> {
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
    let refs_changed = !updates.is_empty() || head_update.is_some();
    if refs_changed {
        apply_refs_and_head(cfg, git, &updates, head_update).map_err(|error| error.into_cli())?;
    }
    index::recover_interrupted_index_update(git.git_dir())?;
    let post_refs_state = if refs_changed {
        refs::read_state(git.git_dir(), cfg, git)?
    } else {
        current
    };
    rollback_index_to_before_head(
        repo,
        cfg,
        git,
        mapping,
        marker,
        planned,
        planned_head,
        &planned_refs,
        &post_refs_state,
    )
}

#[allow(clippy::too_many_arguments)]
fn rollback_index_to_before_head(
    repo: &Repo,
    cfg: &super::super::config::GitConfig,
    git: &super::super::binary::Git,
    mapping: &Mapping,
    marker: &Marker,
    planned: &GitSyncRecord,
    planned_head: &HeadState,
    planned_refs: &BTreeMap<Vec<u8>, GitId>,
    post_refs_state: &GitState,
) -> Result<RollbackOutcome, CliError> {
    const MAX_CHANGED_RETRIES: usize = 5;

    let Some(before_commit_opt) = &marker.before_head_commit else {
        return Ok(RollbackOutcome::Complete);
    };
    let planned_head_commit = head_commit(planned_head, planned_refs).or_else(|| {
        if matches!(planned_head, HeadState::Attached(_)) && before_commit_opt.is_some() {
            // Export never writes to an unmanaged symbolic HEAD target; when it
            // stays attached, its commit remains the observed pre-export commit.
            before_commit_opt.clone()
        } else {
            None
        }
    });
    if *before_commit_opt == planned_head_commit {
        return Ok(RollbackOutcome::Complete);
    }
    if post_refs_state.head_commit() != before_commit_opt.as_ref() {
        return Ok(RollbackOutcome::Complete);
    }

    let mut session = index::IndexSession::new();
    let allow_recorded = !session.replacements_may_apply(git, cfg);
    let mut cat_file = None;

    let planned_tree = match &planned_head_commit {
        Some(commit) => {
            let Some(tree) = resolve_commit_tree(
                repo,
                mapping,
                git,
                cfg,
                planned,
                &mut cat_file,
                allow_recorded,
                commit,
            )?
            else {
                return Ok(RollbackOutcome::Complete);
            };
            tree
        }
        None => index::empty_tree(cfg.object_format),
    };
    let (before_tree, reset_target, cache_tree) = match before_commit_opt {
        Some(commit) => {
            let Some(tree) = resolve_commit_tree(
                repo,
                mapping,
                git,
                cfg,
                planned,
                &mut cat_file,
                allow_recorded,
                commit,
            )?
            else {
                return Ok(RollbackOutcome::Complete);
            };
            (
                tree.clone(),
                ResetTarget::Commit(commit.clone()),
                Some(tree),
            )
        }
        None => (
            index::empty_tree(cfg.object_format),
            ResetTarget::Empty,
            None,
        ),
    };

    let head_still_before = || -> Result<bool, CliError> {
        let state = refs::read_state(git.git_dir(), cfg, git)?;
        Ok(state.head_commit() == before_commit_opt.as_ref())
    };
    let mut waits = index::INDEX_LOCK_BACKOFF_MS.iter();
    let mut changed_retries = 0usize;
    let mut first_attempt = true;
    loop {
        if !first_attempt && !head_still_before()? {
            return Ok(RollbackOutcome::Complete);
        }
        first_attempt = false;
        let captured = match index::capture_staged_once_in_session(
            &mut session,
            git,
            Some(&planned_tree),
            Some(&before_tree),
        )? {
            CaptureOutcome::Clean(captured) | CaptureOutcome::Rescue(captured) => captured,
            CaptureOutcome::Pending => match waits.next() {
                Some(&ms) => {
                    session.invalidate_in_progress();
                    retry::wait_for_index_retry(ms);
                    continue;
                }
                None => {
                    print_warning(
                        "Git index rollback is pending because .git/index.lock is held; it will retry at the start of the next command",
                    );
                    return Ok(RollbackOutcome::Pending);
                }
            },
            CaptureOutcome::InProgress(operation) => {
                print_warning(&format!(
                    "left the interrupted Git export unfinished while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                ));
                return Ok(RollbackOutcome::Pending);
            }
        };

        if captured.staged == before_tree {
            if cache_tree.is_none() || !allow_recorded {
                index::state::remove_last_index_state(git);
            }
            return Ok(RollbackOutcome::Complete);
        }
        if captured.staged != planned_tree {
            return Ok(RollbackOutcome::Complete);
        }
        if !head_still_before()? {
            return Ok(RollbackOutcome::Complete);
        }

        match index::reset_to_head_in_session_with_barrier(
            &mut session,
            git,
            cfg,
            &reset_target,
            &captured,
            cache_tree.as_ref(),
            false,
            None,
            &mut cat_file,
        )? {
            ResetOutcome::Updated => {
                if cache_tree.is_none() || !allow_recorded {
                    index::state::remove_last_index_state(git);
                }
                return Ok(RollbackOutcome::Complete);
            }
            ResetOutcome::Changed(_) => {
                if changed_retries < MAX_CHANGED_RETRIES {
                    changed_retries = changed_retries.saturating_add(1);
                    continue;
                }
                match waits.next() {
                    Some(&ms) => {
                        session.invalidate_in_progress();
                        retry::wait_for_index_retry(ms);
                        continue;
                    }
                    None => {
                        print_warning(
                            "Git index rollback is pending because .git/index changed concurrently; it will retry at the start of the next command",
                        );
                        return Ok(RollbackOutcome::Pending);
                    }
                }
            }
            ResetOutcome::Pending(_) => match waits.next() {
                Some(&ms) => {
                    session.invalidate_in_progress();
                    retry::wait_for_index_retry(ms);
                    continue;
                }
                None => {
                    print_warning(
                        "Git index rollback is pending because .git/index.lock is held; it will retry at the start of the next command",
                    );
                    return Ok(RollbackOutcome::Pending);
                }
            },
            ResetOutcome::InProgress(operation) => {
                print_warning(&format!(
                    "left the interrupted Git export unfinished while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                ));
                return Ok(RollbackOutcome::Pending);
            }
        }
    }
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
