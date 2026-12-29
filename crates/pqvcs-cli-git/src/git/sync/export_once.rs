//! Single-attempt Git export execution (steps 3 to 6).

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;

use super::super::colocate;
use super::super::export::ExportReport;
use super::super::import::ref_state_cache::{self, ExportRefreshMode};
use super::super::import::ImportSummary;
use super::super::index;
use super::super::mapping::Mapping;
use super::super::refs::{self, GitState, HeadUpdate, RefError};
use super::super::GitUnavailablePolicy;
use super::fault;
#[cfg(target_os = "linux")]
use super::marker::StagedExportMarker;
use super::staged_save::{can_defer_linux_barrier, resolve_actual_state};
use super::{
    apply_carried_deletions, apply_refs_and_head_with_barrier, build_sync_record, copy_state,
    copy_updates, current_view, deletion_names, filter_updates, first_sync_has_unreconciled_commit,
    head_commit, import_interference_if_needed, load, mark_plan_with_cache, marker_exists,
    parse_marker, perform_index_update_with_barrier, planned_interference, planned_refs,
    print_warning, record_export_operation_with_barrier, remove_marker, remove_marker_coalesced,
    resolve_git_and_config, same_git_state, store_in, summarize_ref_updates, sync_ref_map,
    write_marker, ApplyRefsError, ApplyRefsOutcome, AttemptError, AttemptOutcome, BridgeContext,
    ExportSummary, IndexUpdateOutcome, Marker, PendingStage,
};
use crate::bridge_context::{BridgeContextGitExt, DesiredHead};

/// Runs export steps 3 to 6 for a planned export.
#[allow(clippy::too_many_arguments)]
pub(super) fn export_once(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    expected: Option<&GitState>,
    mut ctx: Option<&mut BridgeContext>,
    carried_deletions: &BTreeSet<Vec<u8>>,
    desired_head: Option<&DesiredHead>,
    policy: GitUnavailablePolicy,
) -> Result<AttemptOutcome, AttemptError> {
    colocate::validate_dot_git(repo.root())?;
    let Some((git, cfg)) = resolve_git_and_config(repo, ctx.as_deref_mut(), policy)? else {
        return Ok(AttemptOutcome::Unavailable);
    };
    let interrupted_export = marker_exists(repo);
    let operation = index::in_progress(git.git_dir())?;
    if interrupted_export && let Some(operation) = operation {
        let state = refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(mapping))?;
        print_warning(&format!(
            "deferred Git export while a pending export waits for a Git {operation} in progress; finish or abort it in Git, then run 'ord git sync'"
        ));
        if let Some(ctx) = ctx {
            ctx.set_git(git);
            ctx.set_config(cfg);
        }
        return Ok(AttemptOutcome::NoWrite {
            state,
            reconciled: false,
            summary: ExportSummary::default(),
        });
    }
    let observed = ctx
        .as_deref_mut()
        .and_then(BridgeContextGitExt::take_git_state);
    let initial_state = if interrupted_export { None } else { observed };
    let export_batch = repo.store().batch();
    let snapshot_tree = ctx.as_deref().and_then(BridgeContext::snapshot_tree);
    let (report, writer, reader) = if let Some(view_id) = idx.current_view() {
        let view: View = load(repo, view_id)?;
        let (report, writer, reader) = super::super::export::stage_export_with_batch(
            repo,
            idx,
            signer,
            mapping,
            &git,
            &cfg,
            initial_state,
            desired_head,
            &export_batch,
            &view,
            snapshot_tree,
        )?;
        (report, Some(writer), reader)
    } else {
        let observed = match initial_state {
            Some(state) => state,
            None => refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(mapping))?,
        };
        (
            ExportReport {
                observed,
                updates: Vec::new(),
                peeled_targets: std::collections::BTreeMap::new(),
                head: None,
                head_commit: None,
                commits: Vec::new(),
                warnings: Vec::new(),
                verified_stats: None,
            },
            None,
            None,
        )
    };
    for warning in &report.warnings {
        print_warning(warning);
    }

    let attached = match &report.observed.head {
        HeadState::Attached(name) | HeadState::Unborn(name) => Some(name.as_slice()),
        HeadState::Detached(_) => None,
    };
    let mut updates = copy_updates(&report.updates);
    apply_carried_deletions(repo, idx, &report, &mut updates, carried_deletions)?;
    let (updates, mut deferred_for_operation) = filter_updates(updates, operation, attached);
    let stale_observation = (!interrupted_export || operation.is_none())
        && match expected {
            Some(expected) => !same_git_state(&report.observed, expected),
            None => first_sync_has_unreconciled_commit(&report.observed),
        };
    if stale_observation {
        if let Some(ctx) = ctx {
            ctx.set_git(git);
            ctx.set_config(cfg);
        }
        return Err(AttemptError::MovedInRefs {
            deletions: deletion_names(&updates),
        });
    }
    let planned_ref_map = planned_refs(&report.observed, &updates, &report.peeled_targets);
    let head = match &report.head {
        Some(target) if operation.is_some() => {
            deferred_for_operation = true;
            print_warning(&format!(
                "left HEAD unchanged while a Git {} is in progress; finish or abort it in Git, then run 'ord git sync'",
                operation.unwrap_or("operation")
            ));
            None
        }
        Some(target) => {
            let head_ref_ready = match target {
                HeadState::Attached(name) => {
                    planned_ref_map.get(name) == report.head_commit.as_ref()
                }
                HeadState::Detached(_) | HeadState::Unborn(_) => true,
            };
            if head_ref_ready {
                Some(target.clone())
            } else {
                None
            }
        }
        None => None,
    };

    let marks = mark_plan_with_cache(
        repo,
        ctx.as_deref().and_then(BridgeContext::wc_state),
        ctx.as_deref().and_then(BridgeContext::bridge_marked),
    )?;
    let marks_changed = marks.changed;
    let first_sync = mapping.sync_point().is_none();
    let old_marker = if interrupted_export {
        Some(parse_marker(repo, cfg.object_format)?)
    } else {
        None
    };
    let ws_name = repo.workspace_name().as_bytes();
    let index_base_commit = if let Some(old_marker) = &old_marker {
        if let Some(commit) = &old_marker.before_head_commit {
            commit.clone()
        } else if let Some(from) = &old_marker.from {
            let sync: GitSyncRecord = load(repo, from)?;
            head_commit(
                sync.head_for_workspace(ws_name).unwrap_or(&sync.head),
                &sync_ref_map(&sync),
            )
        } else {
            None
        }
    } else {
        report.observed.head_commit().cloned()
    };
    let pending_index_work = old_marker.as_ref().is_some_and(|old| {
        old.index.is_some() || index_base_commit != report.observed.head_commit().cloned()
    });
    if report.commits.is_empty()
        && updates.is_empty()
        && head.is_none()
        && !marks_changed
        && !first_sync
        && !pending_index_work
    {
        if let Some(writer) = writer {
            super::super::export::flush_export_batch_and_writer(repo, &git, export_batch, writer)?;
        } else {
            export_batch.finish()?;
        }
        let reconciled = report.warnings.is_empty() && !deferred_for_operation;
        if interrupted_export && reconciled && operation.is_none() {
            remove_marker(repo)?;
        }
        let summary = ExportSummary {
            warnings: report.warnings,
            ..ExportSummary::default()
        };
        if let Some(ctx) = ctx {
            ctx.set_git(git);
            ctx.set_config(cfg);
        }
        return Ok(AttemptOutcome::NoWrite {
            state: report.observed,
            reconciled,
            summary,
        });
    }

    if report.commits.is_empty()
        && updates.is_empty()
        && head.is_none()
        && !marks_changed
        && !pending_index_work
        && !interrupted_export
        && first_sync
    {
        if let Some(writer) = writer {
            super::super::export::flush_export_batch_and_writer(repo, &git, export_batch, writer)?;
        } else {
            export_batch.finish()?;
        }
        let summary = ExportSummary {
            warnings: report.warnings,
            ..ExportSummary::default()
        };
        record_export_operation_with_barrier(
            repo,
            idx,
            signer,
            cfg.object_format,
            copy_state(&report.observed),
            &[],
            None,
            false,
        )?;
        if let Some(ctx) = ctx {
            ctx.set_git(git);
            ctx.set_config(cfg);
        }
        return Ok(AttemptOutcome::Written(summary));
    }

    let summary = ExportSummary {
        commits: report.commits.len(),
        updates: summarize_ref_updates(&updates),
        head: head.clone(),
        warnings: report.warnings,
        reimported: ImportSummary::default(),
        unavailable: false,
    };

    let planned_head = head.clone().unwrap_or_else(|| report.observed.head.clone());
    let commit_records: Vec<ObjectId> = report
        .commits
        .iter()
        .map(|commit| commit.record.clone())
        .collect();
    let view = current_view(repo, idx)?;
    let planned = build_sync_record(
        repo,
        &view,
        mapping.sync_point(),
        cfg.object_format,
        planned_head,
        planned_ref_map.into_iter().collect(),
        commit_records.clone(),
        Vec::new(),
    )?;
    let planned_id = store_in(&export_batch, &planned)?;
    let from = idx.git_syncs().last().cloned();
    let planned_ws_head = planned.head_for_workspace(ws_name).unwrap_or(&planned.head);
    let planned_head_commit = head_commit(planned_ws_head, &sync_ref_map(&planned)).or_else(|| {
        if matches!(planned_ws_head, HeadState::Attached(_)) {
            report.observed.head_commit().cloned()
        } else {
            None
        }
    });
    let (carried_index, carried_rescue) = match old_marker {
        Some(old) => {
            let carried_index = old.index.and_then(|mut pending| match pending.stage {
                PendingStage::Reset | PendingStage::Capture => {
                    if planned_head_commit != report.observed.head_commit().cloned() {
                        pending.target = Some(
                            planned_head_commit
                                .clone()
                                .map_or(index::ResetTarget::Empty, index::ResetTarget::Commit),
                        );
                    }
                    Some(pending)
                }
                PendingStage::Mark => {
                    if planned_head_commit != index_base_commit {
                        None
                    } else {
                        Some(pending)
                    }
                }
            });
            (carried_index, old.rescue)
        }
        None => (None, None),
    };
    let mut marker = Marker {
        workspace: Some(repo.workspace_name().to_owned()),
        sync: planned_id,
        from,
        before_head: Some(report.observed.head.clone()),
        before_head_commit: Some(index_base_commit.clone()),
        before_refs: Some({
            let mut before: BTreeMap<Vec<u8>, Option<GitId>> = report
                .observed
                .refs
                .iter()
                .map(|(name, value)| (name.clone(), Some(value.clone())))
                .collect();
            for update in &updates {
                before
                    .entry(update.name.clone())
                    .or_insert_with(|| update.old.clone());
            }
            before
        }),
        index: carried_index,
        rescue: carried_rescue,
        exported: None,
        operation_cursor: Some(idx.ops().len()),
    };
    let mut defer_barrier = can_defer_linux_barrier(repo, &git, updates.len());
    #[cfg(target_os = "linux")]
    let mut staged_marker = if defer_barrier {
        Some(StagedExportMarker::stage(repo, &marker)?)
    } else {
        None
    };
    let used_syncfs = super::super::export::batch::flush_export_batch_and_writer_with_hook(
        repo,
        &git,
        export_batch,
        writer,
        defer_barrier,
        || {
            #[cfg(target_os = "linux")]
            if let Some(staged) = staged_marker.take() {
                staged.publish_and_flush_dir()?;
            }
            Ok(())
        },
    )?;
    if !(defer_barrier && used_syncfs) {
        #[cfg(target_os = "linux")]
        drop(staged_marker);
        write_marker(repo, &marker)?;
        defer_barrier = false;
    }
    fault::hit(fault::Point::MarkerWritten)?;
    let head_update = head.map(|new| HeadUpdate {
        new,
        old: report.observed.head.clone(),
    });
    let pre_export_baseline = if interrupted_export {
        None
    } else {
        ref_state_cache::capture_or_load_pre_export_baseline(
            repo,
            idx,
            git.git_dir(),
            git.common_dir(),
            cfg.object_format,
            &updates,
        )
    };
    let apply_outcome =
        match apply_refs_and_head_with_barrier(&cfg, &git, &updates, head_update, defer_barrier) {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Some(ctx) = ctx {
                    ctx.set_git(git);
                    ctx.set_config(cfg);
                }
                if matches!(error, ApplyRefsError::Refs(RefError::Moved)) {
                    return Err(AttemptError::MovedInRefs {
                        deletions: deletion_names(&updates),
                    });
                }
                return Err(AttemptError::Cli(error.into_cli()));
            }
        };

    let pending = matches!(
        perform_index_update_with_barrier(
            repo,
            idx,
            signer,
            &git,
            &cfg,
            index_base_commit.as_ref(),
            mapping,
            &planned,
            &mut marker,
            Some(&marks),
            defer_barrier,
            report.verified_stats.as_ref(),
            reader,
            None,
        )?,
        IndexUpdateOutcome::Pending
    );
    let (actual_state, derived_state) = resolve_actual_state(
        &git,
        &cfg,
        mapping,
        &report.observed,
        &updates,
        &report.peeled_targets,
        planned_ws_head,
        apply_outcome == ApplyRefsOutcome::Atomic && !pending && !interrupted_export,
    )?;
    let interference = planned_interference(ws_name, &planned, &actual_state);
    let exported = record_export_operation_with_barrier(
        repo,
        idx,
        signer,
        cfg.object_format,
        copy_state(&actual_state),
        &commit_records,
        None,
        defer_barrier,
    )?;
    import_interference_if_needed(
        repo,
        idx,
        signer,
        &git,
        &cfg,
        Some(&report.observed),
        &actual_state,
        &interference,
    )?;
    if pending {
        marker.exported = Some(exported);
        write_marker(repo, &marker)?;
    } else {
        remove_marker_coalesced(repo, defer_barrier)?;
        let refresh_mode = if interference.any() {
            ExportRefreshMode::Unsettled
        } else if derived_state {
            ExportRefreshMode::Derived {
                baseline: pre_export_baseline.as_ref(),
                updates: &updates,
                actual_state: &actual_state,
            }
        } else {
            ExportRefreshMode::Scanned
        };
        ref_state_cache::refresh_after_export(
            repo,
            idx,
            git.git_dir(),
            git.common_dir(),
            cfg.object_format,
            &actual_state.raw_tag_oids,
            refresh_mode,
        );
    }
    if let Some(ctx) = ctx {
        ctx.set_git(git);
        ctx.set_config(cfg);
    }
    Ok(AttemptOutcome::Written(summary))
}
