//! Staged colocated save-export execution.

use std::collections::BTreeMap;

use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;

use super::super::atomic_write::WriteDurability;
use super::super::binary::Git;
use super::super::colocate;
use super::super::config::{GitConfig, RefStorage};
use super::super::export::ExportReport;
use super::super::import::ref_state_cache::{self, ExportRefreshMode, PreExportBaseline};
use super::super::index;
use super::super::mapping::{self, Mapping};
use super::super::objects::LooseWriter;
use super::super::refs::{self, GitState, HeadUpdate, RefError, RefUpdate};
use super::super::GitUnavailablePolicy;
use super::fault;
#[cfg(target_os = "linux")]
use super::marker::StagedExportMarker;
use super::{
    apply_refs_and_head_with_barrier, build_sync_record, copy_state, copy_updates,
    derive_post_export_state, export_with_context, first_sync_has_unreconciled_commit,
    import_interference_if_needed, mark_plan_with_cache, perform_index_update_with_barrier,
    planned_interference, planned_refs, print_warning, record_export_operation_with_barrier,
    remove_marker_coalesced, resolve_git_and_config, same_git_state, state_from_sync, store,
    store_in, write_marker, write_marker_with_durability, ApplyRefsError, ApplyRefsOutcome,
    BridgeContext, IndexUpdateOutcome, Interference, MarkPlan, Marker,
};
use crate::bridge_context::BridgeContextGitExt;

#[cfg(target_os = "linux")]
pub(crate) fn same_filesystem(a: &std::path::Path, b: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev(),
        _ => false,
    }
}

pub(super) fn can_defer_linux_barrier(repo: &Repo, git: &Git, updates_len: usize) -> bool {
    #[cfg(target_os = "linux")]
    {
        updates_len >= pqvcs_kernel_store::fs::LINUX_SYNCFS_THRESHOLD
            && same_filesystem(repo.dir(), git.common_dir())
            && same_filesystem(repo.dir(), repo.workspace_dir())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (repo, git, updates_len);
        false
    }
}

/// Prepared `GIT_EXPORT` metadata produced by
/// [`StagedSaveExport::apply_before_oplog_commit`] for inclusion in the same
/// `record_batch_coalesced` call as `SNAPSHOT` and `SAVE`.
#[derive(Debug)]
pub struct PreparedExportCommit {
    /// Durable `GitSyncRecord` object ID to record in the `GIT_EXPORT` operation.
    pub sync_id: ObjectId,
    actual_state: GitState,
    derived_state: bool,
    interference: Interference,
    pending: bool,
}

/// Outcome of applying a staged colocated Git export before committing
/// `SNAPSHOT` and `SAVE` to `.ord/oplog`.
#[derive(Debug)]
pub enum StagedApplyOutcome {
    /// Git refs, `HEAD`, and index were updated with deferred barriers;
    /// caller should include `GIT_EXPORT` (`sync_id`) in the same
    /// `record_batch_coalesced` call as `SNAPSHOT` and `SAVE`, then call
    /// [`StagedSaveExport::finish_after_coalesced_oplog`].
    ReadyForOplog(PreparedExportCommit),
    /// Git refs moved concurrently (`RefError::Moved`); marker was removed
    /// and caller should record `SNAPSHOT` + `SAVE` then run standard export.
    FallbackToExport,
    /// Git index requires a rescue operation against the post-save view;
    /// refs and `HEAD` are already applied, so caller should record
    /// `SNAPSHOT` + `SAVE` (with deferred checkpoint) and then call
    /// [`StagedSaveExport::finish`].
    DeferAfterSave,
    /// Applying Git refs or `HEAD` failed with a Git ref error (for example,
    /// a pre-existing `.lock` file). The recovery marker remains durable so
    /// the caller can still record `SNAPSHOT` + `SAVE` and report this error
    /// via `CliError::RecordedThenFailed`.
    ExportFailed(CliError),
}

/// A colocated Git export whose loose objects, `GitCommitRecord`s, and planned
/// `GitSyncRecord` have been staged into the caller's `FsStoreBatch` before
/// `ord save` flushes objects or appends to `.ord/oplog`.
pub struct StagedSaveExport {
    git: Git,
    cfg: GitConfig,
    mapping: Mapping,
    next_view: View,
    report: ExportReport,
    writer: Option<LooseWriter>,
    reader: Option<super::super::objects::CatFile>,
    updates: Vec<RefUpdate>,
    head: Option<HeadState>,
    marks: MarkPlan,
    planned: GitSyncRecord,
    commit_records: Vec<ObjectId>,
    index_base_commit: Option<GitId>,
    marker: Marker,
    defer_barrier: bool,
    marker_durable: bool,
    refs_applied: Option<ApplyRefsOutcome>,
    pre_export_baseline: Option<PreExportBaseline>,
}

impl std::fmt::Debug for StagedSaveExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedSaveExport")
            .field("updates", &self.updates.len())
            .field("commits", &self.commit_records.len())
            .field("defer_barrier", &self.defer_barrier)
            .finish_non_exhaustive()
    }
}

impl StagedSaveExport {
    /// Flushes `batch` together with the staged Git loose objects, coalescing
    /// their `syncfs(2)` barrier on Linux when on the same mount.
    pub fn flush_with_batch(
        &mut self,
        repo: &Repo,
        batch: pqvcs_kernel_store::FsStoreBatch,
    ) -> Result<(), CliError> {
        if let Some(writer) = self.writer.take() {
            super::super::export::flush_export_batch_and_writer(repo, &self.git, batch, writer)
        } else {
            batch.finish()?;
            Ok(())
        }
    }

    /// Flushes `batch`, staged Git loose objects, and `.ord/git/export-pending`
    /// when `RefStorage::Files` is active.
    ///
    /// On Linux same-mount batches at or above `LINUX_SYNCFS_THRESHOLD`, stages
    /// `.ord/git/export-pending` to a sibling temporary file before Barrier 1,
    /// runs Phase 1 `syncfs(2)` before renaming any staged Ordinality or Git
    /// loose object, runs Phase 2 `syncfs(2)` to persist loose object directory
    /// entries, and then renames `.ord/git/export-pending` into place and
    /// flushes `.ord/git` with `flush_dir`. Below the threshold, on non-Linux
    /// targets, on cross-mount repositories, or when `syncfs(2)` falls back,
    /// drops any staged temporary marker, writes the marker with
    /// `WriteDurability::FULL`, and sets `defer_barrier = false` so subsequent
    /// pre-oplog steps use full per-step durability while preserving pre-oplog
    /// Git rollback parity.
    pub fn flush_with_batch_and_marker(
        &mut self,
        repo: &Repo,
        batch: pqvcs_kernel_store::FsStoreBatch,
        operation_cursor: usize,
    ) -> Result<(), CliError> {
        self.marker.operation_cursor = Some(operation_cursor);
        let files_ref_storage = matches!(self.cfg.ref_storage, RefStorage::Files);
        let write_marker_in_barrier = self.defer_barrier && files_ref_storage;
        #[cfg(target_os = "linux")]
        let mut staged_marker = if write_marker_in_barrier {
            Some(StagedExportMarker::stage(repo, &self.marker)?)
        } else {
            None
        };
        let used_syncfs = super::super::export::batch::flush_export_batch_and_writer_with_hook(
            repo,
            &self.git,
            batch,
            self.writer.take(),
            write_marker_in_barrier,
            || {
                #[cfg(target_os = "linux")]
                if let Some(staged) = staged_marker.take() {
                    staged.publish_and_flush_dir()?;
                }
                Ok(())
            },
        )?;
        if write_marker_in_barrier && used_syncfs {
            self.marker_durable = true;
        } else {
            #[cfg(target_os = "linux")]
            drop(staged_marker);
            self.defer_barrier = false;
            if files_ref_storage {
                write_marker_with_durability(repo, &self.marker, WriteDurability::FULL)?;
                self.marker_durable = true;
            } else {
                self.marker_durable = false;
            }
        }
        Ok(())
    }

    /// Sets the `operation_cursor` recorded in `.ord/git/export-pending`
    /// when Barrier 1 is orchestrated by a caller such as `CheckoutTxHooks`.
    pub fn set_operation_cursor(&mut self, operation_cursor: usize) {
        self.marker.operation_cursor = Some(operation_cursor);
    }

    /// Publishes staged Git loose objects and `.ord/git/export-pending`
    /// (`WriteDurability::NONE`) without an individual fsync, for inclusion
    /// inside a caller's Linux same-mount Barrier 1 `syncfs(2)`.
    #[cfg(target_os = "linux")]
    pub fn publish_barrier1_nosync(&mut self, repo: &Repo) -> Result<(), CliError> {
        if !self.defer_barrier {
            return Ok(());
        }
        if let Some(writer) = &self.writer
            && writer.has_pending_work()
        {
            writer.publish_without_sync()?;
        }
        if matches!(self.cfg.ref_storage, RefStorage::Files) {
            write_marker_with_durability(repo, &self.marker, WriteDurability::NONE)?;
        }
        Ok(())
    }

    /// Completes Barrier 1 bookkeeping after the caller's Linux same-mount
    /// `syncfs(2)` attempt (`used_syncfs == true`) or `ENOSYS`/`EPERM`
    /// fallback (`used_syncfs == false`).
    #[cfg(target_os = "linux")]
    pub fn after_barrier1_linux(&mut self, repo: &Repo, used_syncfs: bool) -> Result<(), CliError> {
        let writer = self.writer.take();
        let files_ref_storage = matches!(self.cfg.ref_storage, RefStorage::Files);
        if self.defer_barrier && used_syncfs {
            if let Some(writer) = writer {
                writer.mark_published_durable();
            }
            self.marker_durable = files_ref_storage;
            return Ok(());
        }
        if self.defer_barrier {
            self.defer_barrier = false;
            if let Some(writer) = writer
                && writer.has_pending_work()
            {
                writer.sync_published_fallback()?;
            }
            if files_ref_storage {
                write_marker_with_durability(repo, &self.marker, WriteDurability::FULL)?;
                self.marker_durable = true;
            } else {
                self.marker_durable = false;
            }
            return Ok(());
        }
        // `.ord` and `.git` are on different mounts: flush Git objects and
        // marker independently with full durability.
        if let Some(writer) = writer {
            writer.flush()?;
        }
        if files_ref_storage {
            write_marker_with_durability(repo, &self.marker, WriteDurability::FULL)?;
            self.marker_durable = true;
        } else {
            self.marker_durable = false;
        }
        Ok(())
    }

    /// Flushes staged Git loose objects and `.ord/git/export-pending` with
    /// full durability when Barrier 1 ran on non-Linux or cross-mount fallback.
    pub fn flush_barrier1_fallback(&mut self, repo: &Repo) -> Result<(), CliError> {
        let writer = self.writer.take();
        self.defer_barrier = false;
        if let Some(writer) = writer {
            writer.flush()?;
        }
        if matches!(self.cfg.ref_storage, RefStorage::Files) {
            write_marker_with_durability(repo, &self.marker, WriteDurability::FULL)?;
            self.marker_durable = true;
        } else {
            self.marker_durable = false;
        }
        Ok(())
    }

    /// Returns whether this staged export has a durable recovery marker from
    /// Barrier 1 and can apply Git refs, `HEAD`, and the index before recording
    /// `SNAPSHOT`, `SAVE`, and `GIT_EXPORT` in one operation batch.
    pub fn can_coalesce_with_save(&self) -> bool {
        self.marker_durable
    }

    /// Returns whether Git ref, `HEAD`, and index durability barriers were
    /// deferred to the coalesced oplog `syncfs(2)` barrier.
    pub fn defer_barrier(&self) -> bool {
        self.defer_barrier
    }

    /// Applies Git refs, `HEAD`, and the Git index (with deferred barriers on
    /// Linux same-mount or full per-step durability otherwise) after Barrier 1
    /// made objects and `.ord/git/export-pending` durable, so the caller can
    /// record `SNAPSHOT`, `SAVE`, and `GIT_EXPORT` together in one
    /// `record_batch_coalesced` call.
    pub fn apply_before_oplog_commit(
        &mut self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &(impl SignerProvider + ?Sized),
        bridge: &mut BridgeContext,
    ) -> Result<StagedApplyOutcome, CliError> {
        self.apply_refs_and_index(repo, idx, signer, bridge, true, true)
    }

    /// Applies deferred Git refs, `HEAD`, and the Git index after working-copy
    /// checkout and immediately before Barrier 3 `syncfs(&ws_dir)` on Linux
    /// same-mount repositories.
    ///
    /// Recomputes bridge marks from `post_checkout_wc_state` and omits stale
    /// pre-checkout stat hints so the Git index reflects the freshly checked-out
    /// files on disk.
    pub fn apply_before_final_syncfs(
        &mut self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &(impl SignerProvider + ?Sized),
        bridge: &mut BridgeContext,
        post_checkout_wc_state: &WcState,
    ) -> Result<StagedApplyOutcome, CliError> {
        if !self.marker_durable || !self.defer_barrier {
            return Ok(StagedApplyOutcome::DeferAfterSave);
        }
        self.marks =
            mark_plan_with_cache(repo, Some(post_checkout_wc_state), bridge.bridge_marked())?;
        self.apply_refs_and_index(repo, idx, signer, bridge, false, false)
    }

    fn apply_refs_and_index(
        &mut self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &(impl SignerProvider + ?Sized),
        bridge: &mut BridgeContext,
        use_export_hints: bool,
        pass_pre_commit_view: bool,
    ) -> Result<StagedApplyOutcome, CliError> {
        fault::hit(fault::Point::MarkerWritten)?;
        for warning in self.report.warnings.drain(..) {
            print_warning(&warning);
        }
        bridge.invalidate_export_pending();

        let head_update = self.head.take().map(|new| HeadUpdate {
            new,
            old: self.report.observed.head.clone(),
        });
        self.pre_export_baseline = ref_state_cache::capture_or_load_pre_export_baseline(
            repo,
            idx,
            self.git.git_dir(),
            self.git.common_dir(),
            self.cfg.object_format,
            &self.updates,
        );
        let apply_outcome = match apply_refs_and_head_with_barrier(
            &self.cfg,
            &self.git,
            &self.updates,
            head_update,
            self.defer_barrier,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                bridge.set_git(self.git.clone());
                bridge.set_config(self.cfg.clone());
                return match error {
                    ApplyRefsError::Refs(RefError::Moved) => {
                        let _ = remove_marker_coalesced(repo, false);
                        Ok(StagedApplyOutcome::FallbackToExport)
                    }
                    ApplyRefsError::Refs(_) | ApplyRefsError::Head(_) => {
                        Ok(StagedApplyOutcome::ExportFailed(error.into_cli()))
                    }
                    ApplyRefsError::Cli(cli) => Err(cli),
                };
            }
        };
        self.refs_applied = Some(apply_outcome);

        let export_hints = if use_export_hints {
            self.report.verified_stats.as_ref()
        } else {
            None
        };
        let pre_commit_view = pass_pre_commit_view.then_some(&self.next_view);
        let pending = match perform_index_update_with_barrier(
            repo,
            idx,
            signer,
            &self.git,
            &self.cfg,
            self.index_base_commit.as_ref(),
            &self.mapping,
            &self.planned,
            &mut self.marker,
            Some(&self.marks),
            self.defer_barrier,
            export_hints,
            self.reader.take(),
            pre_commit_view,
        )? {
            IndexUpdateOutcome::Complete => false,
            IndexUpdateOutcome::Pending => true,
            IndexUpdateOutcome::NeedsRescue => return Ok(StagedApplyOutcome::DeferAfterSave),
        };

        let ws_name = repo.workspace_name().as_bytes();
        let planned_ws_head = self
            .planned
            .head_for_workspace(ws_name)
            .unwrap_or(&self.planned.head);
        let (actual_state, derived_state) = resolve_actual_state(
            &self.git,
            &self.cfg,
            &self.mapping,
            &self.report.observed,
            &self.updates,
            planned_ws_head,
            apply_outcome == ApplyRefsOutcome::Atomic && !pending,
        )?;
        let interference = planned_interference(ws_name, &self.planned, &actual_state);
        let sync_id = if !interference.any() {
            self.marker.sync.clone()
        } else {
            let refs_vec: Vec<(Vec<u8>, GitId)> = actual_state
                .refs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let sync = build_sync_record(
                repo,
                &self.next_view,
                self.mapping.sync_point(),
                self.cfg.object_format,
                actual_state.head.clone(),
                refs_vec,
                self.commit_records.clone(),
                Vec::new(),
            )?;
            store(repo, &sync)?
        };

        Ok(StagedApplyOutcome::ReadyForOplog(PreparedExportCommit {
            sync_id,
            actual_state,
            derived_state,
            interference,
            pending,
        }))
    }

    /// Records `op_type::GIT_EXPORT` using the already-durable `prepared.sync_id`
    /// (without emitting an extra `syncfs(2)`) and runs post-export cleanup after
    /// Barrier 3 `syncfs(&ws_dir)` flushed Git refs, `HEAD`, and index.
    pub fn finish_after_deferred_barrier(
        self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &(impl SignerProvider + ?Sized),
        bridge: &mut BridgeContext,
        prepared: PreparedExportCommit,
    ) -> Result<(), CliError> {
        pqvcs_cli_core::ops::record(
            repo,
            idx,
            signer.resolve()?,
            pqvcs_kernel::record::op_type::GIT_EXPORT,
            &self.next_view,
            std::slice::from_ref(&prepared.sync_id),
            None,
        )?;
        self.finish_after_coalesced_oplog(repo, idx, signer, bridge, prepared)
    }

    /// Completes cleanup after `SNAPSHOT`, `SAVE`, and `GIT_EXPORT` were
    /// durably recorded in a single `record_batch_coalesced` barrier.
    pub fn finish_after_coalesced_oplog(
        mut self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &(impl SignerProvider + ?Sized),
        bridge: &mut BridgeContext,
        prepared: PreparedExportCommit,
    ) -> Result<(), CliError> {
        fault::hit(fault::Point::OperationRecorded)?;
        import_interference_if_needed(
            repo,
            idx,
            signer,
            &self.git,
            &self.cfg,
            Some(&self.report.observed),
            &prepared.actual_state,
            &prepared.interference,
        )?;
        if prepared.pending {
            self.marker.exported = Some(prepared.sync_id);
            write_marker(repo, &self.marker)?;
        } else {
            remove_marker_coalesced(repo, self.defer_barrier || cfg!(target_os = "linux"))?;
            let refresh_mode = if prepared.interference.any() {
                ExportRefreshMode::Unsettled
            } else if prepared.derived_state {
                ExportRefreshMode::Derived {
                    baseline: self.pre_export_baseline.as_ref(),
                    updates: &self.updates,
                    actual_state: &prepared.actual_state,
                }
            } else {
                ExportRefreshMode::Scanned
            };
            ref_state_cache::refresh_after_export(
                repo,
                idx,
                self.git.git_dir(),
                self.git.common_dir(),
                self.cfg.object_format,
                &prepared.actual_state.raw_tag_oids,
                refresh_mode,
            );
        }
        bridge.set_git(self.git);
        bridge.set_config(self.cfg);
        bridge.invalidate_after_export();
        Ok(())
    }

    /// Writes `.ord/git/export-pending` before the coalesced oplog sync
    /// barrier (using `WriteDurability::NONE` on Linux same-mount so the oplog
    /// `syncfs` makes the marker, `wc-rev`, `wc-state`, and `oplog` durable
    /// together).
    pub fn write_marker_for_oplog(
        &mut self,
        repo: &Repo,
        operation_cursor: usize,
    ) -> Result<(), CliError> {
        if self.marker_durable {
            return Ok(());
        }
        self.marker.operation_cursor = Some(operation_cursor);
        let durability = if self.defer_barrier {
            WriteDurability::NONE
        } else {
            WriteDurability::FULL
        };
        write_marker_with_durability(repo, &self.marker, durability)
    }

    /// Applies Git refs, `HEAD`, index update, and records `GIT_EXPORT` after
    /// `SNAPSHOT`+`SAVE` and the export marker are durable.
    pub fn finish(
        mut self,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &(impl SignerProvider + ?Sized),
        bridge: &mut BridgeContext,
    ) -> Result<(), CliError> {
        let apply_outcome = if let Some(outcome) = self.refs_applied.take() {
            outcome
        } else {
            fault::hit(fault::Point::MarkerWritten)?;
            for warning in self.report.warnings.drain(..) {
                print_warning(&warning);
            }
            bridge.invalidate_export_pending();

            let head_update = self.head.take().map(|new| HeadUpdate {
                new,
                old: self.report.observed.head.clone(),
            });
            self.pre_export_baseline = ref_state_cache::capture_or_load_pre_export_baseline(
                repo,
                idx,
                self.git.git_dir(),
                self.git.common_dir(),
                self.cfg.object_format,
                &self.updates,
            );
            match apply_refs_and_head_with_barrier(
                &self.cfg,
                &self.git,
                &self.updates,
                head_update,
                self.defer_barrier,
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    let mapping = self.mapping;
                    bridge.set_git(self.git);
                    bridge.set_config(self.cfg);
                    if matches!(error, ApplyRefsError::Refs(RefError::Moved)) {
                        let _ = remove_marker_coalesced(repo, false);
                        export_with_context(repo, idx, signer, &mapping, Some(bridge))?;
                        bridge.invalidate_after_export();
                        return Ok(());
                    }
                    return Err(error.into_cli());
                }
            }
        };

        if let Some(wc_state) = bridge.wc_state() {
            self.marks = mark_plan_with_cache(repo, Some(wc_state), bridge.bridge_marked())?;
        }

        let pending = matches!(
            perform_index_update_with_barrier(
                repo,
                idx,
                signer,
                &self.git,
                &self.cfg,
                self.index_base_commit.as_ref(),
                &self.mapping,
                &self.planned,
                &mut self.marker,
                Some(&self.marks),
                self.defer_barrier,
                self.report.verified_stats.as_ref(),
                self.reader.take(),
                None,
            )?,
            IndexUpdateOutcome::Pending
        );
        let ws_name = repo.workspace_name().as_bytes();
        let planned_ws_head = self
            .planned
            .head_for_workspace(ws_name)
            .unwrap_or(&self.planned.head);
        let (actual_state, derived_state) = resolve_actual_state(
            &self.git,
            &self.cfg,
            &self.mapping,
            &self.report.observed,
            &self.updates,
            planned_ws_head,
            apply_outcome == ApplyRefsOutcome::Atomic && !pending,
        )?;
        let interference = planned_interference(ws_name, &self.planned, &actual_state);
        let exported = record_export_operation_with_barrier(
            repo,
            idx,
            signer,
            self.cfg.object_format,
            copy_state(&actual_state),
            &self.commit_records,
            None,
            self.defer_barrier,
        )?;
        import_interference_if_needed(
            repo,
            idx,
            signer,
            &self.git,
            &self.cfg,
            Some(&self.report.observed),
            &actual_state,
            &interference,
        )?;
        if pending {
            self.marker.exported = Some(exported);
            write_marker(repo, &self.marker)?;
        } else {
            remove_marker_coalesced(repo, self.defer_barrier || cfg!(target_os = "linux"))?;
            let refresh_mode = if interference.any() {
                ExportRefreshMode::Unsettled
            } else if derived_state {
                ExportRefreshMode::Derived {
                    baseline: self.pre_export_baseline.as_ref(),
                    updates: &self.updates,
                    actual_state: &actual_state,
                }
            } else {
                ExportRefreshMode::Scanned
            };
            ref_state_cache::refresh_after_export(
                repo,
                idx,
                self.git.git_dir(),
                self.git.common_dir(),
                self.cfg.object_format,
                &actual_state.raw_tag_oids,
                refresh_mode,
            );
        }
        bridge.set_git(self.git);
        bridge.set_config(self.cfg);
        bridge.invalidate_after_export();
        Ok(())
    }
}

pub(super) fn resolve_actual_state(
    git: &Git,
    cfg: &GitConfig,
    mapping: &Mapping,
    observed: &GitState,
    updates: &[RefUpdate],
    planned_ws_head: &HeadState,
    can_derive: bool,
) -> Result<(GitState, bool), CliError> {
    if can_derive {
        let derived = derive_post_export_state(observed, updates, planned_ws_head);
        let (current_head, current_commit) = refs::read_head_and_commit(git.git_dir(), cfg, git)?;
        if current_head == *planned_ws_head && current_commit.as_ref() == derived.head_commit() {
            return Ok((derived, true));
        }
    }
    Ok((
        refs::read_state_with_mapping(git.git_dir(), cfg, git, Some(mapping))?,
        false,
    ))
}

/// Result of attempting to stage a colocated Git export inside `ord save`.
#[derive(Debug)]
pub enum StagedSaveExportOutcome {
    /// Export objects and planned sync record were staged into `batch`.
    Staged(Box<StagedSaveExport>),
    /// Fall back to the standard post-save `finish_with_context` path.
    Fallback,
    /// Git is unavailable or refused repository ownership for this command;
    /// the warning has already been emitted and post-save export should be skipped.
    Unavailable,
}

/// Attempts to stage a colocated Git export for `ord save` into the same
/// `FsStoreBatch` as the native save objects.
#[allow(clippy::too_many_arguments)]
pub fn try_stage_save_export(
    repo: &Repo,
    idx: &OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    batch: &pqvcs_kernel_store::FsStoreBatch,
    next_view: &View,
    wc_state: &WcState,
    bridge: &mut BridgeContext,
) -> Result<StagedSaveExportOutcome, CliError> {
    if !bridge.is_colocated(repo)
        || idx.has_git_recovery_interference()
        || bridge.export_pending(repo)
    {
        return Ok(StagedSaveExportOutcome::Fallback);
    }
    if colocate::validate_dot_git(repo.root()).is_err() {
        return Ok(StagedSaveExportOutcome::Fallback);
    }
    let Some((git, cfg)) =
        resolve_git_and_config(repo, Some(bridge), GitUnavailablePolicy::WarnAndContinue)?
    else {
        return Ok(StagedSaveExportOutcome::Unavailable);
    };
    if index::in_progress(git.git_dir())?.is_some() {
        bridge.set_git(git);
        bridge.set_config(cfg);
        return Ok(StagedSaveExportOutcome::Fallback);
    }
    let mapping = match bridge.take_mapping(idx) {
        Some(mapping) => mapping,
        None => mapping::load(repo, idx)?,
    };
    let observed = bridge.take_git_state();
    let desired_head = bridge.take_desired_head();
    let snapshot_tree = bridge.snapshot_tree();
    let (report, writer, reader) = super::super::export::stage_export_with_batch(
        repo,
        idx,
        signer,
        &mapping,
        &git,
        &cfg,
        observed,
        desired_head.as_ref(),
        batch,
        next_view,
        snapshot_tree,
    )?;

    let ws_name = repo.workspace_name().as_bytes();
    let expected = mapping
        .sync_point()
        .and_then(|sync| state_from_sync(ws_name, sync));
    let stale_observation = match expected.as_ref() {
        Some(expected) => !same_git_state(&report.observed, expected),
        None => first_sync_has_unreconciled_commit(&report.observed),
    };
    if stale_observation {
        bridge.set_git(git);
        bridge.set_config(cfg);
        bridge.set_mapping(idx, mapping);
        if let Some(desired) = desired_head {
            bridge.set_desired_head(desired);
        }
        return Ok(StagedSaveExportOutcome::Fallback);
    }

    let updates = copy_updates(&report.updates);
    let planned_ref_map = planned_refs(&report.observed, &updates);
    let head = match &report.head {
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

    let marks = mark_plan_with_cache(repo, Some(wc_state), bridge.bridge_marked())?;
    let first_sync = mapping.sync_point().is_none();
    if report.commits.is_empty()
        && updates.is_empty()
        && head.is_none()
        && !marks.changed
        && !first_sync
    {
        bridge.set_git(git);
        bridge.set_config(cfg);
        bridge.set_mapping(idx, mapping);
        return Ok(StagedSaveExportOutcome::Fallback);
    }

    let planned_head = head.clone().unwrap_or_else(|| report.observed.head.clone());
    let commit_records: Vec<ObjectId> = report
        .commits
        .iter()
        .map(|commit| commit.record.clone())
        .collect();
    let planned = build_sync_record(
        repo,
        next_view,
        mapping.sync_point(),
        cfg.object_format,
        planned_head,
        planned_ref_map.into_iter().collect(),
        commit_records.clone(),
        Vec::new(),
    )?;
    let planned_id = store_in(batch, &planned)?;
    let index_base_commit = report.observed.head_commit().cloned();
    let from = idx.git_syncs().last().cloned();
    let before_refs = {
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
    };
    let marker = Marker {
        workspace: Some(repo.workspace_name().to_owned()),
        sync: planned_id,
        from,
        before_head: Some(report.observed.head.clone()),
        before_head_commit: Some(index_base_commit.clone()),
        before_refs: Some(before_refs),
        index: None,
        rescue: None,
        exported: None,
        operation_cursor: None,
    };
    let defer_barrier = can_defer_linux_barrier(repo, &git, updates.len());

    Ok(StagedSaveExportOutcome::Staged(Box::new(
        StagedSaveExport {
            git,
            cfg,
            mapping,
            next_view: next_view.clone(),
            report,
            writer: Some(writer),
            reader,
            updates,
            head,
            marks,
            planned,
            commit_records,
            index_base_commit,
            marker,
            defer_barrier,
            marker_durable: false,
            refs_applied: None,
            pre_export_baseline: None,
        },
    )))
}
