//! Linux Barrier 1 two-phase publish and Barrier 3 fallback sync hooks for
//! [`super::StagedSaveExport`].

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;

#[cfg(target_os = "linux")]
use super::super::super::atomic_write::WriteDurability;
#[cfg(target_os = "linux")]
use super::super::super::config::RefStorage;
#[cfg(target_os = "linux")]
use super::super::super::objects::LooseWriter;
#[cfg(target_os = "linux")]
use super::super::super::refs;
#[cfg(target_os = "linux")]
use super::super::marker::StagedExportMarker;
#[cfg(target_os = "linux")]
use super::super::write_marker_with_durability;
use super::StagedSaveExport;

impl StagedSaveExport {
    /// Pre-stages `.ord/git/export-pending` to a sibling temporary file before
    /// Barrier 1 Phase 1 `syncfs(2)` on Linux same-mount repositories when
    /// `RefStorage::Files` is active.
    #[cfg(target_os = "linux")]
    pub fn stage_barrier1_marker_linux(&mut self, repo: &Repo) -> Result<(), CliError> {
        if self.defer_barrier && matches!(self.cfg.ref_storage, RefStorage::Files) {
            self.staged_marker = Some(StagedExportMarker::stage(repo, &self.marker)?);
        }
        Ok(())
    }

    /// Returns `true` if this staged export has staged Git loose objects to
    /// publish after Barrier 1 Phase 1 `syncfs(2)` on Linux same-mount.
    #[cfg(target_os = "linux")]
    pub fn has_barrier1_objects_linux(&self) -> bool {
        self.defer_barrier
            && self
                .writer
                .as_ref()
                .is_some_and(LooseWriter::has_pending_work)
    }

    /// Returns `true` if this staged export has a pre-staged
    /// `.ord/git/export-pending` temporary file ready to publish after
    /// Barrier 1 Phase 2 `syncfs(2)` on Linux same-mount.
    #[cfg(target_os = "linux")]
    pub fn has_barrier1_marker_linux(&self) -> bool {
        self.staged_marker.is_some()
    }

    /// Publishes staged Git loose objects without an individual fsync, after
    /// Barrier 1 Phase 1 `syncfs(2)` and before Phase 2 `syncfs(2)` on Linux
    /// same-mount.
    #[cfg(target_os = "linux")]
    pub fn publish_barrier1_objects_linux(&mut self) -> Result<(), CliError> {
        if !self.defer_barrier {
            return Ok(());
        }
        if let Some(writer) = &self.writer
            && writer.has_pending_work()
        {
            writer.publish_without_sync()?;
            self.git_objects_published = true;
        }
        Ok(())
    }

    /// Publishes the pre-staged `.ord/git/export-pending` temporary file and
    /// flushes `.ord/git`, after Barrier 1 Phase 2 `syncfs(2)` on Linux
    /// same-mount.
    #[cfg(target_os = "linux")]
    pub fn publish_barrier1_marker_linux(&mut self) -> Result<(), CliError> {
        if let Some(staged) = self.staged_marker.take() {
            staged.publish_and_flush_dir()?;
        }
        Ok(())
    }

    /// Drops any pre-staged `.ord/git/export-pending` temporary file so it is
    /// removed immediately if Barrier 1 aborts with an error.
    #[cfg(target_os = "linux")]
    pub fn discard_barrier1_marker_linux(&mut self) {
        self.staged_marker = None;
    }

    /// Completes Barrier 1 bookkeeping after the caller's Linux same-mount
    /// two-phase `syncfs(2)` attempt (`used_syncfs == true`) or `ENOSYS`/`EPERM`
    /// fallback (`used_syncfs == false`).
    #[cfg(target_os = "linux")]
    pub fn after_barrier1_linux(&mut self, repo: &Repo, used_syncfs: bool) -> Result<(), CliError> {
        self.staged_marker = None;
        let writer = self.writer.take();
        let files_ref_storage = matches!(self.cfg.ref_storage, RefStorage::Files);
        if self.defer_barrier && used_syncfs {
            if let Some(writer) = writer {
                writer.mark_published_durable();
            }
            self.marker_durable = files_ref_storage;
            return Ok(());
        }
        self.defer_barrier = false;
        if let Some(writer) = writer {
            if self.git_objects_published {
                writer.sync_published_fallback()?;
            } else {
                writer.flush()?;
            }
        }
        if files_ref_storage {
            write_marker_with_durability(repo, &self.marker, WriteDurability::FULL)?;
            self.marker_durable = true;
        } else {
            self.marker_durable = false;
        }
        Ok(())
    }

    /// Flushes all deferred Git refs, `HEAD`, `.git/index`, and their parent
    /// directories when Barrier 3 `syncfs(2)` returns `ENOSYS` or `EPERM`, and
    /// clears `defer_barrier` so subsequent marker removal flushes `.ord/git`.
    #[cfg(target_os = "linux")]
    pub fn flush_deferred_barrier_fallback(&mut self) -> Result<(), CliError> {
        if !self.defer_barrier {
            return Ok(());
        }
        self.defer_barrier = false;
        if self.refs_applied.is_some() {
            refs::barriers::flush_barriers_targeted(
                &self.cfg,
                &self.git,
                self.updates.iter().map(|update| update.name.as_slice()),
                self.head_applied,
                true,
            )?;
        }
        Ok(())
    }
}
