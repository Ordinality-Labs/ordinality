//! Optional lifecycle hooks for coalescing external durability work into
//! [`super::execute_transaction_with_hooks`] barriers.

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;

#[cfg(target_os = "linux")]
use crate::wc::state::WcState;

/// Optional owned operation to append to the Barrier 2 oplog batch (for
/// example, a coalesced `GIT_EXPORT` operation on an equal-tree switch).
#[derive(Debug)]
pub struct ExtraPendingOp {
    /// Operation type constant from [`pqvcs_kernel::record::op_type`].
    pub op_type: u64,
    /// Post-operation [`View`] (must already be durable in the object store).
    pub view: View,
    /// Created object IDs for this operation.
    pub created: Vec<ObjectId>,
    /// Optional second input operation ID.
    pub second_input: Option<ObjectId>,
}

/// Optional lifecycle hooks for coalescing external durability work (such as
/// colocated Git export) into [`super::execute_transaction_with_hooks`] barriers.
pub trait CheckoutTxHooks {
    /// Returns `true` if this hook has Barrier 1 work to coalesce into
    /// `batch.finish_two_phase_with_same_mount_publish` on Linux same-mount.
    fn has_barrier1_work(&self) -> bool {
        false
    }

    /// Pre-stages any Barrier 1 recovery marker temporary file (such as
    /// `.ord/git/export-pending.tmp-*`) before Phase 1 `syncfs(2)` on Linux
    /// same-mount so its payload is durable prior to rename.
    #[cfg(target_os = "linux")]
    fn stage_barrier1_marker_linux(&mut self, _repo: &Repo) -> Result<(), CliError> {
        Ok(())
    }

    /// Returns `true` if this hook has staged loose objects to publish after
    /// Phase 1 `syncfs(2)` and before Phase 2 `syncfs(2)` on Linux same-mount.
    #[cfg(target_os = "linux")]
    fn has_barrier1_objects_linux(&self) -> bool {
        self.has_barrier1_work()
    }

    /// Returns `true` if this hook has a pre-staged recovery marker to publish
    /// after Phase 2 `syncfs(2)` on Linux same-mount.
    #[cfg(target_os = "linux")]
    fn has_barrier1_marker_linux(&self) -> bool {
        self.has_barrier1_work()
    }

    /// Publishes staged Barrier 1 loose objects without an individual fsync,
    /// after Phase 1 `syncfs(2)` and before Phase 2 `syncfs(2)` on Linux
    /// same-mount.
    #[cfg(target_os = "linux")]
    fn publish_barrier1_objects_linux(&mut self, _repo: &Repo) -> Result<(), CliError> {
        Ok(())
    }

    /// Publishes the pre-staged Barrier 1 recovery marker and flushes its
    /// parent directory, after Phase 2 `syncfs(2)` on Linux same-mount.
    #[cfg(target_os = "linux")]
    fn publish_barrier1_marker_linux(&mut self, _repo: &Repo) -> Result<(), CliError> {
        Ok(())
    }

    /// Discards any pre-staged Barrier 1 recovery marker temporary file if
    /// Barrier 1 aborts with an error before publication completes.
    #[cfg(target_os = "linux")]
    fn discard_barrier1_marker_linux(&mut self) {}

    /// Invoked after Barrier 1's `syncfs(2)` attempt on Linux same-mount.
    /// `used_syncfs` is `true` if `syncfs(2)` succeeded and `false` if it
    /// fell back due to `ENOSYS`/`EPERM`.
    #[cfg(target_os = "linux")]
    fn after_barrier1_linux(&mut self, _repo: &Repo, _used_syncfs: bool) -> Result<(), CliError> {
        Ok(())
    }

    /// Invoked after `batch.finish()` on non-Linux or cross-mount fallback.
    fn flush_barrier1_fallback(&mut self, _repo: &Repo) -> Result<(), CliError> {
        Ok(())
    }

    /// Invoked after Barrier 1 and before Barrier 2 on the `skip_checkout == true`
    /// path. May return an extra operation (such as `GIT_EXPORT`) to include in
    /// the same oplog batch.
    fn before_oplog_commit_without_checkout(
        &mut self,
        _repo: &Repo,
        _idx: &mut OpIndex,
    ) -> Result<Option<ExtraPendingOp>, CliError> {
        Ok(None)
    }

    /// Invoked inside Barrier 2's `pre_sync` callback right before the oplog
    /// `syncfs(2)` barrier.
    fn before_oplog_sync(&mut self, _repo: &Repo) -> Result<(), CliError> {
        Ok(())
    }

    /// Invoked in Step 5 (`finalize_coalesced`) after working-copy checkout,
    /// immediately before Barrier 3's `syncfs(&ws_dir)` on Linux same-mount
    /// (and before `.ord/wc-state`, `.ord/head`, and `.ord/checkout-pending`
    /// finalization).
    #[cfg(target_os = "linux")]
    fn before_final_syncfs(
        &mut self,
        _repo: &Repo,
        _idx: &mut OpIndex,
        _wc_state: &WcState,
    ) -> Result<(), CliError> {
        Ok(())
    }

    /// Invoked in Step 5 (`finalize_coalesced`) when Barrier 3's
    /// `syncfs(&ws_dir)` returns `ENOSYS` or `EPERM`, so hooks can flush any
    /// deferred durability artifacts written during `before_final_syncfs`.
    #[cfg(target_os = "linux")]
    fn on_final_syncfs_fallback(&mut self, _repo: &Repo) -> Result<(), CliError> {
        Ok(())
    }
}

pub(super) struct NoopCheckoutTxHooks;

impl CheckoutTxHooks for NoopCheckoutTxHooks {}

/// Runs two-phase Barrier 1 on Linux same-mount when `hooks.has_barrier1_work()`
/// is true, coordinating pre-staged marker cleanup on error and `ENOSYS`/`EPERM`
/// fallback.
#[cfg(target_os = "linux")]
pub(super) fn finish_hooked_barrier1_linux(
    repo: &Repo,
    batch: pqvcs_kernel_store::FsStoreBatch<'_>,
    mut staged_marker: Option<super::StagedMarker>,
    hooks: &mut dyn CheckoutTxHooks,
) -> Result<bool, CliError> {
    hooks.stage_barrier1_marker_linux(repo)?;
    let has_phase1_objects = hooks.has_barrier1_objects_linux();
    let has_phase2_marker = staged_marker.is_some() || hooks.has_barrier1_marker_linux();
    let finish_result = {
        let hooks_cell = std::cell::RefCell::new(&mut *hooks);
        batch.finish_two_phase_with_same_mount_publish::<CliError, _, _>(
            has_phase1_objects,
            || hooks_cell.borrow_mut().publish_barrier1_objects_linux(repo),
            has_phase2_marker,
            || {
                if let Some(marker) = staged_marker.as_mut() {
                    marker.publish_nosync()?;
                    pqvcs_cli_core::repo::flush_dir(repo.workspace_dir())?;
                }
                hooks_cell.borrow_mut().publish_barrier1_marker_linux(repo)
            },
        )
    };
    let used_syncfs = match finish_result {
        Ok(used) => used,
        Err(err) => {
            hooks.discard_barrier1_marker_linux();
            return Err(err);
        }
    };
    if !used_syncfs
        && let Some(marker) = staged_marker
        && let Err(err) = marker.sync_and_publish(repo)
    {
        hooks.discard_barrier1_marker_linux();
        return Err(err);
    }
    hooks.after_barrier1_linux(repo, used_syncfs)?;
    Ok(used_syncfs)
}
