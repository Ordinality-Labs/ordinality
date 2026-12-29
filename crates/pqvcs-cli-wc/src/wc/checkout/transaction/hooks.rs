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
    /// `batch.finish_with_same_mount_publish` on Linux same-mount.
    fn has_barrier1_work(&self) -> bool {
        false
    }

    /// Publishes staged Barrier 1 artifacts without an individual fsync,
    /// immediately before the single Barrier 1 `syncfs(2)` on Linux same-mount.
    #[cfg(target_os = "linux")]
    fn publish_barrier1_nosync(&mut self, _repo: &Repo) -> Result<(), CliError> {
        Ok(())
    }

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
}

pub(super) struct NoopCheckoutTxHooks;

impl CheckoutTxHooks for NoopCheckoutTxHooks {}
