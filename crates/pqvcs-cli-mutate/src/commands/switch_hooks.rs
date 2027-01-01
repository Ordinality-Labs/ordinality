//! Colocated Git export hooks for coalesced `ord switch`, `ord next`, and
//! `ord prev` checkout transactions.

use pqvcs_cli_git::git::remotes::{set_and_record_branch_upstream, ResolvedUpstream};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;

use crate::bridge_context::BridgeContext;
use crate::error::CliError;
use crate::git::sync::{PreparedExportCommit, StagedApplyOutcome, StagedSaveExport};
use crate::head::LocalHead;
use crate::keys::SignerProvider;
use crate::ops::OpIndex;
use crate::repo::Repo;
#[cfg(target_os = "linux")]
use crate::wc::state::WcState;
use pqvcs_cli_wc::wc::checkout::{CheckoutTxHooks, ExtraPendingOp};

pub(crate) struct SwitchExportHooks<'a, S: SignerProvider + ?Sized> {
    pub(crate) signer: &'a S,
    pub(crate) bridge: &'a mut BridgeContext,
    pub(crate) next_view: &'a View,
    pub(crate) operation_cursor: usize,
    pub(crate) staged_export: Option<Box<StagedSaveExport>>,
    pub(crate) prepared_export: Option<PreparedExportCommit>,
    pub(crate) deferred_export_error: Option<CliError>,
}

impl<S: SignerProvider + ?Sized> CheckoutTxHooks for SwitchExportHooks<'_, S> {
    fn has_barrier1_work(&self) -> bool {
        self.staged_export.is_some()
    }

    #[cfg(target_os = "linux")]
    fn stage_barrier1_marker_linux(&mut self, repo: &Repo) -> Result<(), CliError> {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.stage_barrier1_marker_linux(repo)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn has_barrier1_objects_linux(&self) -> bool {
        self.staged_export
            .as_deref()
            .is_some_and(StagedSaveExport::has_barrier1_objects_linux)
    }

    #[cfg(target_os = "linux")]
    fn has_barrier1_marker_linux(&self) -> bool {
        self.staged_export
            .as_deref()
            .is_some_and(StagedSaveExport::has_barrier1_marker_linux)
    }

    #[cfg(target_os = "linux")]
    fn publish_barrier1_objects_linux(&mut self, _repo: &Repo) -> Result<(), CliError> {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.publish_barrier1_objects_linux()?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn publish_barrier1_marker_linux(&mut self, _repo: &Repo) -> Result<(), CliError> {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.publish_barrier1_marker_linux()?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn discard_barrier1_marker_linux(&mut self) {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.discard_barrier1_marker_linux();
        }
    }

    #[cfg(target_os = "linux")]
    fn after_barrier1_linux(&mut self, repo: &Repo, used_syncfs: bool) -> Result<(), CliError> {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.after_barrier1_linux(repo, used_syncfs)?;
        }
        Ok(())
    }

    fn flush_barrier1_fallback(&mut self, repo: &Repo) -> Result<(), CliError> {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.flush_barrier1_fallback(repo)?;
        }
        Ok(())
    }

    fn before_oplog_commit_without_checkout(
        &mut self,
        repo: &Repo,
        idx: &mut OpIndex,
    ) -> Result<Option<ExtraPendingOp>, CliError> {
        let Some(staged) = self.staged_export.as_mut() else {
            return Ok(None);
        };
        if !staged.can_coalesce_with_save() {
            return Ok(None);
        }
        match staged.apply_before_oplog_commit(repo, idx, self.signer, self.bridge)? {
            StagedApplyOutcome::ReadyForOplog(prepared) => {
                let sync_id = prepared.sync_id.clone();
                self.prepared_export = Some(prepared);
                Ok(Some(ExtraPendingOp {
                    op_type: op_type::GIT_EXPORT,
                    view: self.next_view.clone(),
                    created: vec![sync_id],
                    second_input: None,
                }))
            }
            StagedApplyOutcome::FallbackToExport => {
                self.staged_export = None;
                Ok(None)
            }
            StagedApplyOutcome::DeferAfterSave => Ok(None),
            StagedApplyOutcome::ExportFailed(err) => {
                self.deferred_export_error = Some(err);
                self.staged_export = None;
                Ok(None)
            }
        }
    }

    fn before_oplog_sync(&mut self, repo: &Repo) -> Result<(), CliError> {
        if self.prepared_export.is_none()
            && let Some(staged) = self.staged_export.as_mut()
        {
            staged.write_marker_for_oplog(repo, self.operation_cursor)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn before_final_syncfs(
        &mut self,
        repo: &Repo,
        idx: &mut OpIndex,
        wc_state: &WcState,
    ) -> Result<(), CliError> {
        let Some(staged) = self.staged_export.as_mut() else {
            return Ok(());
        };
        match staged.apply_before_final_syncfs(repo, idx, self.signer, self.bridge, wc_state)? {
            StagedApplyOutcome::ReadyForOplog(prepared) => {
                self.prepared_export = Some(prepared);
            }
            StagedApplyOutcome::FallbackToExport => {
                self.staged_export = None;
            }
            StagedApplyOutcome::DeferAfterSave => {}
            StagedApplyOutcome::ExportFailed(err) => {
                self.deferred_export_error = Some(err);
                self.staged_export = None;
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn on_final_syncfs_fallback(&mut self, _repo: &Repo) -> Result<(), CliError> {
        if let Some(staged) = self.staged_export.as_mut() {
            staged.flush_deferred_barrier_fallback()?;
        }
        Ok(())
    }
}

pub(super) fn apply_switch_upstream_tracking(
    repo: &Repo,
    op_id: &ObjectId,
    upstream: Option<&ResolvedUpstream>,
    next_head: &LocalHead,
) -> Result<(), CliError> {
    let (Some(upstream), LocalHead::Attached(branch_bytes)) = (upstream, next_head) else {
        return Ok(());
    };
    let branch_name = std::str::from_utf8(branch_bytes).map_err(|_| {
        CliError::Branch(
            "branch name must be valid UTF-8 to configure upstream tracking".to_owned(),
        )
    })?;
    match crate::git::config::find_and_read(repo)? {
        crate::git::config::FoundGitConfig::Ready(git, _) => {
            set_and_record_branch_upstream(repo, op_id, &git, branch_name, upstream)
        }
        crate::git::config::FoundGitConfig::Unavailable(reason) => Err(CliError::Branch(format!(
            "cannot configure upstream tracking: Git is unavailable ({})",
            reason.0
        ))),
    }
}
