use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::{op_type, AgentChangeWarrant, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::save::stage_saved_revision_in_batch;
use crate::commands::{finish_with_context, BridgeContext};
use crate::git::sync::{try_stage_save_export, StagedSaveExport, StagedSaveExportOutcome};
use crate::keys::Signer;
use crate::ops::{record_batch_coalesced, CheckpointPolicy, OpIndex, PendingOp};
use crate::proof::ScanOverlayStore;
use crate::repo::Repo;
use crate::wc::scan::RevisionScan;
use crate::CliError;

pub(super) struct PersistedProofSave {
    pub(super) save_op: ObjectId,
    pub(super) save_position: u64,
    pub(super) now: u64,
    pub(super) wc_state_persisted: bool,
    pub(super) git_unavailable: bool,
    pub(super) staged_export: Option<Box<StagedSaveExport>>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn stage_and_record_proof_save(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    overlay: ScanOverlayStore<'_>,
    signed_warrant: Option<&SignedRecord<AgentChangeWarrant>>,
    scan_revision: &ObjectId,
    scan_change: &Change,
    scan: &mut RevisionScan,
    bridge: &mut BridgeContext,
) -> Result<PersistedProofSave, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams("proof create needs init"))?;
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;
    let now = SystemClock.now();
    let batch = repo.store().batch();
    overlay.into_persist_into(&batch)?;
    if let Some(signed_warrant) = signed_warrant {
        batch.put(&signed_warrant.payload)?;
    }
    let (next, next_view) =
        stage_saved_revision_in_batch(repo, idx, &batch, &view, scan_revision, scan_change, now)?;
    let (mut staged_export, git_unavailable) =
        match try_stage_save_export(repo, idx, signer, &batch, &next_view, &scan.state, bridge)? {
            StagedSaveExportOutcome::Staged(staged) => (Some(staged), false),
            StagedSaveExportOutcome::Fallback => (None, false),
            StagedSaveExportOutcome::Unavailable => (None, true),
        };
    if let Some(staged) = &mut staged_export {
        staged.flush_with_batch(repo, batch)?;
    } else {
        batch.finish()?;
    }

    let save_created = [scan_revision.clone(), next];
    let pending_ops = [PendingOp {
        op_type: op_type::SAVE,
        view: &next_view,
        created: &save_created,
        second_input: None,
    }];
    let mut wc_state_persisted = false;
    let operation_cursor = idx.ops().len().saturating_add(pending_ops.len());
    let checkpoint = if staged_export.is_some() {
        CheckpointPolicy::Defer
    } else {
        CheckpointPolicy::Write
    };
    let mut pre_sync = || -> Result<(), CliError> {
        if scan.changed.is_some() || scan.save_state() {
            scan.persist_state(repo)?;
        }
        wc_state_persisted = true;
        if let Some(staged) = &mut staged_export {
            staged.write_marker_for_oplog(repo, operation_cursor)?;
        }
        Ok(())
    };
    let op_ids = record_batch_coalesced(
        repo,
        idx,
        signer,
        &pending_ops,
        Some(&mut pre_sync),
        false,
        checkpoint,
    )?;
    let save_op = op_ids.last().cloned().ok_or(KernelError::InvalidParams(
        "proof create recorded no operation",
    ))?;
    let save_position = idx
        .ops()
        .iter()
        .find(|op| op.op_id == save_op)
        .map(|op| op.position as u64)
        .unwrap_or(0);

    Ok(PersistedProofSave {
        save_op,
        save_position,
        now,
        wc_state_persisted,
        git_unavailable,
        staged_export,
    })
}

pub(super) fn finish_persisted_proof_export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mut scan: RevisionScan,
    persisted: PersistedProofSave,
    bridge: &mut BridgeContext,
) -> Result<(), CliError> {
    if !persisted.wc_state_persisted && (scan.changed.is_some() || scan.save_state()) {
        scan.persist_state(repo)?;
    }
    bridge.set_wc_state(scan.state);
    if !persisted.git_unavailable {
        if let Some(staged) = persisted.staged_export {
            staged.finish(repo, idx, signer, bridge)?;
        } else {
            finish_with_context(repo, idx, signer, Some(bridge))?;
        }
    }
    Ok(())
}
