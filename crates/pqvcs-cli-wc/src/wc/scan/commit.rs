//! Coalesced single-barrier commit helper for working-copy auto-snapshots.

#[cfg(target_os = "linux")]
use std::fs;

use pqvcs_kernel::record::op_type;
use pqvcs_kernel_store::FsStoreBatch;

use crate::wc::state::WcState;
use crate::wc::tree::SnapshotTreeState;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, OpIndex};
#[cfg(target_os = "linux")]
use pqvcs_cli_core::ops::{record_batch_coalesced_with_op_ids, CheckpointPolicy, PendingOp};
#[cfg(target_os = "linux")]
use pqvcs_cli_core::repo::flush_dir;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::tree::TreeStatsIndex;

use super::helpers::{RevisionScan, SnapshotReport};

/// Checks whether `.ord/objects`, `.ord` (holding `.ord/oplog`), and the
/// workspace metadata directory (holding `.ord/wc-rev`) reside on the same
/// Linux filesystem device (`st_dev`).
///
/// Compares directory `st_dev` values rather than mixing directories with
/// regular files because Linux overlayfs assigns directories a virtual `st_dev`
/// distinct from upper-layer regular files on the same mount.
#[cfg(target_os = "linux")]
fn snapshot_paths_same_dev(repo: &Repo) -> bool {
    use std::os::unix::fs::MetadataExt;

    let objects_path = repo.dir().join("objects");
    let Ok(objects_dev) = fs::metadata(&objects_path).map(|m| m.dev()) else {
        return false;
    };
    let Ok(oplog_dir_dev) = fs::metadata(repo.dir()).map(|m| m.dev()) else {
        return false;
    };
    let Ok(ws_dir_dev) = fs::metadata(repo.workspace_dir()).map(|m| m.dev()) else {
        return false;
    };
    objects_dev == oplog_dir_dev && objects_dev == ws_dir_dev
}

/// Commits a [`RevisionScan`], optionally coalescing an open [`FsStoreBatch`]
/// with the `op_type::SNAPSHOT` oplog append, `.ord/wc-rev`, and `.ord/wc-state`
/// delta behind one Linux `syncfs(2)` durability barrier when all paths share
/// one filesystem device (`st_dev`).
pub(super) fn record_scan_returning_context_with_batch(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
    batch: Option<FsStoreBatch<'_>>,
) -> Result<(SnapshotReport, WcState, Option<SnapshotTreeState>), CliError> {
    let RevisionScan {
        changed,
        created,
        mut state,
        save_state,
        state_delta,
        mut report,
        snapshot_tree,
        pending_tree_stats,
        observed_wc_rev: _,
    } = scan;

    let did_change = changed.is_some();
    if let Some((view, rev)) = changed {
        let created_slice = if created.is_empty() {
            std::slice::from_ref(&rev)
        } else {
            created.as_slice()
        };
        #[cfg(target_os = "linux")]
        if snapshot_paths_same_dev(repo)
            && let Some(batch) = batch
        {
            let published = batch.publish_without_sync()?;
            let staged_wc_state = state.stage_with_delta(repo, state_delta.as_ref())?;
            let pending = PendingOp {
                op_type: op_type::SNAPSHOT,
                view: &view,
                created: created_slice,
                second_input: None,
            };
            let (mut op_ids, syncfs_used) = record_batch_coalesced_with_op_ids(
                repo,
                idx,
                signer.resolve()?,
                std::slice::from_ref(&pending),
                None,
                true,
                CheckpointPolicy::Defer,
            )?;
            if syncfs_used {
                published.mark_synced();
            } else {
                published.sync_targeted()?;
            }
            idx.write_checkpoint(repo);
            pqvcs_cli_core::commit_graph::CommitGraphCache::persist_view(repo, repo.store(), &view);
            report.op = op_ids.pop();
            if let Some(staged) = staged_wc_state {
                if !syncfs_used {
                    staged.sync_file()?;
                }
                staged.commit_nosync(&mut state)?;
                flush_dir(repo.workspace_dir())?;
            } else {
                state.save_with_delta(repo, state_delta.as_ref())?;
            }
            TreeStatsIndex::persist_records(repo, &pending_tree_stats);
            return Ok((report, state, snapshot_tree));
        }

        if let Some(batch) = batch {
            batch.finish()?;
        }
        report.op = Some(record(
            repo,
            idx,
            signer.resolve()?,
            op_type::SNAPSHOT,
            &view,
            created_slice,
            None,
        )?);
    } else if let Some(batch) = batch {
        batch.finish()?;
    }

    if did_change || save_state {
        state.save_with_delta(repo, state_delta.as_ref())?;
        TreeStatsIndex::persist_records(repo, &pending_tree_stats);
    }
    Ok((report, state, snapshot_tree))
}
