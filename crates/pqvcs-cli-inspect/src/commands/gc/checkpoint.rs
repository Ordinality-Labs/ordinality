//! Checkpoint and `--prune-ops-before` helpers for `ord gc`.

use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::{op_type, LocalOperationRecord, OpCheckpointState};
use pqvcs_kernel::store::ObjectStore;

use super::super::op_abandon::{self, AbandonSelector};
use super::GcArgs;
use crate::error::CliError;
use crate::repo::Repo;

/// Runs optional `--prune-ops-before <DATE>` prefix compaction before GC walks
/// the operation log. Returns `(ops_pruned, dry_run_cutoff)`.
pub(super) fn maybe_prune_ops(
    repo: &Repo,
    args: &GcArgs,
    now_ms: u64,
    key_store_dir: Option<&Path>,
) -> Result<(u64, Option<usize>), CliError> {
    let Some(ref date_spec) = args.prune_ops_before else {
        return Ok((0, None));
    };
    let summary = op_abandon::abandon_ops_in_repo(
        repo,
        &AbandonSelector::Before(date_spec.clone()),
        now_ms,
        args.dry_run,
        args.force,
        key_store_dir,
    )?;
    let dry_run_cutoff = if args.dry_run && summary.ops_pruned > 0 {
        usize::try_from(summary.ops_pruned).ok()
    } else {
        None
    };
    Ok((summary.ops_pruned, dry_run_cutoff))
}

/// Collects extra GC reachability roots referenced by a `CHECKPOINT` (25)
/// operation's state blob (Git sync point, surviving Git commit records, and
/// active stash revisions).
pub(super) fn checkpoint_extra_roots(
    repo: &Repo,
    op: &LocalOperationRecord,
) -> Result<Vec<ObjectId>, CliError> {
    if op.operation_type != op_type::CHECKPOINT {
        return Ok(Vec::new());
    }
    let Some(blob_id) = op.outputs.get(1) else {
        return Ok(Vec::new());
    };
    let bytes = repo.store().get(blob_id)?;
    let state =
        OpCheckpointState::decode_stored_blob(&bytes).map_err(pqvcs_kernel::KernelError::from)?;
    let mut roots = Vec::with_capacity(
        state
            .git_commit_records
            .len()
            .saturating_add(state.active_stashes.len().saturating_mul(2))
            .saturating_add(1),
    );
    if let Some(sync_id) = state.git_sync_point {
        roots.push(sync_id);
    }
    roots.extend(state.git_commit_records);
    for stash in state.active_stashes {
        roots.push(stash.stash_revision);
        roots.push(stash.base_revision);
    }
    Ok(roots)
}
