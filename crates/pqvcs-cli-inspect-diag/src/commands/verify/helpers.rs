//! Pure decoding and operation-shape validation helpers for `ord verify`.

use std::collections::HashMap;

use pqvcs_cli_bridge_api::inspect::{verify_git_bridge, VerifyBridgeOp, VerifyBridgeWalk};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::walk::Walk;
use super::Op;
use crate::error::CliError;
use crate::repo::Repo;

/// Runs the M3 bridge checks (Requirement 15) over the first `limit` operations.
pub(super) fn check_bridge(
    repo: &Repo,
    ops: &[Op],
    walk: &Walk<'_>,
    limit: usize,
) -> Result<Option<(usize, String)>, CliError> {
    let bridge_ops: Vec<VerifyBridgeOp<'_>> = ops
        .iter()
        .take(limit)
        .map(|op| VerifyBridgeOp {
            operation_type: op.rec.operation_type,
            outputs: &op.rec.outputs,
        })
        .collect();
    let bridge_walk = VerifyBridgeWalk {
        ops: &bridge_ops,
        git_commits: &walk.git_commits,
        git_links: &walk.git_links,
        git_syncs: &walk.git_syncs,
        git_commit_records: &walk.git_commit_records,
        git_link_records: &walk.git_link_records,
        changes: &walk.changes,
    };
    verify_git_bridge(repo, &bridge_walk)
}

/// Decodes one stored object, turning content or decode failures into verify
/// reasons and only filesystem failures into I/O errors.
pub(super) fn decode_stored<T: Canonical>(
    store: &FsStore,
    id: &ObjectId,
) -> Result<Result<T, String>, CliError> {
    let shown = id.render();
    let bytes = match store.get(id) {
        Ok(bytes) => bytes,
        Err(KernelError::NotFound(_)) => return Ok(Err(format!("missing object {shown}"))),
        Err(KernelError::Integrity(_)) => {
            return Ok(Err(format!("object {shown} doesn't hash to its ID")))
        }
        Err(KernelError::Io(e)) => return Err(CliError::io(store.object_path(id), e)),
        Err(e) => return Err(e.into()),
    };
    Ok(T::decode(&bytes).map_err(|e| format!("object {shown} doesn't decode: {e}")))
}

pub(super) fn load_cached_view(
    store: &FsStore,
    view_id: &ObjectId,
    cache: &mut HashMap<ObjectId, View>,
) -> Result<Option<View>, CliError> {
    if let Some(view) = cache.get(view_id) {
        return Ok(Some(view.clone()));
    }
    let Ok(view) = decode_stored::<View>(store, view_id)? else {
        return Ok(None);
    };
    cache.insert(view_id.clone(), view.clone());
    Ok(Some(view))
}

/// The type's inputs, outputs and signer kind (design.md, Data Models,
/// "Operation"). Init is first and only first.
pub(super) fn shape(op: &Op, position: usize) -> Result<(), String> {
    let rec = &op.rec;
    let t = rec.operation_type;
    // (inputs, (min_created, max_created), signer: Some(true) agent only, Some(false) device only)
    let (inputs, (min_created, max_created), agent): (usize, (usize, Option<usize>), Option<bool>) =
        match t {
            op_type::INIT => (0, (1, Some(1)), Some(false)),
            op_type::SNAPSHOT
            | op_type::RESTORE
            | op_type::RESCUE
            | op_type::GIT_IMPORT
            | op_type::GIT_EXPORT
            | op_type::SWITCH => (1, (1, Some(1)), None),
            op_type::SAVE | op_type::STASH_PUSH => (1, (2, Some(2)), None),
            op_type::UNDO | op_type::OP_RESTORE | op_type::STASH_DROP => (2, (0, Some(0)), None),
            op_type::RUN_START | op_type::RUN_END => (1, (0, Some(0)), Some(true)),
            op_type::UNDO_RUN | op_type::UNDO_SELECTIVE | op_type::STASH_POP => {
                (2, (1, Some(1)), None)
            }
            op_type::RUN_CLOSED => (2, (0, Some(1)), Some(false)),
            op_type::REBASE | op_type::MERGE | op_type::DUPLICATE => (1, (1, None), None),
            op_type::TAG | op_type::BRANCH => (1, (0, Some(0)), None),
            op_type::WORKSPACE => (1, (0, Some(1)), None),
            _ => return Err(format!("unknown operation type {t}")),
        };
    if (position == 0) != (t == op_type::INIT) {
        return Err("init must be the first operation, and only the first".into());
    }
    if rec.inputs.len() != inputs {
        return Err(format!("operation type {t} has the wrong number of inputs"));
    }
    let n_created = rec.outputs.len().checked_sub(1);
    if !n_created.is_some_and(|n| n >= min_created && max_created.is_none_or(|m| n <= m)) {
        return Err(format!(
            "operation type {t} has the wrong number of outputs"
        ));
    }
    if op.rec.delegation.is_some() != op.rec.agent_run.is_some() {
        return Err("an operation names a delegation or an agent run, but not both".into());
    }
    if agent.is_some_and(|a| a != op.is_agent()) {
        return Err(format!(
            "operation type {t} can't be signed by this kind of key"
        ));
    }
    let same_view = matches!(
        t,
        op_type::RUN_START
            | op_type::RUN_END
            | op_type::RESCUE
            | op_type::GIT_EXPORT
            | op_type::STASH_DROP
    );
    if same_view && rec.inputs.first() != rec.outputs.first() {
        return Err(format!("operation type {t} must keep the view unchanged"));
    }
    Ok(())
}

pub(super) fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

pub(super) fn verify_err(position: usize, reason: impl Into<String>) -> CliError {
    CliError::Verify {
        position: to_u64(position),
        reason: reason.into(),
    }
}
