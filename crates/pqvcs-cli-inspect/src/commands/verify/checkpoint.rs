//! Checkpoint-aware verification helpers for `ord verify`.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::{op_type, OpCheckpointState};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::verify::{BorrowedLocalOp, LocalOpChainAnchor, Verifier};
use pqvcs_kernel::KernelError;

use super::walk::{Expect, Walk};
use super::{Op, Verify};
use crate::error::CliError;
use crate::git::mapping::Mapping;
use crate::git::validate;
use crate::repo::Repo;

/// Returns the verification error message when an operation violates the
/// position-0 rule for `INIT` and `CHECKPOINT`.
pub(super) fn root_position_error(t: u64, position: usize) -> &'static str {
    if position != 0 && t == op_type::INIT {
        "init must be the first operation, and only the first"
    } else if position != 0 && t == op_type::CHECKPOINT {
        "checkpoint must be the first operation, and only the first"
    } else {
        "init or checkpoint must be the first operation, and only the first"
    }
}

/// Loads and validates the [`OpCheckpointState`] referenced by `ops[0]` when
/// the operation log starts with `op_type::CHECKPOINT`.
///
/// Returns `Ok(Ok(None))` for uncompacted logs starting with `op_type::INIT`.
pub(super) fn load_checkpoint_state(
    repo: &Repo,
    ops: &[Op],
) -> Result<Result<Option<OpCheckpointState>, String>, CliError> {
    let Some(first) = ops.first() else {
        return Ok(Ok(None));
    };
    if first.rec.operation_type != op_type::CHECKPOINT {
        return Ok(Ok(None));
    }
    let Some(blob_id) = first.rec.outputs.get(1) else {
        return Ok(Err(
            "checkpoint operation is missing its state blob output".into()
        ));
    };
    let store = repo.store();
    let bytes = match store.get(blob_id) {
        Ok(bytes) => bytes,
        Err(KernelError::NotFound(_)) => {
            return Ok(Err(format!("missing object {}", blob_id.render())));
        }
        Err(KernelError::Integrity(_)) => {
            return Ok(Err(format!(
                "object {} doesn't hash to its ID",
                blob_id.render()
            )));
        }
        Err(err @ KernelError::PackIndex { .. }) => return Err(err.into()),
        Err(KernelError::Io(e)) => return Err(CliError::io(store.object_path(blob_id), e)),
        Err(e) => return Err(e.into()),
    };
    let state = match OpCheckpointState::decode_stored_blob(&bytes) {
        Ok(state) => state,
        Err(e) => {
            return Ok(Err(format!(
                "checkpoint state object {} doesn't decode: {e}",
                blob_id.render()
            )));
        }
    };
    if first.rec.previous != state.boundary_op_id.digest() {
        return Ok(Err(
            "checkpoint previous-operation hash does not match its boundary operation ID".into(),
        ));
    }
    Ok(Ok(Some(state)))
}

/// Computes the expected [`LocalOpChainAnchor`] for a signer's operations in a
/// checkpointed operation log.
pub(super) fn chain_anchor<'a>(
    ops: &'a [Op],
    checkpoint: &'a OpCheckpointState,
    signer: KeyId,
    group: &[usize],
) -> Option<LocalOpChainAnchor<'a>> {
    if group.first() == Some(&0) {
        let post_checkpoint_previous = checkpoint.signer_head(&signer);
        return Some(LocalOpChainAnchor {
            first_previous: checkpoint.boundary_op_id.digest(),
            post_checkpoint_previous,
        });
    }
    if let Some(&first_pos) = group.first()
        && let Some(ckpt_op) = ops.first()
        && ckpt_op.rec.signer == signer
        && ops
            .get(first_pos)
            .is_some_and(|op| op.rec.previous.as_slice() == ckpt_op.id.digest())
    {
        return Some(LocalOpChainAnchor {
            first_previous: ckpt_op.id.digest(),
            post_checkpoint_previous: None,
        });
    }
    checkpoint
        .signer_head(&signer)
        .map(|head| LocalOpChainAnchor {
            first_previous: head,
            post_checkpoint_previous: None,
        })
}

/// Enqueues checkpoint-referenced objects (Git sync point, Git commit records,
/// and active stash revisions) as verification walk roots at position 0.
pub(super) fn push_checkpoint_walk_roots(
    repo: &Repo,
    op: &Op,
    roots: &mut Vec<(ObjectId, Expect, usize)>,
) -> Result<(), CliError> {
    let Some(blob_id) = op.rec.outputs.get(1) else {
        return Ok(());
    };
    let Ok(bytes) = repo.store().get(blob_id) else {
        return Ok(());
    };
    let Ok(state) = OpCheckpointState::decode_stored_blob(&bytes) else {
        return Ok(());
    };
    if let Some(sync_id) = state.git_sync_point {
        roots.push((sync_id, Expect::GitSync, 0));
    }
    for commit_id in state.git_commit_records {
        roots.push((commit_id, Expect::GitCommit, 0));
    }
    for stash in state.active_stashes {
        roots.push((stash.stash_revision, Expect::Change, 0));
        roots.push((stash.base_revision, Expect::Change, 0));
    }
    Ok(())
}

/// Lookup table for pruned operations referenced across a checkpoint boundary.
pub(super) struct CheckpointChainSeed {
    /// Pruned `Op_ID` -> `op_type`.
    pruned_types: HashMap<ObjectId, u64>,
    /// Pruned `RUN_START` `Op_ID` -> `run_id`.
    pruned_run_starts: HashMap<ObjectId, Vec<u8>>,
}

impl CheckpointChainSeed {
    pub(super) fn from_state(
        state: Option<&OpCheckpointState>,
        runs: &mut HashMap<Vec<u8>, (bool, bool, bool)>,
    ) -> Self {
        let mut pruned_types = HashMap::new();
        let mut pruned_run_starts = HashMap::new();
        if let Some(ckpt) = state {
            for r in &ckpt.referenced_pruned_ops {
                pruned_types.insert(r.op_id.clone(), r.op_type);
            }
            for run in &ckpt.open_agent_runs {
                pruned_types.insert(run.start_op_id.clone(), op_type::RUN_START);
                pruned_run_starts.insert(run.start_op_id.clone(), run.run_id.clone());
                runs.insert(run.run_id.clone(), (true, false, false));
            }
            for stash in &ckpt.active_stashes {
                pruned_types.insert(stash.push_op_id.clone(), op_type::STASH_PUSH);
            }
        }
        Self {
            pruned_types,
            pruned_run_starts,
        }
    }

    pub(super) fn op_type(&self, id: &ObjectId) -> Option<u64> {
        self.pruned_types.get(id).copied()
    }

    pub(super) fn run_id(&self, start_op_id: &ObjectId) -> Option<&Vec<u8>> {
        self.pruned_run_starts.get(start_op_id)
    }
}

/// Seeds `ord verify`'s Git bridge mapping, claims, and expected object format
/// from `ops[0]`'s `OpCheckpointState` when the log starts with `CHECKPOINT`.
///
/// Returns the set of commit IDs already validated as part of the checkpoint so
/// `check_bridge` does not double-validate them as extra commits at position 0.
pub(super) fn seed_bridge_from_checkpoint(
    verify: &mut Verify<'_>,
    ops: &[Op],
    walk: &Walk<'_>,
    expected_format: &mut Option<pqvcs_kernel::git::ObjectFormat>,
    mapping: &mut Mapping,
    claims: &mut HashMap<GitId, ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut validated = HashSet::new();
    let ckpt = match load_checkpoint_state(verify.repo, ops)? {
        Ok(Some(state)) => state,
        Ok(None) => return Ok(validated),
        Err(reason) => {
            verify.fail(0, reason);
            return Ok(validated);
        }
    };
    if let Some(sync_id) = &ckpt.git_sync_point {
        let Some(sync) = walk.git_syncs.get(sync_id) else {
            verify.fail(0, format!("missing object {}", sync_id.render()));
            return Ok(validated);
        };
        if let Err(violation) = validate::check_object_format(
            expected_format,
            sync.format,
            format!("git sync record {}", sync_id.render()),
        ) {
            verify.fail(0, violation.to_string());
            return Ok(validated);
        }
    }
    for commit_id in &ckpt.git_commit_records {
        let Some(commit) = walk.git_commit_records.get(commit_id) else {
            verify.fail(0, format!("missing object {}", commit_id.render()));
            return Ok(validated);
        };
        let Some(change) = walk.changes.get(&commit.revision) else {
            verify.fail(0, format!("missing object {}", commit.revision.render()));
            return Ok(validated);
        };
        if let Err(violation) = validate::check_object_format(
            expected_format,
            commit.id.format(),
            format!("git commit record {}", commit_id.render()),
        ) {
            verify.fail(0, violation.to_string());
            return Ok(validated);
        }
        let _ = change;
        if let Some(prev) = claims.get(&commit.id)
            && prev != &commit.revision
        {
            verify.fail(
                0,
                format!(
                    "checkpoint git commit {} maps to conflicting revisions",
                    hex::encode(commit.id.bytes())
                ),
            );
            return Ok(validated);
        }
        claims.insert(commit.id.clone(), commit.revision.clone());
        mapping.add_commit(commit_id, commit);
        validated.insert(commit_id.clone());
    }
    Ok(validated)
}

/// Verifies all surviving signer chains in one batched call, anchoring
/// checkpointed operation logs against `OpCheckpointState::boundary_op_id` and
/// `OpCheckpointState::signer_heads`.
pub(super) fn verify_signer_chains<'o>(
    verify: &mut Verify<'_>,
    verifier: &Verifier,
    ops: &'o [Op],
    groups: &HashMap<KeyId, Vec<usize>>,
    chains: &[(KeyId, PublicKey, Vec<BorrowedLocalOp<'o>>)],
) -> Result<(), CliError> {
    let checkpoint = match load_checkpoint_state(verify.repo, ops)? {
        Ok(state) => state,
        Err(reason) => {
            verify.fail(0, reason);
            None
        }
    };
    let mut batches: Vec<(
        &[BorrowedLocalOp<'o>],
        &PublicKey,
        Option<LocalOpChainAnchor<'_>>,
    )> = Vec::with_capacity(chains.len());

    for (signer, key, borrowed) in chains {
        let anchor = checkpoint.as_ref().and_then(|ckpt| {
            groups
                .get(signer)
                .and_then(|g| chain_anchor(ops, ckpt, *signer, g))
        });
        batches.push((borrowed.as_slice(), key, anchor));
    }

    let results = verifier.verify_local_ops_batches_decoded_with_anchors(&batches);
    for ((signer, key, _), result) in chains.iter().zip(results) {
        if let Err((position, err)) = result
            && let Some(group) = groups.get(signer)
        {
            verify.report_chain_failure(ops, group, key, position, err);
        }
    }
    Ok(())
}
