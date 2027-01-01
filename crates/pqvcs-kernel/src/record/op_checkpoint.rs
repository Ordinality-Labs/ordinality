//! Canonical state payload for `op_type::CHECKPOINT` (25) operation records.
//!
//! Stored inside a standard [`Blob`] (`DomainTag::BLOB`) referenced by
//! `checkpoint_op.outputs[1]`, so the device key's signature over the
//! `CHECKPOINT` [`LocalOperationRecord`](super::LocalOperationRecord) commits
//! cryptographically to the entire pruned-boundary state without modifying
//! `DomainTag::ALL`.

use crate::crypto::KeyId;
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::hash::ObjectId;
use crate::object::Blob;
use crate::record::action::decode_key_id;

/// Magic header prefix inside [`Blob::content`] identifying an encoded
/// [`OpCheckpointState`] v1 payload.
const OP_CHECKPOINT_MAGIC: &[u8] = b"ord/op-checkpoint/v1\0";

/// Required byte length of an agent `Run_ID` in [`CheckpointAgentRun::run_id`].
const AGENT_RUN_ID_LEN: usize = 16;

fn validate_signer_heads(
    signer_heads: &[(KeyId, Vec<u8>)],
    expected_digest_len: usize,
) -> Result<(), DecodeError> {
    let mut prev_key: Option<&[u8; KeyId::LEN]> = None;
    for (key_id, head) in signer_heads {
        if prev_key.is_some_and(|prev| key_id.as_bytes() <= prev) {
            return Err(DecodeError::InvalidValue {
                field: "checkpoint signer heads",
            });
        }
        if head.len() != expected_digest_len {
            return Err(DecodeError::InvalidValue {
                field: "checkpoint signer head",
            });
        }
        prev_key = Some(key_id.as_bytes());
    }
    Ok(())
}

fn validate_open_agent_runs(open_agent_runs: &[CheckpointAgentRun]) -> Result<(), DecodeError> {
    for run in open_agent_runs {
        if run.run_id.len() != AGENT_RUN_ID_LEN {
            return Err(DecodeError::InvalidValue {
                field: "checkpoint agent run id",
            });
        }
    }
    Ok(())
}

/// An active stash entry preserved across a forced checkpoint boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointStash {
    /// The original `STASH_PUSH` operation's `Op_ID`.
    pub push_op_id: ObjectId,
    /// The stashed `Change` revision ID (`outputs[1]` of `STASH_PUSH`).
    pub stash_revision: ObjectId,
    /// The base `Change` revision ID (`outputs[2]` of `STASH_PUSH`).
    pub base_revision: ObjectId,
}

/// An open agent run preserved across a forced checkpoint boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointAgentRun {
    /// The 16-byte agent run ID.
    pub run_id: Vec<u8>,
    /// The `RUN_START` operation's `Op_ID`.
    pub start_op_id: ObjectId,
}

/// A pruned operation still referenced as `inputs[1]` by a surviving operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointPrunedRef {
    /// The pruned operation's `Op_ID`.
    pub op_id: ObjectId,
    /// The pruned operation's `op_type` code.
    pub op_type: u64,
}

/// Cryptographically committed boundary state for a compacted `.ord/oplog`
/// starting at `op_type::CHECKPOINT` (25).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpCheckpointState {
    /// Cumulative number of historical operations pruned up to this boundary.
    pub pruned_count: u64,
    /// `Op_ID` of the last pruned operation at the boundary.
    ///
    /// Its digest matches `checkpoint_op.previous`.
    pub boundary_op_id: ObjectId,
    /// Per-signer `Op_Log_Head_Hash` values at the pruned boundary, sorted by
    /// `KeyId` bytes.
    pub signer_heads: Vec<(KeyId, Vec<u8>)>,
    /// Compacted latest `GitSyncRecord` object ID from the pruned prefix, if any.
    pub git_sync_point: Option<ObjectId>,
    /// Active `GitCommitRecord` object IDs from the pruned prefix in parent-first
    /// topological order.
    pub git_commit_records: Vec<ObjectId>,
    /// Agent runs still open at the pruned boundary (populated under `--force`).
    pub open_agent_runs: Vec<CheckpointAgentRun>,
    /// Active stashes pushed in the pruned prefix (populated under `--force`).
    pub active_stashes: Vec<CheckpointStash>,
    /// Pruned operations referenced via `inputs[1]` by surviving operations.
    pub referenced_pruned_ops: Vec<CheckpointPrunedRef>,
}

impl OpCheckpointState {
    /// Encodes this checkpoint state into a canonical [`Blob`] object.
    pub fn to_blob(&self) -> Result<Blob, KernelError> {
        validate_signer_heads(&self.signer_heads, self.boundary_op_id.alg().len())?;
        validate_open_agent_runs(&self.open_agent_runs)?;
        let mut e = Encoder::new(DomainTag::BLOB);
        e.u64(self.pruned_count);
        self.boundary_op_id.encode_into(&mut e);
        e.list(&self.signer_heads, |e, (key_id, head)| {
            e.bytes(key_id.as_bytes());
            e.bytes(head);
        });
        match &self.git_sync_point {
            Some(id) => {
                e.u64(1);
                id.encode_into(&mut e);
            }
            None => e.u64(0),
        }
        e.list(&self.git_commit_records, |e, id| id.encode_into(e));
        e.list(&self.open_agent_runs, |e, run| {
            e.bytes(&run.run_id);
            run.start_op_id.encode_into(e);
        });
        e.list(&self.active_stashes, |e, stash| {
            stash.push_op_id.encode_into(e);
            stash.stash_revision.encode_into(e);
            stash.base_revision.encode_into(e);
        });
        e.list(&self.referenced_pruned_ops, |e, pruned| {
            pruned.op_id.encode_into(e);
            e.u64(pruned.op_type);
        });
        let inner = e.finish()?;
        let body = inner
            .strip_prefix(DomainTag::BLOB.name().as_bytes())
            .and_then(|rest| rest.strip_prefix(&[0]))
            .ok_or(KernelError::InvalidParams("failed to frame op checkpoint"))?;
        let mut content = Vec::with_capacity(OP_CHECKPOINT_MAGIC.len().saturating_add(body.len()));
        content.extend_from_slice(OP_CHECKPOINT_MAGIC);
        content.extend_from_slice(body);
        Ok(Blob { content })
    }

    /// Decodes an [`OpCheckpointState`] from a [`Blob`].
    pub fn from_blob(blob: &Blob) -> Result<Self, DecodeError> {
        let rest =
            blob.content
                .strip_prefix(OP_CHECKPOINT_MAGIC)
                .ok_or(DecodeError::InvalidValue {
                    field: "op checkpoint magic",
                })?;
        let mut framed = Vec::with_capacity(
            DomainTag::BLOB
                .name()
                .len()
                .saturating_add(1)
                .saturating_add(rest.len()),
        );
        framed.extend_from_slice(DomainTag::BLOB.name().as_bytes());
        framed.push(0);
        framed.extend_from_slice(rest);
        let mut d = Decoder::new(&framed, DomainTag::BLOB)?;
        let pruned_count = d.u64()?;
        let boundary_op_id = ObjectId::decode_from(&mut d)?;
        let signer_item_min = Decoder::MIN_BYTES_LEN
            .saturating_add(KeyId::LEN)
            .saturating_add(Decoder::MIN_BYTES_LEN);
        let signer_heads = d.list(signer_item_min, |d| {
            let key_id = decode_key_id(d, "checkpoint signer key id")?;
            let head = d.bytes()?.to_vec();
            Ok((key_id, head))
        })?;
        validate_signer_heads(&signer_heads, boundary_op_id.alg().len())?;
        let has_sync = d.u64()?;
        let git_sync_point = match has_sync {
            0 => None,
            1 => Some(ObjectId::decode_from(&mut d)?),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "checkpoint git sync flag",
                });
            }
        };
        let git_commit_records = d.list(ObjectId::MIN_ENCODED_LEN, ObjectId::decode_from)?;
        let run_min = Decoder::MIN_BYTES_LEN.saturating_add(ObjectId::MIN_ENCODED_LEN);
        let open_agent_runs = d.list(run_min, |d| {
            let run_id = d.bytes()?.to_vec();
            let start_op_id = ObjectId::decode_from(d)?;
            Ok(CheckpointAgentRun {
                run_id,
                start_op_id,
            })
        })?;
        validate_open_agent_runs(&open_agent_runs)?;
        let stash_min = ObjectId::MIN_ENCODED_LEN.saturating_mul(3);
        let active_stashes = d.list(stash_min, |d| {
            let push_op_id = ObjectId::decode_from(d)?;
            let stash_revision = ObjectId::decode_from(d)?;
            let base_revision = ObjectId::decode_from(d)?;
            Ok(CheckpointStash {
                push_op_id,
                stash_revision,
                base_revision,
            })
        })?;
        let ref_min = ObjectId::MIN_ENCODED_LEN.saturating_add(Decoder::MIN_U64_LEN);
        let referenced_pruned_ops = d.list(ref_min, |d| {
            let op_id = ObjectId::decode_from(d)?;
            let op_type = d.u64()?;
            Ok(CheckpointPrunedRef { op_id, op_type })
        })?;
        d.finish()?;
        Ok(Self {
            pruned_count,
            boundary_op_id,
            signer_heads,
            git_sync_point,
            git_commit_records,
            open_agent_runs,
            active_stashes,
            referenced_pruned_ops,
        })
    }

    /// Decodes an [`OpCheckpointState`] directly from raw stored [`Blob`] bytes.
    pub fn decode_stored_blob(encoded_blob: &[u8]) -> Result<Self, DecodeError> {
        let blob = Blob::decode(encoded_blob)?;
        Self::from_blob(&blob)
    }

    /// Looks up the recorded boundary `Op_Log_Head_Hash` for `signer`, if any.
    pub fn signer_head(&self, signer: &KeyId) -> Option<&[u8]> {
        self.signer_heads
            .iter()
            .find(|(id, _)| id == signer)
            .map(|(_, head)| head.as_slice())
    }
}
