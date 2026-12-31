//! Active stash stack reconstruction across checkpointed operation logs.

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_kernel::record::op_type;

use super::ActiveStash;

/// Replays active stashes from the signed operation log, returned newest-first
/// (index 0 = most recently pushed active stash).
///
/// When the log begins with a signed `CHECKPOINT` operation, any active stashes
/// carried across the pruned boundary are seeded in their recorded order before
/// replaying surviving `STASH_PUSH`, `STASH_POP`, and `STASH_DROP` operations.
pub(crate) fn active_stashes(idx: &OpIndex) -> Vec<ActiveStash> {
    let mut stack: Vec<ActiveStash> = Vec::new();
    if let Ok(Some(ckpt)) = idx.checkpoint_state() {
        for stash in ckpt.active_stashes {
            stack.push(ActiveStash {
                op_id: stash.push_op_id,
                revision: stash.stash_revision,
            });
        }
    }
    for op in idx.ops() {
        if op.undone {
            continue;
        }
        match op.op_type {
            op_type::STASH_PUSH => {
                if let Some(stashed_rev) = op.created.first() {
                    stack.push(ActiveStash {
                        op_id: op.op_id.clone(),
                        revision: stashed_rev.clone(),
                    });
                }
            }
            op_type::STASH_POP | op_type::STASH_DROP => {
                if let Some(target_op) = &op.second_input {
                    stack.retain(|entry| &entry.op_id != target_op);
                }
            }
            _ => {}
        }
    }
    stack.reverse();
    stack
}
