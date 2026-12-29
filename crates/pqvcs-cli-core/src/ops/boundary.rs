//! Agent run `RUN_START` boundary enforcement for undo and restore operations.

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::KernelError;

use super::{IndexedOp, OpIndex};
use crate::error::CliError;

/// Whether `op` is a view-changing non-undo Operation that `ord undo` can
/// target and that supersedes earlier undos for `ord redo`.
pub(super) fn is_undoable_op(op: &IndexedOp) -> bool {
    match op.op_type {
        op_type::SNAPSHOT
        | op_type::SAVE
        | op_type::RESTORE
        | op_type::UNDO_RUN
        | op_type::REBASE
        | op_type::MERGE
        | op_type::DUPLICATE
        | op_type::TAG
        | op_type::OP_RESTORE
        | op_type::UNDO_SELECTIVE
        | op_type::WORKSPACE
        | op_type::BRANCH
        | op_type::SWITCH
        | op_type::STASH_PUSH
        | op_type::STASH_POP
        | op_type::STASH_DROP => true,
        op_type::GIT_IMPORT => op.input_view.as_ref() != Some(&op.output_view),
        _ => false,
    }
}

impl OpIndex {
    /// Returns the first `op_type::RUN_START` Operation recorded for `run`.
    pub fn run_start_op(&self, run: &[u8]) -> Option<&IndexedOp> {
        self.index_data()
            .ops
            .iter()
            .find(|op| op.op_type == op_type::RUN_START && op.run.as_deref() == Some(run))
    }

    /// The Operation a plain `ord undo` takes back inside an active agent run:
    /// identical to [`Self::undo_target`], except it stops strictly after the
    /// run's `op_type::RUN_START` boundary and returns `None` once all post-start
    /// operations have been undone.
    pub fn undo_target_for_run(&self, run: &[u8]) -> Option<&IndexedOp> {
        let start = self.run_start_op(run)?;
        self.index_data()
            .ops
            .iter()
            .rev()
            .take_while(|op| op.position > start.position)
            .find(|op| !op.undone && is_undoable_op(op))
    }

    /// The active `op_type::UNDO` Operation that `ord redo` reverses inside an
    /// active agent run, stopping strictly after the run's `op_type::RUN_START`.
    pub fn redo_target_for_run(&self, run: &[u8]) -> Option<&IndexedOp> {
        let start = self.run_start_op(run)?;
        let index = self.index_data();
        for op in index
            .ops
            .iter()
            .rev()
            .take_while(|op| op.position > start.position)
        {
            if op.op_type == op_type::UNDO {
                let has_active_marks = index.marks_set_by.contains_key(&op.position);
                if has_active_marks && op.input_view.is_some() {
                    return Some(op);
                }
                continue;
            }
            if is_undoable_op(op) {
                return None;
            }
        }
        None
    }

    /// Verifies that an agent-signed `UNDO` or `OP_RESTORE` targeting `target_id`
    /// does not cross before the active run's `op_type::RUN_START` boundary.
    ///
    /// - `op_type::UNDO` requires `target.position > start.position` (cannot undo
    ///   `RUN_START` itself or any earlier operation).
    /// - `op_type::OP_RESTORE` requires `target.position >= start.position`
    ///   (allows restoring to `RUN_START` via `--to-start`, while rejecting any
    ///   pre-run operation).
    pub fn check_agent_op_boundary(
        &self,
        run: &[u8],
        op_type_code: u64,
        target_id: &ObjectId,
    ) -> Result<(), CliError> {
        if !matches!(op_type_code, op_type::UNDO | op_type::OP_RESTORE) {
            return Ok(());
        }
        let Some(start) = self.run_start_op(run) else {
            return Err(CliError::AgentRunBoundary(
                "cannot verify agent run boundary: no run start operation found for this run"
                    .to_owned(),
            ));
        };
        let Some(target) = self.by_id(target_id) else {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "second input names no earlier operation",
            )));
        };
        let violates = match op_type_code {
            op_type::UNDO => target.position <= start.position,
            op_type::OP_RESTORE => target.position < start.position,
            _ => false,
        };
        if violates {
            let short = hex::encode(target.op_id.digest());
            let prefix = short.get(..12).unwrap_or(short.as_str());
            return Err(CliError::AgentRunBoundary(format!(
                "refusing to target operation {prefix} at or before the active agent run start boundary"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
