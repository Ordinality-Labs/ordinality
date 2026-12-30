//! Forge adapter capability descriptors and upfront capability guards.

use crate::error::CliError;
use crate::forge::{ForgeKind, PlannedForgeOp};

/// Capability descriptor advertising which optional workflows a forge adapter supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForgeCapabilities {
    pub checks: bool,
    pub reviews: bool,
    pub inline_comments: bool,
    pub thread_actions: bool,
    pub merge_queue: bool,
    pub draft_toggle: bool,
    pub diff: bool,
    pub edit: bool,
}

impl ForgeCapabilities {
    /// Full capability set supported by GitHub and GitLab adapters.
    pub(crate) const fn full() -> Self {
        Self {
            checks: true,
            reviews: true,
            inline_comments: true,
            thread_actions: true,
            merge_queue: true,
            draft_toggle: true,
            diff: true,
            edit: true,
        }
    }
}

/// Fails fast with a clear message when an adapter does not support `operation`.
pub(crate) fn require_capability(
    kind: ForgeKind,
    supported: bool,
    operation: &str,
) -> Result<(), CliError> {
    if supported {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "{operation} is not supported by the {} adapter",
            kind.as_str()
        )))
    }
}

/// Verifies that `caps` supports `op` for `kind` before command planning.
pub(crate) fn require_planned_op_capability(
    kind: ForgeKind,
    caps: ForgeCapabilities,
    op: &PlannedForgeOp<'_>,
) -> Result<(), CliError> {
    match op {
        PlannedForgeOp::Create(_)
        | PlannedForgeOp::Checkout { .. }
        | PlannedForgeOp::Close(_)
        | PlannedForgeOp::Reopen(_) => Ok(()),
        PlannedForgeOp::Edit(_) => require_capability(kind, caps.edit, "pr edit"),
        PlannedForgeOp::Ready(_) => require_capability(kind, caps.draft_toggle, "pr ready"),
        PlannedForgeOp::Review(req) => {
            require_capability(kind, caps.reviews, "pr review")?;
            if req.path.is_some() || req.line.is_some() {
                require_capability(kind, caps.inline_comments, "inline review comments")?;
            }
            if req.reply_to.is_some() || req.resolve.is_some() || req.unresolve.is_some() {
                require_capability(kind, caps.thread_actions, "review thread actions")?;
            }
            Ok(())
        }
        PlannedForgeOp::ReplyThread(_) => require_capability(kind, caps.thread_actions, "pr reply"),
        PlannedForgeOp::ResolveThread(_) => {
            require_capability(kind, caps.thread_actions, "pr resolve-thread")
        }
        PlannedForgeOp::Merge(opts) if opts.queue => {
            require_capability(kind, caps.merge_queue, "merge queue")
        }
        PlannedForgeOp::Merge(_) => Ok(()),
    }
}
