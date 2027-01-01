//! Execution dispatch for [`WorkerRequest`] items on background worker threads.

use std::sync::Arc;

use crate::client::{ClientError, OrdClient, ProcessHandle, SwitchOptions};
use crate::client_ext::SplitOptions;
use crate::model_diff::DiffTarget;
use crate::worker::{CancelSlot, RequestKind, WorkerPayload, WorkerRequest};

fn map_cancelled<T>(
    result: Result<T, ClientError>,
    wrap: impl FnOnce(Result<T, ClientError>) -> WorkerPayload,
) -> WorkerPayload {
    match result {
        Err(ClientError::Cancelled { .. }) => WorkerPayload::Skipped,
        other => wrap(other),
    }
}

pub(crate) fn execute_request(
    client: &OrdClient,
    req: &WorkerRequest,
    handle: &Arc<ProcessHandle>,
) -> WorkerPayload {
    match &req.kind {
        RequestKind::Status => {
            map_cancelled(client.status_cancellable(handle), WorkerPayload::Status)
        }
        RequestKind::Log { revset, limit } => map_cancelled(
            client.log_revset_cancellable(revset.as_deref(), *limit, handle),
            WorkerPayload::Log,
        ),
        RequestKind::Diff { target, label } => {
            let res = match target {
                DiffTarget::WorkingCopy { path } => {
                    client.diff_cancellable(None, path.as_deref(), handle)
                }
                DiffTarget::Revision { rev, .. } => {
                    client.diff_cancellable(Some(rev), None, handle)
                }
                DiffTarget::RevisionRange { from, to } => {
                    client.diff_range_cancellable(from, to, None, handle)
                }
                DiffTarget::OpShow { op_id } => client.op_show_patch_cancellable(op_id, handle),
                DiffTarget::OpDiff { from, to } => {
                    client.op_diff_patch_cancellable(from, to.as_deref(), handle)
                }
                DiffTarget::AgentRun { run_id } => client.agent_diff_cancellable(run_id, handle),
            };
            map_cancelled(res, |result| WorkerPayload::Diff {
                label: label.clone(),
                result,
            })
        }
        RequestKind::Files => {
            map_cancelled(client.file_list_cancellable(handle), WorkerPayload::Files)
        }
        RequestKind::Blame { path } => {
            map_cancelled(client.blame_cancellable(path, handle), WorkerPayload::Blame)
        }
        RequestKind::Evolog { target } => {
            map_cancelled(client.evolog_cancellable(target, handle), |result| {
                WorkerPayload::Evolog {
                    target: target.clone(),
                    result,
                }
            })
        }
        RequestKind::Conflicts => map_cancelled(
            client.conflicts_cancellable(handle),
            WorkerPayload::Conflicts,
        ),
        RequestKind::ConflictShow { path } => map_cancelled(
            client.resolve_show_cancellable(path, handle),
            WorkerPayload::ConflictShow,
        ),
        RequestKind::Agents => {
            map_cancelled(client.agent_list_cancellable(handle), WorkerPayload::Agents)
        }
        RequestKind::AgentShow { run_id } => map_cancelled(
            client.agent_show_cancellable(run_id, handle),
            WorkerPayload::AgentShow,
        ),
        RequestKind::Verify => {
            map_cancelled(client.verify_cancellable(handle), WorkerPayload::Verify)
        }
        RequestKind::ProofShow { path } => map_cancelled(
            client.proof_show_cancellable(path, handle),
            WorkerPayload::ProofShow,
        ),
        RequestKind::RehearsePlan => map_cancelled(
            client.rehearse_plan_cancellable(handle),
            WorkerPayload::RehearsePlan,
        ),
        RequestKind::OpLog { limit } => map_cancelled(
            client.op_log_cancellable(*limit, handle),
            WorkerPayload::OpLog,
        ),
        RequestKind::OpShow { op_id } => map_cancelled(
            client.op_show_cancellable(op_id, handle),
            WorkerPayload::OpShow,
        ),
        RequestKind::UndoDryRun { run_id } => map_cancelled(
            client.undo_run_dry_run_cancellable(run_id, handle),
            |result| WorkerPayload::UndoDryRun {
                run_id: run_id.clone(),
                result,
            },
        ),
        RequestKind::UndoConfirm { run_id } => map_cancelled(
            client.undo_run_confirm_cancellable(run_id, handle),
            |result| WorkerPayload::UndoConfirm {
                run_id: run_id.clone(),
                result,
            },
        ),
        RequestKind::GitColocate => map_cancelled(
            client.git_colocate_cancellable(handle),
            WorkerPayload::GitColocate,
        ),
        RequestKind::Workspaces => map_cancelled(
            client.workspace_list_status_cancellable(handle),
            WorkerPayload::Workspaces,
        ),
        RequestKind::GitFetch { prune } => map_cancelled(
            client.git_fetch_cancellable(*prune, handle),
            WorkerPayload::GitFetch,
        ),
        RequestKind::Pull { stack, dry_run } => map_cancelled(
            client.pull_cancellable(*stack, *dry_run, handle),
            |result| WorkerPayload::Pull {
                stack: *stack,
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::GitPush {
            dry_run,
            force_with_lease,
        } => map_cancelled(
            client.git_push_cancellable(*dry_run, *force_with_lease, handle),
            |result| WorkerPayload::GitPush {
                dry_run: *dry_run,
                force_with_lease: *force_with_lease,
                result,
            },
        ),
        RequestKind::GitSync => {
            map_cancelled(client.git_sync_cancellable(handle), WorkerPayload::GitSync)
        }
        RequestKind::PrStatus => map_cancelled(
            client.pr_status_cancellable(handle),
            WorkerPayload::PrStatus,
        ),
        RequestKind::PrStackStatus => map_cancelled(
            client.pr_stack_status_cancellable(handle),
            WorkerPayload::PrStackStatus,
        ),
        RequestKind::PrList { state, limit } => map_cancelled(
            client.pr_list_cancellable(state, *limit, handle),
            WorkerPayload::PrList,
        ),
        RequestKind::PrView { number } => map_cancelled(
            client.pr_view_cancellable(*number, handle),
            WorkerPayload::PrView,
        ),
        RequestKind::PrChecks { number } => map_cancelled(
            client.pr_checks_cancellable(*number, handle),
            WorkerPayload::PrChecks,
        ),
        RequestKind::PrComments { number } => map_cancelled(
            client.pr_comments_cancellable(*number, handle),
            WorkerPayload::PrComments,
        ),
        RequestKind::PrCheck { stack } => map_cancelled(
            client.pr_check_cancellable(*stack, handle),
            WorkerPayload::PrCheck,
        ),
        RequestKind::PrCreate {
            title,
            stack,
            draft,
            push,
            dry_run,
        } => map_cancelled(
            client.pr_create_cancellable(title.as_deref(), *stack, *draft, *push, *dry_run, handle),
            |result| WorkerPayload::PrCreate {
                title: title.clone(),
                stack: *stack,
                draft: *draft,
                push: *push,
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::PrSync { dry_run } => {
            map_cancelled(client.pr_sync_cancellable(*dry_run, handle), |result| {
                WorkerPayload::PrSync {
                    dry_run: *dry_run,
                    result,
                }
            })
        }
        RequestKind::PrCheckout { number, dry_run } => map_cancelled(
            client.pr_checkout_cancellable(*number, *dry_run, handle),
            |result| WorkerPayload::PrCheckout {
                number: *number,
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::PrReady {
            number,
            undo,
            dry_run,
        } => map_cancelled(
            client.pr_ready_cancellable(*number, *undo, *dry_run, handle),
            |result| WorkerPayload::PrReady {
                number: *number,
                undo: *undo,
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::DescribePrefill => map_cancelled(
            client.log_revset_cancellable(Some("@"), 1, handle),
            WorkerPayload::DescribePrefill,
        ),
        RequestKind::BranchList { purpose } => {
            map_cancelled(client.branch_list_cancellable(handle), |result| {
                WorkerPayload::BranchList {
                    purpose: *purpose,
                    result,
                }
            })
        }
        RequestKind::LogRevsetFilter { revset, limit } => map_cancelled(
            client.log_revset_cancellable(revset.as_deref(), *limit, handle),
            |result| WorkerPayload::LogRevsetFilter {
                revset: revset.clone(),
                result,
            },
        ),
        RequestKind::SwitchStatusCheck { target } => {
            map_cancelled(client.status_cancellable(handle), |result| {
                WorkerPayload::SwitchStatusCheck {
                    target: target.clone(),
                    result,
                }
            })
        }
        RequestKind::StashList { op } => {
            map_cancelled(client.stash_list_cancellable(handle), |result| {
                WorkerPayload::StashList {
                    op: op.clone(),
                    result,
                }
            })
        }
        RequestKind::RestoreDryRun {
            path,
            hunks,
            expected_tree,
        } => map_cancelled(
            client.restore_cancellable(
                path.as_deref(),
                None,
                hunks,
                expected_tree.as_deref(),
                true,
                handle,
            ),
            |result| WorkerPayload::RestoreDryRun {
                path: path.clone(),
                hunks: hunks.clone(),
                expected_tree: expected_tree.clone(),
                result,
            },
        ),
        RequestKind::ResolveMarkResolvedDryRun { path } => map_cancelled(
            client.resolve_mark_resolved_cancellable(path, true, handle),
            |result| WorkerPayload::ResolveMarkResolvedDryRun {
                path: path.clone(),
                result,
            },
        ),
        RequestKind::ResolveTakeDryRun { path, side, hunk } => map_cancelled(
            client.resolve_take_cancellable(path, side, *hunk, true, handle),
            |result| WorkerPayload::ResolveTakeDryRun {
                path: path.clone(),
                side: side.clone(),
                hunk: *hunk,
                result,
            },
        ),
        RequestKind::UndoOpDryRun => map_cancelled(
            client.undo_cancellable(true, handle),
            WorkerPayload::UndoOpDryRun,
        ),
        RequestKind::RedoOpDryRun => map_cancelled(
            client.redo_cancellable(true, handle),
            WorkerPayload::RedoOpDryRun,
        ),
        RequestKind::OpRestoreDryRun { op_id } => map_cancelled(
            client.op_restore_cancellable(op_id, true, handle),
            |result| WorkerPayload::OpRestoreDryRun {
                op_id: op_id.clone(),
                result,
            },
        ),
        RequestKind::SwitchDryRun {
            target,
            carry,
            discard,
        } => {
            let options = SwitchOptions {
                create: false,
                detach: false,
                carry: *carry,
                discard: *discard,
                dry_run: true,
            };
            map_cancelled(
                client.switch_cancellable(target, options, handle),
                |result| WorkerPayload::SwitchDryRun {
                    target: target.clone(),
                    carry: *carry,
                    discard: *discard,
                    result,
                },
            )
        }
        RequestKind::SquashDryRun {
            source,
            into,
            hunks,
            expected_tree,
        } => map_cancelled(
            client.squash_cancellable(
                Some(source),
                Some(into),
                None,
                None,
                hunks,
                expected_tree.as_deref(),
                true,
                handle,
            ),
            |result| WorkerPayload::SquashDryRun {
                source: source.clone(),
                into: into.clone(),
                hunks: hunks.clone(),
                expected_tree: expected_tree.clone(),
                result,
            },
        ),
        RequestKind::RebaseDryRun {
            revision,
            destination,
        } => map_cancelled(
            client.rebase_cancellable(destination, Some(revision), true, handle),
            |result| WorkerPayload::RebaseDryRun {
                revision: revision.clone(),
                destination: destination.clone(),
                result,
            },
        ),
        RequestKind::AbandonDryRun {
            revision,
            short_change_id,
        } => map_cancelled(
            client.abandon_cancellable(revision, true, handle),
            |result| WorkerPayload::AbandonDryRun {
                revision: revision.clone(),
                short_change_id: short_change_id.clone(),
                result,
            },
        ),
        RequestKind::MergeDryRun { revsets } => map_cancelled(
            client.merge_cancellable(revsets, None, true, handle),
            |result| WorkerPayload::MergeDryRun {
                revsets: revsets.clone(),
                result,
            },
        ),
        RequestKind::SplitDryRun { options } => {
            let preview_opts = SplitOptions {
                dry_run: true,
                ..options.clone()
            };
            map_cancelled(client.split_cancellable(&preview_opts, handle), |result| {
                WorkerPayload::SplitDryRun {
                    options: options.clone(),
                    result,
                }
            })
        }
        RequestKind::RevertDryRun { revsets } => {
            map_cancelled(client.revert_cancellable(revsets, true, handle), |result| {
                WorkerPayload::RevertDryRun {
                    revsets: revsets.clone(),
                    result,
                }
            })
        }
        RequestKind::CleanDryRun { ignored } => {
            map_cancelled(client.clean_cancellable(true, *ignored, handle), |result| {
                WorkerPayload::CleanDryRun {
                    ignored: *ignored,
                    result,
                }
            })
        }
        RequestKind::StashPopDryRun { target } => map_cancelled(
            client.stash_pop_cancellable(Some(target), true, handle),
            |result| WorkerPayload::StashPopDryRun {
                target: target.clone(),
                result,
            },
        ),
        RequestKind::StashApplyDryRun { target } => map_cancelled(
            client.stash_apply_cancellable(Some(target), true, handle),
            |result| WorkerPayload::StashApplyDryRun {
                target: target.clone(),
                result,
            },
        ),
        RequestKind::StashDropDryRun { target } => map_cancelled(
            client.stash_drop_cancellable(Some(target), true, handle),
            |result| WorkerPayload::StashDropDryRun {
                target: target.clone(),
                result,
            },
        ),
        RequestKind::Save { message } => map_cancelled(
            client.save_cancellable(message, false, handle),
            WorkerPayload::Save,
        ),
        RequestKind::Describe { revision, message } => map_cancelled(
            client.describe_cancellable(revision.as_deref(), message, false, handle),
            WorkerPayload::Describe,
        ),
        RequestKind::BranchCreate { name, revision } => map_cancelled(
            client.branch_create_cancellable(name, revision.as_deref(), handle),
            WorkerPayload::BranchCreate,
        ),
        RequestKind::BranchDelete { name } => map_cancelled(
            client.branch_delete_cancellable(name, handle),
            WorkerPayload::BranchDelete,
        ),
        RequestKind::Switch {
            target,
            carry,
            discard,
        } => {
            let options = SwitchOptions {
                create: false,
                detach: false,
                carry: *carry,
                discard: *discard,
                dry_run: false,
            };
            map_cancelled(
                client.switch_cancellable(target, options, handle),
                |result| WorkerPayload::Switch {
                    target: target.clone(),
                    result,
                },
            )
        }
        RequestKind::Restore {
            path,
            hunks,
            expected_tree,
        } => {
            let label = if !hunks.is_empty() {
                format!("{} hunk spec(s)", hunks.len())
            } else {
                path.clone().unwrap_or_else(|| "working copy".to_owned())
            };
            map_cancelled(
                client.restore_cancellable(
                    path.as_deref(),
                    None,
                    hunks,
                    expected_tree.as_deref(),
                    false,
                    handle,
                ),
                |result| WorkerPayload::Restore { label, result },
            )
        }
        RequestKind::ResolveTake { path, side, hunk } => map_cancelled(
            client.resolve_take_cancellable(path, side, *hunk, false, handle),
            |result| WorkerPayload::ResolveTake {
                path: path.clone(),
                side: side.clone(),
                hunk: *hunk,
                result,
            },
        ),
        RequestKind::ResolveMarkResolved { path } => map_cancelled(
            client.resolve_mark_resolved_cancellable(path, false, handle),
            |result| WorkerPayload::ResolveMarkResolved {
                path: path.clone(),
                result,
            },
        ),
        RequestKind::Squash {
            source,
            into,
            hunks,
            expected_tree,
        } => map_cancelled(
            client.squash_cancellable(
                Some(source),
                Some(into),
                None,
                None,
                hunks,
                expected_tree.as_deref(),
                false,
                handle,
            ),
            WorkerPayload::Squash,
        ),
        RequestKind::Rebase {
            revision,
            destination,
        } => map_cancelled(
            client.rebase_cancellable(destination, Some(revision), false, handle),
            |result| WorkerPayload::Rebase {
                destination: destination.clone(),
                result,
            },
        ),
        RequestKind::Abandon { revision } => map_cancelled(
            client.abandon_cancellable(revision, false, handle),
            WorkerPayload::Abandon,
        ),
        RequestKind::UndoOp => map_cancelled(
            client.undo_cancellable(false, handle),
            WorkerPayload::UndoOp,
        ),
        RequestKind::RedoOp => map_cancelled(
            client.redo_cancellable(false, handle),
            WorkerPayload::RedoOp,
        ),
        RequestKind::OpRestore { op_id } => map_cancelled(
            client.op_restore_cancellable(op_id, false, handle),
            WorkerPayload::OpRestore,
        ),
        RequestKind::Merge { revsets } => map_cancelled(
            client.merge_cancellable(revsets, None, false, handle),
            |result| WorkerPayload::Merge {
                revsets: revsets.clone(),
                result,
            },
        ),
        RequestKind::Split { options } => {
            let apply_opts = SplitOptions {
                dry_run: false,
                ..options.clone()
            };
            map_cancelled(
                client.split_cancellable(&apply_opts, handle),
                WorkerPayload::Split,
            )
        }
        RequestKind::Revert { revsets } => map_cancelled(
            client.revert_cancellable(revsets, false, handle),
            |result| WorkerPayload::Revert {
                revsets: revsets.clone(),
                result,
            },
        ),
        RequestKind::Clean { ignored } => map_cancelled(
            client.clean_cancellable(false, *ignored, handle),
            WorkerPayload::Clean,
        ),
        RequestKind::StashPush { message } => map_cancelled(
            client.stash_push_cancellable(message.as_deref(), false, handle),
            WorkerPayload::StashPush,
        ),
        RequestKind::StashPop { target } => map_cancelled(
            client.stash_pop_cancellable(Some(target), false, handle),
            WorkerPayload::StashPop,
        ),
        RequestKind::StashApply { target } => map_cancelled(
            client.stash_apply_cancellable(Some(target), false, handle),
            WorkerPayload::StashApply,
        ),
        RequestKind::StashDrop { target } => map_cancelled(
            client.stash_drop_cancellable(Some(target), false, handle),
            WorkerPayload::StashDrop,
        ),
        RequestKind::AgentClose {
            run_id,
            all,
            snapshot,
        } => map_cancelled(
            client.agent_close_cancellable(run_id.as_deref(), *all, *snapshot, handle),
            WorkerPayload::AgentClose,
        ),
        RequestKind::AgentCheckpoint { name, message } => map_cancelled(
            client.agent_checkpoint_cancellable(name, message.as_deref(), handle),
            WorkerPayload::AgentCheckpoint,
        ),
        RequestKind::AgentRollback {
            run_id,
            checkpoint,
            to_start,
            dry_run,
        } => map_cancelled(
            client.agent_rollback_cancellable(
                run_id,
                checkpoint.as_deref(),
                *to_start,
                *dry_run,
                handle,
            ),
            |result| WorkerPayload::AgentRollback {
                run_id: run_id.clone(),
                checkpoint: checkpoint.clone(),
                to_start: *to_start,
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::AgentCompare { run_a, run_b } => map_cancelled(
            client.agent_compare_cancellable(run_a, run_b, handle),
            |result| WorkerPayload::AgentCompare {
                run_a: run_a.clone(),
                run_b: run_b.clone(),
                result,
            },
        ),
        RequestKind::AgentPromote {
            run_id,
            save,
            message,
            dry_run,
        } => map_cancelled(
            client.agent_promote_cancellable(run_id, *save, message.as_deref(), *dry_run, handle),
            |result| WorkerPayload::AgentPromote {
                run_id: run_id.clone(),
                save: *save,
                message: message.clone(),
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::WorkspaceAdd {
            path,
            name,
            revision,
        } => map_cancelled(
            client.workspace_add_cancellable(path, name.as_deref(), revision.as_deref(), handle),
            WorkerPayload::WorkspaceAdd,
        ),
        RequestKind::WorkspaceRename { old_name, new_name } => map_cancelled(
            client.workspace_rename_cancellable(old_name, new_name, handle),
            WorkerPayload::WorkspaceRename,
        ),
        RequestKind::WorkspaceRemove { name, force } => map_cancelled(
            client.workspace_remove_cancellable(name, *force, handle),
            WorkerPayload::WorkspaceRemove,
        ),
        RequestKind::WorkspaceForget { name } => map_cancelled(
            client.workspace_forget_cancellable(name, handle),
            WorkerPayload::WorkspaceForget,
        ),
        RequestKind::WorkspacePrune { dry_run } => map_cancelled(
            client.workspace_prune_cancellable(*dry_run, handle),
            |result| WorkerPayload::WorkspacePrune {
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::WorkspaceUpdateStale => map_cancelled(
            client.workspace_update_stale_cancellable(handle),
            WorkerPayload::WorkspaceUpdateStale,
        ),
    }
}

impl RequestKind {
    /// Returns the cancellation slot for this request kind.
    pub const fn cancel_slot(&self) -> CancelSlot {
        match self {
            Self::Status => CancelSlot::Status,
            Self::Log { .. } => CancelSlot::Log,
            Self::Diff { .. } => CancelSlot::Diff,
            Self::Files => CancelSlot::Files,
            Self::Blame { .. } => CancelSlot::Blame,
            Self::Evolog { .. } => CancelSlot::Evolog,
            Self::Conflicts => CancelSlot::Conflicts,
            Self::ConflictShow { .. } => CancelSlot::ConflictShow,
            Self::Agents => CancelSlot::Agents,
            Self::AgentShow { .. } => CancelSlot::AgentShow,
            Self::Verify => CancelSlot::Verify,
            Self::ProofShow { .. } => CancelSlot::ProofShow,
            Self::RehearsePlan => CancelSlot::RehearsePlan,
            Self::OpLog { .. } => CancelSlot::OpLog,
            Self::OpShow { .. } => CancelSlot::OpShow,
            Self::UndoDryRun { .. } => CancelSlot::UndoDryRun,
            Self::UndoConfirm { .. } => CancelSlot::UndoConfirm,
            Self::Workspaces => CancelSlot::Workspaces,
            Self::GitFetch { .. }
            | Self::Pull { dry_run: true, .. }
            | Self::GitPush { dry_run: true, .. } => CancelSlot::RemoteSync,
            Self::PrStatus => CancelSlot::PrStatus,
            Self::PrStackStatus => CancelSlot::PrStackStatus,
            Self::PrList { .. } => CancelSlot::PrList,
            Self::PrView { .. } => CancelSlot::PrDetail,
            Self::PrChecks { .. } => CancelSlot::PrChecks,
            Self::PrComments { .. } => CancelSlot::PrComments,
            Self::PrCheck { .. } => CancelSlot::PrCheck,
            Self::PrCreate { dry_run: true, .. }
            | Self::PrSync { dry_run: true }
            | Self::PrCheckout { dry_run: true, .. }
            | Self::PrReady { dry_run: true, .. } => CancelSlot::PrAction,
            Self::DescribePrefill
            | Self::BranchList { .. }
            | Self::LogRevsetFilter { .. }
            | Self::SwitchStatusCheck { .. }
            | Self::StashList { .. }
            | Self::AgentCompare { .. } => CancelSlot::ModalRead,
            Self::RestoreDryRun { .. }
            | Self::ResolveMarkResolvedDryRun { .. }
            | Self::ResolveTakeDryRun { .. }
            | Self::UndoOpDryRun
            | Self::RedoOpDryRun
            | Self::OpRestoreDryRun { .. }
            | Self::SwitchDryRun { .. }
            | Self::SquashDryRun { .. }
            | Self::RebaseDryRun { .. }
            | Self::AbandonDryRun { .. }
            | Self::MergeDryRun { .. }
            | Self::SplitDryRun { .. }
            | Self::RevertDryRun { .. }
            | Self::CleanDryRun { .. }
            | Self::StashPopDryRun { .. }
            | Self::StashApplyDryRun { .. }
            | Self::StashDropDryRun { .. }
            | Self::AgentRollback { dry_run: true, .. }
            | Self::AgentPromote { dry_run: true, .. }
            | Self::WorkspacePrune { dry_run: true } => CancelSlot::ModalDryRun,
            Self::GitColocate
            | Self::GitSync
            | Self::Pull { dry_run: false, .. }
            | Self::GitPush { dry_run: false, .. }
            | Self::PrCreate { dry_run: false, .. }
            | Self::PrSync { dry_run: false }
            | Self::PrCheckout { dry_run: false, .. }
            | Self::PrReady { dry_run: false, .. }
            | Self::Save { .. }
            | Self::Describe { .. }
            | Self::BranchCreate { .. }
            | Self::BranchDelete { .. }
            | Self::Switch { .. }
            | Self::Restore { .. }
            | Self::ResolveTake { .. }
            | Self::ResolveMarkResolved { .. }
            | Self::Squash { .. }
            | Self::Rebase { .. }
            | Self::Abandon { .. }
            | Self::UndoOp
            | Self::RedoOp
            | Self::OpRestore { .. }
            | Self::Merge { .. }
            | Self::Split { .. }
            | Self::Revert { .. }
            | Self::Clean { .. }
            | Self::StashPush { .. }
            | Self::StashPop { .. }
            | Self::StashApply { .. }
            | Self::StashDrop { .. }
            | Self::AgentClose { .. }
            | Self::AgentCheckpoint { .. }
            | Self::AgentRollback { dry_run: false, .. }
            | Self::AgentPromote { dry_run: false, .. }
            | Self::WorkspaceAdd { .. }
            | Self::WorkspaceRename { .. }
            | Self::WorkspaceRemove { .. }
            | Self::WorkspaceForget { .. }
            | Self::WorkspacePrune { dry_run: false }
            | Self::WorkspaceUpdateStale => CancelSlot::WriteMutation,
        }
    }
}
