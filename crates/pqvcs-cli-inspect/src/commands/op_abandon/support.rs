//! Git bridge checkpoint extraction and rendering helpers for `ord op abandon`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use pqvcs_cli_core::ops::IndexedOp;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_runtime::term::format_bytes;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitId, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{op_type, OpCheckpointState};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::OpAbandonSummary;
use crate::commands::log::hex_prefix;
use crate::error::CliError;
use crate::json;
use crate::term::Style;

pub(super) fn compute_checkpoint_git_state(
    repo: &Repo,
    raw_log: &OpLogFile,
    ops: &[IndexedOp],
    prior: Option<&OpCheckpointState>,
    cutoff: usize,
    surviving_view_id: &ObjectId,
) -> Result<(Option<ObjectId>, Vec<ObjectId>), CliError> {
    let store = repo.store();
    let mut commit_order: Vec<(ObjectId, GitCommitRecord)> = Vec::new();
    let mut seen_git: HashMap<GitId, usize> = HashMap::new();
    let mut last_sync: Option<GitSyncRecord> = None;

    if let Some(ckpt) = prior {
        for commit_id in &ckpt.git_commit_records {
            let commit =
                GitCommitRecord::decode(&store.get(commit_id)?).map_err(KernelError::from)?;
            let idx_pos = commit_order.len();
            seen_git.insert(commit.id.clone(), idx_pos);
            commit_order.push((commit_id.clone(), commit));
        }
        if let Some(sync_id) = &ckpt.git_sync_point {
            let sync = GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
            last_sync = Some(sync);
        }
    }

    for op in ops.get(..cutoff).unwrap_or(&[]) {
        if !matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            continue;
        }
        let rec = raw_log.get_operation(op.position)?;
        let Some(sync_id) = rec.outputs.get(1) else {
            continue;
        };
        let sync = GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
        for commit_id in &sync.commits {
            let commit =
                GitCommitRecord::decode(&store.get(commit_id)?).map_err(KernelError::from)?;
            if let Some(&existing_idx) = seen_git.get(&commit.id) {
                if let Some(slot) = commit_order.get_mut(existing_idx) {
                    *slot = (commit_id.clone(), commit);
                }
            } else {
                let idx_pos = commit_order.len();
                seen_git.insert(commit.id.clone(), idx_pos);
                commit_order.push((commit_id.clone(), commit));
            }
        }
        last_sync = Some(sync);
    }

    if last_sync.is_none() && commit_order.is_empty() {
        return Ok((None, Vec::new()));
    }

    let reachable_changes =
        collect_surviving_changes(store, raw_log, ops, cutoff, surviving_view_id)?;
    let surviving_commits: Vec<ObjectId> = commit_order
        .into_iter()
        .filter(|(_, commit)| reachable_changes.contains(&commit.revision))
        .map(|(id, _)| id)
        .collect();

    let git_sync_point = if let Some(mut sync) = last_sync {
        sync.commits.clear();
        sync.revisions.clear();
        let encoded = sync.encode()?;
        let id = repo.with_store_batch(|batch| batch.put(&encoded).map_err(CliError::from))?;
        Some(id)
    } else {
        None
    };

    Ok((git_sync_point, surviving_commits))
}

fn collect_surviving_changes(
    store: &pqvcs_kernel_store::FsStore,
    raw_log: &OpLogFile,
    ops: &[IndexedOp],
    cutoff: usize,
    surviving_view_id: &ObjectId,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    let mut seen_changes: HashSet<ObjectId> = HashSet::new();
    let mut seen_views: HashSet<ObjectId> = HashSet::new();

    let mut enqueue_view =
        |view_id: &ObjectId, queue: &mut VecDeque<ObjectId>| -> Result<(), CliError> {
            if !seen_views.insert(view_id.clone()) {
                return Ok(());
            }
            let view = View::decode(&store.get(view_id)?).map_err(KernelError::from)?;
            queue.push_back(view.working_copy.clone());
            for (_, id) in view.branches() {
                queue.push_back(id.clone());
            }
            for (_, id) in view.tags() {
                queue.push_back(id.clone());
            }
            for (_, id) in view.workspaces() {
                queue.push_back(id.clone());
            }
            Ok(())
        };

    enqueue_view(surviving_view_id, &mut queue)?;
    for op in ops.get(cutoff..).unwrap_or(&[]) {
        enqueue_view(&op.output_view, &mut queue)?;
        if matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            let rec = raw_log.get_operation(op.position)?;
            if let Some(sync_id) = rec.outputs.get(1) {
                let sync =
                    GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
                for rev in sync.revisions {
                    queue.push_back(rev);
                }
            }
        } else {
            for rev in &op.created {
                queue.push_back(rev.clone());
            }
        }
    }

    while let Some(rev_id) = queue.pop_front() {
        if !seen_changes.insert(rev_id.clone()) {
            continue;
        }
        let change = Change::decode(&store.get(&rev_id)?).map_err(KernelError::from)?;
        for parent in change.parents {
            queue.push_back(parent);
        }
        for pred in change.predecessors {
            queue.push_back(pred);
        }
    }
    Ok(seen_changes)
}

pub(super) fn render_summary(summary: &OpAbandonSummary, style: Style) -> String {
    let mut out = String::new();
    if summary.dry_run {
        let _ = writeln!(
            out,
            "{} would prune {} operation(s) and keep {} operation(s)",
            style.header("dry-run:"),
            summary.ops_pruned,
            summary.ops_kept,
        );
        if summary.guard_blocked {
            let _ = writeln!(
                out,
                "{} would block a real 'ord op abandon' without '--force'",
                style.warning("safety guard:"),
            );
        }
        return out;
    }
    if summary.ops_pruned == 0 {
        let _ = writeln!(
            out,
            "{} no operations to abandon ({} operation(s) kept)",
            style.ok("op abandon:"),
            summary.ops_kept,
        );
        return out;
    }
    let reclaimed = summary
        .oplog_bytes_before
        .saturating_sub(summary.oplog_bytes_after);
    let ckpt_label = summary
        .checkpoint_op_id
        .as_ref()
        .map_or_else(|| "-".to_owned(), |id| hex_prefix(id.digest(), 12));
    let _ = writeln!(
        out,
        "{} pruned {} operation(s), kept {} operation(s), checkpoint {}",
        style.ok("op abandon:"),
        summary.ops_pruned,
        summary.ops_kept,
        ckpt_label,
    );
    let _ = writeln!(
        out,
        "  {} {} -> {} ({} reclaimed in .ord/oplog)",
        style.header("oplog:"),
        format_bytes(summary.oplog_bytes_before),
        format_bytes(summary.oplog_bytes_after),
        format_bytes(reclaimed),
    );
    out
}

pub(super) fn write_summary_json<S: json::JsonSink>(
    w: &mut json::JsonWriter<S>,
    summary: &OpAbandonSummary,
) {
    w.object(|obj| {
        obj.field_bool("dry_run", summary.dry_run);
        obj.field_u64("ops_pruned", summary.ops_pruned);
        obj.field_u64("ops_kept", summary.ops_kept);
        obj.field_opt_str(
            "checkpoint_op_id",
            summary
                .checkpoint_op_id
                .as_ref()
                .map(|id| hex::encode(id.digest()))
                .as_deref(),
        );
        obj.field_u64("oplog_bytes_before", summary.oplog_bytes_before);
        obj.field_u64("oplog_bytes_after", summary.oplog_bytes_after);
        obj.field_u64(
            "oplog_bytes_reclaimed",
            summary
                .oplog_bytes_before
                .saturating_sub(summary.oplog_bytes_after),
        );
        obj.field_bool("guard_blocked", summary.guard_blocked);
    });
}
