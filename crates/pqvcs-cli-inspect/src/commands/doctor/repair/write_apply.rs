//! Planning and `LockMode::Write` execution for write-lock `ord doctor --fix`
//! repairs: pack index rebuilds, interrupted checkouts, interrupted Git
//! exports, dead agent runs, and stale `.git/config` branch tracking sections.

use std::collections::HashSet;
use std::fs::File;
use std::fs::TryLockError;
use std::io;

use pqvcs_cli_git::git::remotes::clear_branch_upstream;
use pqvcs_cli_runtime::term::ProgressReporter;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel_store::{PackIndexIssue, PackIndexIssueKind};

use super::{AppliedItem, PlannedRepair, RepairPlan, SkippedItem};
use crate::commands::bridge_config::BridgeConfigInspection;
use crate::commands::orphan;
use crate::commands::{close_dead_runs_via_hook, open_index_write, RunContext};
use crate::error::CliError;
use crate::git::colocate;
use crate::git::config::{self as git_config, FoundGitConfig};
use crate::git::sync as git_sync;
use crate::ops::OpIndex;
use crate::repo::{LockMode, LockProbeStatus, Repo};
use crate::wc::checkout;

pub(super) fn is_write_lock_repair(item: &PlannedRepair) -> bool {
    matches!(
        item,
        PlannedRepair::RebuildPackIndex { .. }
            | PlannedRepair::ResumeInterruptedCheckout
            | PlannedRepair::ResumeInterruptedGitExport
            | PlannedRepair::CloseDeadAgentRun { .. }
            | PlannedRepair::PruneStaleGitTracking { .. }
    )
}

fn push_writer_active_skip(plan: &mut RepairPlan, id: String) {
    plan.skipped.push(SkippedItem {
        id,
        reason: "refused: active ord writer holds .ord/lock".to_owned(),
        next: "wait for the active ord process to finish, then re-run 'ord doctor --fix'"
            .to_owned(),
    });
}

pub(super) fn add_pack_index_repairs(
    plan: &mut RepairPlan,
    lock_status: LockProbeStatus,
    pack_index_issues: &[PackIndexIssue],
) {
    for issue in pack_index_issues {
        let reason = match &issue.kind {
            PackIndexIssueKind::CorruptIndex { reason } => reason.clone(),
            PackIndexIssueKind::MissingIndex => "missing pack index".to_owned(),
        };
        let item = PlannedRepair::RebuildPackIndex {
            pack_path: issue.pack_path.clone(),
            idx_path: issue.idx_path.clone(),
            reason,
        };
        if lock_status == LockProbeStatus::WriterActive {
            push_writer_active_skip(plan, item.id());
        } else {
            plan.repairable.push(item);
        }
    }
}

pub(super) fn add_bridge_config_repair(
    plan: &mut RepairPlan,
    lock_status: LockProbeStatus,
    bridge_config: Option<&BridgeConfigInspection>,
) {
    match bridge_config {
        Some(BridgeConfigInspection::Repairable(info)) => {
            if lock_status == LockProbeStatus::WriterActive {
                push_writer_active_skip(plan, ".ord/git/config".to_owned());
            } else {
                plan.repairable
                    .push(PlannedRepair::ReconstructBridgeConfig {
                        expected: info.expected,
                        source: info.source,
                        reason: info.reason.clone(),
                    });
            }
        }
        Some(BridgeConfigInspection::Unrepairable(info)) => {
            plan.skipped.push(SkippedItem {
                id: ".ord/git/config".to_owned(),
                reason: format!("refused: {}", info.refusal_reason),
                next: info.next.clone(),
            });
        }
        Some(BridgeConfigInspection::Absent | BridgeConfigInspection::Valid(_)) | None => {}
    }
}

pub(super) fn plan_interrupted_checkout(
    repo: &Repo,
    lock_status: LockProbeStatus,
    plan: &mut RepairPlan,
    handled_ids: &mut HashSet<String>,
) {
    if !matches!(checkout::validate_marker(repo), Ok(true)) {
        return;
    }
    let item = PlannedRepair::ResumeInterruptedCheckout;
    handled_ids.insert(item.id());
    if lock_status == LockProbeStatus::WriterActive {
        push_writer_active_skip(plan, item.id());
    } else {
        plan.repairable.push(item);
    }
}

pub(super) fn plan_interrupted_git_export(
    repo: &Repo,
    lock_status: LockProbeStatus,
    plan: &mut RepairPlan,
    handled_ids: &mut HashSet<String>,
) {
    if !matches!(git_sync::validate_marker(repo), Ok(true)) {
        return;
    }
    let item = PlannedRepair::ResumeInterruptedGitExport;
    handled_ids.insert(item.id());
    if lock_status == LockProbeStatus::WriterActive {
        push_writer_active_skip(plan, item.id());
        return;
    }
    if !colocate::is_colocated(repo) {
        plan.skipped.push(SkippedItem {
            id: item.id(),
            reason: "refused: repository is not colocated with Git".to_owned(),
            next: "run 'ord verify --repair --dry-run' or 'ord verify --repair'".to_owned(),
        });
        return;
    }
    if let Ok(FoundGitConfig::Unavailable(reason)) = git_config::find_and_read_read_only(repo) {
        plan.skipped.push(SkippedItem {
            id: item.id(),
            reason: format!("refused: Git is unavailable ({})", reason.0),
            next: "ensure Git is available on PATH, then run 'ord git sync'".to_owned(),
        });
        return;
    }
    plan.repairable.push(item);
}

pub(super) fn plan_dead_agent_runs(
    repo: &Repo,
    idx: &OpIndex,
    lock_status: LockProbeStatus,
    plan: &mut RepairPlan,
    handled_ids: &mut HashSet<String>,
) {
    for op in idx.ops() {
        if op.op_type != op_type::RUN_START || !idx.run_is_open(&op.op_id) {
            continue;
        }
        let Some(run_bytes) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
            continue;
        };
        let run_hex = hex::encode(run_bytes);
        let active_path = repo.dir().join("runs").join(&run_hex).join("active");
        let is_dead = match File::open(&active_path) {
            Ok(file) => match file.try_lock_shared() {
                Ok(()) => {
                    drop(file);
                    true
                }
                Err(TryLockError::WouldBlock | TryLockError::Error(_)) => false,
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if !is_dead {
            continue;
        }
        let item = PlannedRepair::CloseDeadAgentRun { run_hex };
        handled_ids.insert(item.id());
        if lock_status == LockProbeStatus::WriterActive {
            push_writer_active_skip(plan, item.id());
        } else {
            plan.repairable.push(item);
        }
    }
}

pub(super) fn plan_stale_git_tracking(
    repo: &Repo,
    idx: &OpIndex,
    lock_status: LockProbeStatus,
    plan: &mut RepairPlan,
    handled_ids: &mut HashSet<String>,
) {
    for branch in orphan::discover_stale_git_tracking_branches(repo, idx) {
        let item = PlannedRepair::PruneStaleGitTracking { branch };
        handled_ids.insert(item.id());
        if lock_status == LockProbeStatus::WriterActive {
            push_writer_active_skip(plan, item.id());
        } else {
            plan.repairable.push(item);
        }
    }
}

fn is_run_open(idx: &OpIndex, run_hex: &str) -> bool {
    idx.ops().iter().any(|op| {
        op.op_type == op_type::RUN_START
            && idx.run_is_open(&op.op_id)
            && op
                .run
                .as_deref()
                .and_then(|r| <[u8; 16]>::try_from(r).ok())
                .is_some_and(|bytes| hex::encode(bytes) == run_hex)
    })
}

fn record_repaired(
    item: &PlannedRepair,
    repaired: &mut Vec<AppliedItem>,
    completed: &mut u64,
    total: u64,
    progress: &mut ProgressReporter<'_>,
) {
    repaired.push(AppliedItem {
        id: item.id(),
        kind: item.kind(),
        action: item.action(),
    });
    *completed = completed.saturating_add(1);
    progress.set_count(*completed, Some(total));
}

fn record_skipped(
    item: &PlannedRepair,
    reason: String,
    next: String,
    skipped: &mut Vec<SkippedItem>,
    completed: &mut u64,
    total: u64,
    progress: &mut ProgressReporter<'_>,
) {
    skipped.push(SkippedItem {
        id: item.id(),
        reason,
        next,
    });
    *completed = completed.saturating_add(1);
    progress.set_count(*completed, Some(total));
}

pub(super) fn apply_write_lock_repairs(
    ctx: &RunContext,
    write_repairs: &[PlannedRepair],
    repaired: &mut Vec<AppliedItem>,
    skipped: &mut Vec<SkippedItem>,
    completed: &mut u64,
    total: u64,
    progress: &mut ProgressReporter<'_>,
) -> Result<(), CliError> {
    if write_repairs.is_empty() {
        return Ok(());
    }
    let write_repo = ctx.open_repo(LockMode::Write)?;

    let mut pack_items = Vec::new();
    let mut checkout_items = Vec::new();
    let mut export_items = Vec::new();
    let mut dead_run_items = Vec::new();
    let mut tracking_items = Vec::new();
    for item in write_repairs {
        match item {
            PlannedRepair::RebuildPackIndex { .. } => pack_items.push(item),
            PlannedRepair::ResumeInterruptedCheckout => checkout_items.push(item),
            PlannedRepair::ResumeInterruptedGitExport => export_items.push(item),
            PlannedRepair::CloseDeadAgentRun { .. } => dead_run_items.push(item),
            PlannedRepair::PruneStaleGitTracking { .. } => tracking_items.push(item),
            _ => {}
        }
    }

    if !pack_items.is_empty() {
        progress.phase_with_count("rebuilding pack indexes...", *completed, Some(total));
        for item in pack_items {
            if let PlannedRepair::RebuildPackIndex { pack_path, .. } = item {
                write_repo.store().rebuild_pack_index(pack_path)?;
                record_repaired(item, repaired, completed, total, progress);
            }
        }
    }

    if checkout_items.is_empty()
        && export_items.is_empty()
        && dead_run_items.is_empty()
        && tracking_items.is_empty()
    {
        return Ok(());
    }

    let mut write_idx = open_index_write(&write_repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&write_repo, &key_store, SystemClock.now())?;

    for item in checkout_items {
        progress.phase_with_count("resuming interrupted checkout...", *completed, Some(total));
        match checkout::validate_marker(&write_repo) {
            Ok(true) => {
                let _ = checkout::resume_report(&write_repo, &mut write_idx, &signer)?;
                record_repaired(item, repaired, completed, total, progress);
            }
            Ok(false) => {
                record_skipped(
                    item,
                    "skipped: .ord/checkout-pending was already cleared".to_owned(),
                    "re-run 'ord doctor' to verify repository health".to_owned(),
                    skipped,
                    completed,
                    total,
                    progress,
                );
            }
            Err(err) => {
                record_skipped(
                    item,
                    format!("refused: .ord/checkout-pending is corrupt ({err})"),
                    "run 'ord verify --repair'".to_owned(),
                    skipped,
                    completed,
                    total,
                    progress,
                );
            }
        }
    }

    for item in export_items {
        progress.phase_with_count(
            "resuming interrupted Git export...",
            *completed,
            Some(total),
        );
        match git_sync::validate_marker(&write_repo) {
            Ok(true) => {
                git_sync::resume_export(&write_repo, &mut write_idx, &signer)?;
                if git_sync::has_pending_export(&write_repo) {
                    record_skipped(
                        item,
                        "skipped: .ord/git/export-pending could not be cleared".to_owned(),
                        "run 'ord git sync' to inspect and resolve the pending export".to_owned(),
                        skipped,
                        completed,
                        total,
                        progress,
                    );
                } else {
                    record_repaired(item, repaired, completed, total, progress);
                }
            }
            Ok(false) => {
                record_skipped(
                    item,
                    "skipped: .ord/git/export-pending was already cleared".to_owned(),
                    "re-run 'ord doctor' to verify repository health".to_owned(),
                    skipped,
                    completed,
                    total,
                    progress,
                );
            }
            Err(err) => {
                record_skipped(
                    item,
                    format!("refused: .ord/git/export-pending is corrupt ({err})"),
                    "run 'ord verify --repair'".to_owned(),
                    skipped,
                    completed,
                    total,
                    progress,
                );
            }
        }
    }

    if !dead_run_items.is_empty() {
        progress.phase_with_count("closing dead agent runs...", *completed, Some(total));
        close_dead_runs_via_hook(&write_repo, &mut write_idx, &key_store, &signer)?;
        for item in dead_run_items {
            if let PlannedRepair::CloseDeadAgentRun { run_hex } = item {
                if !is_run_open(&write_idx, run_hex) {
                    record_repaired(item, repaired, completed, total, progress);
                } else {
                    record_skipped(
                        item,
                        "skipped: agent run is still open or became active before closing"
                            .to_owned(),
                        format!("run 'ord agent close {}'", item.id()),
                        skipped,
                        completed,
                        total,
                        progress,
                    );
                }
            }
        }
    }

    if !tracking_items.is_empty() {
        progress.phase_with_count(
            "pruning stale Git tracking config...",
            *completed,
            Some(total),
        );
        let still_stale: HashSet<String> =
            orphan::discover_stale_git_tracking_branches(&write_repo, &write_idx)
                .into_iter()
                .collect();
        match git_config::find_and_read(&write_repo)? {
            FoundGitConfig::Ready(git, _) => {
                for item in tracking_items {
                    if let PlannedRepair::PruneStaleGitTracking { branch } = item {
                        if !still_stale.contains(branch) {
                            record_skipped(
                                item,
                                "skipped: branch now exists or tracking config was already removed"
                                    .to_owned(),
                                "re-run 'ord doctor' to verify repository health".to_owned(),
                                skipped,
                                completed,
                                total,
                                progress,
                            );
                        } else if clear_branch_upstream(&git, branch)? {
                            record_repaired(item, repaired, completed, total, progress);
                        } else {
                            record_skipped(
                                item,
                                "skipped: stale Git tracking keys were already cleared".to_owned(),
                                "re-run 'ord doctor' to verify repository health".to_owned(),
                                skipped,
                                completed,
                                total,
                                progress,
                            );
                        }
                    }
                }
            }
            FoundGitConfig::Unavailable(reason) => {
                for item in tracking_items {
                    record_skipped(
                        item,
                        format!("skipped: Git is unavailable ({})", reason.0),
                        "ensure Git is available on PATH, then re-run 'ord doctor --fix'"
                            .to_owned(),
                        skipped,
                        completed,
                        total,
                        progress,
                    );
                }
            }
        }
    }

    Ok(())
}
