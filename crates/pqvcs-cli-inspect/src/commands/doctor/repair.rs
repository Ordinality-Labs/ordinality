//! Guarded auto-repair for `ord doctor --fix [--dry-run] [--yes]`.
//!
//! Repairs only safe, deterministic issues:
//! 1. Recreate a missing `.ord/lock` file.
//! 2. Remove unheld stale `.ord/runs/<id>/active` locks not recorded in the oplog.
//! 3. Remove stale Bridge-owned `.git/index.lock` files (carrying the
//!    `ord-index-lock/v1` header) while `.ord/lock` is idle; foreign Git lock
//!    files (`.git/{index,HEAD,packed-refs}.lock`) are never auto-deleted.
//! 4. Prune unregistered missing native-path linked workspace entries under `.ord/workspaces/`.
//!
//! Refuses automatic repair for active writer contention (`LockProbeStatus::WriterActive`),
//! foreign Git lock files, foreign OS paths, missing primary roots, and
//! non-deterministic orphan classes. Immediately re-verifies lock ownership and
//! `.ord/lock` availability before unlinking any lock file, then re-runs the
//! read-only doctor scan after repairs complete.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::{PackIndexIssue, PackIndexIssueKind};

use super::super::orphan::{self, OrphanClass, OrphanReport, WorkingCopyMetadataStatus};
use super::{collect_diagnostics, emit_report, DoctorArgs, DoctorSnapshot};
use crate::commands::{open_index_read_only, RunContext};
use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::git::colocate;
use crate::git::index::lock as git_index_lock;
use crate::helpers::load_view;
use crate::json::Json;
use crate::ops::OpIndex;
use crate::repo::{flush_dir, LockMode, LockProbeStatus, Repo};

const SHORT_ID_LEN: usize = 8;

#[derive(Debug, Clone)]
enum PlannedRepair {
    MissingRepoLock {
        workspace_dir: PathBuf,
        lock_path: PathBuf,
    },
    StaleAgentRunLock {
        run_hex: String,
        active_path: PathBuf,
    },
    StaleGitLock {
        lock_name: &'static str,
        lock_path: PathBuf,
        dot_git: PathBuf,
    },
    MissingLinkedWorkspace {
        ws_id: String,
        ws_dir: PathBuf,
        recorded_root: String,
    },
    RebuildPackIndex {
        pack_path: PathBuf,
        idx_path: PathBuf,
        reason: String,
    },
}

impl PlannedRepair {
    fn id(&self) -> String {
        match self {
            Self::MissingRepoLock { .. } => ".ord/lock".to_owned(),
            Self::StaleAgentRunLock { run_hex, .. } => {
                format!("runs/{}/active", short_hex(run_hex))
            }
            Self::StaleGitLock { lock_name, .. } => format!(".git/{lock_name}"),
            Self::MissingLinkedWorkspace { ws_id, .. } => {
                format!("workspace:{}", short_hex(ws_id))
            }
            Self::RebuildPackIndex { idx_path, .. } => idx_path
                .file_name()
                .map(|name| format!(".ord/objects/packs/{}", escape(name.as_encoded_bytes())))
                .unwrap_or_else(|| escape(idx_path.as_os_str().as_encoded_bytes())),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::MissingRepoLock { .. } => "missing_repo_lock",
            Self::StaleAgentRunLock { .. } => "stale_agent_run_lock",
            Self::StaleGitLock { .. } => "stale_git_lock",
            Self::MissingLinkedWorkspace { .. } => "missing_linked_workspace",
            Self::RebuildPackIndex { .. } => "rebuild_pack_index",
        }
    }

    fn action(&self) -> String {
        match self {
            Self::MissingRepoLock { .. } => "recreate missing .ord/lock".to_owned(),
            Self::StaleAgentRunLock { run_hex, .. } => format!(
                "remove unheld stale agent run lock .ord/runs/{}/active",
                short_hex(run_hex)
            ),
            Self::StaleGitLock { lock_name, .. } => {
                format!("remove stale Bridge-owned Git lock .git/{lock_name}")
            }
            Self::MissingLinkedWorkspace { ws_id, .. } => {
                format!("prune missing linked workspace metadata .ord/workspaces/{ws_id}")
            }
            Self::RebuildPackIndex {
                pack_path,
                idx_path,
                reason,
            } => format!(
                "verify {} and rebuild {} ({reason})",
                escape(pack_path.as_os_str().as_encoded_bytes()),
                escape(idx_path.as_os_str().as_encoded_bytes()),
            ),
        }
    }

    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("id", Json::text(self.id())),
            ("kind", Json::text(self.kind())),
            ("action", Json::text(self.action())),
        ])
    }
}

#[derive(Debug, Clone)]
pub(super) struct SkippedItem {
    pub(super) id: String,
    pub(super) reason: String,
    pub(super) next: String,
}

impl SkippedItem {
    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("id", Json::text(&self.id)),
            ("reason", Json::text(&self.reason)),
            ("next", Json::text(&self.next)),
        ])
    }
}

#[derive(Debug, Clone)]
pub(super) struct AppliedItem {
    pub(super) id: String,
    pub(super) kind: &'static str,
    pub(super) action: String,
}

impl AppliedItem {
    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("id", Json::text(&self.id)),
            ("kind", Json::text(self.kind)),
            ("action", Json::text(&self.action)),
        ])
    }
}

#[derive(Debug, Default)]
struct RepairPlan {
    repairable: Vec<PlannedRepair>,
    skipped: Vec<SkippedItem>,
}

/// Summary of a `ord doctor --fix [--dry-run]` execution attached to both human
/// and JSON doctor reports.
#[derive(Debug)]
pub(super) struct RepairSummary {
    pub(super) dry_run: bool,
    pub(super) cancelled: bool,
    planned: Vec<PlannedRepair>,
    repaired: Vec<AppliedItem>,
    skipped: Vec<SkippedItem>,
}

impl RepairSummary {
    pub(super) fn repaired_count(&self) -> usize {
        self.repaired.len()
    }

    pub(super) fn to_json(&self) -> Json {
        Json::Object(vec![
            ("dry_run", Json::Bool(self.dry_run)),
            ("cancelled", Json::Bool(self.cancelled)),
            (
                "planned",
                Json::Array(self.planned.iter().map(PlannedRepair::to_json).collect()),
            ),
            (
                "repaired",
                Json::Array(self.repaired.iter().map(AppliedItem::to_json).collect()),
            ),
            (
                "skipped",
                Json::Array(self.skipped.iter().map(SkippedItem::to_json).collect()),
            ),
        ])
    }

    pub(super) fn render_human(&self) -> String {
        let mut out = String::new();
        if self.dry_run {
            if self.planned.is_empty() {
                let _ = writeln!(
                    out,
                    "doctor --fix --dry-run: no auto-repairable items found"
                );
            } else {
                let _ = writeln!(
                    out,
                    "doctor --fix --dry-run: {} planned repair(s) (no files were modified):",
                    self.planned.len()
                );
                for item in &self.planned {
                    let _ = writeln!(out, "  - [plan] {}: {}", item.id(), item.action());
                }
            }
            for item in &self.skipped {
                let _ = writeln!(out, "  - [skip] {}: {}", item.id, item.reason);
                let _ = writeln!(out, "    next: {}", item.next);
            }
            if !self.planned.is_empty() {
                let _ = writeln!(
                    out,
                    "dry-run: no changes made; run 'ord doctor --fix --yes' to apply planned repairs"
                );
            }
            return out;
        }

        if self.cancelled {
            let _ = writeln!(out, "repair cancelled; .ord and .git were not modified");
            return out;
        }

        if self.repaired.is_empty() {
            let _ = writeln!(out, "doctor --fix: nothing auto-repaired");
        } else {
            let _ = writeln!(
                out,
                "doctor --fix: repaired {} item(s):",
                self.repaired.len()
            );
            for item in &self.repaired {
                let _ = writeln!(out, "  - [repaired] {}: {}", item.id, item.action);
            }
        }
        for item in &self.skipped {
            let _ = writeln!(out, "  - [skip] {}: {}", item.id, item.reason);
            let _ = writeln!(out, "    next: {}", item.next);
        }
        out
    }
}

pub(super) fn run_fix(args: &DoctorArgs, ctx: &RunContext) -> Result<(), CliError> {
    let snapshot = collect_diagnostics(ctx);

    let Some(repo) = snapshot.opened_repo.as_ref() else {
        let summary = RepairSummary {
            dry_run: args.dry_run,
            cancelled: false,
            planned: Vec::new(),
            repaired: Vec::new(),
            skipped: Vec::new(),
        };
        return emit_report(ctx, &snapshot, Some(&summary), args.strict);
    };

    let lock_status = snapshot.lock_status.unwrap_or(LockProbeStatus::Available);
    let idx_result = open_index_read_only(repo);
    let plan = build_repair_plan(
        repo,
        idx_result.as_ref(),
        lock_status,
        snapshot.orphan_report.as_ref(),
        &snapshot.pack_index_issues,
    );

    if args.dry_run {
        let summary = RepairSummary {
            dry_run: true,
            cancelled: false,
            planned: plan.repairable,
            repaired: Vec::new(),
            skipped: plan.skipped,
        };
        return emit_report(ctx, &snapshot, Some(&summary), args.strict);
    }

    if plan.repairable.is_empty() {
        let summary = RepairSummary {
            dry_run: false,
            cancelled: false,
            planned: Vec::new(),
            repaired: Vec::new(),
            skipped: plan.skipped,
        };
        return emit_report(ctx, &snapshot, Some(&summary), args.strict);
    }

    if !confirm_fix(ctx, args.yes, &plan.repairable)? {
        let summary = RepairSummary {
            dry_run: false,
            cancelled: true,
            planned: plan.repairable,
            repaired: Vec::new(),
            skipped: plan.skipped,
        };
        return emit_report(ctx, &snapshot, Some(&summary), args.strict);
    }

    let mut repaired = Vec::new();
    let mut skipped = plan.skipped;
    let planned = plan.repairable.clone();
    let mut pack_repairs = Vec::new();

    for item in &plan.repairable {
        if matches!(item, PlannedRepair::RebuildPackIndex { .. }) {
            pack_repairs.push(item.clone());
            continue;
        }
        match apply_repair(item, repo)? {
            ApplyOutcome::Repaired => {
                repaired.push(AppliedItem {
                    id: item.id(),
                    kind: item.kind(),
                    action: item.action(),
                });
            }
            ApplyOutcome::SkippedRace { reason, next } => {
                skipped.push(SkippedItem {
                    id: item.id(),
                    reason,
                    next,
                });
            }
        }
    }

    // Drop the initial non-blocking Repo handle before acquiring a write lock
    // for pack index rebuilds or re-running the trailing read-only doctor scan.
    drop(snapshot);

    if !pack_repairs.is_empty() {
        let write_repo = ctx.open_repo(LockMode::Write)?;
        for item in &pack_repairs {
            if let PlannedRepair::RebuildPackIndex { pack_path, .. } = item {
                write_repo.store().rebuild_pack_index(pack_path)?;
                repaired.push(AppliedItem {
                    id: item.id(),
                    kind: item.kind(),
                    action: item.action(),
                });
            }
        }
    }

    let after: DoctorSnapshot = collect_diagnostics(ctx);
    let summary = RepairSummary {
        dry_run: false,
        cancelled: false,
        planned,
        repaired,
        skipped,
    };
    emit_report(ctx, &after, Some(&summary), args.strict)
}

fn add_pack_index_repairs(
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
            plan.skipped.push(SkippedItem {
                id: item.id(),
                reason: "refused: active ord writer holds .ord/lock".to_owned(),
                next: "wait for the active ord process to finish, then re-run 'ord doctor --fix'"
                    .to_owned(),
            });
        } else {
            plan.repairable.push(item);
        }
    }
}

fn build_repair_plan(
    repo: &Repo,
    idx: Result<&OpIndex, &CliError>,
    lock_status: LockProbeStatus,
    report: Option<&OrphanReport>,
    pack_index_issues: &[PackIndexIssue],
) -> RepairPlan {
    let mut plan = RepairPlan::default();
    let mut handled_ids: HashSet<String> = HashSet::new();

    // 1. Repository lock (.ord/lock) — index-independent.
    match lock_status {
        LockProbeStatus::Available => {}
        LockProbeStatus::Missing => {
            let item = PlannedRepair::MissingRepoLock {
                workspace_dir: repo.workspace_dir().to_path_buf(),
                lock_path: repo.workspace_dir().join("lock"),
            };
            handled_ids.insert(item.id());
            plan.repairable.push(item);
        }
        LockProbeStatus::WriterActive => {
            let next = report
                .and_then(|r| {
                    r.items
                        .iter()
                        .find(|i| i.class == OrphanClass::StaleLockOrRoot && i.id == ".ord/lock")
                })
                .map_or_else(
                    || {
                        "wait for the active process to finish, or retry with --lock-timeout"
                            .to_owned()
                    },
                    |i| i.recovery.next_line(),
                );
            handled_ids.insert(".ord/lock".to_owned());
            plan.skipped.push(SkippedItem {
                id: ".ord/lock".to_owned(),
                reason: "refused: repository lock is actively held by another writer".to_owned(),
                next,
            });
        }
    }

    // 2. Unheld stale agent run lock files under `.ord/runs/<id>/active` not in oplog.
    if let Ok(idx) = idx {
        let known_run_hexes = collect_known_run_hexes(idx);
        let runs_dir = repo.dir().join("runs");
        if let Ok(entries) = fs::read_dir(&runs_dir) {
            let mut dirs: BTreeMap<String, PathBuf> = BTreeMap::new();
            for entry in entries.flatten() {
                if let Some(run_hex) = entry.file_name().to_str() {
                    dirs.insert(run_hex.to_owned(), entry.path());
                }
            }
            for (run_hex, run_dir) in dirs {
                if known_run_hexes.contains(&run_hex) {
                    continue;
                }
                let active_path = run_dir.join("active");
                let Ok(meta) = fs::symlink_metadata(&active_path) else {
                    continue;
                };
                let id = format!("runs/{}/active", short_hex(&run_hex));
                if !meta.is_file() {
                    handled_ids.insert(id.clone());
                    plan.skipped.push(SkippedItem {
                        id,
                        reason: "refused: stale run lock path is not a regular file".to_owned(),
                        next: format!("inspect '.ord/runs/{run_hex}/active' manually"),
                    });
                    continue;
                }
                if let Ok(file) = File::open(&active_path) {
                    match file.try_lock_shared() {
                        Ok(()) => {
                            drop(file);
                            handled_ids.insert(id);
                            plan.repairable.push(PlannedRepair::StaleAgentRunLock {
                                run_hex,
                                active_path,
                            });
                        }
                        Err(TryLockError::WouldBlock) => {
                            handled_ids.insert(id.clone());
                            plan.skipped.push(SkippedItem {
                                id,
                                reason: "refused: agent run lock is actively held".to_owned(),
                                next: "wait for the active agent run to finish".to_owned(),
                            });
                        }
                        Err(TryLockError::Error(_)) => {}
                    }
                }
            }
        }
    }

    // 3. Colocated Git lock files — index-independent.
    //    Only Bridge-owned `.git/index.lock` files (carrying `INDEX_LOCK_OWNER_MAGIC`)
    //    are auto-repairable when `.ord/lock` is idle; foreign Git locks use
    //    `O_CREAT | O_EXCL` without advisory locks and are never auto-removed.
    if colocate::is_colocated(repo)
        && let Ok(dot_git) = colocate::validate_dot_git(repo.root())
    {
        for lock_name in ["index.lock", "HEAD.lock", "packed-refs.lock"] {
            let lock_path = dot_git.join(lock_name);
            let Ok(meta) = fs::symlink_metadata(&lock_path) else {
                continue;
            };
            let id = format!(".git/{lock_name}");
            if !meta.is_file() {
                handled_ids.insert(id.clone());
                plan.skipped.push(SkippedItem {
                    id,
                    reason: "refused: Git lock path is not a regular file".to_owned(),
                    next: format!("inspect '.git/{lock_name}' manually"),
                });
                continue;
            }
            if lock_name == "index.lock" {
                match git_index_lock::is_owned_index_lock(&lock_path) {
                    Ok(true) => {
                        if lock_status == LockProbeStatus::WriterActive {
                            handled_ids.insert(id.clone());
                            plan.skipped.push(SkippedItem {
                                id,
                                reason: "refused: active ord writer holds .ord/lock".to_owned(),
                                next: "wait for the active ord process to finish, then re-run 'ord doctor --fix'".to_owned(),
                            });
                        } else {
                            handled_ids.insert(id);
                            plan.repairable.push(PlannedRepair::StaleGitLock {
                                lock_name,
                                lock_path,
                                dot_git: dot_git.clone(),
                            });
                        }
                    }
                    Ok(false) => {
                        handled_ids.insert(id.clone());
                        plan.skipped.push(SkippedItem {
                            id,
                            reason: "refused: foreign Git lock file is not owned by Ordinality and may be held by an active Git process".to_owned(),
                            next: format!(
                                "confirm no Git process is running, then delete '.git/{lock_name}'"
                            ),
                        });
                    }
                    Err(err) => {
                        handled_ids.insert(id.clone());
                        plan.skipped.push(SkippedItem {
                            id,
                            reason: format!(
                                "refused: could not verify ownership of Git lock file ({err})"
                            ),
                            next: format!(
                                "confirm no Git process is running, then inspect '.git/{lock_name}' manually"
                            ),
                        });
                    }
                }
            } else {
                handled_ids.insert(id.clone());
                plan.skipped.push(SkippedItem {
                    id,
                    reason: "refused: foreign Git lock file is not owned by Ordinality and may be held by an active Git process".to_owned(),
                    next: format!(
                        "confirm no Git process is running, then delete '.git/{lock_name}'"
                    ),
                });
            }
        }
    }

    // 4. Primary root validation (always refused for auto-repair).
    let root = repo.root();
    let root_str = root.to_string_lossy();
    let root_id = escape(root.as_os_str().as_encoded_bytes());
    if let Some(reason) = orphan::detect_foreign_path(&root_str, cfg!(windows)) {
        handled_ids.insert(root_id.clone());
        plan.skipped.push(SkippedItem {
            id: root_id,
            reason: format!("refused: primary workspace root uses a foreign OS path ({reason})"),
            next:
                "open this repository from the operating system that matches its native path format"
                    .to_owned(),
        });
    } else if !root.is_dir() {
        handled_ids.insert(root_id.clone());
        plan.skipped.push(SkippedItem {
            id: root_id,
            reason: "refused: primary workspace root directory is missing or moved".to_owned(),
            next: "restore the missing workspace root directory or re-open the repository from its current location"
                .to_owned(),
        });
    }

    // 5. Corrupt or missing pack indexes — index-independent (rebuilt under LockMode::Write).
    add_pack_index_repairs(&mut plan, lock_status, pack_index_issues);

    let idx = match idx {
        Ok(idx) => idx,
        Err(err) => {
            plan.skipped.push(SkippedItem {
                id: "oplog_index".to_owned(),
                reason: format!("not auto-repaired by doctor: could not open oplog index ({err})"),
                next: "run 'ord verify --repair --dry-run' or 'ord verify --repair'".to_owned(),
            });
            return plan;
        }
    };

    // 6. Linked workspace entries under `.ord/workspaces/`.
    let workspaces_dir = repo.dir().join("workspaces");
    if let Ok(entries) = fs::read_dir(&workspaces_dir) {
        let current_view = idx
            .current_view()
            .and_then(|view_id| load_view(repo.store(), view_id).ok());
        let mut dirs: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                Some((name, e.path()))
            })
            .collect();
        dirs.sort_by(|a, b| a.0.cmp(&b.0));

        for (ws_id, ws_dir) in dirs {
            let root_file = ws_dir.join("root");
            let Ok(raw) = fs::read_to_string(&root_file) else {
                continue;
            };
            let recorded = raw.trim();
            if recorded.is_empty() {
                continue;
            }
            let id = format!("workspace:{}", short_hex(&ws_id));
            if let Some(reason) = orphan::detect_foreign_path(recorded, cfg!(windows)) {
                let next = report
                    .and_then(|r| r.items.iter().find(|i| i.id == id))
                    .map_or_else(
                        || {
                            format!(
                                "open this repository on the OS matching '{}'",
                                escape(recorded.as_bytes())
                            )
                        },
                        |i| i.recovery.next_line(),
                    );
                handled_ids.insert(id.clone());
                plan.skipped.push(SkippedItem {
                    id,
                    reason: format!("refused: linked workspace uses a foreign OS path ({reason})"),
                    next,
                });
                continue;
            }
            if ws_id == Repo::DEFAULT_WORKSPACE_NAME {
                continue;
            }
            if !Path::new(recorded).is_dir() {
                handled_ids.insert(id.clone());
                let Some(view) = current_view.as_ref() else {
                    plan.skipped.push(SkippedItem {
                        id,
                        reason: "refused: could not load current repository view to verify workspace registration"
                            .to_owned(),
                        next: "run 'ord verify --repair --dry-run' or 'ord verify --repair' before pruning workspace metadata"
                            .to_owned(),
                    });
                    continue;
                };
                if view.workspace(ws_id.as_bytes()).is_some() {
                    plan.skipped.push(SkippedItem {
                        id,
                        reason: "refused: linked workspace is still registered in repository view"
                            .to_owned(),
                        next: format!(
                            "run 'ord workspace forget {}'",
                            shell_quote(&escape(ws_id.as_bytes()))
                        ),
                    });
                    continue;
                }
                let is_real_dir =
                    fs::symlink_metadata(&ws_dir).is_ok_and(|meta| meta.file_type().is_dir());
                if is_real_dir {
                    plan.repairable.push(PlannedRepair::MissingLinkedWorkspace {
                        ws_id,
                        ws_dir,
                        recorded_root: recorded.to_owned(),
                    });
                } else {
                    plan.skipped.push(SkippedItem {
                        id,
                        reason: "refused: workspace metadata entry is not a regular directory"
                            .to_owned(),
                        next: format!("inspect '.ord/workspaces/{ws_id}' manually"),
                    });
                }
            }
        }
    }

    // 7. Any remaining non-auto-repairable orphan items.
    if let Some(report) = report {
        for item in &report.items {
            if handled_ids.contains(&item.id) {
                continue;
            }
            plan.skipped.push(SkippedItem {
                id: item.id.clone(),
                reason: format!(
                    "not auto-repaired by doctor ({}): {}",
                    item.class.label(),
                    item.summary
                ),
                next: item.recovery.next_line(),
            });
        }

        if let WorkingCopyMetadataStatus::Error(ref msg) = report.metadata_status {
            plan.skipped.push(SkippedItem {
                id: "working_copy_cache".to_owned(),
                reason: format!("not auto-repaired by doctor: {msg}"),
                next: "run 'ord verify --repair --dry-run' or 'ord verify --repair'".to_owned(),
            });
        }
    } else if pack_index_issues.is_empty() {
        plan.skipped.push(SkippedItem {
            id: "orphan_scan".to_owned(),
            reason: "not auto-repaired by doctor: repository orphan scan did not complete"
                .to_owned(),
            next: "run 'ord verify --repair --dry-run' or 'ord verify --repair'".to_owned(),
        });
    }

    plan
}

enum ApplyOutcome {
    Repaired,
    SkippedRace { reason: String, next: String },
}

fn apply_repair(item: &PlannedRepair, repo: &Repo) -> Result<ApplyOutcome, CliError> {
    match item {
        PlannedRepair::MissingRepoLock {
            workspace_dir,
            lock_path,
        } => match File::create_new(lock_path) {
            Ok(file) => {
                file.sync_all()
                    .map_err(|source| CliError::io(lock_path, source))?;
                flush_dir(workspace_dir)?;
                Ok(ApplyOutcome::Repaired)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(ApplyOutcome::SkippedRace {
                reason: "skipped: .ord/lock was already recreated by another process".to_owned(),
                next: "re-run 'ord doctor' to verify lock status".to_owned(),
            }),
            Err(source) => Err(CliError::io(lock_path, source)),
        },
        PlannedRepair::StaleAgentRunLock {
            run_hex,
            active_path,
        } => {
            let meta = match fs::symlink_metadata(active_path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Ok(ApplyOutcome::SkippedRace {
                        reason: "skipped: stale run lock was already removed".to_owned(),
                        next: "re-run 'ord doctor' to verify repository health".to_owned(),
                    });
                }
                Err(source) => return Err(CliError::io(active_path, source)),
            };
            if !meta.is_file() {
                return Ok(ApplyOutcome::SkippedRace {
                    reason: "refused: run lock path is no longer a regular file".to_owned(),
                    next: format!("inspect '.ord/runs/{run_hex}/active' manually"),
                });
            }
            // Re-verify immediately before removal with a non-blocking exclusive lock probe.
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(active_path)
                .or_else(|_| File::open(active_path))
                .map_err(|source| CliError::io(active_path, source))?;
            match file.try_lock() {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        fs::remove_file(active_path)
                            .map_err(|source| CliError::io(active_path, source))?;
                        drop(file);
                    }
                    #[cfg(not(unix))]
                    {
                        drop(file);
                        fs::remove_file(active_path)
                            .map_err(|source| CliError::io(active_path, source))?;
                    }
                    if let Some(parent) = active_path.parent() {
                        let _ = flush_dir(parent);
                    }
                    Ok(ApplyOutcome::Repaired)
                }
                Err(TryLockError::WouldBlock) => Ok(ApplyOutcome::SkippedRace {
                    reason:
                        "skipped: agent run lock was acquired by another process before removal"
                            .to_owned(),
                    next: "wait for the active agent run to finish".to_owned(),
                }),
                Err(TryLockError::Error(source)) => Err(CliError::io(active_path, source)),
            }
        }
        PlannedRepair::StaleGitLock {
            lock_name,
            lock_path,
            dot_git,
        } => {
            // Re-verify that no active ord writer acquired `.ord/lock` in the meantime.
            match Repo::open_read_only_nonblocking(repo.root()) {
                Ok((_, LockProbeStatus::WriterActive)) => {
                    return Ok(ApplyOutcome::SkippedRace {
                        reason: "skipped: an active ord writer acquired .ord/lock before Git lock removal"
                            .to_owned(),
                        next: "wait for the active ord process to finish, then re-run 'ord doctor --fix'"
                            .to_owned(),
                    });
                }
                Ok((_, LockProbeStatus::Available | LockProbeStatus::Missing)) => {}
                Err(err) => {
                    return Ok(ApplyOutcome::SkippedRace {
                        reason: format!(
                            "skipped: could not re-verify .ord/lock before Git lock removal ({err})"
                        ),
                        next: "re-run 'ord doctor --fix' after verifying repository access"
                            .to_owned(),
                    });
                }
            }
            let meta = match fs::symlink_metadata(lock_path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Ok(ApplyOutcome::SkippedRace {
                        reason: format!("skipped: .git/{lock_name} was already removed"),
                        next: "re-run 'ord doctor' to verify repository health".to_owned(),
                    });
                }
                Err(source) => return Err(CliError::io(lock_path, source)),
            };
            if !meta.is_file() {
                return Ok(ApplyOutcome::SkippedRace {
                    reason: format!("refused: .git/{lock_name} is no longer a regular file"),
                    next: format!("inspect '.git/{lock_name}' manually"),
                });
            }
            // Re-verify immediately before removal that this is still a Bridge-owned
            // `.git/index.lock` carrying `INDEX_LOCK_OWNER_MAGIC`.
            if *lock_name != "index.lock" || !git_index_lock::is_owned_index_lock(lock_path)? {
                if matches!(
                    fs::symlink_metadata(lock_path),
                    Err(ref e) if e.kind() == io::ErrorKind::NotFound
                ) {
                    return Ok(ApplyOutcome::SkippedRace {
                        reason: format!("skipped: .git/{lock_name} was already removed"),
                        next: "re-run 'ord doctor' to verify repository health".to_owned(),
                    });
                }
                return Ok(ApplyOutcome::SkippedRace {
                    reason: format!(
                        "refused: .git/{lock_name} is no longer a Bridge-owned Ordinality lock file"
                    ),
                    next: format!(
                        "confirm no Git process is running, then delete '.git/{lock_name}'"
                    ),
                });
            }
            match fs::remove_file(lock_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Ok(ApplyOutcome::SkippedRace {
                        reason: format!("skipped: .git/{lock_name} was already removed"),
                        next: "re-run 'ord doctor' to verify repository health".to_owned(),
                    });
                }
                Err(source) => return Err(CliError::io(lock_path, source)),
            }
            let _ = flush_dir(dot_git);
            Ok(ApplyOutcome::Repaired)
        }
        PlannedRepair::MissingLinkedWorkspace {
            ws_id,
            ws_dir,
            recorded_root,
        } => {
            if orphan::detect_foreign_path(recorded_root, cfg!(windows)).is_some() {
                return Ok(ApplyOutcome::SkippedRace {
                    reason: "refused: linked workspace uses a foreign OS path".to_owned(),
                    next: format!(
                        "open this repository on the OS matching '{}'",
                        escape(recorded_root.as_bytes())
                    ),
                });
            }
            if Path::new(recorded_root).is_dir() {
                return Ok(ApplyOutcome::SkippedRace {
                    reason: "skipped: linked workspace root directory now exists".to_owned(),
                    next: "re-run 'ord doctor' to verify workspace status".to_owned(),
                });
            }
            match fs::symlink_metadata(ws_dir) {
                Ok(m) if m.file_type().is_dir() => {
                    fs::remove_dir_all(ws_dir).map_err(|source| CliError::io(ws_dir, source))?;
                    if let Some(parent) = ws_dir.parent() {
                        let _ = flush_dir(parent);
                    }
                    Ok(ApplyOutcome::Repaired)
                }
                Ok(_) => Ok(ApplyOutcome::SkippedRace {
                    reason: "refused: workspace metadata entry is not a regular directory"
                        .to_owned(),
                    next: format!("inspect '.ord/workspaces/{ws_id}' manually"),
                }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ApplyOutcome::SkippedRace {
                    reason: format!("skipped: .ord/workspaces/{ws_id} was already removed"),
                    next: "re-run 'ord doctor' to verify repository health".to_owned(),
                }),
                Err(source) => Err(CliError::io(ws_dir, source)),
            }
        }
        PlannedRepair::RebuildPackIndex { .. } => Ok(ApplyOutcome::Repaired),
    }
}

fn confirm_fix(ctx: &RunContext, yes: bool, planned: &[PlannedRepair]) -> Result<bool, CliError> {
    let is_terminal = io::stdin().is_terminal() && ctx.stdout_is_terminal();
    confirm_fix_with_terminal(ctx, yes, is_terminal, planned)
}

fn confirm_fix_with_terminal(
    ctx: &RunContext,
    yes: bool,
    is_terminal: bool,
    planned: &[PlannedRepair],
) -> Result<bool, CliError> {
    ctx.require_interactive_confirmation(yes, is_terminal)?;
    if yes {
        return Ok(true);
    }
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut output = ctx.stdout_writer();
    let mut prompt = format!("ord doctor --fix will apply {} repair(s):\n", planned.len());
    for item in planned {
        let _ = writeln!(prompt, "  - {}: {}", item.id(), item.action());
    }
    prompt.push_str("Proceed? [y/N] ");
    output
        .write_all(prompt.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })?;
    let mut answer = String::new();
    input
        .read_line(&mut answer)
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard input>"),
            source,
        })?;
    let accepted = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    Ok(accepted)
}

fn collect_known_run_hexes(idx: &OpIndex) -> HashSet<String> {
    let mut known = HashSet::new();
    for op in idx.ops() {
        if op.op_type != op_type::RUN_START {
            continue;
        }
        if let Some(run_bytes) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) {
            known.insert(hex::encode(run_bytes));
        }
    }
    known
}

fn short_hex(hex_str: &str) -> &str {
    hex_str.get(..SHORT_ID_LEN).unwrap_or(hex_str)
}

#[cfg(test)]
mod confirm_tests;
