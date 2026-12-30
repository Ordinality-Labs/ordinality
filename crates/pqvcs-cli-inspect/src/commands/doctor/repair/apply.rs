//! Execution of individual guarded repairs planned by `ord doctor --fix`.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

use super::PlannedRepair;
use crate::commands::bridge_config::{
    backup_bridge_config, inspect_bridge_config, BridgeConfigInspection,
};
use crate::commands::orphan;
use crate::display::escape;
use crate::error::CliError;
use crate::git::colocate;
use crate::git::index::lock as git_index_lock;
use crate::helpers::remove_dir_tree_no_follow;
use crate::repo::{flush_dir, LockProbeStatus, Repo};

pub(super) enum ApplyOutcome {
    Repaired,
    SkippedRace { reason: String, next: String },
}

pub(super) fn apply_repair(item: &PlannedRepair, repo: &Repo) -> Result<ApplyOutcome, CliError> {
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
            parent_dir,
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
            let _ = flush_dir(parent_dir);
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
                    remove_dir_tree_no_follow(ws_dir)?;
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
        PlannedRepair::RebuildPackIndex { .. }
        | PlannedRepair::ResumeInterruptedCheckout
        | PlannedRepair::ResumeInterruptedGitExport
        | PlannedRepair::CloseDeadAgentRun { .. }
        | PlannedRepair::PruneStaleGitTracking { .. } => Ok(ApplyOutcome::Repaired),
        PlannedRepair::ReconstructBridgeConfig { expected, .. } => {
            match Repo::open_read_only_nonblocking(repo.root()) {
                Ok((_, LockProbeStatus::WriterActive)) => {
                    return Ok(ApplyOutcome::SkippedRace {
                        reason: "skipped: an active ord writer acquired .ord/lock before bridge config reconstruction"
                            .to_owned(),
                        next: "wait for the active ord process to finish, then re-run 'ord doctor --fix'"
                            .to_owned(),
                    });
                }
                Ok((_, LockProbeStatus::Available | LockProbeStatus::Missing)) => {}
                Err(err) => {
                    return Ok(ApplyOutcome::SkippedRace {
                        reason: format!(
                            "skipped: could not re-verify .ord/lock before bridge config reconstruction ({err})"
                        ),
                        next: "re-run 'ord doctor --fix' after verifying repository access"
                            .to_owned(),
                    });
                }
            }
            match inspect_bridge_config(repo, None) {
                BridgeConfigInspection::Repairable(current) if current.expected == *expected => {
                    backup_bridge_config(repo)?;
                    colocate::write_config(&repo.dir().join("git"), expected)?;
                    Ok(ApplyOutcome::Repaired)
                }
                BridgeConfigInspection::Repairable(_) => Ok(ApplyOutcome::SkippedRace {
                    reason: "skipped: derived bridge object_format changed before reconstruction"
                        .to_owned(),
                    next: "re-run 'ord doctor --fix --dry-run' to inspect the updated bridge state"
                        .to_owned(),
                }),
                BridgeConfigInspection::Valid(_) => Ok(ApplyOutcome::SkippedRace {
                    reason: "skipped: .ord/git/config is already valid".to_owned(),
                    next: "re-run 'ord doctor' to verify repository health".to_owned(),
                }),
                BridgeConfigInspection::Absent => Ok(ApplyOutcome::SkippedRace {
                    reason: "skipped: .ord/git/config was removed before reconstruction".to_owned(),
                    next: "re-run 'ord doctor' to verify repository health".to_owned(),
                }),
                BridgeConfigInspection::Unrepairable(info) => Ok(ApplyOutcome::SkippedRace {
                    reason: format!("refused: {}", info.refusal_reason),
                    next: info.next,
                }),
            }
        }
    }
}
