//! Read-only probing, reachability, and formatting helpers for `ord workspace doctor`.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

use pqvcs_kernel::encoding::Canonical as _;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore as _;

use super::doctor::{DoctorFinding, Severity};
use crate::commands::agent::read_run_workspace_marker;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use pqvcs_cli_core::workspace::is_workspace_branch;

/// Non-blocking lock probe: opens an existing lock file read-only/read-write
/// without creating it, checks whether it is a symlink or currently held.
pub(super) fn probe_lock_file(
    lock_path: &Path,
    ws_name: &str,
    ws_id: &str,
    label: &str,
    findings: &mut Vec<DoctorFinding>,
) {
    let meta = match fs::symlink_metadata(lock_path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.file_type().is_symlink() {
        findings.push(DoctorFinding {
            kind: "symlink_path".to_owned(),
            severity: Severity::Error,
            workspace_name: Some(ws_name.to_owned()),
            workspace_id: Some(ws_id.to_owned()),
            summary: format!("{label} is a symbolic link"),
            preserved: "lock file was not modified".to_owned(),
            recovery_command: format!("remove symlink {}", quote_arg(&path_to_display(lock_path))),
            path: Some(path_to_display(lock_path)),
        });
        return;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        return;
    };
    if let Err(TryLockError::WouldBlock) = file.try_lock() {
        findings.push(DoctorFinding {
            kind: "stale_lock".to_owned(),
            severity: Severity::Warning,
            workspace_name: Some(ws_name.to_owned()),
            workspace_id: Some(ws_id.to_owned()),
            summary: format!("{label} is currently held by another process"),
            preserved: "no lock was broken; active writer was left undisturbed".to_owned(),
            recovery_command:
                "wait for the running ord command to finish, then re-run 'ord workspace doctor'"
                    .to_owned(),
            path: Some(path_to_display(lock_path)),
        });
    }
}

/// Collects open `RUN_START` runs whose `.ord/runs/<run_id>/active` lock is not
/// held (i.e. dead agent wrappers). Never modifies or creates files.
pub(super) fn collect_dead_agent_runs(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<Vec<(String, Option<String>)>, CliError> {
    let mut dead = Vec::new();
    for op in idx.ops() {
        if op.op_type != op_type::RUN_START || !idx.run_is_open(&op.op_id) {
            continue;
        }
        let Some(run) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
            continue;
        };
        let run_hex = hex::encode(run);
        let active_path = repo.dir().join("runs").join(&run_hex).join("active");
        let is_dead = match OpenOptions::new().read(true).write(true).open(&active_path) {
            Ok(file) => match file.try_lock() {
                Ok(()) => true,
                Err(TryLockError::WouldBlock) => false,
                Err(TryLockError::Error(_)) => false,
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if is_dead {
            let marker = read_run_workspace_marker(repo, &run);
            dead.push((run_hex, marker));
        }
    }
    Ok(dead)
}

/// Collects all revisions reachable from primary `working_copy`, non-workspace
/// branches, and tags in `view`.
pub(super) fn collect_published_revisions(
    repo: &Repo,
    view: Option<&View>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut stack = Vec::new();
    if let Some(view) = view {
        stack.push(view.working_copy.clone());
        for (name, rev) in view.branches() {
            if !is_workspace_branch(name) {
                stack.push(rev.clone());
            }
        }
        for (_, rev) in view.tags() {
            stack.push(rev.clone());
        }
    }
    let mut visited = HashSet::new();
    while let Some(id) = stack.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        if let Ok(bytes) = repo.store().get(&id) {
            if let Ok(change) = Change::decode(&bytes) {
                for parent in change.parents {
                    if !visited.contains(&parent) {
                        stack.push(parent);
                    }
                }
            }
        }
    }
    Ok(visited)
}

/// Returns `true` when `tip` has non-empty work (different tree from its parent
/// or a non-empty description, or multiple unmerged revisions) that is not
/// reachable from `published_revs`.
pub(super) fn has_unpublished_work(
    repo: &Repo,
    tip: &ObjectId,
    published_revs: &HashSet<ObjectId>,
) -> Result<bool, CliError> {
    if published_revs.contains(tip) {
        return Ok(false);
    }
    let Ok(bytes) = repo.store().get(tip) else {
        return Ok(false);
    };
    let Ok(change) = Change::decode(&bytes) else {
        return Ok(false);
    };
    // An initial empty working-copy change whose single parent is already
    // published and whose tree matches that parent has no unpublished work.
    if change.description.is_empty() && change.parents.len() == 1 {
        if let Some(parent_id) = change.parents.first() {
            if published_revs.contains(parent_id) {
                if let Ok(pbytes) = repo.store().get(parent_id) {
                    if let Ok(parent) = Change::decode(&pbytes) {
                        if parent.tree == change.tree {
                            return Ok(false);
                        }
                    }
                }
            }
        }
    }
    Ok(true)
}

pub(super) fn summarize_status(findings: &[DoctorFinding]) -> String {
    if findings.iter().any(|f| f.severity == Severity::Error) {
        "error".to_owned()
    } else if !findings.is_empty() {
        "warning".to_owned()
    } else {
        "ok".to_owned()
    }
}

pub(super) fn path_to_display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

pub(super) fn short_prefix(text: &str, len: usize) -> &str {
    let mut end = len.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or(text)
}

pub(super) fn quote_arg(value: &str) -> String {
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        format!("'{value}'")
    } else {
        value.to_owned()
    }
}

/// Ensures `BTreeSet` import is used if needed or keeps doctor deterministic.
#[allow(dead_code)]
fn _sorted_kinds(findings: &[DoctorFinding]) -> BTreeSet<&str> {
    findings.iter().map(|f| f.kind.as_str()).collect()
}
