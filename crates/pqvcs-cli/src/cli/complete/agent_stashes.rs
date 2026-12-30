use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::Path;

use clap_complete::engine::CompletionCandidate;
use pqvcs_cli_agent::commands::agent::{read_run_checkpoints, CheckpointEntry};
use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockProbeStatus, Repo};
use pqvcs_cli_runtime::term::RUN_PREFIX;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::in_process::completion_cwd;
use super::{
    hex_prefix, summarize_description, MAX_RECENT_CHECKPOINTS, MAX_RECENT_RUNS, MAX_RECENT_RUN_OPS,
};

/// Completes active signed stashes (both `stash@{N}` and named stashes) plus
/// legacy `.ord/shelves/*.json` entries without blocking on `.ord/lock`.
pub(super) fn complete_stashes(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Ok((repo, lock_status)) = Repo::open_read_only_nonblocking(&cwd) else {
        return Vec::new();
    };
    if lock_status != LockProbeStatus::Available {
        return Vec::new();
    }
    let Ok((idx, _report)) = OpIndex::open_read_only(&repo) else {
        return Vec::new();
    };
    let mut stack = Vec::new();
    for op in idx.ops() {
        if op.undone {
            continue;
        }
        match op.op_type {
            op_type::STASH_PUSH => {
                if let Some(stashed_rev) = op.created.first() {
                    stack.push((op.op_id.clone(), stashed_rev.clone()));
                }
            }
            op_type::STASH_POP | op_type::STASH_DROP => {
                if let Some(target_op) = &op.second_input {
                    stack.retain(|(op_id, _)| op_id != target_op);
                }
            }
            _ => {}
        }
    }
    stack.reverse();

    let mut out = Vec::new();
    for (index, (_op_id, stash_id)) in stack.iter().enumerate() {
        let label = format!("stash@{{{index}}}");
        let help = repo
            .store()
            .get(stash_id)
            .ok()
            .and_then(|raw| Change::decode(&raw).ok())
            .map(|c| {
                let text = String::from_utf8_lossy(&c.description);
                text.lines().next().unwrap_or("").trim().to_owned()
            });
        if label.starts_with(prefix) {
            let mut cand = CompletionCandidate::new(label);
            if let Some(h) = &help
                && !h.is_empty()
            {
                cand = cand.help(Some(h.clone().into()));
            }
            out.push(cand);
        }
        if let Some(first_line) = help
            && let Some(named) = first_line.strip_prefix("ord-stash-name: ")
        {
            let named = named.trim();
            if !named.is_empty() && named.starts_with(prefix) {
                out.push(CompletionCandidate::new(named).help(Some("Named signed stash".into())));
            }
        }
    }
    let shelves_dir = repo.dir().join("shelves");
    if let Ok(entries) = std::fs::read_dir(&shelves_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && stem.starts_with(prefix)
            {
                out.push(CompletionCandidate::new(stem).help(Some("Legacy shelf".into())));
            }
        }
    }
    out
}

/// Completes recorded agent run IDs from the operation index without blocking
/// on `.ord/lock`, bounded by [`MAX_RECENT_RUN_OPS`] and [`MAX_RECENT_RUNS`].
pub(super) fn complete_runs(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_runs_in_dir(&cwd, current)
}

pub(crate) fn complete_runs_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Ok((repo, lock_status)) = Repo::open_read_only_nonblocking(cwd) else {
        return Vec::new();
    };
    if lock_status != LockProbeStatus::Available {
        return Vec::new();
    }
    let Ok((idx, _report)) = OpIndex::open_read_only(&repo) else {
        return Vec::new();
    };

    let mut seen: HashSet<&[u8]> = HashSet::new();
    let mut out = Vec::new();
    for op in idx.ops().iter().rev().take(MAX_RECENT_RUN_OPS) {
        if out.len() >= MAX_RECENT_RUNS {
            break;
        }
        if op.op_type != op_type::RUN_START {
            continue;
        }
        let Some(run) = op.run.as_deref() else {
            continue;
        };
        if !seen.insert(run) {
            continue;
        }
        let full_hex = hex::encode(run);
        let value = if prefix.len() > RUN_PREFIX {
            full_hex.as_str()
        } else {
            full_hex.get(..RUN_PREFIX).unwrap_or(&full_hex)
        };
        if !value.starts_with(prefix) {
            continue;
        }
        let help = if op.undone {
            "agent run (undone)"
        } else {
            "agent run"
        };
        out.push(CompletionCandidate::new(value).help(Some(help.into())));
    }
    out
}

fn active_agent_run_from_env() -> Option<[u8; 16]> {
    let raw = pqvcs_cli_core::env::var_os(AGENT_RUN_VAR)?
        .into_string()
        .ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = hex::decode(trimmed).ok()?;
    <[u8; 16]>::try_from(decoded.as_slice()).ok()
}

/// Completes local agent checkpoint names stored under
/// `.ord/runs/<run_id>/checkpoints` in read-only, non-blocking mode.
///
/// Resolves candidate runs from `ORD_AGENT_RUN` when active, or otherwise from
/// recent `RUN_START` operations via `OpIndex::open_read_only`.
pub(super) fn complete_checkpoints(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_checkpoints_in_dir(&cwd, current)
}

pub(crate) fn complete_checkpoints_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Ok((repo, lock_status)) = Repo::open_read_only_nonblocking(cwd) else {
        return Vec::new();
    };
    if lock_status != LockProbeStatus::Available {
        return Vec::new();
    }
    let Ok((idx, _report)) = OpIndex::open_read_only(&repo) else {
        return Vec::new();
    };

    let candidate_runs: Vec<[u8; 16]> = if let Some(active_run) = active_agent_run_from_env() {
        vec![active_run]
    } else {
        let mut seen_runs: HashSet<[u8; 16]> = HashSet::new();
        let mut runs = Vec::new();
        for op in idx.ops().iter().rev().take(MAX_RECENT_RUN_OPS) {
            if runs.len() >= MAX_RECENT_RUNS {
                break;
            }
            if op.op_type != op_type::RUN_START {
                continue;
            }
            let Some(run) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
                continue;
            };
            if seen_runs.insert(run) {
                runs.push(run);
            }
        }
        runs
    };

    let mut seen_names: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for run in candidate_runs {
        if out.len() >= MAX_RECENT_CHECKPOINTS {
            break;
        }
        let run_prefix = hex_prefix(&run, RUN_PREFIX);
        let checkpoints: Vec<CheckpointEntry> = read_run_checkpoints(&repo, &run);
        for cp in checkpoints.into_iter().rev() {
            if out.len() >= MAX_RECENT_CHECKPOINTS {
                break;
            }
            if !cp.name.starts_with(prefix) || !seen_names.insert(cp.name.clone()) {
                continue;
            }
            let summary = cp
                .message
                .as_deref()
                .and_then(|m| summarize_description(m.as_bytes()));
            let help = match summary {
                Some(desc) => format!("checkpoint ({run_prefix}): {desc}"),
                None => format!("checkpoint ({run_prefix})"),
            };
            out.push(CompletionCandidate::new(cp.name).help(Some(help.into())));
        }
    }
    out
}
