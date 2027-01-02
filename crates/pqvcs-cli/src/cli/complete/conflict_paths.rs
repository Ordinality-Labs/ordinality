//! Read-only, non-blocking conflicted working-copy path completion for
//! `ord resolve`.

use std::ffi::OsStr;
use std::path::Path;

use clap_complete::engine::CompletionCandidate;
use pqvcs_cli_core::helpers::load_change_from_store;
use pqvcs_cli_core::wc::tree::{TreeBudget, TreeCache};

use super::in_process::completion_cwd;
use super::{open_view_read_only_nonblocking, MAX_CONFLICT_PATHS};

/// Completes conflicted paths in the active workspace's working-copy tree
/// without blocking on `.ord/lock`, bounded by [`MAX_CONFLICT_PATHS`].
pub(super) fn complete_conflict_paths(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_conflict_paths_in_dir(&cwd, current)
}

pub(in crate::cli) fn complete_conflict_paths_in_dir(
    cwd: &Path,
    current: &OsStr,
) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Some((repo, view)) = open_view_read_only_nonblocking(cwd) else {
        return Vec::new();
    };
    let Ok(wc_rev_id) = repo.workspace_working_copy(&view) else {
        return Vec::new();
    };
    let Ok(change) = load_change_from_store(repo.store(), wc_rev_id) else {
        return Vec::new();
    };

    let mut cache = TreeCache::with_local_stats(repo.store(), &repo);
    let mut budget = TreeBudget::default();
    let mut paths = Vec::new();
    if cache
        .collect_conflict_paths(&change.tree, b"", 0, &mut budget, &mut paths)
        .is_err()
    {
        return Vec::new();
    }
    paths.sort();
    paths.dedup();

    let mut out = Vec::new();
    for path_bytes in paths {
        if out.len() >= MAX_CONFLICT_PATHS {
            break;
        }
        let Ok(path_str) = std::str::from_utf8(&path_bytes) else {
            continue;
        };
        if !path_str.starts_with(prefix) {
            continue;
        }
        out.push(CompletionCandidate::new(path_str).help(Some("conflicted path".into())));
    }
    out
}
