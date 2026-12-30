//! Remote-tracking branch resolution from `GitSyncRecord` objects.

use std::collections::{BTreeMap, HashMap};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::provider;

/// Returns remote-tracking branches from the latest `GitSyncRecord`, mapped to
/// Revisions. Uses the registered bridge provider (and its incremental cache)
/// when available, or falls back to scanning `GitSyncRecord` objects directly
/// from `store`.
pub fn current_remote_branches(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
) -> Result<BTreeMap<Vec<u8>, ObjectId>, CliError> {
    if let Some(p) = provider() {
        return p.current_remote_branches(repo, store, idx);
    }
    let Some(latest_sync_id) = idx.last_git_sync() else {
        return Ok(BTreeMap::new());
    };
    let latest_sync =
        GitSyncRecord::decode(&store.get(latest_sync_id)?).map_err(KernelError::from)?;
    let has_remote_ref = latest_sync.refs().iter().any(|(name, _)| {
        name.strip_prefix(b"refs/remotes/")
            .is_some_and(|rest| !rest.is_empty() && !rest.ends_with(b"/HEAD"))
    });
    if !has_remote_ref {
        return Ok(BTreeMap::new());
    }
    let mut git_to_revision = HashMap::new();
    for sync_id in idx.git_syncs() {
        let sync = GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
        for commit_id in &sync.commits {
            let commit =
                GitCommitRecord::decode(&store.get(commit_id)?).map_err(KernelError::from)?;
            git_to_revision.insert(commit.id, commit.revision);
        }
    }
    let mut out = BTreeMap::new();
    for (name, git_id) in latest_sync.refs() {
        if let Some(short) = name
            .strip_prefix(b"refs/remotes/")
            .filter(|rest| !rest.is_empty() && !rest.ends_with(b"/HEAD"))
            && let Some(revision) = git_to_revision.get(git_id)
        {
            out.insert(short.to_vec(), revision.clone());
        }
    }
    Ok(out)
}
