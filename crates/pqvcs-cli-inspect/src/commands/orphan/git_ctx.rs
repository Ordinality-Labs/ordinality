//! Read-only Git state and reachability context shared across orphan scanners.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::config;
use crate::git::mapping::{self, Mapping};
use crate::git::refs::{self, GitState};
use crate::ops::OpIndex;
use crate::repo::Repo;

pub(super) struct GitReadOnlyContext {
    pub(super) mapping: Mapping,
    pub(super) git: Option<Git>,
    pub(super) live_state: Option<GitState>,
    /// Revisions reachable from non-parked exported Git refs (`refs/heads/*`,
    /// `refs/tags/*`, `refs/remotes/*`), mapped to the ref names reaching them.
    pub(super) exported_reachable: HashMap<ObjectId, Vec<String>>,
}

pub(super) fn load_git_read_only(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<Option<GitReadOnlyContext>, CliError> {
    let mapping = mapping::load_read_only(repo, idx)?;
    let (git, live_state) = match Git::find(repo.root()) {
        Ok(git) => {
            let state = match config::read(&git, repo) {
                Ok(cfg) => refs::read_state(git.git_dir(), &cfg, &git).ok(),
                Err(_) => None,
            };
            (Some(git), state)
        }
        Err(_) => (None, None),
    };

    let exported_reachable = collect_exported_reachable(repo, &mapping, live_state.as_ref())?;
    Ok(Some(GitReadOnlyContext {
        mapping,
        git,
        live_state,
        exported_reachable,
    }))
}

fn collect_exported_reachable(
    repo: &Repo,
    mapping: &Mapping,
    live_state: Option<&GitState>,
) -> Result<HashMap<ObjectId, Vec<String>>, CliError> {
    let mut tip_refs: Vec<(Vec<u8>, GitId)> = Vec::new();
    if let Some(state) = live_state {
        for (name, git_id) in &state.refs {
            if is_published_git_ref(name) {
                tip_refs.push((name.clone(), git_id.clone()));
            }
        }
    } else if let Some(sync) = mapping.sync_point() {
        for (name, git_id) in sync.refs() {
            if is_published_git_ref(name) {
                tip_refs.push((name.clone(), git_id.clone()));
            }
        }
    }

    let mut reachable: HashMap<ObjectId, Vec<String>> = HashMap::new();
    for (ref_name, git_id) in tip_refs {
        let Some(tip_rev) = mapping.revision_for_git(&git_id) else {
            continue;
        };
        let loc = format!("git:{}", escape(&ref_name));
        let mut stack = vec![tip_rev.clone()];
        let mut visited: HashSet<ObjectId> = HashSet::new();
        while let Some(rev) = stack.pop() {
            if !visited.insert(rev.clone()) {
                continue;
            }
            let locs = reachable.entry(rev.clone()).or_default();
            if !locs.contains(&loc) {
                locs.push(loc.clone());
            }
            if let Ok(bytes) = repo.store().get(&rev)
                && let Ok(change) = Change::decode(&bytes)
            {
                for parent in change.parents {
                    stack.push(parent);
                }
            }
        }
    }
    for locs in reachable.values_mut() {
        locs.sort();
    }
    Ok(reachable)
}

fn is_published_git_ref(name: &[u8]) -> bool {
    name.starts_with(b"refs/heads/")
        || name.starts_with(b"refs/tags/")
        || name.starts_with(b"refs/remotes/")
}
