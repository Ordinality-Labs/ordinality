//! Read-only Git state and reachability context shared across orphan scanners.

use std::collections::{BTreeSet, HashMap, HashSet};

use pqvcs_cli_git::{BridgeContext, BridgeContextGitExt};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use super::{short_hex, short_obj_id, OrphanClass, OrphanItem, RecoveryGuidance};
use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::git::config::{self, FoundGitConfig};
use crate::git::drift;
use crate::git::mapping::{self, Mapping};
use crate::git::refs::{self, GitState};
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::Repo;

pub(super) struct GitReadOnlyContext {
    pub(super) mapping: Mapping,
    pub(super) live_state: Option<GitState>,
    /// Revisions reachable from non-parked exported Git refs (`refs/heads/*`,
    /// `refs/tags/*`, `refs/remotes/*`), mapped to the ref names reaching them.
    pub(super) exported_reachable: HashMap<ObjectId, Vec<String>>,
}

pub(super) fn load_git_read_only(
    repo: &Repo,
    idx: &OpIndex,
    bridge_ctx: &mut BridgeContext,
) -> Result<Option<GitReadOnlyContext>, CliError> {
    let config_format = bridge_ctx
        .bridge_config(repo)?
        .map(|bridge| bridge.object_format);
    let mapping = mapping::load_read_only_with_format(repo, idx, config_format)?;
    if (bridge_ctx.git().is_none() || bridge_ctx.config().is_none())
        && let Ok(FoundGitConfig::Ready(git, cfg)) = config::find_and_read_read_only(repo)
    {
        bridge_ctx.set_git(git);
        bridge_ctx.set_config(*cfg);
    }
    let live_state = match (bridge_ctx.git(), bridge_ctx.config()) {
        (Some(git), Some(cfg)) => refs::read_state(git.git_dir(), cfg, git).ok(),
        _ => None,
    };

    let exported_reachable = collect_exported_reachable(repo, &mapping, live_state.as_ref())?;
    Ok(Some(GitReadOnlyContext {
        mapping,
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

/// Class 6: Parked Git commits under `refs/ord/parked/<encoded-branch>/<n>`
/// and `parked:<branch>:<n>` View branches.
pub(super) fn scan_parked_git_commits(
    repo: &Repo,
    idx: &OpIndex,
    git_ctx: Option<&GitReadOnlyContext>,
    items: &mut Vec<OrphanItem>,
) -> Result<(), CliError> {
    let mut seen_parked_branches: BTreeSet<Vec<u8>> = BTreeSet::new();

    // 1. View branches named `parked:<branch>:<n>`.
    if let Some(view_id) = idx.current_view() {
        let view = load_view(repo.store(), view_id)?;
        for (branch, rev) in view.branches() {
            let Some(base) = drift::base_for_parked_branch(branch) else {
                continue;
            };
            seen_parked_branches.insert(branch.clone());
            let locations = git_ctx
                .and_then(|ctx| ctx.exported_reachable.get(rev))
                .cloned()
                .unwrap_or_default();
            let reachable_elsewhere = !locations.is_empty();
            let rev_prefix = short_obj_id(rev);
            let branch_label = escape(branch);
            let base_quoted = shell_quote(&escape(base));
            items.push(OrphanItem {
                class: OrphanClass::ParkedGitCommit,
                id: branch_label.clone(),
                summary: format!(
                    "parked branch '{branch_label}' (revision {rev_prefix}) diverged from '{base_quoted}'"
                ),
                reachable_elsewhere,
                reachability_locations: locations,
                recovery: RecoveryGuidance::command(format!(
                    "ord rebase -s {rev_prefix} -d {base_quoted}"
                )),
                blocks_gc: !reachable_elsewhere,
            });
        }
    }

    // 2. Live Git refs under `refs/ord/parked/` not already represented in the View.
    if let Some(ctx) = git_ctx
        && let Some(state) = &ctx.live_state
    {
        for (ref_name, git_id) in &state.refs {
            if !ref_name.starts_with(b"refs/ord/parked/") {
                continue;
            }
            if let Some(view_branch) = drift::branch_for_ref(ref_name)
                && seen_parked_branches.contains(&view_branch)
            {
                continue;
            }
            let locations = ctx
                .mapping
                .revision_for_git(git_id)
                .and_then(|rev| ctx.exported_reachable.get(rev))
                .cloned()
                .unwrap_or_default();
            let reachable_elsewhere = !locations.is_empty();
            let ref_label = escape(ref_name);
            let git_hex = hex::encode(git_id.bytes());
            let git_short = short_hex(&git_hex);
            items.push(OrphanItem {
                class: OrphanClass::ParkedGitCommit,
                id: ref_label.clone(),
                summary: format!(
                    "parked Git ref '{ref_label}' (commit {git_short}) has not been integrated"
                ),
                reachable_elsewhere,
                reachability_locations: locations,
                recovery: RecoveryGuidance::command("ord git sync"),
                blocks_gc: !reachable_elsewhere,
            });
        }
    }

    Ok(())
}
