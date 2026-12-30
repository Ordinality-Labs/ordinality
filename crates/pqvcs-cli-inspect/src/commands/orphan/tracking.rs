//! Read-only detection of orphaned `[branch "<name>"]` tracking sections in
//! colocated `.git/config` when `<name>` is absent from both `View.branches()`
//! and `refs/heads/`.

use pqvcs_cli_git::git::remotes::list_configured_branch_tracking_sections;
use pqvcs_kernel::history::View;

use super::{OrphanClass, OrphanItem, RecoveryGuidance};
use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::colocate;
use crate::git::config;
use crate::git::refs::{self, GitState};
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::Repo;

/// Returns sorted branch names that have `branch.<name>.remote` or
/// `branch.<name>.merge` in `.git/config` while `<name>` is absent from both
/// `view.branches()` and `live_state.refs` (`refs/heads/<name>`).
pub(crate) fn find_stale_git_tracking_branches(
    view: &View,
    git: &Git,
    live_state: &GitState,
) -> Vec<String> {
    let Ok(configured) = list_configured_branch_tracking_sections(git) else {
        return Vec::new();
    };
    configured
        .into_iter()
        .filter(|branch| {
            let ref_name = format!("refs/heads/{branch}");
            view.branch(branch.as_bytes()).is_none()
                && !live_state.refs.contains_key(ref_name.as_bytes())
        })
        .collect()
}

/// Strictly read-only helper that opens Git and reads `refs/heads/*` + `View`
/// to list stale `.git/config` branch tracking sections for `repo`.
pub(crate) fn discover_stale_git_tracking_branches(repo: &Repo, idx: &OpIndex) -> Vec<String> {
    if !colocate::is_colocated(repo) {
        return Vec::new();
    }
    let Some(view_id) = idx.current_view() else {
        return Vec::new();
    };
    let Ok(view) = load_view(repo.store(), view_id) else {
        return Vec::new();
    };
    let Ok(git) = Git::find(repo.root()) else {
        return Vec::new();
    };
    let Ok(cfg) = config::read(&git, repo) else {
        return Vec::new();
    };
    let Ok(live_state) = refs::read_state(git.git_dir(), &cfg, &git) else {
        return Vec::new();
    };
    find_stale_git_tracking_branches(&view, &git, &live_state)
}

/// Formats the stable `OrphanItem.id` and `PlannedRepair::id` for a stale Git
/// tracking branch entry.
pub(crate) fn stale_tracking_id(branch: &str) -> String {
    format!("git-tracking:{}", escape(branch.as_bytes()))
}

/// Scans colocated `.git/config` for orphaned `[branch "<name>"]` tracking
/// sections and appends matching [`OrphanItem`] entries to `items`.
pub(crate) fn scan_stale_git_tracking(
    repo: &Repo,
    idx: &OpIndex,
    git: Option<&Git>,
    live_state: Option<&GitState>,
    items: &mut Vec<OrphanItem>,
) -> Result<(), CliError> {
    let (Some(git), Some(live_state)) = (git, live_state) else {
        return Ok(());
    };
    let Some(view_id) = idx.current_view() else {
        return Ok(());
    };
    let view = load_view(repo.store(), view_id)?;
    for branch in find_stale_git_tracking_branches(&view, git, live_state) {
        let escaped = escape(branch.as_bytes());
        items.push(OrphanItem {
            class: OrphanClass::StaleGitTracking,
            id: stale_tracking_id(&branch),
            summary: format!(
                "orphaned Git tracking config [branch \"{escaped}\"] has no matching Ordinality branch or Git ref"
            ),
            reachable_elsewhere: false,
            reachability_locations: Vec::new(),
            recovery: RecoveryGuidance::command("ord doctor --fix"),
            blocks_gc: false,
        });
    }
    Ok(())
}
