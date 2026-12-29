use std::collections::{BTreeMap, BTreeSet};

use pqvcs_cli_core::head::LocalHead;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState};
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;

use super::{load, MAIN_REF};
use crate::bridge_context::DesiredHead;
use crate::git::drift::{branch_for_ref, ref_for_branch, tag_for_ref};
use crate::git::mapping::Mapping;
use crate::git::refs::{self, GitState};

fn view_has_ref_branch(view: &View, name: &[u8]) -> bool {
    if let Some(branch) = branch_for_ref(name) {
        view.branch(&branch).is_some()
    } else if let Some(tag) = tag_for_ref(name) {
        view.tag(&tag).is_some()
    } else {
        false
    }
}

/// Finds observed refs whose absence from the View is a Repository-side
/// deletion. A sync boundary normally ends the search, but a ref still present
/// in the Sync_Point was never physically deleted; for those refs the search
/// crosses git sync Operations until it finds either the Repository operation
/// that removed the branch or the operation that created this incarnation.
pub(super) fn repository_deletion_intent(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    candidates: &BTreeSet<Vec<u8>>,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    if candidates.is_empty() {
        return Ok(BTreeSet::new());
    }
    let sync_refs: BTreeSet<Vec<u8>> = mapping
        .sync_point()
        .map(|sync| sync.refs().iter().map(|(name, _)| name.clone()).collect())
        .unwrap_or_default();
    let mut undecided = candidates.clone();
    let mut deletions = BTreeSet::new();
    for op in idx.ops().iter().rev() {
        if undecided.is_empty() {
            break;
        }
        if matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            undecided.retain(|name| sync_refs.contains(name));
            if undecided.is_empty() {
                break;
            }
        }
        let before_has = if let Some(input) = &op.input_view {
            let before: View = load(repo, input)?;
            undecided
                .iter()
                .map(|name| (name.clone(), view_has_ref_branch(&before, name)))
                .collect::<BTreeMap<_, _>>()
        } else {
            BTreeMap::new()
        };
        let after: View = load(repo, &op.output_view)?;
        let remaining = undecided.iter().cloned().collect::<Vec<_>>();
        for name in remaining {
            let before = before_has.get(&name).copied().unwrap_or(false);
            let after = view_has_ref_branch(&after, &name);
            if before && !after {
                if op.op_type == op_type::GIT_IMPORT {
                    // A Git-side deletion is not Repository-side deletion
                    // intent. Keep looking through it: if Git later recreated
                    // the ref, that creation will end the search instead.
                } else {
                    deletions.insert(name.clone());
                    undecided.remove(&name);
                }
            } else if !before && after {
                undecided.remove(&name);
            }
        }
    }
    Ok(deletions)
}

pub(super) fn unborn_head(
    ws_name: &[u8],
    observed: &HeadState,
    sync: Option<&GitSyncRecord>,
) -> HeadState {
    if let HeadState::Unborn(name) = observed {
        return HeadState::Unborn(name.clone());
    }
    if let Some(HeadState::Unborn(name)) = sync.and_then(|sync| sync.head_for_workspace(ws_name)) {
        return HeadState::Unborn(name.clone());
    }
    HeadState::Unborn(MAIN_REF.to_vec())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn target_head(
    ws_name: &[u8],
    observed: &GitState,
    mapping: &Mapping,
    branches: &BTreeMap<Vec<u8>, Option<GitId>>,
    git: &GitId,
    desired_head: Option<&DesiredHead>,
    local_head: Option<&LocalHead>,
    folding: NameFolding,
) -> HeadState {
    let points_to_head = |name: &[u8]| branches.get(name).and_then(Option::as_ref) == Some(git);
    let resolve_branch = |name: &[u8]| -> Option<Vec<u8>> {
        if points_to_head(name) {
            return Some(name.to_vec());
        }
        if !folding.any() {
            return None;
        }
        let wanted = refs::fold_ref_key(folding, name);
        branches.iter().find_map(|(branch, target)| {
            (target.as_ref() == Some(git) && refs::fold_ref_key(folding, branch) == wanted)
                .then(|| branch.clone())
        })
    };
    if let Some(desired) = desired_head {
        match desired {
            DesiredHead::Attached(name) => {
                if let Some(branch) = resolve_branch(name) {
                    return HeadState::Attached(branch);
                }
            }
            DesiredHead::Detached => {
                return HeadState::Detached(git.clone());
            }
        }
    }
    if let HeadState::Attached(name) = &observed.head
        && !refs::is_writable_ref_name(name)
    {
        return if observed.head_commit() == Some(git) {
            HeadState::Attached(name.clone())
        } else {
            HeadState::Detached(git.clone())
        };
    }
    if let Some(local_head) = local_head {
        match local_head {
            LocalHead::Attached(branch) => {
                let full_ref = ref_for_branch(branch);
                if let Some(resolved) = resolve_branch(&full_ref) {
                    return HeadState::Attached(resolved);
                }
            }
            LocalHead::Detached => {
                return HeadState::Detached(git.clone());
            }
        }
    }
    if let Some(HeadState::Attached(name) | HeadState::Unborn(name)) = mapping
        .sync_point()
        .and_then(|sync| sync.head_for_workspace(ws_name))
        && let Some(branch) = resolve_branch(name)
    {
        return HeadState::Attached(branch);
    }
    if let HeadState::Unborn(name) = &observed.head
        && let Some(branch) = resolve_branch(name)
    {
        return HeadState::Attached(branch);
    }
    if points_to_head(MAIN_REF) {
        HeadState::Attached(MAIN_REF.to_vec())
    } else {
        HeadState::Detached(git.clone())
    }
}
