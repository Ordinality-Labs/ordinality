use std::collections::BTreeMap;

use pqvcs_cli_core::head::LocalHead;
use pqvcs_cli_core::wc::portable::fold_key;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState};

use super::MAIN_REF;
use crate::bridge_context::DesiredHead;
use crate::git::drift::ref_for_branch;
use crate::git::mapping::Mapping;
use crate::git::refs::{self, GitState};

pub(super) fn unborn_head(observed: &HeadState, sync: Option<&GitSyncRecord>) -> HeadState {
    if let HeadState::Unborn(name) = observed {
        return HeadState::Unborn(name.clone());
    }
    if let Some(HeadState::Unborn(name)) = sync.map(|sync| &sync.head) {
        return HeadState::Unborn(name.clone());
    }
    HeadState::Unborn(MAIN_REF.to_vec())
}

pub(super) fn target_head(
    observed: &GitState,
    mapping: &Mapping,
    branches: &BTreeMap<Vec<u8>, Option<GitId>>,
    git: &GitId,
    desired_head: Option<&DesiredHead>,
    local_head: Option<&LocalHead>,
    ignorecase: bool,
) -> HeadState {
    let points_to_head = |name: &[u8]| branches.get(name).and_then(Option::as_ref) == Some(git);
    let resolve_branch = |name: &[u8]| -> Option<Vec<u8>> {
        if points_to_head(name) {
            return Some(name.to_vec());
        }
        if !ignorecase {
            return None;
        }
        let wanted = fold_key(name);
        branches.iter().find_map(|(branch, target)| {
            (target.as_ref() == Some(git) && fold_key(branch) == wanted).then(|| branch.clone())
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
    if let HeadState::Attached(name) = &observed.head {
        if !refs::is_writable_ref_name(name) {
            return if observed.head_commit() == Some(git) {
                HeadState::Attached(name.clone())
            } else {
                HeadState::Detached(git.clone())
            };
        }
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
    if let Some(HeadState::Attached(name) | HeadState::Unborn(name)) =
        mapping.sync_point().map(|sync| &sync.head)
    {
        if let Some(branch) = resolve_branch(name) {
            return HeadState::Attached(branch);
        }
    }
    if let HeadState::Unborn(name) = &observed.head {
        if let Some(branch) = resolve_branch(name) {
            return HeadState::Attached(branch);
        }
    }
    if points_to_head(MAIN_REF) {
        HeadState::Attached(MAIN_REF.to_vec())
    } else {
        HeadState::Detached(git.clone())
    }
}
