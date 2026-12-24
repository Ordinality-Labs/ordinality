use std::collections::BTreeMap;

use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState};

use super::MAIN_REF;
use crate::bridge_context::DesiredHead;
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
) -> HeadState {
    let points_to_head = |name: &[u8]| branches.get(name).and_then(Option::as_ref) == Some(git);
    if let Some(desired) = desired_head {
        match desired {
            DesiredHead::Attached(name) if points_to_head(name) => {
                return HeadState::Attached(name.clone());
            }
            DesiredHead::Detached => {
                return HeadState::Detached(git.clone());
            }
            DesiredHead::Attached(_) => {}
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
    if let Some(HeadState::Attached(name) | HeadState::Unborn(name)) =
        mapping.sync_point().map(|sync| &sync.head)
    {
        if points_to_head(name) {
            return HeadState::Attached(name.clone());
        }
    }
    if let HeadState::Unborn(name) = &observed.head {
        if points_to_head(name) {
            return HeadState::Attached(name.clone());
        }
    }
    if points_to_head(MAIN_REF) {
        HeadState::Attached(MAIN_REF.to_vec())
    } else {
        HeadState::Detached(git.clone())
    }
}
