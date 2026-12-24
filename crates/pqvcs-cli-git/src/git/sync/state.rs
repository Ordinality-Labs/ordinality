use std::collections::BTreeMap;

use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState, ObjectFormat};

use super::{Interference, Marker};
use crate::git::index::ResetTarget;
use crate::git::refs::{GitState, RefError, RefUpdate};
use pqvcs_cli_core::error::CliError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingStage {
    Capture,
    Reset,
    Mark,
}

impl PendingStage {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Reset => "reset",
            Self::Mark => "mark",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "capture" => Some(Self::Capture),
            "reset" => Some(Self::Reset),
            "mark" => Some(Self::Mark),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingIndex {
    pub(super) stage: PendingStage,
    pub(super) target: Option<ResetTarget>,
    pub(super) sparse: Vec<Vec<u8>>,
    /// The staged tree the capture before a pending reset decided about; the
    /// retry resets only an index that still holds it.
    pub(super) staged: Option<GitId>,
}

pub(super) fn copy_state(state: &GitState) -> GitState {
    GitState {
        head: state.head.clone(),
        head_commit: state.head_commit.clone(),
        refs: state.refs.clone(),
        raw_tag_oids: state.raw_tag_oids.clone(),
    }
}

pub(super) fn same_git_state(left: &GitState, right: &GitState) -> bool {
    left.head == right.head && left.refs == right.refs
}

pub(super) fn state_from_sync(sync: &GitSyncRecord) -> GitState {
    GitState {
        head: sync.head.clone(),
        head_commit: None,
        refs: sync.refs().iter().cloned().collect(),
        raw_tag_oids: BTreeMap::new(),
    }
}

pub(super) fn sync_for_state(
    format: ObjectFormat,
    state: &GitState,
) -> Result<GitSyncRecord, CliError> {
    Ok(GitSyncRecord::new(
        format,
        state.head.clone(),
        state
            .refs
            .iter()
            .map(|(name, id)| (name.clone(), id.clone()))
            .collect::<Vec<_>>(),
        Vec::new(),
        Vec::new(),
    )?)
}

pub(super) fn first_sync_has_unreconciled_commit(state: &GitState) -> bool {
    !state.refs.is_empty() || state.head_commit().is_some()
}

pub(super) fn set_logical_ref(logical: &mut GitState, name: &[u8], value: Option<&GitId>) {
    if let Some(value) = value {
        logical.refs.insert(name.to_vec(), value.clone());
    } else {
        logical.refs.remove(name);
    }
}

/// The state Import compares against after a successful export with
/// interference. It starts from the state Git actually has, then rolls back
/// only the values Git interfered with. Rolling back an attached `HEAD` also
/// rolls back the ref it resolves through: otherwise the ref map beside it
/// makes the Repository's own export look like the old `HEAD` commit, while
/// resolving through the post-export ref loses the attached/detached
/// distinction when both commits are the same.
pub(super) fn logical_sync_state(
    source: Option<&GitState>,
    actual: &GitState,
    interference: &Interference,
) -> GitState {
    let mut logical = copy_state(actual);
    for name in &interference.refs {
        let value = source.and_then(|state| state.refs.get(name));
        set_logical_ref(&mut logical, name, value);
    }
    if interference.head {
        if let Some(source) = source {
            logical.head = source.head.clone();
            logical.head_commit = source.head_commit.clone();
            if let HeadState::Attached(name) = &source.head {
                set_logical_ref(&mut logical, name, source.refs.get(name));
            }
        }
    }
    logical
}

pub(super) fn marker_observed_state(marker: &Marker) -> Option<GitState> {
    let head = marker.before_head.clone()?;
    let before_refs = marker.before_refs.as_ref()?;
    let refs = before_refs
        .iter()
        .filter_map(|(name, id)| id.clone().map(|id| (name.clone(), id)))
        .collect();
    Some(GitState {
        head,
        head_commit: marker.before_head_commit.clone().flatten(),
        refs,
        raw_tag_oids: BTreeMap::new(),
    })
}

pub(super) fn sync_ref_map(sync: &GitSyncRecord) -> BTreeMap<Vec<u8>, GitId> {
    sync.refs().iter().cloned().collect()
}

pub(super) fn head_commit(head: &HeadState, refs: &BTreeMap<Vec<u8>, GitId>) -> Option<GitId> {
    match head {
        HeadState::Attached(name) => refs.get(name).cloned(),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    }
}

pub(super) fn copy_updates(updates: &[RefUpdate]) -> Vec<RefUpdate> {
    updates
        .iter()
        .map(|update| RefUpdate {
            name: update.name.clone(),
            old: update.old.clone(),
            new: update.new.clone(),
        })
        .collect()
}

pub(super) fn planned_refs(observed: &GitState, updates: &[RefUpdate]) -> BTreeMap<Vec<u8>, GitId> {
    let mut refs = observed.refs.clone();
    for update in updates {
        match &update.new {
            Some(new) => {
                refs.insert(update.name.clone(), new.clone());
            }
            None => {
                refs.remove(&update.name);
            }
        }
    }
    refs
}

fn ref_error(error: RefError) -> CliError {
    match error {
        RefError::Moved => CliError::GitBusy,
        RefError::Cli(error) => error,
    }
}

pub(super) enum ApplyRefsError {
    Refs(RefError),
    Head(RefError),
    Cli(CliError),
}

impl ApplyRefsError {
    pub(super) fn into_cli(self) -> CliError {
        match self {
            Self::Refs(error) | Self::Head(error) => ref_error(error),
            Self::Cli(error) => error,
        }
    }
}

pub(super) fn render_head(head: &HeadState) -> String {
    match head {
        HeadState::Attached(name) => format!("attached {}", hex::encode(name)),
        HeadState::Unborn(name) => format!("unborn {}", hex::encode(name)),
        HeadState::Detached(id) => format!("detached {}", hex::encode(id.bytes())),
    }
}
