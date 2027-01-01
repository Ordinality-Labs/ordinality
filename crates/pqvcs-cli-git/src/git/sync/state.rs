use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::git::{GitId, GitObjectType, GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;

use super::{
    current_view, fault, load, print_git_ownership_refused, print_git_unavailable, store,
    Interference, Marker,
};
use crate::bridge_context::{BridgeContext, BridgeContextGitExt};
use crate::git::binary::Git;
use crate::git::colocate;
use crate::git::config::{self, FoundGitConfig, GitConfig};
use crate::git::index::ResetTarget;
use crate::git::refs::{GitState, RefError, RefUpdate};
use crate::git::{git_unavailable_error, GitUnavailablePolicy};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, record_batch_coalesced, CheckpointPolicy, OpIndex, PendingOp};
use pqvcs_cli_core::repo::Repo;

pub(super) fn resolve_git_and_config(
    repo: &Repo,
    ctx: Option<&mut BridgeContext>,
    policy: GitUnavailablePolicy,
) -> Result<Option<(Git, GitConfig)>, CliError> {
    let (cached_git, cached_cfg) = match ctx {
        Some(ctx) => (ctx.take_git(), ctx.take_config()),
        None => (None, None),
    };
    match (cached_git, cached_cfg) {
        (Some(git), Some(cfg)) => {
            colocate::validate_git_dir(git.git_dir())?;
            colocate::validate_supported_layout(&cfg)?;
            Ok(Some((git, cfg)))
        }
        (Some(git), None) => match config::read(&git, repo) {
            Ok(cfg) => Ok(Some((git, cfg))),
            Err(CliError::GitOwnershipRefused(message)) => {
                if matches!(policy, GitUnavailablePolicy::Fail) {
                    return Err(CliError::GitOwnershipRefused(message));
                }
                print_git_ownership_refused(&message);
                Ok(None)
            }
            Err(error) => Err(error),
        },
        (None, Some(cfg)) => {
            let git = match Git::find(repo.root()) {
                Ok(git) => git,
                Err(unavailable) => {
                    if matches!(policy, GitUnavailablePolicy::Fail) {
                        return Err(git_unavailable_error(unavailable.0));
                    }
                    print_git_unavailable(unavailable.0);
                    return Ok(None);
                }
            };
            colocate::validate_git_dir(git.git_dir())?;
            colocate::validate_supported_layout(&cfg)?;
            Ok(Some((git, cfg)))
        }
        (None, None) => match config::find_and_read(repo) {
            Ok(FoundGitConfig::Ready(git, cfg)) => Ok(Some((git, *cfg))),
            Ok(FoundGitConfig::Unavailable(unavailable)) => {
                if matches!(policy, GitUnavailablePolicy::Fail) {
                    return Err(git_unavailable_error(unavailable.0));
                }
                print_git_unavailable(unavailable.0);
                Ok(None)
            }
            Err(CliError::GitOwnershipRefused(message)) => {
                if matches!(policy, GitUnavailablePolicy::Fail) {
                    return Err(CliError::GitOwnershipRefused(message));
                }
                print_git_ownership_refused(&message);
                Ok(None)
            }
            Err(error) => Err(error),
        },
    }
}

pub(super) fn derive_post_export_state(
    observed: &GitState,
    updates: &[RefUpdate],
    peeled_targets: &BTreeMap<Vec<u8>, GitId>,
    planned_head: &HeadState,
) -> GitState {
    let mut refs = observed.refs.clone();
    let mut raw_tag_oids = observed.raw_tag_oids.clone();
    for update in updates {
        raw_tag_oids.remove(&update.name);
        match &update.new {
            Some(new) => {
                if let Some(peeled) = peeled_targets.get(&update.name) {
                    refs.insert(update.name.clone(), peeled.clone());
                    raw_tag_oids.insert(update.name.clone(), new.clone());
                } else {
                    refs.insert(update.name.clone(), new.clone());
                }
            }
            None => {
                refs.remove(&update.name);
            }
        }
    }
    let head_commit = match planned_head {
        HeadState::Attached(name) if !refs.contains_key(name) && *planned_head == observed.head => {
            observed.head_commit.clone()
        }
        _ => None,
    };
    GitState {
        head: planned_head.clone(),
        head_commit,
        refs,
        raw_tag_oids,
        skipped_non_commit_tags: Vec::new(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum PendingStage {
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
#[doc(hidden)]
pub struct PendingIndex {
    #[doc(hidden)]
    pub stage: PendingStage,
    #[doc(hidden)]
    pub target: Option<ResetTarget>,
    #[doc(hidden)]
    pub sparse: Vec<Vec<u8>>,
    /// The staged tree the capture before a pending reset decided about; the
    /// retry resets only an index that still holds it.
    #[doc(hidden)]
    pub staged: Option<GitId>,
}

pub(super) fn copy_state(state: &GitState) -> GitState {
    GitState {
        head: state.head.clone(),
        head_commit: state.head_commit.clone(),
        refs: state.refs.clone(),
        raw_tag_oids: state.raw_tag_oids.clone(),
        skipped_non_commit_tags: state.skipped_non_commit_tags.clone(),
    }
}

pub(super) fn same_git_state(left: &GitState, right: &GitState) -> bool {
    left.head == right.head && left.refs == right.refs
}

pub(crate) fn state_from_sync(ws_name: &[u8], sync: &GitSyncRecord) -> Option<GitState> {
    state_from_sync_with_raw_tags(ws_name, sync, BTreeMap::new())
}

pub(crate) fn state_from_sync_with_raw_tags(
    ws_name: &[u8],
    sync: &GitSyncRecord,
    raw_tag_oids: BTreeMap<Vec<u8>, GitId>,
) -> Option<GitState> {
    let head = sync.head_for_workspace(ws_name)?.clone();
    Some(GitState {
        head,
        head_commit: None,
        refs: sync.refs().iter().cloned().collect(),
        raw_tag_oids,
        skipped_non_commit_tags: Vec::new(),
    })
}

pub(super) fn sync_for_state(
    ws_name: &[u8],
    format: ObjectFormat,
    state: &GitState,
) -> Result<GitSyncRecord, CliError> {
    let refs: Vec<(Vec<u8>, GitId)> = state
        .refs
        .iter()
        .map(|(name, id)| (name.clone(), id.clone()))
        .collect();
    if ws_name == View::DEFAULT_WORKSPACE {
        Ok(GitSyncRecord::new(
            format,
            state.head.clone(),
            refs,
            Vec::new(),
            Vec::new(),
        )?)
    } else {
        Ok(GitSyncRecord::new_with_workspaces(
            format,
            state.head.clone(),
            refs,
            Vec::new(),
            Vec::new(),
            vec![(ws_name.to_vec(), state.head.clone())],
        )?)
    }
}

/// Builds a `GitSyncRecord` for the active workspace `repo.workspace_name()`,
/// preserving other workspaces' recorded `HEAD` states from `previous` that
/// remain present in `view` (pruning forgotten workspaces) and updating only
/// the active workspace's `HEAD`.
#[allow(clippy::too_many_arguments)]
pub(in crate::git) fn build_sync_record(
    repo: &Repo,
    view: &View,
    previous: Option<&GitSyncRecord>,
    format: ObjectFormat,
    active_head: HeadState,
    refs: Vec<(Vec<u8>, GitId)>,
    commits: Vec<ObjectId>,
    revisions: Vec<ObjectId>,
) -> Result<GitSyncRecord, CliError> {
    let ws_name = repo.workspace_name().as_bytes();
    let is_default = ws_name == View::DEFAULT_WORKSPACE;
    let default_head = if is_default {
        active_head.clone()
    } else {
        previous
            .map(|sync| sync.head.clone())
            .unwrap_or_else(|| active_head.clone())
    };
    let mut workspace_heads: Vec<(Vec<u8>, HeadState)> = previous
        .map(|sync| {
            sync.workspace_heads()
                .iter()
                .filter(|(name, _)| view.workspace(name).is_some())
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    if !is_default && view.workspace(ws_name).is_some() {
        match workspace_heads.binary_search_by(|(n, _)| n.as_slice().cmp(ws_name)) {
            Ok(i) => {
                if let Some(slot) = workspace_heads.get_mut(i) {
                    slot.1 = active_head;
                }
            }
            Err(i) => workspace_heads.insert(i, (ws_name.to_vec(), active_head)),
        }
    }
    Ok(GitSyncRecord::new_with_workspaces(
        format,
        default_head,
        refs,
        commits,
        revisions,
        workspace_heads,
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
#[doc(hidden)]
pub fn logical_sync_state(
    source: Option<&GitState>,
    actual: &GitState,
    interference: &Interference,
) -> GitState {
    let mut logical = copy_state(actual);
    for name in &interference.refs {
        let value = source.and_then(|state| state.refs.get(name));
        set_logical_ref(&mut logical, name, value);
        if let Some(raw) = source.and_then(|state| state.raw_tag_oids.get(name)) {
            logical.raw_tag_oids.insert(name.clone(), raw.clone());
        } else {
            logical.raw_tag_oids.remove(name);
        }
    }
    if interference.head
        && let Some(source) = source
    {
        logical.head = source.head.clone();
        logical.head_commit = source.head_commit.clone();
        if let HeadState::Attached(name) = &source.head {
            set_logical_ref(&mut logical, name, source.refs.get(name));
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
        raw_tag_oids: marker.before_raw_tags.clone().unwrap_or_default(),
        skipped_non_commit_tags: Vec::new(),
    })
}

#[doc(hidden)]
pub fn sync_ref_map(sync: &GitSyncRecord) -> BTreeMap<Vec<u8>, GitId> {
    sync.refs().iter().cloned().collect()
}

#[doc(hidden)]
pub fn head_commit(head: &HeadState, refs: &BTreeMap<Vec<u8>, GitId>) -> Option<GitId> {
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

pub(super) fn planned_refs(
    observed: &GitState,
    updates: &[RefUpdate],
    peeled_targets: &BTreeMap<Vec<u8>, GitId>,
) -> BTreeMap<Vec<u8>, GitId> {
    let mut refs = observed.refs.clone();
    for update in updates {
        match &update.new {
            Some(new) => {
                let target = peeled_targets.get(&update.name).unwrap_or(new);
                refs.insert(update.name.clone(), target.clone());
            }
            None => {
                refs.remove(&update.name);
            }
        }
    }
    refs
}

pub(super) fn planned_raw_tag_oids(
    observed: &GitState,
    updates: &[RefUpdate],
    peeled_targets: &BTreeMap<Vec<u8>, GitId>,
) -> BTreeMap<Vec<u8>, GitId> {
    let mut raw_tag_oids = observed.raw_tag_oids.clone();
    for update in updates {
        raw_tag_oids.remove(&update.name);
        if let Some(new) = &update.new
            && peeled_targets.contains_key(&update.name)
        {
            raw_tag_oids.insert(update.name.clone(), new.clone());
        }
    }
    raw_tag_oids
}

pub(super) type MarkerRefSnapshot = (
    BTreeMap<Vec<u8>, Option<GitId>>,
    Option<BTreeMap<Vec<u8>, GitId>>,
    Option<BTreeMap<Vec<u8>, GitId>>,
);

pub(super) fn build_marker_refs(
    observed: &GitState,
    updates: &[RefUpdate],
    peeled_targets: &BTreeMap<Vec<u8>, GitId>,
) -> MarkerRefSnapshot {
    let mut before: BTreeMap<Vec<u8>, Option<GitId>> = observed
        .refs
        .iter()
        .map(|(name, value)| (name.clone(), Some(value.clone())))
        .collect();
    for update in updates {
        before
            .entry(update.name.clone())
            .or_insert_with(|| update.old.clone());
    }
    let before_raw_tags =
        (!observed.raw_tag_oids.is_empty()).then(|| observed.raw_tag_oids.clone());
    let planned_raw = planned_raw_tag_oids(observed, updates, peeled_targets);
    let planned_raw_tags = (!planned_raw.is_empty()).then_some(planned_raw);
    (before, before_raw_tags, planned_raw_tags)
}

pub(super) fn before_raw_ref(
    marker: &Marker,
    name: &[u8],
    before_peeled: Option<&GitId>,
) -> Option<GitId> {
    before_peeled.map(|peeled| {
        marker
            .before_raw_tags
            .as_ref()
            .and_then(|tags| tags.get(name))
            .cloned()
            .unwrap_or_else(|| peeled.clone())
    })
}

pub(super) fn planned_raw_ref(
    marker: &Marker,
    planned_refs: &BTreeMap<Vec<u8>, GitId>,
    name: &[u8],
) -> Option<(GitId, GitObjectType)> {
    planned_refs.get(name).map(|commit_id| {
        marker
            .planned_raw_tags
            .as_ref()
            .and_then(|tags| tags.get(name))
            .map_or_else(
                || (commit_id.clone(), GitObjectType::Commit),
                |tag_id| (tag_id.clone(), GitObjectType::Tag),
            )
    })
}

fn ref_error(error: RefError) -> CliError {
    match error {
        RefError::Moved => CliError::GitBusy,
        RefError::Cli(error) => error,
    }
}

pub(super) fn working_copy_matches_first_parent(
    repo: &Repo,
    idx: &OpIndex,
    pre_commit_view: Option<&View>,
) -> Result<bool, CliError> {
    let loaded;
    let view = match pre_commit_view {
        Some(view) => view,
        None => {
            loaded = current_view(repo, idx)?;
            &loaded
        }
    };
    let working: pqvcs_kernel::history::Change = load(repo, repo.workspace_working_copy(view)?)?;
    working.parents.first().map_or(Ok(false), |parent_id| {
        Ok(load::<pqvcs_kernel::history::Change>(repo, parent_id)?.tree == working.tree)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IndexUpdateOutcome {
    Complete,
    Pending,
    NeedsRescue,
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

fn recovery_ref_keys(
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> BTreeSet<Vec<u8>> {
    let mut keys = BTreeSet::new();
    if let Some(before_refs) = &marker.before_refs {
        keys.extend(before_refs.keys().cloned());
        if let Some(tags) = &marker.before_raw_tags {
            keys.extend(tags.keys().cloned());
        }
        if let Some(tags) = &marker.planned_raw_tags {
            keys.extend(tags.keys().cloned());
        }
    } else {
        if let Some(previous) = previous {
            keys.extend(previous.refs().iter().map(|(name, _)| name.clone()));
        }
        keys.extend(planned.refs().iter().map(|(name, _)| name.clone()));
    }
    keys
}

fn recovery_before_ref(
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    name: &[u8],
) -> Option<GitId> {
    if let Some(before_refs) = &marker.before_refs {
        before_refs.get(name).cloned().flatten()
    } else {
        previous.and_then(|sync| sync_ref_map(sync).get(name).cloned())
    }
}

/// Values at neither their pre-export value nor the plan are Git-side
/// interference. They stay in Git, and the recorded Sync_Point uses their
/// previous values so Import applies the ordinary drift rule to them.
pub(super) fn head_matches_before_during_recovery(
    current: &HeadState,
    before: &HeadState,
    planned_refs: &BTreeMap<Vec<u8>, GitId>,
) -> bool {
    if current == before {
        return true;
    }
    matches!(
        (current, before),
        (HeadState::Unborn(now), HeadState::Attached(prev))
            if now == prev && !planned_refs.contains_key(prev)
    )
}

#[doc(hidden)]
pub fn detect_interference(
    current: &GitState,
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Interference {
    detect_interference_for_workspace(View::DEFAULT_WORKSPACE, current, previous, marker, planned)
}

pub(super) fn detect_interference_for_workspace(
    ws_name: &[u8],
    current: &GitState,
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Interference {
    let planned_refs = sync_ref_map(planned);
    let mut keys = recovery_ref_keys(previous, marker, planned);
    keys.extend(current.refs.keys().cloned());
    let mut interference = Interference::default();
    let compare_raw = marker.before_refs.is_some();
    for name in keys {
        let before_peeled = recovery_before_ref(previous, marker, &name);
        let (before, target, now) = if compare_raw {
            (
                before_raw_ref(marker, &name, before_peeled.as_ref()),
                planned_raw_ref(marker, &planned_refs, &name).map(|(id, _)| id),
                current.raw_ref_oid(&name).cloned(),
            )
        } else {
            (
                before_peeled,
                planned_refs.get(&name).cloned(),
                current.refs.get(&name).cloned(),
            )
        };
        if now != target && now != before {
            interference.refs.insert(name);
        }
    }
    let planned_head = planned.head_for_workspace(ws_name).unwrap_or(&planned.head);
    let before_head = marker
        .before_head
        .clone()
        .or_else(|| previous.and_then(|sync| sync.head_for_workspace(ws_name).cloned()));
    if current.head != *planned_head
        && before_head.is_some_and(|before| {
            !head_matches_before_during_recovery(&current.head, &before, &planned_refs)
        })
    {
        interference.head = true;
    }
    interference
}

pub(super) fn planned_interference(
    ws_name: &[u8],
    planned: &GitSyncRecord,
    actual: &GitState,
) -> Interference {
    let planned_refs = sync_ref_map(planned);
    let mut names: BTreeSet<Vec<u8>> = planned_refs.keys().cloned().collect();
    names.extend(actual.refs.keys().cloned());
    let mut interference = Interference::default();
    for name in names {
        if planned_refs.get(&name) != actual.refs.get(&name) {
            interference.refs.insert(name);
        }
    }
    let planned_head = planned.head_for_workspace(ws_name).unwrap_or(&planned.head);
    interference.head = *planned_head != actual.head;
    interference
}

pub(super) fn render_head(head: &HeadState) -> String {
    match head {
        HeadState::Attached(name) => format!("attached {}", hex::encode(name)),
        HeadState::Unborn(name) => format!("unborn {}", hex::encode(name)),
        HeadState::Detached(id) => format!("detached {}", hex::encode(id.bytes())),
    }
}

pub(super) fn deletion_names(updates: &[RefUpdate]) -> BTreeSet<Vec<u8>> {
    updates
        .iter()
        .filter(|update| update.new.is_none())
        .map(|update| update.name.clone())
        .collect()
}

pub(super) fn export_operation_sync(idx: &OpIndex, position: usize) -> Option<ObjectId> {
    idx.operation(position)
        .ok()
        .and_then(|operation| operation.outputs.get(1).cloned())
}

fn export_sync_already_recorded(idx: &OpIndex, sync_id: &ObjectId, cursor: usize) -> bool {
    idx.ops().iter().skip(cursor).any(|indexed| {
        indexed.op_type == op_type::GIT_EXPORT
            && export_operation_sync(idx, indexed.position).as_ref() == Some(sync_id)
    })
}

pub(super) fn record_export_operation(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    format: ObjectFormat,
    state: GitState,
    commits: &[ObjectId],
    dedupe_after: Option<usize>,
) -> Result<ObjectId, CliError> {
    record_export_operation_with_barrier(
        repo,
        idx,
        signer,
        format,
        state,
        commits,
        dedupe_after,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_export_operation_with_barrier(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    format: ObjectFormat,
    state: GitState,
    commits: &[ObjectId],
    dedupe_after: Option<usize>,
    force_syncfs: bool,
) -> Result<ObjectId, CliError> {
    let view = current_view(repo, idx)?;
    let previous_sync = idx
        .git_syncs()
        .last()
        .map(|id| load::<GitSyncRecord>(repo, id))
        .transpose()?;
    let refs: Vec<(Vec<u8>, GitId)> = state.refs.into_iter().collect();
    let sync = build_sync_record(
        repo,
        &view,
        previous_sync.as_ref(),
        format,
        state.head,
        refs,
        commits.to_vec(),
        Vec::new(),
    )?;
    let sync_id = store(repo, &sync)?;
    if dedupe_after.is_some_and(|cursor| export_sync_already_recorded(idx, &sync_id, cursor)) {
        return Ok(sync_id);
    }
    if force_syncfs {
        let pending = [PendingOp {
            op_type: op_type::GIT_EXPORT,
            view: &view,
            created: std::slice::from_ref(&sync_id),
            second_input: None,
        }];
        record_batch_coalesced(
            repo,
            idx,
            signer.resolve()?,
            &pending,
            None,
            true,
            CheckpointPolicy::Write,
        )?;
    } else {
        record(
            repo,
            idx,
            signer.resolve()?,
            op_type::GIT_EXPORT,
            &view,
            std::slice::from_ref(&sync_id),
            None,
        )?;
    }
    fault::hit(fault::Point::OperationRecorded)?;
    Ok(sync_id)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn import_interference_if_needed(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    git: &Git,
    cfg: &GitConfig,
    source: Option<&GitState>,
    actual: &GitState,
    interference: &Interference,
) -> Result<(), CliError> {
    if !interference.any() {
        return Ok(());
    }
    let logical = logical_sync_state(source, actual, interference);
    let baseline = sync_for_state(
        repo.workspace_name().as_bytes(),
        cfg.object_format,
        &logical,
    )?;
    let mut import_ctx = BridgeContext::default();
    import_ctx.set_git(git.clone());
    import_ctx.set_config(cfg.clone());
    crate::git::import::import_with_baseline(
        repo,
        idx,
        signer,
        Some(&baseline),
        Some(&mut import_ctx),
    )
}
