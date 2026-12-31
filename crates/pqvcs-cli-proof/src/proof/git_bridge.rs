use pqvcs_cli_git::bridge_context::{BridgeContext, BridgeContextGitExt};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::config::{self, GitConfig};
use pqvcs_cli_git::git::mapping;
use pqvcs_cli_git::git::refs;
use pqvcs_kernel::store::ObjectStore;

use super::{
    object48, object_format_name, GitObservationSnapshot, HeadState, ProofSnapshotError,
    GIT_CONVERSION,
};
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::scan::RevisionScan;
use crate::CliError;

pub(crate) fn scan_strict(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    overlay: &dyn ObjectStore,
    change_time: Option<u64>,
) -> Result<RevisionScan, CliError> {
    let rules = pqvcs_cli_git::git_wc_rules_strict_read_only(repo, None)?;
    pqvcs_cli_wc::wc::scan::scan_revision_with_store_at(
        repo,
        idx,
        include,
        overlay,
        change_time,
        rules,
    )
}

pub(super) fn scan_ephemeral_with_context(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    overlay: &dyn ObjectStore,
    change_time: Option<u64>,
) -> Result<(RevisionScan, BridgeContext), CliError> {
    let mut bridge = BridgeContext::default();
    let rules = pqvcs_cli_git::git_wc_rules_strict_read_only(repo, Some(&mut bridge))?;
    let scan = pqvcs_cli_wc::wc::scan::scan_revision_with_store_at(
        repo,
        idx,
        include,
        overlay,
        change_time,
        rules,
    )?;
    Ok((scan, bridge))
}

pub(super) fn resolve_git_and_config_read_only(
    repo: &Repo,
    bridge: Option<&mut BridgeContext>,
) -> Result<(Git, GitConfig), ProofSnapshotError> {
    if let Some(bridge) = bridge {
        if let (Some(git), Some(cfg)) = (bridge.git(), bridge.config()) {
            return Ok((git.clone(), cfg.clone()));
        }
        let (git, cfg) = match config::find_and_read_read_only(repo)? {
            config::FoundGitConfig::Ready(git, cfg) => (git, *cfg),
            config::FoundGitConfig::Unavailable(err) => {
                return Err(ProofSnapshotError::GitUnavailable(err.0));
            }
        };
        bridge.set_git(git.clone());
        bridge.set_config(cfg.clone());
        return Ok((git, cfg));
    }
    match config::find_and_read_read_only(repo)? {
        config::FoundGitConfig::Ready(git, cfg) => Ok((git, *cfg)),
        config::FoundGitConfig::Unavailable(err) => Err(ProofSnapshotError::GitUnavailable(err.0)),
    }
}

pub(super) fn observe_git(
    repo: &Repo,
    idx: &OpIndex,
    mut bridge: Option<&mut BridgeContext>,
) -> Result<GitObservationSnapshot, ProofSnapshotError> {
    let Some(bridge_cfg) = (match bridge.as_deref_mut() {
        Some(bridge) => bridge.bridge_config(repo)?,
        None => colocate::read_config(repo)?,
    }) else {
        return Ok(GitObservationSnapshot::absent());
    };
    let (git, git_config) = resolve_git_and_config_read_only(repo, bridge)?;
    if git_config.object_format != bridge_cfg.object_format {
        return Err(ProofSnapshotError::GitFormatMismatch);
    }
    let state = refs::read_state(git.git_dir(), &git_config, &git)?;
    let head_id = match &state.head {
        HeadState::Attached(name) => Some(
            state
                .refs
                .get(name)
                .cloned()
                .ok_or(CliError::GitData("Git HEAD ref is missing"))?,
        ),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    };
    let branch = match &state.head {
        HeadState::Attached(name) | HeadState::Unborn(name) => name.clone(),
        HeadState::Detached(_) => Vec::new(),
    };
    let mapping = mapping::load(repo, idx)?;
    if mapping
        .sync_point()
        .is_some_and(|sync| sync.format != git_config.object_format)
    {
        return Err(ProofSnapshotError::GitFormatMismatch);
    }
    let mapping_record = idx
        .git_syncs()
        .last()
        .map(object48)
        .transpose()?
        .map_or_else(Vec::new, |digest| digest.to_vec());
    let mut head = Vec::new();
    let mut ordinal_revision = Vec::new();
    if let Some(head_id) = head_id {
        if head_id.format() != git_config.object_format {
            return Err(ProofSnapshotError::GitFormatMismatch);
        }
        head = head_id.bytes().to_vec();
        ordinal_revision = mapping
            .revision_for_git(&head_id)
            .map(object48)
            .transpose()?
            .map_or_else(Vec::new, |digest| digest.to_vec());
    }
    Ok(GitObservationSnapshot {
        present: true,
        object_format: object_format_name(git_config.object_format).to_vec(),
        branch,
        head,
        mapping_record,
        ordinal_revision,
        conversion: GIT_CONVERSION.to_vec(),
    })
}
