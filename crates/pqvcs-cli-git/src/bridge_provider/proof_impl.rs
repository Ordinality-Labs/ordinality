//! Staged save-export and proof observation/publication implementations for
//! [`pqvcs_cli_bridge_api::BridgeProvider`].

use std::collections::{BTreeMap, HashMap, HashSet};

use pqvcs_cli_bridge_api::{
    BridgeContext, GitProofError, GitProofObservation, GitPublicationCapture,
    GitPublicationOutcomeKind, GitPublicationRefusalKind, StagedSaveExport,
    StagedSaveExportOutcome,
};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    GitCommitRecord, GitId, GitObjectType, GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::{FsStoreBatch, ObjectStore};
use pqvcs_kernel::KernelError;

use crate::bridge_context::BridgeContextGitExt;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::validate::{self, BridgeViolation};
use crate::git::{colocate, config, mapping, objects, refs, sync};

const DIGEST_LEN: usize = 48;

#[derive(Debug)]
struct StagedSaveExportAdapter(Box<sync::StagedSaveExport>);

impl StagedSaveExport for StagedSaveExportAdapter {
    fn flush_with_batch(&mut self, repo: &Repo, batch: FsStoreBatch) -> Result<(), CliError> {
        self.0.flush_with_batch(repo, batch)
    }

    fn write_marker_for_oplog(
        &mut self,
        repo: &Repo,
        operation_cursor: usize,
    ) -> Result<(), CliError> {
        self.0.write_marker_for_oplog(repo, operation_cursor)
    }

    fn finish(
        self: Box<Self>,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        bridge: &mut BridgeContext,
    ) -> Result<(), CliError> {
        self.0.finish(repo, idx, signer, bridge)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn try_stage_save_export(
    repo: &Repo,
    idx: &OpIndex,
    signer: &dyn SignerProvider,
    batch: &FsStoreBatch,
    next_view: &View,
    wc_state: &WcState,
    bridge: &mut BridgeContext,
) -> Result<StagedSaveExportOutcome, CliError> {
    match sync::try_stage_save_export(repo, idx, signer, batch, next_view, wc_state, bridge)? {
        sync::StagedSaveExportOutcome::Staged(staged) => Ok(StagedSaveExportOutcome::Staged(
            Box::new(StagedSaveExportAdapter(staged)),
        )),
        sync::StagedSaveExportOutcome::Fallback => Ok(StagedSaveExportOutcome::Fallback),
        sync::StagedSaveExportOutcome::Unavailable => Ok(StagedSaveExportOutcome::Unavailable),
    }
}

fn object48(id: &ObjectId) -> Result<[u8; DIGEST_LEN], GitProofError> {
    if id.alg() != HashAlgorithm::Sha384 {
        return Err(GitProofError::Cli(CliError::Proof(
            "proofs require sha384 repositories".to_owned(),
        )));
    }
    id.digest().try_into().map_err(|_| {
        GitProofError::Cli(CliError::Proof("object digest is not 48 bytes".to_owned()))
    })
}

fn object_format_name(format: ObjectFormat) -> &'static [u8] {
    match format {
        ObjectFormat::Sha1 => b"sha1",
        ObjectFormat::Sha256 => b"sha256",
    }
}

fn sync_ref_map(sync: &GitSyncRecord) -> BTreeMap<Vec<u8>, GitId> {
    sync.refs().iter().cloned().collect()
}

fn publication_head_commit(head: &HeadState, refs: &BTreeMap<Vec<u8>, GitId>) -> Option<GitId> {
    match head {
        HeadState::Attached(name) => refs.get(name).cloned(),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    }
}

fn sync_matches_state(ws_name: &[u8], sync: &GitSyncRecord, state: &refs::GitState) -> bool {
    sync.head_for_workspace(ws_name) == Some(&state.head) && sync_ref_map(sync) == state.refs
}

fn decode_change(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, GitProofError> {
    let bytes = store.get(id).map_err(CliError::from)?;
    Ok(Change::decode(&bytes)
        .map_err(KernelError::from)
        .map_err(CliError::from)?)
}

fn resolve_git_and_config_read_only(
    repo: &Repo,
    bridge: Option<&mut BridgeContext>,
) -> Result<(Git, GitConfig), GitProofError> {
    if let Some(bridge) = bridge {
        if let (Some(git), Some(cfg)) = (bridge.git(), bridge.config()) {
            return Ok((git.clone(), cfg.clone()));
        }
        let (git, cfg) = match config::find_and_read_read_only(repo)? {
            config::FoundGitConfig::Ready(git, cfg) => (git, *cfg),
            config::FoundGitConfig::Unavailable(err) => {
                return Err(GitProofError::GitUnavailable(err.0));
            }
        };
        bridge.set_git(git.clone());
        bridge.set_config(cfg.clone());
        return Ok((git, cfg));
    }
    match config::find_and_read_read_only(repo)? {
        config::FoundGitConfig::Ready(git, cfg) => Ok((git, *cfg)),
        config::FoundGitConfig::Unavailable(err) => Err(GitProofError::GitUnavailable(err.0)),
    }
}

pub(super) fn observe_git_for_proof(
    repo: &Repo,
    idx: &OpIndex,
    mut bridge: Option<&mut BridgeContext>,
) -> Result<GitProofObservation, GitProofError> {
    let Some(bridge_cfg) = (match bridge.as_deref_mut() {
        Some(bridge) => bridge.bridge_config(repo)?,
        None => colocate::read_config(repo)?,
    }) else {
        return Ok(GitProofObservation {
            present: false,
            object_format: Vec::new(),
            branch: Vec::new(),
            head: Vec::new(),
            mapping_record: Vec::new(),
            ordinal_revision: Vec::new(),
        });
    };
    let (git, git_config) = resolve_git_and_config_read_only(repo, bridge)?;
    if git_config.object_format != bridge_cfg.object_format {
        return Err(GitProofError::GitFormatMismatch);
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
        return Err(GitProofError::GitFormatMismatch);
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
            return Err(GitProofError::GitFormatMismatch);
        }
        head = head_id.bytes().to_vec();
        ordinal_revision = mapping
            .revision_for_git(&head_id)
            .map(object48)
            .transpose()?
            .map_or_else(Vec::new, |digest| digest.to_vec());
    }
    Ok(GitProofObservation {
        present: true,
        object_format: object_format_name(git_config.object_format).to_vec(),
        branch,
        head,
        mapping_record,
        ordinal_revision,
    })
}

pub(super) fn capture_git_publication(
    repo: &Repo,
    idx: &OpIndex,
    before_branch: &[u8],
    before_head: &[u8],
    ordinal_head: &[u8; DIGEST_LEN],
    mut bridge: Option<&mut BridgeContext>,
) -> Result<GitPublicationCapture, GitProofError> {
    let Some(bridge_cfg) = (match bridge.as_deref_mut() {
        Some(bridge) => bridge.bridge_config(repo)?,
        None => colocate::read_config(repo)?,
    }) else {
        return Err(GitProofError::GitPublicationUnavailable(
            "repository is not colocated",
        ));
    };
    let (git, git_config) = resolve_git_and_config_read_only(repo, bridge)?;
    if git_config.object_format != bridge_cfg.object_format {
        return Err(GitProofError::GitFormatMismatch);
    }

    let (reread_idx, _) = OpIndex::open_read_only(repo)?;
    if reread_idx.git_syncs() != idx.git_syncs() {
        return Err(GitProofError::InconsistentScan);
    }
    let Some(sync_id) = reread_idx.git_syncs().last().cloned() else {
        return Err(GitProofError::GitPublicationUnavailable(
            "no durable Git sync operation",
        ));
    };
    let sync_bytes = repo.store().get(&sync_id).map_err(CliError::from)?;
    if ObjectId::of_encoded(repo.config().hash, &sync_bytes) != sync_id {
        return Err(GitProofError::InconsistentScan);
    }
    let sync = GitSyncRecord::decode(&sync_bytes)
        .map_err(KernelError::from)
        .map_err(CliError::from)?;
    let mut expected_format = Some(git_config.object_format);
    if validate::check_object_format(
        &mut expected_format,
        sync.format,
        format!("git sync record {}", sync_id.render()),
    )
    .is_err()
    {
        return Err(GitProofError::GitFormatMismatch);
    }
    let ws = repo.workspace_name().as_bytes();
    let state = refs::read_state(git.git_dir(), &git_config, &git)?;
    let sync_refs = sync_ref_map(&sync);
    let mut outcome = if sync_matches_state(ws, &sync, &state) {
        GitPublicationOutcomeKind::Published
    } else {
        GitPublicationOutcomeKind::Race
    };
    let ws_head = sync.head_for_workspace(ws).unwrap_or(&sync.head);
    let target_ref = match ws_head {
        HeadState::Attached(name) | HeadState::Unborn(name) => name.clone(),
        HeadState::Detached(_) => Vec::new(),
    };
    let head_commit = publication_head_commit(ws_head, &sync_refs);
    let mut after_git_commit = Vec::new();
    let mut git_tree = Vec::new();
    let refusal = |kind, field| GitProofError::Refusal { kind, field };
    if target_ref != before_branch {
        return Err(refusal(
            GitPublicationRefusalKind::Mismatch,
            "publication.targetRef",
        ));
    }
    if let Some(commit) = &head_commit {
        if validate::check_object_format(
            &mut expected_format,
            commit.format(),
            "publication head commit",
        )
        .is_err()
        {
            return Err(GitProofError::GitFormatMismatch);
        }
        after_git_commit = commit.bytes().to_vec();
        let mut reader = objects::CatFile::start(&git)?;
        let object = reader.read(commit)?;
        let Some((GitObjectType::Commit, body)) = object else {
            return Err(refusal(
                GitPublicationRefusalKind::Indeterminate,
                "publication.afterGitCommit",
            ));
        };
        if let HeadState::Attached(name) = ws_head
            && sync_refs.get(name) != Some(commit)
        {
            return Err(refusal(
                GitPublicationRefusalKind::Mismatch,
                "publication.targetRef",
            ));
        }

        let ordinal_id =
            ObjectId::from_digest(HashAlgorithm::Sha384, ordinal_head).map_err(CliError::from)?;
        let ordinal_change = decode_change(repo.store(), &ordinal_id)?;
        let before_commit = if before_head.is_empty() {
            None
        } else {
            Some(GitId::new(git_config.object_format, before_head).map_err(CliError::from)?)
        };

        let mut decoded_records = Vec::with_capacity(sync.commits.len());
        let mut sync_git_ids = HashSet::with_capacity(sync.commits.len());
        for record_id in &sync.commits {
            let record_bytes = repo.store().get(record_id).map_err(CliError::from)?;
            if ObjectId::of_encoded(repo.config().hash, &record_bytes) != *record_id {
                return Err(GitProofError::InconsistentScan);
            }
            let record = GitCommitRecord::decode(&record_bytes)
                .map_err(KernelError::from)
                .map_err(CliError::from)?;
            sync_git_ids.insert(record.id.clone());
            decoded_records.push(record);
        }
        if validate::validate_sync_revisions(op_type::GIT_EXPORT, &sync, &decoded_records).is_err()
        {
            return Err(refusal(
                GitPublicationRefusalKind::Mismatch,
                "publication.mappingRecord",
            ));
        }

        let prior_count = reread_idx.git_sync_entries().len().saturating_sub(1);
        let mut prior_mapping = mapping::load_prefix(repo, &reread_idx, prior_count)?;

        let mismatch = |field| refusal(GitPublicationRefusalKind::Mismatch, field);
        let mut batch_first_parents: HashMap<GitId, Option<GitId>> =
            HashMap::with_capacity(decoded_records.len());
        let mut matching_records = 0usize;
        for (record_id, record) in sync.commits.iter().zip(&decoded_records) {
            let record_change = decode_change(repo.store(), &record.revision)?;
            let validated = validate::validate_commit_record(
                record_id,
                record,
                &mut expected_format,
                Some(Origin::Exported),
                &record_change,
                &prior_mapping,
                None,
                Some(&sync_git_ids),
            )
            .map_err(|violation| match violation {
                BridgeViolation::FormatMismatch { .. } => GitProofError::GitFormatMismatch,
                BridgeViolation::BodyHashMismatch { .. } => mismatch("publication.afterGitCommit"),
                BridgeViolation::MissingChangeHeader { .. }
                | BridgeViolation::ChangeHeaderMismatch { .. } => {
                    mismatch("publication.ordinalHead")
                }
                _ => mismatch("publication.mappingRecord"),
            })?;
            validate::validate_parent_order(
                &validated.non_boundary_parents,
                &sync_git_ids,
                &prior_mapping,
            )
            .map_err(|_| mismatch("publication.mappingRecord"))?;
            if record.id == *commit {
                matching_records = matching_records.saturating_add(1);
                if record.body != body {
                    return Err(mismatch("publication.mappingRecord"));
                }
                if validated.change_header != Some(ordinal_change.id) {
                    return Err(mismatch("publication.ordinalHead"));
                }
                if record.revision != ordinal_id {
                    return Err(mismatch("publication.mappingRecord"));
                }
                git_tree = validated.tree.bytes().to_vec();
            }
            batch_first_parents.insert(record.id.clone(), validated.parents.first().cloned());
            prior_mapping.add_commit(record_id, record);
        }
        if matching_records != 1 {
            return Err(mismatch("publication.mappingRecord"));
        }
        let mut cursor = Some(commit);
        for _ in 0..decoded_records.len() {
            let Some(first_parent) = cursor.and_then(|id| batch_first_parents.get(id)) else {
                break;
            };
            cursor = first_parent.as_ref();
            if cursor == before_commit.as_ref() {
                break;
            }
        }
        if cursor != before_commit.as_ref() {
            return Err(mismatch("publication.beforeGitHead"));
        }
        let mapping = mapping::load(repo, &reread_idx)?;
        let mapped = mapping
            .revision_for_git(commit)
            .ok_or_else(|| mismatch("publication.ordinalHead"))?;
        if object48(mapped)? != *ordinal_head
            || mapping.git_for_revision(&ordinal_id) != Some(commit)
        {
            return Err(mismatch("publication.ordinalHead"));
        }
    } else if !before_head.is_empty() {
        return Err(refusal(
            GitPublicationRefusalKind::Indeterminate,
            "publication.afterGitCommit",
        ));
    }
    if outcome == GitPublicationOutcomeKind::Race && head_commit.is_none() {
        outcome = GitPublicationOutcomeKind::Indeterminate;
    }

    let mapping_record = object48(&sync_id)?.to_vec();
    Ok(GitPublicationCapture {
        outcome,
        target_ref,
        after_git_commit,
        git_tree,
        mapping_record,
        publication_receipt: sync_bytes,
    })
}
