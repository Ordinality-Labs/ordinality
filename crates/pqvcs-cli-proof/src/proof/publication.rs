use std::collections::{BTreeMap, HashMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitId, GitObjectType, GitSyncRecord, HeadState, Origin};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_wire_proofs::change_proof::{
    publication_digest as canonical_publication_digest,
    publication_record as build_publication_record, PccPublicationFacts, PccPublicationOutcome,
    PccRefusal, ProofRecord, PublicationRecordFields, RefusalCode,
};

use crate::git::{
    colocate, mapping, refs,
    validate::{self, BridgeViolation},
};
use crate::ops::OpIndex;
use crate::repo::Repo;
use pqvcs_cli_git::bridge_context::{BridgeContext, BridgeContextGitExt};

use super::git_bridge::resolve_git_and_config_read_only;
use super::scan::{decode_change, object48};
use super::{GitObservationSnapshot, ProofSnapshotError, DIGEST_LEN};

/// Input binding the post-acceptance Git publication to the pre-publication
/// observation and the accepted Ordinality result.
#[derive(Debug, Clone, Copy)]
pub struct GitPublicationInput<'a> {
    /// Git observation captured before the accepted mutation.
    pub before: &'a GitObservationSnapshot,
    /// Accepted Ordinality change/result object digest.
    pub ordinal_head: [u8; DIGEST_LEN],
}

/// Canonical publication evidence captured after the Git export operation is
/// durable. The exact `GitSyncRecord` bytes are the publication receipt; the
/// record digest is the mapping-record binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationSnapshot {
    /// Canonical publication record fields.
    pub fields: PublicationRecordFields,
    /// Typed facts consumed by PCC composition.
    pub facts: PccPublicationFacts,
    /// Decoded sync record after durable acceptance.
    pub sync_record: GitSyncRecord,
    /// Object digest of `sync_record`.
    pub sync_record_id: [u8; DIGEST_LEN],
}

impl PublicationSnapshot {
    /// Builds the canonical PCC publication record.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_publication_record(self.fields.clone())?)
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

fn publication_refusal(code: RefusalCode, field: &'static str) -> ProofSnapshotError {
    ProofSnapshotError::Pcc(PccRefusal::new(code, field))
}

/// Captures Git colocation publication assurance after the bridge's export
/// operation has been appended durably.
///
/// This function is observation-only: it never writes refs, objects, markers,
/// WC_State, or operations. It rereads the exact stored `GitSyncRecord`, the
/// live Git ref/HEAD state, the published commit object, and the bridge mapping.
/// A post-export drift is represented as a typed race outcome rather than as a
/// successful publication; the existing Git recovery owner remains unchanged.
pub fn capture_git_publication(
    repo: &Repo,
    idx: &OpIndex,
    input: GitPublicationInput<'_>,
    mut bridge: Option<&mut BridgeContext>,
) -> Result<PublicationSnapshot, ProofSnapshotError> {
    if !input.before.present {
        return Err(publication_refusal(
            RefusalCode::PccPublicationMissing,
            "publication.kind",
        ));
    }
    let Some(bridge_cfg) = (match bridge.as_deref_mut() {
        Some(bridge) => bridge.bridge_config(repo)?,
        None => colocate::read_config(repo)?,
    }) else {
        return Err(ProofSnapshotError::GitPublicationUnavailable(
            "repository is not colocated",
        ));
    };
    let (git, git_config) = resolve_git_and_config_read_only(repo, bridge)?;
    if git_config.object_format != bridge_cfg.object_format {
        return Err(ProofSnapshotError::GitFormatMismatch);
    }

    let (reread_idx, _) = OpIndex::open_read_only(repo)?;
    if reread_idx.git_syncs() != idx.git_syncs() {
        return Err(ProofSnapshotError::InconsistentScan);
    }
    let Some(sync_id) = reread_idx.git_syncs().last().cloned() else {
        return Err(ProofSnapshotError::GitPublicationUnavailable(
            "no durable Git sync operation",
        ));
    };
    let sync_bytes = repo.store().get(&sync_id)?;
    if ObjectId::of_encoded(repo.config().hash, &sync_bytes) != sync_id {
        return Err(ProofSnapshotError::InconsistentScan);
    }
    let sync = GitSyncRecord::decode(&sync_bytes).map_err(KernelError::from)?;
    let mut expected_format = Some(git_config.object_format);
    if validate::check_object_format(
        &mut expected_format,
        sync.format,
        format!("git sync record {}", sync_id.render()),
    )
    .is_err()
    {
        return Err(ProofSnapshotError::GitFormatMismatch);
    }
    let ws = repo.workspace_name().as_bytes();
    let state = refs::read_state(git.git_dir(), &git_config, &git)?;
    let sync_refs = sync_ref_map(&sync);
    let mut outcome = if sync_matches_state(ws, &sync, &state) {
        PccPublicationOutcome::Published
    } else {
        PccPublicationOutcome::Race
    };
    let ws_head = sync.head_for_workspace(ws).unwrap_or(&sync.head);
    let target_ref = match ws_head {
        HeadState::Attached(name) | HeadState::Unborn(name) => name.clone(),
        HeadState::Detached(_) => Vec::new(),
    };
    let head_commit = publication_head_commit(ws_head, &sync_refs);
    let mut after_git_commit = Vec::new();
    let mut git_tree = Vec::new();
    if target_ref != input.before.branch {
        return Err(publication_refusal(
            RefusalCode::PccPublicationMismatch,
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
            return Err(ProofSnapshotError::GitFormatMismatch);
        }
        after_git_commit = commit.bytes().to_vec();
        let mut reader = crate::git::objects::CatFile::start(&git)?;
        let object = reader.read(commit)?;
        let Some((GitObjectType::Commit, body)) = object else {
            return Err(publication_refusal(
                RefusalCode::PccPublicationIndeterminate,
                "publication.afterGitCommit",
            ));
        };
        if let HeadState::Attached(name) = ws_head
            && sync_refs.get(name) != Some(commit)
        {
            return Err(publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.targetRef",
            ));
        }

        let ordinal_id = ObjectId::from_digest(HashAlgorithm::Sha384, &input.ordinal_head)?;
        let ordinal_change = decode_change(repo.store(), &ordinal_id)?;
        let before_commit = if input.before.head.is_empty() {
            None
        } else {
            Some(GitId::new(git_config.object_format, &input.before.head)?)
        };

        let mut decoded_records = Vec::with_capacity(sync.commits.len());
        let mut sync_git_ids = HashSet::with_capacity(sync.commits.len());
        for record_id in &sync.commits {
            let record_bytes = repo.store().get(record_id)?;
            if ObjectId::of_encoded(repo.config().hash, &record_bytes) != *record_id {
                return Err(ProofSnapshotError::InconsistentScan);
            }
            let record = GitCommitRecord::decode(&record_bytes).map_err(KernelError::from)?;
            sync_git_ids.insert(record.id.clone());
            decoded_records.push(record);
        }
        if validate::validate_sync_revisions(op_type::GIT_EXPORT, &sync, &decoded_records).is_err()
        {
            return Err(publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.mappingRecord",
            ));
        }

        let prior_count = reread_idx.git_sync_entries().len().saturating_sub(1);
        let mut prior_mapping = mapping::load_prefix(repo, &reread_idx, prior_count)?;

        let mismatch = |field| publication_refusal(RefusalCode::PccPublicationMismatch, field);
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
                BridgeViolation::FormatMismatch { .. } => ProofSnapshotError::GitFormatMismatch,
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
        if object48(mapped)? != input.ordinal_head
            || mapping.git_for_revision(&ordinal_id) != Some(commit)
        {
            return Err(mismatch("publication.ordinalHead"));
        }
    } else if !input.before.head.is_empty() {
        return Err(publication_refusal(
            RefusalCode::PccPublicationIndeterminate,
            "publication.afterGitCommit",
        ));
    }
    if outcome == PccPublicationOutcome::Race && head_commit.is_none() {
        outcome = PccPublicationOutcome::Indeterminate;
    }

    let mapping_record = object48(&sync_id)?.to_vec();
    let publication_reread = true;
    let publication_status = match outcome {
        PccPublicationOutcome::Published => b"published".to_vec(),
        PccPublicationOutcome::Race => b"race".to_vec(),
        PccPublicationOutcome::Indeterminate => b"indeterminate".to_vec(),
    };
    let facts = PccPublicationFacts {
        outcome,
        kind: b"git-colocation".to_vec(),
        target_ref,
        before_git_head: input.before.head.clone(),
        after_git_commit,
        git_tree,
        ordinal_head: input.ordinal_head.to_vec(),
        mapping_record,
        publication_receipt: sync_bytes,
        publication_reread,
        publication_status,
        witness_required: false,
        strict_witness_required: false,
        witness_results: Vec::new(),
        witness_intake_reconciliation_evidence: Vec::new(),
        witness_intake_reconciliation: None,
    };
    let mut fields = PublicationRecordFields::from_facts(&facts, vec![0; DIGEST_LEN]);
    let unsigned = build_publication_record(fields.clone())?;
    let digest = canonical_publication_digest(&unsigned)?;
    fields.publication_digest = digest.to_vec();
    let _ = build_publication_record(fields.clone())?;
    let sync_record_id = object48(&sync_id)?;
    Ok(PublicationSnapshot {
        fields,
        facts,
        sync_record: sync,
        sync_record_id,
    })
}
