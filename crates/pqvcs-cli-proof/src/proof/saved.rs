//! Read-only proof snapshot and Git publication reconstruction for already-saved revisions.

use std::rc::Rc;

use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    parse_commit_body, GitCommitRecord, GitSyncRecord, HeadState, ObjectFormat,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::{op_type, ActionRecord, DelegationRecord, SignedRecord, StoredRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_wire_proofs::change_proof::{
    authorization_digest as canonical_authorization_digest,
    authorization_record as build_authorization_record,
    proposal_digest as canonical_proposal_digest, proposal_record as build_proposal_record,
    publication_digest as canonical_publication_digest,
    publication_record as build_publication_record, AuthorizationRecordFields,
    PccAuthorizationFacts, PccPublicationFacts, PccPublicationOutcome, PccRefusal, ProofRecord,
    PublicationRecordFields, RefusalCode,
};

use super::{
    action_name, array48, canonical_changed_paths, canonical_object_list, decode_tree, digests,
    object48, object_set, AuthorityScope, AuthorizationDecision, AuthorizationReason,
    AuthorizationSnapshot, DiffContext, GitObservationSnapshot, ProofSnapshot, ProofSnapshotError,
    ProposalSnapshot, RepositorySnapshot, DIGEST_LEN, GIT_CONVERSION, ZERO_DELEGATION,
};
use crate::git::mapping;
use crate::ops::OpIndex;
use crate::repo::Repo;

pub(super) fn object_format_name(format: ObjectFormat) -> &'static [u8] {
    match format {
        ObjectFormat::Sha1 => b"sha1",
        ObjectFormat::Sha256 => b"sha256",
    }
}

/// Inputs for reconstructing a [`ProofSnapshot`] from a recorded `SAVE` operation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SavedRevisionSnapshotInput<'a> {
    /// Explicit authority scope pinned by the caller.
    pub(crate) authority: AuthorityScope,
    /// View object ID before the saved change.
    pub(crate) previous_view_id: &'a ObjectId,
    /// Parent revision object ID (or target revision if root).
    pub(crate) previous_revision: &'a ObjectId,
    /// Parent tree object ID.
    pub(crate) previous_tree: &'a ObjectId,
    /// Operation-log position immediately before the saved change.
    pub(crate) previous_log_position: u64,
    /// View object ID recorded as the `SAVE` operation output.
    pub(crate) target_view_id: &'a ObjectId,
    /// Saved revision object ID.
    pub(crate) target_revision: &'a ObjectId,
    /// Decoded target [`Change`] object.
    pub(crate) target_change: &'a Change,
    /// Exact intent bytes (the saved change description).
    pub(crate) intent_bytes: &'a [u8],
    /// Agent run ID when the save was performed by an agent.
    pub(crate) agent_run_id: Option<[u8; 16]>,
    /// Delegation entry digest when the save was performed by an agent.
    pub(crate) delegation_id: Option<[u8; DIGEST_LEN]>,
}

/// Reconstructed colocated Git observation and publication record for a saved revision.
#[derive(Debug, Clone)]
pub(crate) struct SavedGitEvidence {
    /// Pre-save Git observation reconstructed from the operation log.
    pub(crate) observation: GitObservationSnapshot,
    /// Post-save Git publication record, if a `GIT_EXPORT` exported the revision.
    pub(crate) publication: Option<ProofRecord>,
}

/// Reconstructs a [`ProofSnapshot`] read-only from objects already persisted in `store`.
pub(crate) fn capture_saved_revision(
    repo: &Repo,
    store: &dyn ObjectStore,
    input: SavedRevisionSnapshotInput<'_>,
    git: GitObservationSnapshot,
) -> Result<ProofSnapshot, ProofSnapshotError> {
    if repo.config().hash != HashAlgorithm::Sha384 {
        return Err(ProofSnapshotError::UnsupportedHash);
    }
    let old_root = Rc::new(decode_tree(store, input.previous_tree)?);
    let mut diff = DiffContext::new(store);
    diff.tree_cache
        .insert(input.previous_tree.clone(), Rc::clone(&old_root));
    let new_root = if input.target_change.tree == *input.previous_tree {
        Rc::clone(&old_root)
    } else {
        let tree = Rc::new(decode_tree(store, &input.target_change.tree)?);
        diff.tree_cache
            .insert(input.target_change.tree.clone(), Rc::clone(&tree));
        diff.diff_trees(&old_root, &tree, b"", 0)?;
        tree
    };
    let paths = canonical_changed_paths(&diff.changed, repo.config().name_folding())?;
    let input_objects = object_set(
        store,
        input.previous_tree,
        &old_root,
        diff.changed.values().filter_map(|t| t.old.as_ref()),
        &paths,
        &[
            input.previous_view_id.clone(),
            input.previous_revision.clone(),
            input.previous_tree.clone(),
        ],
        &diff.tree_cache,
    )?;
    let output_objects = object_set(
        store,
        &input.target_change.tree,
        &new_root,
        diff.changed.values().filter_map(|t| t.new.as_ref()),
        &paths,
        &[
            input.target_view_id.clone(),
            input.target_revision.clone(),
            input.target_change.tree.clone(),
        ],
        &diff.tree_cache,
    )?;
    let intent = array48(&HashAlgorithm::Sha384.digest(input.intent_bytes))?;
    let mut proposal = ProposalSnapshot {
        change_id: object48(input.target_revision)?,
        parent_ids: canonical_object_list(&input.target_change.parents)?,
        paths,
        input_object_ids: input_objects,
        output_object_ids: output_objects,
        intent_digest: intent,
        agent_run_id: input.agent_run_id,
        delegation_id: input.delegation_id,
        proposal_digest: [0; DIGEST_LEN],
    };
    let unsigned = build_proposal_record(proposal.record_fields([0; DIGEST_LEN]))?;
    proposal.proposal_digest = canonical_proposal_digest(&unsigned)?;
    let _ = build_proposal_record(proposal.record_fields(proposal.proposal_digest))?;

    let repository = RepositorySnapshot {
        repository_id: repo.config().repository,
        repository_format: repo.config().format,
        hash_algorithm: repo.config().hash.name().as_bytes().to_vec(),
        profile: repo.config().profile.id().to_vec(),
        previous_revision: object48(input.previous_revision)?,
        previous_view: object48(input.previous_view_id)?,
        previous_tree: object48(input.previous_tree)?,
        previous_log_position: input.previous_log_position,
        git,
    };
    let snapshot = ProofSnapshot {
        authority: input.authority,
        repository,
        proposal,
    };
    let _ = snapshot.repository_record()?;
    Ok(snapshot)
}

/// Reconstructs colocated Git observation and publication records for a saved
/// revision purely from the recorded operation log and object store.
pub(crate) fn reconstruct_saved_git_evidence(
    repo: &Repo,
    idx: &OpIndex,
    save_position: usize,
    previous_revision: &ObjectId,
    target_revision: &ObjectId,
) -> Result<SavedGitEvidence, ProofSnapshotError> {
    let store = repo.store();
    let mut prior_sync_count = 0usize;
    let mut last_prior_sync: Option<ObjectId> = None;
    for op in idx.ops().iter().take(save_position) {
        if op.op_type == op_type::GIT_EXPORT || op.op_type == op_type::GIT_IMPORT {
            prior_sync_count = prior_sync_count.saturating_add(1);
            if !op.undone
                && let Some(sync_id) = op.created.first()
            {
                last_prior_sync = Some(sync_id.clone());
            }
        }
    }

    let mut matched_export: Option<(ObjectId, Vec<u8>, GitSyncRecord, GitCommitRecord)> = None;
    for op in idx.ops().iter().skip(save_position.saturating_add(1)) {
        if op.op_type != op_type::GIT_EXPORT || op.undone {
            continue;
        }
        let Some(sync_id) = op.created.first() else {
            continue;
        };
        let sync_bytes = store.get(sync_id)?;
        let sync = GitSyncRecord::decode(&sync_bytes).map_err(KernelError::from)?;
        for record_id in &sync.commits {
            let record_bytes = store.get(record_id)?;
            let record = GitCommitRecord::decode(&record_bytes).map_err(KernelError::from)?;
            if record.revision == *target_revision {
                matched_export = Some((sync_id.clone(), sync_bytes, sync, record));
                break;
            }
        }
        if matched_export.is_some() {
            break;
        }
    }

    let Some((export_sync_id, sync_bytes, sync, commit_record)) = matched_export else {
        return Ok(SavedGitEvidence {
            observation: GitObservationSnapshot::absent(),
            publication: None,
        });
    };

    let parsed_commit =
        parse_commit_body(sync.format, &commit_record.body).map_err(KernelError::from)?;
    let ws = repo.workspace_name().as_bytes();
    let ws_head = sync.head_for_workspace(ws).unwrap_or(&sync.head);
    let target_ref = match ws_head {
        HeadState::Attached(name) | HeadState::Unborn(name) => name.clone(),
        HeadState::Detached(_) => Vec::new(),
    };

    let prior_mapping = mapping::load_prefix(repo, idx, prior_sync_count)?;
    let before_git_commit = prior_mapping.git_for_revision(previous_revision).cloned();
    let before_git_head = before_git_commit
        .as_ref()
        .map(|id| id.bytes().to_vec())
        .unwrap_or_default();

    let observation = match (&before_git_commit, &last_prior_sync) {
        (Some(_), Some(prior_id)) => GitObservationSnapshot {
            present: true,
            object_format: object_format_name(sync.format).to_vec(),
            branch: target_ref.clone(),
            head: before_git_head.clone(),
            mapping_record: object48(prior_id)?.to_vec(),
            ordinal_revision: object48(previous_revision)?.to_vec(),
            conversion: GIT_CONVERSION.to_vec(),
        },
        _ => GitObservationSnapshot {
            present: true,
            object_format: object_format_name(sync.format).to_vec(),
            branch: target_ref.clone(),
            head: Vec::new(),
            mapping_record: Vec::new(),
            ordinal_revision: Vec::new(),
            conversion: GIT_CONVERSION.to_vec(),
        },
    };

    let facts = PccPublicationFacts {
        outcome: PccPublicationOutcome::Published,
        kind: b"git-colocation".to_vec(),
        target_ref,
        before_git_head,
        after_git_commit: commit_record.id.bytes().to_vec(),
        git_tree: parsed_commit.tree.bytes().to_vec(),
        ordinal_head: object48(target_revision)?.to_vec(),
        mapping_record: object48(&export_sync_id)?.to_vec(),
        publication_receipt: sync_bytes,
        publication_reread: true,
        publication_status: b"published".to_vec(),
        witness_required: false,
        strict_witness_required: false,
        witness_results: Vec::new(),
        witness_intake_reconciliation_evidence: Vec::new(),
        witness_intake_reconciliation: None,
    };
    let mut fields = PublicationRecordFields::from_facts(&facts, vec![0; DIGEST_LEN]);
    let unsigned = build_publication_record(fields.clone())?;
    fields.publication_digest = canonical_publication_digest(&unsigned)?.to_vec();
    let publication = build_publication_record(fields)?;

    Ok(SavedGitEvidence {
        observation,
        publication: Some(publication),
    })
}

/// Captures [`AuthorizationSnapshot`] for a saved agent revision using the stored
/// signed action and delegation records without needing the ephemeral agent private key.
pub(crate) fn capture_saved_agent_authorization(
    proposal: &ProposalSnapshot,
    signed_action: &SignedRecord<ActionRecord>,
    delegation: &SignedRecord<DelegationRecord>,
    delegation_id: &[u8],
    run: [u8; 16],
    profile: Profile,
    reasons: &[AuthorizationReason],
) -> Result<AuthorizationSnapshot, ProofSnapshotError> {
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let agent_public = &delegation_record.agent_public_key;
    let action = signed_action.decode_record().map_err(|_| {
        ProofSnapshotError::Pcc(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.signedActionBytes",
        ))
    })?;
    if signed_action.verify(profile, agent_public).is_err() {
        return Err(PccRefusal::new(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signature",
        )
        .into());
    }
    let signer_key = agent_public.key_id().as_bytes().to_vec();
    if action.actor.as_bytes() != signer_key.as_slice() {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action.actorKeyId",
        )
        .into());
    }
    let run_vec = run.to_vec();
    let delegation_bytes = StoredRecord::from_signed(delegation).encode()?;
    if run_vec
        != proposal
            .agent_run_id
            .map_or_else(Vec::new, |id| id.to_vec())
        || delegation_id != proposal.delegation_id.unwrap_or(ZERO_DELEGATION)
        || action.agent_run.as_deref().unwrap_or(&[]) != run_vec.as_slice()
        || action.delegation.as_deref().unwrap_or(&ZERO_DELEGATION) != delegation_id
    {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.delegation",
        )
        .into());
    }
    let inputs = proposal
        .input_object_ids
        .iter()
        .map(<[u8; DIGEST_LEN]>::as_slice)
        .collect::<Vec<_>>();
    let outputs = proposal
        .output_object_ids
        .iter()
        .map(<[u8; DIGEST_LEN]>::as_slice)
        .collect::<Vec<_>>();
    if action.scope.paths != proposal.paths
        || digests(&action.inputs) != inputs
        || digests(&action.outputs) != outputs
    {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action",
        )
        .into());
    }
    let mut framed_reasons = Vec::with_capacity(reasons.len());
    for reason in reasons {
        framed_reasons.push(reason.frame()?);
    }
    if framed_reasons.is_empty() {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationIncomplete,
            "authorization.reasonSet",
        )
        .into());
    }
    let mut fields = AuthorizationRecordFields {
        signed_action_bytes: signed_action.payload.clone(),
        action_type: action_name(action.action_type.code()).to_vec(),
        action_code: action.action_type.code(),
        actor_key_id: action.actor.as_bytes().to_vec(),
        agent_run_id: run_vec,
        delegation_id: delegation_id.to_vec(),
        paths: action.scope.paths.clone(),
        input_object_ids: action
            .inputs
            .iter()
            .map(|id| id.digest().to_vec())
            .collect(),
        output_object_ids: action
            .outputs
            .iter()
            .map(|id| id.digest().to_vec())
            .collect(),
        signer_key_id: signer_key,
        signature_algorithm: signed_action.signature.alg().id().to_vec(),
        signature_bytes: signed_action.signature.bytes().to_vec(),
        delegation_bytes,
        decision: match AuthorizationDecision::Allow {
            AuthorizationDecision::Allow => b"allow".to_vec(),
            AuthorizationDecision::Deny => b"deny".to_vec(),
        },
        reason_set: framed_reasons,
        authorization_digest: vec![0; DIGEST_LEN],
    };
    fields.authorization_digest =
        canonical_authorization_digest(&build_authorization_record(fields.clone())?)?.to_vec();
    let snapshot = AuthorizationSnapshot {
        fields,
        signer_status: PccAuthorizationFacts {
            action_signature_valid: true,
            delegation_valid: Some(true),
            decision_allow: true,
        },
    };
    let _ = snapshot.record()?;
    Ok(snapshot)
}
