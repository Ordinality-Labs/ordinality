//! Shared `.ocp` proof envelope assembly and atomic file emission.

use std::path::Path;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::{AgentChangeWarrant, SignedRecord, StoredRecord};
use pqvcs_wire::capsule;
use pqvcs_wire_proofs::change_proof::{
    self, integration_digest, integration_record, DurabilityRecordFields, IntegrationRecordFields,
    ProofEnvelope, ProofRecord, RecordKind,
};

use super::{
    bool_field, bytes_field, capsule_bytes, list_field, uint_field, with_digest, write_atomic,
    ProofCreateArgs, MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
use crate::commands::proof_output;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::proof;
use crate::repo::Repo;

pub(super) fn standalone_publication(
    change_id: &[u8; 48],
    operation_digest: &[u8],
) -> Result<ProofRecord, CliError> {
    let mut standalone = ProofRecord {
        kind: RecordKind::Publication,
        fields: vec![
            bytes_field(1, b"local-ordinal-status".to_vec()),
            bytes_field(2, Vec::new()),
            bytes_field(3, Vec::new()),
            bytes_field(4, Vec::new()),
            bytes_field(5, Vec::new()),
            bytes_field(6, change_id.to_vec()),
            bytes_field(7, vec![0; 48]),
            bytes_field(8, operation_digest.to_vec()),
            bool_field(9, true),
            bytes_field(10, b"published".to_vec()),
            bool_field(11, false),
            bool_field(12, false),
            list_field(13, Vec::new()),
            bytes_field(14, vec![0; 48]),
            bytes_field(15, Vec::new()),
        ],
    };
    let standalone_digest = change_proof::publication_digest(&standalone)
        .map_err(|error| CliError::Proof(error.to_string()))?;
    if let Some(field) = standalone.fields.iter_mut().find(|field| field.id == 14) {
        field.value = change_proof::PccValue::Bytes(standalone_digest.to_vec());
    }
    Ok(standalone)
}

pub(super) struct BuildBundleInput<'a> {
    pub(super) repo: &'a Repo,
    pub(super) args: &'a ProofCreateArgs,
    pub(super) ctx: &'a RunContext,
    pub(super) resolved_output: Option<&'a Path>,
    pub(super) snapshot: &'a proof::ProofSnapshot,
    pub(super) policy: &'a proof::PolicySnapshot,
    pub(super) warrant: &'a proof::WarrantSnapshot,
    pub(super) signed_warrant: Option<&'a SignedRecord<AgentChangeWarrant>>,
    pub(super) warrant_object: Option<&'a ObjectId>,
    pub(super) authorization: &'a proof::AuthorizationSnapshot,
    pub(super) integrated_tree: &'a [u8],
    pub(super) operation_digest: &'a [u8],
    pub(super) save_position: u64,
    pub(super) writer_key_id: &'a [u8],
    pub(super) now: u64,
    pub(super) human: bool,
    pub(super) publication: ProofRecord,
    pub(super) write_warrant_file: bool,
}

pub(super) fn build_and_write_proof_bundle(
    input: BuildBundleInput<'_>,
) -> Result<String, CliError> {
    let BuildBundleInput {
        repo,
        args,
        ctx,
        resolved_output,
        snapshot,
        policy,
        warrant,
        signed_warrant,
        warrant_object,
        authorization,
        integrated_tree,
        operation_digest,
        save_position,
        writer_key_id,
        now,
        human,
        publication,
        write_warrant_file,
    } = input;

    let integrated_tree_vec = integrated_tree.to_vec();
    let unsigned_integration = integration_record(IntegrationRecordFields {
        merge_engine_id: MERGE_ENGINE_ID.to_vec(),
        merge_engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: vec![snapshot.repository.previous_revision.to_vec()],
        base_tree: snapshot.repository.previous_tree.to_vec(),
        main_tree: snapshot.repository.previous_tree.to_vec(),
        source_tree: integrated_tree_vec.clone(),
        conflict_set: Vec::new(),
        integrated_tree: integrated_tree_vec.clone(),
        integrated_result_id: snapshot.proposal.change_id.to_vec(),
        integration_digest: vec![0; 48],
    })
    .map_err(|error| CliError::Proof(error.to_string()))?;
    let integration_fields = IntegrationRecordFields {
        merge_engine_id: MERGE_ENGINE_ID.to_vec(),
        merge_engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: vec![snapshot.repository.previous_revision.to_vec()],
        base_tree: snapshot.repository.previous_tree.to_vec(),
        main_tree: snapshot.repository.previous_tree.to_vec(),
        source_tree: integrated_tree_vec.clone(),
        conflict_set: Vec::new(),
        integrated_tree: integrated_tree_vec.clone(),
        integrated_result_id: snapshot.proposal.change_id.to_vec(),
        integration_digest: integration_digest(&unsigned_integration)
            .map_err(|error| CliError::Proof(error.to_string()))?
            .to_vec(),
    };
    let integration = integration_record(integration_fields)
        .map_err(|error| CliError::Proof(error.to_string()))?;

    let object_ids = snapshot
        .proposal
        .output_object_ids
        .iter()
        .map(|id| id.to_vec())
        .collect::<Vec<_>>();
    let op_reread = change_proof::sha384(operation_digest);
    let mut durability_fields = DurabilityRecordFields {
        operation_id: operation_digest.to_vec(),
        operation_position: save_position,
        object_ids,
        append_operation_id: operation_digest.to_vec(),
        append_journal_sequence: save_position,
        append_reread: op_reread.to_vec(),
        append_status: b"durable".to_vec(),
        generation_writer: change_proof::sha384(writer_key_id).to_vec(),
        generation: save_position,
        fence: save_position,
        compared: true,
        data_sync: true,
        directory_sync: true,
        staged_reread: op_reread.to_vec(),
        published_reread: op_reread.to_vec(),
        durability_digest: vec![0; 48],
    };
    let unsigned_durability = change_proof::durability_record(durability_fields.clone())
        .map_err(|error| CliError::Proof(error.to_string()))?;
    durability_fields.durability_digest = change_proof::durability_digest(&unsigned_durability)
        .map_err(|error| CliError::Proof(error.to_string()))?
        .to_vec();
    let durability = change_proof::durability_record(durability_fields)
        .map_err(|error| CliError::Proof(error.to_string()))?;

    let publication_digest_value = change_proof::publication_digest(&publication)
        .map_err(|error| CliError::Proof(error.to_string()))?;

    let (capsule, manifest, manifest_hash) = capsule_bytes(
        &snapshot.authority.authority_domain,
        &snapshot.repository.repository_id,
        &snapshot.proposal.change_id,
        &integrated_tree_vec
            .try_into()
            .map_err(|_| CliError::Proof("tree digest width".to_owned()))?,
    )?;
    let capsule_digest_value = change_proof::sha384(&capsule);
    let capsule_record = ProofRecord {
        kind: RecordKind::Capsule,
        fields: vec![
            uint_field(1, capsule::KIND_PROVENANCE_RECEIPT),
            bytes_field(2, manifest),
            bytes_field(3, manifest_hash.to_vec()),
            bytes_field(4, capsule),
            bytes_field(5, capsule_digest_value.to_vec()),
            bytes_field(6, b"pqvcs-profile-strict-v1".to_vec()),
        ],
    };

    let (proposal_record, proposal_digest_value) = with_digest(
        RecordKind::Proposal,
        9,
        snapshot
            .proposal
            .record()
            .map_err(|error| CliError::Proof(error.to_string()))?,
    )?;
    let (warrant_record, warrant_digest_value) = with_digest(
        RecordKind::Warrant,
        25,
        warrant
            .record()
            .map_err(|error| CliError::Proof(error.to_string()))?,
    )?;
    let (authorization_record, authorization_digest_value) = with_digest(
        RecordKind::Authorization,
        16,
        authorization
            .record()
            .map_err(|error| CliError::Proof(error.to_string()))?,
    )?;
    let integration_digest_value =
        integration_digest(&integration).map_err(|error| CliError::Proof(error.to_string()))?;
    let durability_digest_value = change_proof::durability_digest(&durability)
        .map_err(|error| CliError::Proof(error.to_string()))?;

    let result = ProofRecord {
        kind: RecordKind::Result,
        fields: vec![
            bool_field(1, true),
            bytes_field(2, b"OK".to_vec()),
            bytes_field(3, Vec::new()),
            list_field(4, Vec::new()),
            bytes_field(5, b"local-ordinal-status".to_vec()),
            bytes_field(6, vec![0; 48]),
            bytes_field(7, proposal_digest_value.to_vec()),
            bytes_field(8, policy.fields.policy_digest.clone()),
            bytes_field(9, warrant_digest_value.to_vec()),
            bytes_field(10, authorization_digest_value.to_vec()),
            bytes_field(11, integration_digest_value.to_vec()),
            bytes_field(12, durability_digest_value.to_vec()),
            bytes_field(13, publication_digest_value.to_vec()),
            bytes_field(14, capsule_digest_value.to_vec()),
        ],
    };
    let mut envelope = ProofEnvelope {
        version: change_proof::ProofVersion::V1,
        records: vec![
            ProofRecord {
                kind: RecordKind::Header,
                fields: vec![
                    bytes_field(1, change_proof::CHANGE_PROOF_SCHEMA.to_vec()),
                    bytes_field(2, change_proof::sha384(operation_digest).to_vec()),
                    bytes_field(3, snapshot.repository.repository_id.to_vec()),
                    uint_field(4, 1),
                    bytes_field(5, b"sha384".to_vec()),
                    bytes_field(6, b"pqvcs-profile-strict-v1".to_vec()),
                    uint_field(7, now),
                    bytes_field(8, b"ord-proof-create".to_vec()),
                ],
            },
            {
                let git = &snapshot.repository.git;
                let usable_git_observation = git.present && !git.ordinal_revision.is_empty();
                change_proof::repository_record(change_proof::RepositoryRecordFields {
                    authority_domain: snapshot.authority.authority_domain.to_vec(),
                    repository_id: snapshot.repository.repository_id.to_vec(),
                    authority_journal_id: snapshot.authority.authority_journal_id.to_vec(),
                    target_log_id: snapshot.authority.target_log_id.to_vec(),
                    previous_revision: snapshot.repository.previous_revision.to_vec(),
                    previous_view: snapshot.repository.previous_view.to_vec(),
                    previous_tree: snapshot.repository.previous_tree.to_vec(),
                    previous_log_position: snapshot.repository.previous_log_position,
                    git_present: usable_git_observation,
                    git_object_format: if usable_git_observation {
                        git.object_format.clone()
                    } else {
                        Vec::new()
                    },
                    git_branch: if usable_git_observation {
                        git.branch.clone()
                    } else {
                        Vec::new()
                    },
                    git_head: if usable_git_observation {
                        git.head.clone()
                    } else {
                        Vec::new()
                    },
                    git_mapping_record: if usable_git_observation {
                        git.mapping_record.clone()
                    } else {
                        vec![0; 48]
                    },
                    git_ordinal_revision: if usable_git_observation {
                        git.ordinal_revision.clone()
                    } else {
                        Vec::new()
                    },
                    git_conversion: if usable_git_observation {
                        git.conversion.clone()
                    } else {
                        Vec::new()
                    },
                })
                .map_err(|error| CliError::Proof(error.to_string()))?
            },
            proposal_record,
            policy
                .record()
                .map_err(|error| CliError::Proof(error.to_string()))?,
            warrant_record,
            authorization_record,
            integration,
            durability,
            publication,
            capsule_record,
            result,
        ],
        transport_digest: [0; 48],
    };
    let provisional =
        change_proof::encode(&envelope).map_err(|error| CliError::Proof(error.to_string()))?;
    let decoded =
        change_proof::decode(&provisional).map_err(|error| CliError::Proof(error.to_string()))?;
    let proof_digest = decoded.transport_digest;
    if let Some(result) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
        && let Some(field) = result.fields.iter_mut().find(|field| field.id == 6)
    {
        field.value = change_proof::PccValue::Bytes(proof_digest.to_vec());
    }
    let envelope_bytes =
        change_proof::encode(&envelope).map_err(|error| CliError::Proof(error.to_string()))?;
    let default_relative_proof_path = format!(".ord/proofs/{}.ocp", hex::encode(proof_digest));
    let proof_path = resolved_output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo.root().join(&default_relative_proof_path));
    write_atomic(&proof_path, &envelope_bytes, false)?;
    if write_warrant_file {
        let warrant_file = warrant_object.map(|object| {
            repo.root()
                .join(".ord")
                .join("proofs")
                .join("warrants")
                .join(format!("{}.acw", hex::encode(object.digest())))
        });
        if let (Some(signed_warrant), Some(warrant_path)) = (signed_warrant, &warrant_file) {
            let stored_warrant = StoredRecord::from_signed(signed_warrant).encode()?;
            write_atomic(warrant_path, &stored_warrant, true)?;
        }
    }
    let reported_proof_path = args.output.as_ref().map_or_else(
        || default_relative_proof_path.clone(),
        |path| path.display().to_string(),
    );
    if ctx.is_json() {
        Ok(proof_output::format_create_accepted(
            &proof_output::CreateAcceptedSummary {
                human,
                warrant_id: &warrant.fields.warrant_id,
                warrant_digest: warrant_object.map(ObjectId::digest),
                reported_proof_path: &reported_proof_path,
                proof_digest: &proof_digest,
                capsule_digest: &capsule_digest_value,
                operation_digest,
                save_position,
                repository: &snapshot.repository,
                policy,
            },
        ))
    } else {
        let s = ctx.presentation().style();
        let p = crate::display::escape(proof_path.as_os_str().as_encoded_bytes());
        Ok(format!("{} {}\n", s.ok("proof"), s.path(&p)))
    }
}
