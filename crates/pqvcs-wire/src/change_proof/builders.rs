use crate::rec_codec::put_b;

use super::codec::validate_record;
use super::digests::{digest_preimage, digest_preimage_filtered};
use super::{
    domain_digest, refusal, Digest384, DigestDomain, PccDurabilityFacts, PccField,
    PccPublicationFacts, PccRefusal, PccValue, ProofRecord, ProofVersion, RecordKind, RefusalCode,
    A_ACTION_TYPE, A_AGENT_RUN_ID, A_DECISION, A_DELEGATION_BYTES, A_DELEGATION_ID, A_DIGEST,
    D_APPEND_OPERATION_ID, D_DIGEST, D_OPERATION_ID, I_BASE_TREE, I_DIGEST, I_INTEGRATED_RESULT_ID,
    I_INTEGRATED_TREE, POLICY_BYTES, POLICY_DIGEST, POLICY_EPOCH, PUB_DIGEST, PUB_MAPPING_RECORD,
    PUB_ORDINAL_HEAD, P_AGENT_RUN_ID, P_CHANGE_ID, P_DELEGATION_ID, P_DIGEST, P_INPUT_OBJECTS,
    P_OUTPUT_OBJECTS, P_PATHS, R_GIT_MAPPING, R_GIT_ORDINAL_REVISION, R_GIT_PRESENT,
    R_PREVIOUS_REVISION, R_PREVIOUS_TREE, R_REPOSITORY_ID, W_ACTION, W_DELEGATION_ID, W_DIGEST,
    W_EXPIRY, W_ID, W_NOT_BEFORE, W_PATHS, W_POLICY_DIGEST, W_POLICY_EPOCH, W_PRESENT,
    W_PREVIOUS_REVISION, W_PREVIOUS_TREE, W_PROPOSAL_DIGEST, W_REPOSITORY_ID, W_RUN_ID, W_SCHEMA,
    W_USE_KEY,
};

/// Logical repository-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryRecordFields {
    /// Authority domain identifier.
    pub authority_domain: Vec<u8>,
    /// Repository identifier.
    pub repository_id: Vec<u8>,
    /// Authority journal identifier.
    pub authority_journal_id: Vec<u8>,
    /// Target log identifier.
    pub target_log_id: Vec<u8>,
    /// Previous authoritative revision object digest.
    pub previous_revision: Vec<u8>,
    /// Previous authoritative view object digest.
    pub previous_view: Vec<u8>,
    /// Previous authoritative root tree object digest.
    pub previous_tree: Vec<u8>,
    /// Zero-based position of the previous authoritative operation.
    pub previous_log_position: u64,
    /// Whether a colocated Git observation is present.
    pub git_present: bool,
    /// Observed Git object-format name, or empty when absent.
    pub git_object_format: Vec<u8>,
    /// Observed full Git branch ref, or empty for detached or absent Git.
    pub git_branch: Vec<u8>,
    /// Observed Git head object bytes, or empty for unborn or absent Git.
    pub git_head: Vec<u8>,
    /// Latest Git mapping record object digest, or empty when absent.
    pub git_mapping_record: Vec<u8>,
    /// Ordinality revision mapped to the observed Git head, or empty when unmapped or absent.
    pub git_ordinal_revision: Vec<u8>,
    /// Git conversion settings identifier, or empty when absent.
    pub git_conversion: Vec<u8>,
}

/// Logical proposal-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalRecordFields {
    /// Proposed change object digest.
    pub change_id: Vec<u8>,
    /// Proposed change parent object digests.
    pub parent_ids: Vec<Vec<u8>>,
    /// Byte-wise sorted unique repository-relative paths.
    pub paths: Vec<Vec<u8>>,
    /// Input object digests in byte-wise canonical order.
    pub input_object_ids: Vec<Vec<u8>>,
    /// Output object digests in byte-wise canonical order.
    pub output_object_ids: Vec<Vec<u8>>,
    /// SHA-384 digest of the supplied intent bytes.
    pub intent_digest: Vec<u8>,
    /// Agent run identifier, empty for a person.
    pub agent_run_id: Vec<u8>,
    /// Delegation entry digest, or the 48-byte zero digest for a person.
    pub delegation_id: Vec<u8>,
    /// Canonical proposal digest. Supply zero bytes to compute it, then rebuild.
    pub proposal_digest: Vec<u8>,
}

fn bytes_field_value(id: u64, bytes: Vec<u8>) -> PccField {
    PccField {
        id,
        value: PccValue::Bytes(bytes),
    }
}

fn list_field_value(id: u64, items: Vec<Vec<u8>>) -> PccField {
    PccField {
        id,
        value: PccValue::BytesList(items),
    }
}

fn validate_constructed(record: ProofRecord) -> Result<ProofRecord, PccRefusal> {
    validate_record(&record, ProofVersion::V1)?;
    Ok(record)
}

/// Builds and validates the canonical repository record from logical fields.
pub fn repository_record(fields: RepositoryRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Repository,
        fields: vec![
            bytes_field_value(1, fields.authority_domain),
            bytes_field_value(R_REPOSITORY_ID, fields.repository_id),
            bytes_field_value(3, fields.authority_journal_id),
            bytes_field_value(4, fields.target_log_id),
            bytes_field_value(R_PREVIOUS_REVISION, fields.previous_revision),
            bytes_field_value(6, fields.previous_view),
            bytes_field_value(R_PREVIOUS_TREE, fields.previous_tree),
            PccField {
                id: 8,
                value: PccValue::Uint(fields.previous_log_position),
            },
            PccField {
                id: R_GIT_PRESENT,
                value: PccValue::Bool(fields.git_present),
            },
            bytes_field_value(10, fields.git_object_format),
            bytes_field_value(11, fields.git_branch),
            bytes_field_value(12, fields.git_head),
            bytes_field_value(R_GIT_MAPPING, fields.git_mapping_record),
            bytes_field_value(R_GIT_ORDINAL_REVISION, fields.git_ordinal_revision),
            bytes_field_value(15, fields.git_conversion),
        ],
    })
}

/// Builds and validates the canonical proposal record from logical fields.
pub fn proposal_record(fields: ProposalRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Proposal,
        fields: vec![
            bytes_field_value(P_CHANGE_ID, fields.change_id),
            list_field_value(2, fields.parent_ids),
            list_field_value(P_PATHS, fields.paths),
            list_field_value(P_INPUT_OBJECTS, fields.input_object_ids),
            list_field_value(P_OUTPUT_OBJECTS, fields.output_object_ids),
            bytes_field_value(6, fields.intent_digest),
            bytes_field_value(P_AGENT_RUN_ID, fields.agent_run_id),
            bytes_field_value(P_DELEGATION_ID, fields.delegation_id),
            bytes_field_value(P_DIGEST, fields.proposal_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of a proposal record.
pub fn proposal_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Proposal {
        return Err(refusal(RefusalCode::PccNoncanonical, "proposal"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage(record, P_DIGEST)?;
    Ok(domain_digest(DigestDomain::Proposal, &preimage))
}

/// Computes the canonical domain-separated digest of exact canonical policy bytes.
pub fn canonical_policy_digest(policy_bytes: &[u8]) -> Digest384 {
    domain_digest(DigestDomain::Policy, policy_bytes)
}

/// Logical policy-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRecordFields {
    /// Policy identifier.
    pub policy_id: Vec<u8>,
    /// Policy epoch.
    pub epoch: u64,
    /// Policy version within its epoch.
    pub version: u64,
    /// Exact canonical policy bytes, or empty when evidence is object-backed.
    pub bytes: Vec<u8>,
    /// Content-addressed retained policy evidence object, or empty when inline.
    pub evidence_object_id: Vec<u8>,
    /// Canonical machine-readable per-rule decision frames.
    pub rule_decisions: Vec<Vec<u8>>,
    /// Canonical domain-separated policy digest. Supply zero bytes to compute it, then rebuild.
    pub policy_digest: Vec<u8>,
}

/// Builds and validates the canonical policy record from logical fields.
pub fn policy_record(fields: PolicyRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Policy,
        fields: vec![
            bytes_field_value(1, fields.policy_id),
            PccField {
                id: POLICY_EPOCH,
                value: PccValue::Uint(fields.epoch),
            },
            PccField {
                id: 3,
                value: PccValue::Uint(fields.version),
            },
            bytes_field_value(POLICY_BYTES, fields.bytes),
            bytes_field_value(5, fields.evidence_object_id),
            list_field_value(6, fields.rule_decisions),
            bytes_field_value(POLICY_DIGEST, fields.policy_digest),
        ],
    })
}

/// Logical warrant-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantRecordFields {
    /// Whether an agent-change warrant is present.
    pub present: bool,
    /// Warrant schema identifier, empty when absent.
    pub schema: Vec<u8>,
    /// Raw warrant identifier digest.
    pub warrant_id: Vec<u8>,
    /// Warrant nonce.
    pub nonce: Vec<u8>,
    /// Repository identifier.
    pub repository_id: Vec<u8>,
    /// Branch or target bytes.
    pub branch_or_target: Vec<u8>,
    /// Agent run identifier.
    pub run_id: Vec<u8>,
    /// Raw delegation entry digest.
    pub delegation_id: Vec<u8>,
    /// Agent key identifier.
    pub agent_key_id: Vec<u8>,
    /// Delegator device key identifier.
    pub delegator_key_id: Vec<u8>,
    /// Action type name bytes.
    pub action: Vec<u8>,
    /// Stable action code.
    pub action_code: u64,
    /// Exact warranted paths.
    pub paths: Vec<Vec<u8>>,
    /// Previous authoritative revision digest.
    pub previous_revision: Vec<u8>,
    /// Previous authoritative tree digest.
    pub previous_tree: Vec<u8>,
    /// Canonical proposal digest.
    pub proposal_digest: Vec<u8>,
    /// Canonical policy digest.
    pub policy_digest: Vec<u8>,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Inclusive warrant not-before time.
    pub not_before: u64,
    /// Inclusive warrant expiry time.
    pub expiry: u64,
    /// Maximum one-use window.
    pub maximum_one_use_window: u64,
    /// One-use key digest.
    pub use_key_id: Vec<u8>,
    /// Canonical signed ACW payload bytes. Excluded from the warrant digest.
    pub signed_acw_bytes: Vec<u8>,
    /// Device signature bytes. Excluded from the warrant digest.
    pub device_signature_bytes: Vec<u8>,
    /// Canonical domain-separated warrant digest. Supply zero bytes to compute it, then rebuild.
    pub warrant_digest: Vec<u8>,
}

/// Builds and validates the canonical warrant record from logical fields.
pub fn warrant_record(fields: WarrantRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Warrant,
        fields: vec![
            PccField {
                id: W_PRESENT,
                value: PccValue::Bool(fields.present),
            },
            bytes_field_value(W_SCHEMA, fields.schema),
            bytes_field_value(W_ID, fields.warrant_id),
            bytes_field_value(4, fields.nonce),
            bytes_field_value(W_REPOSITORY_ID, fields.repository_id),
            bytes_field_value(6, fields.branch_or_target),
            bytes_field_value(W_RUN_ID, fields.run_id),
            bytes_field_value(W_DELEGATION_ID, fields.delegation_id),
            bytes_field_value(9, fields.agent_key_id),
            bytes_field_value(10, fields.delegator_key_id),
            bytes_field_value(W_ACTION, fields.action),
            PccField {
                id: 12,
                value: PccValue::Uint(fields.action_code),
            },
            list_field_value(W_PATHS, fields.paths),
            bytes_field_value(W_PREVIOUS_REVISION, fields.previous_revision),
            bytes_field_value(W_PREVIOUS_TREE, fields.previous_tree),
            bytes_field_value(W_PROPOSAL_DIGEST, fields.proposal_digest),
            bytes_field_value(W_POLICY_DIGEST, fields.policy_digest),
            PccField {
                id: W_POLICY_EPOCH,
                value: PccValue::Uint(fields.policy_epoch),
            },
            PccField {
                id: W_NOT_BEFORE,
                value: PccValue::Uint(fields.not_before),
            },
            PccField {
                id: W_EXPIRY,
                value: PccValue::Uint(fields.expiry),
            },
            PccField {
                id: 21,
                value: PccValue::Uint(fields.maximum_one_use_window),
            },
            bytes_field_value(W_USE_KEY, fields.use_key_id),
            bytes_field_value(23, fields.signed_acw_bytes),
            bytes_field_value(24, fields.device_signature_bytes),
            bytes_field_value(W_DIGEST, fields.warrant_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of a warrant record.
pub fn warrant_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Warrant {
        return Err(refusal(RefusalCode::PccNoncanonical, "warrant"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage_filtered(record, &[23, 24, W_DIGEST])?;
    Ok(domain_digest(DigestDomain::Warrant, &preimage))
}

/// Logical authorization-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRecordFields {
    /// Canonical signed `ActionRecord` payload bytes.
    pub signed_action_bytes: Vec<u8>,
    /// Action type name bytes.
    pub action_type: Vec<u8>,
    /// Stable action code.
    pub action_code: u64,
    /// Actor key identifier.
    pub actor_key_id: Vec<u8>,
    /// Agent run identifier, empty for a person.
    pub agent_run_id: Vec<u8>,
    /// Raw delegation entry digest, zero-filled for a person.
    pub delegation_id: Vec<u8>,
    /// Exact action paths.
    pub paths: Vec<Vec<u8>>,
    /// Exact action input object digests.
    pub input_object_ids: Vec<Vec<u8>>,
    /// Exact action output object digests.
    pub output_object_ids: Vec<Vec<u8>>,
    /// Key identifier of the action signer.
    pub signer_key_id: Vec<u8>,
    /// Signature algorithm identifier.
    pub signature_algorithm: Vec<u8>,
    /// Signature bytes.
    pub signature_bytes: Vec<u8>,
    /// Exact stored delegation bytes, empty for a person.
    pub delegation_bytes: Vec<u8>,
    /// Machine-readable authorization decision bytes.
    pub decision: Vec<u8>,
    /// Canonical machine-readable reason frames.
    pub reason_set: Vec<Vec<u8>>,
    /// Canonical domain-separated authorization digest. Supply zero bytes to compute it, then rebuild.
    pub authorization_digest: Vec<u8>,
}

/// Builds and validates the canonical authorization record from logical fields.
pub fn authorization_record(fields: AuthorizationRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Authorization,
        fields: vec![
            bytes_field_value(1, fields.signed_action_bytes),
            bytes_field_value(A_ACTION_TYPE, fields.action_type),
            PccField {
                id: 3,
                value: PccValue::Uint(fields.action_code),
            },
            bytes_field_value(4, fields.actor_key_id),
            bytes_field_value(A_AGENT_RUN_ID, fields.agent_run_id),
            bytes_field_value(A_DELEGATION_ID, fields.delegation_id),
            list_field_value(7, fields.paths),
            list_field_value(8, fields.input_object_ids),
            list_field_value(9, fields.output_object_ids),
            bytes_field_value(10, fields.signer_key_id),
            bytes_field_value(11, fields.signature_algorithm),
            bytes_field_value(12, fields.signature_bytes),
            bytes_field_value(A_DELEGATION_BYTES, fields.delegation_bytes),
            bytes_field_value(A_DECISION, fields.decision),
            list_field_value(15, fields.reason_set),
            bytes_field_value(A_DIGEST, fields.authorization_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of an authorization record.
pub fn authorization_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Authorization {
        return Err(refusal(RefusalCode::PccNoncanonical, "authorization"));
    }
    validate_record(record, ProofVersion::V1)?;
    let mut preimage = Vec::new();
    for (id, field) in [
        (1, "authorization.signedActionBytes"),
        (A_DELEGATION_ID, "authorization.delegationId"),
        (A_DELEGATION_BYTES, "authorization.delegationBytes"),
    ] {
        let bytes = record
            .bytes(id)
            .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))?;
        put_b(&mut preimage, bytes).map_err(|_| refusal(RefusalCode::PccResourceLimit, field))?;
    }
    Ok(domain_digest(DigestDomain::Authorization, &preimage))
}

/// Logical integration-record fields in the canonical M5-1.2 schema.
///
/// Tree and entry identifiers are raw SHA-384 object digest bytes.  The
/// conflict set carries canonical conflict-evidence byte strings; accepted
/// proof-carrying changes must have an empty set because a conflict is a hard
/// refusal rather than an accepted result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationRecordFields {
    /// Exact deterministic merge engine identifier.
    pub merge_engine_id: Vec<u8>,
    /// Exact deterministic merge engine version.
    pub merge_engine_version: u64,
    /// Byte-wise sorted unique maximal base entry identifiers used by the merge.
    pub maximal_bases: Vec<Vec<u8>>,
    /// Root tree object digest at the sole accepted maximal base.
    pub base_tree: Vec<u8>,
    /// Root tree object digest at actual main before integration.
    pub main_tree: Vec<u8>,
    /// Root tree object digest of the source input before integration.
    pub source_tree: Vec<u8>,
    /// Canonical conflict evidence. Accepted integration requires an empty list.
    pub conflict_set: Vec<Vec<u8>>,
    /// Root tree object digest of the complete integrated result.
    pub integrated_tree: Vec<u8>,
    /// Integrated change/result object digest.
    pub integrated_result_id: Vec<u8>,
    /// Canonical integration digest. Supply zero bytes to compute it, then rebuild.
    pub integration_digest: Vec<u8>,
}

/// Builds and validates the canonical integration record from logical fields.
pub fn integration_record(fields: IntegrationRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Integration,
        fields: vec![
            bytes_field_value(1, fields.merge_engine_id),
            PccField {
                id: 2,
                value: PccValue::Uint(fields.merge_engine_version),
            },
            list_field_value(3, fields.maximal_bases),
            bytes_field_value(I_BASE_TREE, fields.base_tree),
            bytes_field_value(5, fields.main_tree),
            bytes_field_value(6, fields.source_tree),
            list_field_value(7, fields.conflict_set),
            bytes_field_value(I_INTEGRATED_TREE, fields.integrated_tree),
            bytes_field_value(I_INTEGRATED_RESULT_ID, fields.integrated_result_id),
            bytes_field_value(I_DIGEST, fields.integration_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of an integration record.
pub fn integration_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Integration {
        return Err(refusal(RefusalCode::PccNoncanonical, "integration"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage(record, I_DIGEST)?;
    Ok(domain_digest(DigestDomain::Integration, &preimage))
}

/// Logical durability-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurabilityRecordFields {
    /// Accepted operation identifier.
    pub operation_id: Vec<u8>,
    /// Operation position in the owning journal.
    pub operation_position: u64,
    /// Immutable object identifiers written for the operation, in canonical order.
    pub object_ids: Vec<Vec<u8>>,
    /// Operation identifier reread from the durable append receipt.
    pub append_operation_id: Vec<u8>,
    /// Journal sequence reread from the durable append receipt.
    pub append_journal_sequence: u64,
    /// Digest of the independently reread append bytes.
    pub append_reread: Vec<u8>,
    /// Owning storage adapter's append status bytes.
    pub append_status: Vec<u8>,
    /// Fixed-width writer identity captured with the generation/fence receipt.
    pub generation_writer: Vec<u8>,
    /// Compare-and-publish generation returned by storage.
    pub generation: u64,
    /// Compare-and-publish fence returned by storage.
    pub fence: u64,
    /// Whether generation and fence comparisons were performed before publication.
    pub compared: bool,
    /// Whether all pre-publication data writes completed and were reread.
    pub data_sync: bool,
    /// Whether required directory synchronization completed.
    pub directory_sync: bool,
    /// Digest of the independently reread staged acceptance bytes.
    pub staged_reread: Vec<u8>,
    /// Digest of the independently reread published acceptance bytes.
    pub published_reread: Vec<u8>,
    /// Canonical durability digest. Supply zero bytes to compute it, then rebuild.
    pub durability_digest: Vec<u8>,
}

impl DurabilityRecordFields {
    /// Copies typed durability facts into canonical record fields, dropping the
    /// local outcome because the outcome is evaluator input rather than wire data.
    pub fn from_facts(facts: &PccDurabilityFacts, durability_digest: Vec<u8>) -> Self {
        Self {
            operation_id: facts.operation_id.clone(),
            operation_position: facts.operation_position,
            object_ids: facts.object_ids.clone(),
            append_operation_id: facts.append_operation_id.clone(),
            append_journal_sequence: facts.append_journal_sequence,
            append_reread: facts.append_reread.clone(),
            append_status: facts.append_status.clone(),
            generation_writer: facts.generation_writer.clone(),
            generation: facts.generation,
            fence: facts.fence,
            compared: facts.compared,
            data_sync: facts.data_sync,
            directory_sync: facts.directory_sync,
            staged_reread: facts.staged_reread.clone(),
            published_reread: facts.published_reread.clone(),
            durability_digest,
        }
    }
}

/// Builds and validates the canonical durability record from logical fields.
pub fn durability_record(fields: DurabilityRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Durability,
        fields: vec![
            bytes_field_value(D_OPERATION_ID, fields.operation_id),
            PccField {
                id: 2,
                value: PccValue::Uint(fields.operation_position),
            },
            list_field_value(3, fields.object_ids),
            bytes_field_value(D_APPEND_OPERATION_ID, fields.append_operation_id),
            PccField {
                id: 5,
                value: PccValue::Uint(fields.append_journal_sequence),
            },
            bytes_field_value(6, fields.append_reread),
            bytes_field_value(7, fields.append_status),
            bytes_field_value(8, fields.generation_writer),
            PccField {
                id: 9,
                value: PccValue::Uint(fields.generation),
            },
            PccField {
                id: 10,
                value: PccValue::Uint(fields.fence),
            },
            PccField {
                id: 11,
                value: PccValue::Bool(fields.compared),
            },
            PccField {
                id: 12,
                value: PccValue::Bool(fields.data_sync),
            },
            PccField {
                id: 13,
                value: PccValue::Bool(fields.directory_sync),
            },
            bytes_field_value(14, fields.staged_reread),
            bytes_field_value(15, fields.published_reread),
            bytes_field_value(D_DIGEST, fields.durability_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of a durability record.
pub fn durability_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Durability {
        return Err(refusal(RefusalCode::PccNoncanonical, "durability"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage(record, D_DIGEST)?;
    Ok(domain_digest(DigestDomain::Durability, &preimage))
}

/// Logical publication-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationRecordFields {
    /// Publication kind.
    pub kind: Vec<u8>,
    /// Target reference or local-head path.
    pub target_ref: Vec<u8>,
    /// Observed pre-publication Git head, empty when not applicable.
    pub before_git_head: Vec<u8>,
    /// Published Git commit, empty when not applicable.
    pub after_git_commit: Vec<u8>,
    /// Published Git tree, empty when not applicable.
    pub git_tree: Vec<u8>,
    /// Accepted Ordinality head/result.
    pub ordinal_head: Vec<u8>,
    /// Ordinality-to-Git mapping record identifier.
    pub mapping_record: Vec<u8>,
    /// Exact publication receipt evidence.
    pub publication_receipt: Vec<u8>,
    /// Whether the publication was independently reread.
    pub publication_reread: bool,
    /// Stable publication status token.
    pub publication_status: Vec<u8>,
    /// Whether policy requires witness evidence.
    pub witness_required: bool,
    /// Whether policy requires strict-witness evidence.
    pub strict_witness_required: bool,
    /// Portable witness evidence results.
    pub witness_results: Vec<Vec<u8>>,
    /// Canonical publication digest. Supply zero bytes to compute it, then rebuild.
    pub publication_digest: Vec<u8>,
    /// Exact canonical witness-intake reconciliation state/evidence bytes.
    pub witness_intake_reconciliation: Vec<u8>,
}

impl PublicationRecordFields {
    /// Copies typed publication facts into canonical record fields, dropping the
    /// local outcome because the outcome is evaluator input rather than wire data.
    pub fn from_facts(facts: &PccPublicationFacts, publication_digest: Vec<u8>) -> Self {
        Self {
            kind: facts.kind.clone(),
            target_ref: facts.target_ref.clone(),
            before_git_head: facts.before_git_head.clone(),
            after_git_commit: facts.after_git_commit.clone(),
            git_tree: facts.git_tree.clone(),
            ordinal_head: facts.ordinal_head.clone(),
            mapping_record: facts.mapping_record.clone(),
            publication_receipt: facts.publication_receipt.clone(),
            publication_reread: facts.publication_reread,
            publication_status: facts.publication_status.clone(),
            witness_required: facts.witness_required,
            strict_witness_required: facts.strict_witness_required,
            witness_results: facts.witness_results.clone(),
            publication_digest,
            witness_intake_reconciliation: facts.witness_intake_reconciliation_evidence.clone(),
        }
    }
}

/// Builds and validates the canonical publication record from logical fields.
pub fn publication_record(fields: PublicationRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Publication,
        fields: vec![
            bytes_field_value(1, fields.kind),
            bytes_field_value(2, fields.target_ref),
            bytes_field_value(3, fields.before_git_head),
            bytes_field_value(4, fields.after_git_commit),
            bytes_field_value(5, fields.git_tree),
            bytes_field_value(PUB_ORDINAL_HEAD, fields.ordinal_head),
            bytes_field_value(PUB_MAPPING_RECORD, fields.mapping_record),
            bytes_field_value(8, fields.publication_receipt),
            PccField {
                id: 9,
                value: PccValue::Bool(fields.publication_reread),
            },
            bytes_field_value(10, fields.publication_status),
            PccField {
                id: 11,
                value: PccValue::Bool(fields.witness_required),
            },
            PccField {
                id: 12,
                value: PccValue::Bool(fields.strict_witness_required),
            },
            list_field_value(13, fields.witness_results),
            bytes_field_value(PUB_DIGEST, fields.publication_digest),
            bytes_field_value(15, fields.witness_intake_reconciliation),
        ],
    })
}

/// Computes the canonical domain-separated digest of a publication record.
pub fn publication_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Publication {
        return Err(refusal(RefusalCode::PccNoncanonical, "publication"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage(record, PUB_DIGEST)?;
    Ok(domain_digest(DigestDomain::Publication, &preimage))
}
