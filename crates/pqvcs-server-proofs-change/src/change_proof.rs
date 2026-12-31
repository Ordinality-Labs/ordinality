//! Server-side Proof-Carrying Change assembly, integration capture, and
//! composed M4/M5 decision evaluation.

pub use pqvcs_wire_proofs::change_proof::{
    authorization_digest, authorization_record, bool_field, bytes_field, canonical_digest_preimage,
    canonical_envelope_prefix, canonical_policy_digest, check_witness_intake_reconciliation,
    checked_object_closure_roots, compute_evidence_digest, decode, decode_with_work_limit,
    domain_digest, durability_digest, durability_record, encode, encode_record_body, evaluate,
    evaluate_at, evaluate_at_with_objects, evaluate_at_with_objects_and_witness, evaluate_decoded,
    evaluate_decoded_verified_with_objects, evaluate_decoded_with_witness, evaluate_inner_impl,
    evaluate_inner_impl_with_witness, evaluate_verified, evaluate_verified_with_objects,
    explicit_human_warrant_absence, first_uncovered_sorted, integration_digest, integration_record,
    is_strictly_ascending, list_field, missing_dependencies, object_closure_roots, policy_record,
    projected_envelope_digest, proposal_digest, proposal_record, publication_digest,
    publication_record, recompute_proof_digests, record_field, refusal, repository_record, sha384,
    stored_digest, uint_field, use_key, verify_envelope_cryptography, warrant_digest,
    warrant_record, AcceptedProof, AuthorizationRecordFields, DefaultProofSignatureVerifier,
    Digest384, DigestDomain, DurabilityRecordFields, EvalFailure, FieldSpec, IncompleteProof,
    IntegrationRecordFields, MissingDependency, PccAuthorizationFacts, PccDecision,
    PccDecisionOutcome, PccDurabilityFacts, PccDurabilityOutcome, PccEvidenceCategory, PccField,
    PccPublicationFacts, PccPublicationOutcome, PccRefusal, PccValue, PccWarrantDecision,
    PolicyRecordFields, ProofDigests, ProofEnvelope, ProofRecord, ProofSignatureVerifier,
    ProofTrustAnchors, ProofVerdict, ProofVersion, ProposalRecordFields, PublicationRecordFields,
    RecordKind, RefusalCode, RepositoryRecordFields, SignatureVerificationRefusal,
    SignatureVerificationRequest, TrustedProofKey, ValueKind, WarrantRecordFields,
    AGENT_CHANGE_WARRANT_SCHEMA, A_ACTION_TYPE, A_AGENT_RUN_ID, A_DECISION, A_DELEGATION_BYTES,
    A_DELEGATION_ID, A_DIGEST, CHANGE_PROOF_SCHEMA, CHANGE_PROOF_SCHEMA_V2, CHANGE_PROOF_TAG,
    CHANGE_PROOF_TAG_V2, C_BYTES, C_CAPSULE_DIGEST, C_KIND, C_REQUESTED_PROFILE, DURABILITY_FIELDS,
    D_APPEND_OPERATION_ID, D_DIGEST, D_OPERATION_ID, H_FORMAT, H_HASH_ALGORITHM, H_PROFILE,
    H_REPOSITORY_ID, H_SCHEMA, I_BASE_TREE, I_DIGEST, I_INTEGRATED_RESULT_ID, I_INTEGRATED_TREE,
    PCC_MAX_BYTES, PCC_MAX_FRAMED_ITEMS, PCC_MAX_OBJECTS, PCC_MAX_PATHS, PCC_MAX_PROOF_WORK,
    PCC_RECORD_COUNT, PCC_V2_MAX_BYTES, POLICY_BYTES, POLICY_DIGEST, POLICY_EPOCH,
    PUBLICATION_FIELDS, PUB_DIGEST, PUB_MAPPING_RECORD, PUB_ORDINAL_HEAD, P_AGENT_RUN_ID,
    P_CHANGE_ID, P_DELEGATION_ID, P_DIGEST, P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, P_PATHS,
    REPOSITORY_FIELDS, R_GIT_MAPPING, R_GIT_ORDINAL_REVISION, R_GIT_PRESENT, R_PREVIOUS_REVISION,
    R_PREVIOUS_TREE, R_REPOSITORY_ID, STRICT_PROFILE, W_ACTION, W_DELEGATION_ID, W_DIGEST,
    W_EXPIRY, W_ID, W_NOT_BEFORE, W_PATHS, W_POLICY_DIGEST, W_POLICY_EPOCH, W_PRESENT,
    W_PREVIOUS_REVISION, W_PREVIOUS_TREE, W_PROPOSAL_DIGEST, W_REPOSITORY_ID, W_RUN_ID, W_SCHEMA,
    W_USE_KEY,
};

mod checks;
mod evaluate;
mod integration;

pub use checks::check_integration_facts;
pub use evaluate::{evaluate_pcc, fixed16, PccEvaluation, PccEvaluationInput};
pub use integration::{
    capture_integration, CapturedIntegration, IntegrationCaptureInput, IntegrationCaptureRefusal,
    IntegrationConflictContext, IntegrationTreeHash, PccIntegrationEvaluation, PccPolicyEvaluation,
};
