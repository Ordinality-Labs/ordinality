//! `pqvcs/change-proof/v1`: the sans-I/O Proof-Carrying Change envelope.
//!
//! This module fixes the Wave 1 envelope model before any transport or store
//! exists.  The canonical byte form is deliberately small and closed:
//!
//! ```text
//! envelope = tag || N(11) || record[1] || ... || record[11] || K(transportDigest)
//! record   = B( U(recordKind) || B(fieldSet) )
//! fieldSet = N(fieldCount) || field[1] || ... || field[n]
//! field    = U(fieldId) || U(valueType) || B(valuePayload)
//! ```
//!
//! Record kinds are exactly header, repository, proposal, policy, warrant,
//! authorization, integration, durability, publication, capsule and result, in
//! that order.  Field identifiers form a closed schema per record and are
//! strictly ascending.  Integers are fixed-width big-endian values, lists have
//! fixed-width counts, path lists use the W3 repository-relative grammar, and
//! byte-wise list ordering is strict.  Unknown fields, missing fields, field
//! reordering, truncation and trailing bytes are therefore structural refusals
//! that occur before any semantic predicate is evaluated.  The trailing
//! transport digest is SHA-384 over the canonical evidence-bearing prefix
//! (records 1 through 10).  The result record is a producer projection outside
//! that digest root so it can carry the envelope digest without a circular
//! definition, and it is never verification authority.
//!
//! The M5 diagnostic JSON fixtures are projections of this logical shape; they
//! are never accepted as canonical proof bytes.  Warrant semantics whose
//! enforcement belongs to M5-1.3 (cryptographic signature verification,
//! delegation replay, and one-use consumption) are represented here as typed
//! evidence fields and stable refusal codes, but are not implemented by this
//! module.

mod builders;
mod closure_extract;
mod codec;
mod dependencies;
mod digests;
mod evaluate;
mod evaluate_api;
mod object_lookup;
mod refusal;
mod schema;
mod types;

pub use crate::change_proof_verify::{
    evaluate_decoded_verified_with_object_lookup_and_times, evaluate_decoded_verified_with_objects,
    evaluate_decoded_verified_with_objects_at_times, evaluate_verified,
    evaluate_verified_with_objects, verify_envelope_cryptography, DefaultProofSignatureVerifier,
    ProofSignatureVerifier, ProofTrustAnchors, SignatureVerificationRefusal,
    SignatureVerificationRequest, TrustedProofKey,
};
pub use crate::offline_bundle::change_proof_bundle_read_count;
pub use pqvcs_wire::digest::{canonical_policy_digest, sha384, Digest384};

pub use builders::{
    authorization_digest, authorization_record, durability_digest, durability_record,
    integration_digest, integration_record, policy_record, proposal_digest, proposal_record,
    publication_digest, publication_record, repository_record, warrant_digest, warrant_record,
    AuthorizationRecordFields, DurabilityRecordFields, IntegrationRecordFields, PolicyRecordFields,
    ProposalRecordFields, PublicationRecordFields, RepositoryRecordFields, WarrantRecordFields,
};
pub use closure_extract::extract_checked_object_closure_roots;
pub use codec::{
    bool_field, bytes_field, change_proof_envelope_decode_count, decode, decode_with_work_limit,
    decode_with_work_limit_and_digests, encode, encode_record_body, list_field, record_field,
    uint_field, DecodedEnvelopeWithDigests,
};
pub use dependencies::{
    checked_object_closure_roots, missing_dependencies, missing_dependencies_with_capsule_index,
    object_closure_roots,
};
pub(crate) use digests::check_protected_v2_witness_time;
pub use digests::{
    canonical_digest_preimage, canonical_envelope_prefix, check_witness_intake_reconciliation,
    compute_evidence_digest, projected_envelope_digest, projected_envelope_digest_count,
    recompute_proof_digests, stored_digest, use_key,
};
pub(crate) use evaluate_api::evaluate_decoded_with_object_lookup;
pub use evaluate_api::{
    evaluate, evaluate_at, evaluate_at_with_objects, evaluate_at_with_objects_and_witness,
    evaluate_decoded, evaluate_decoded_with_witness, evaluate_inner_impl,
    explicit_human_warrant_absence, first_uncovered_sorted, is_strictly_ascending, EvalFailure,
};
pub use object_lookup::ObjectLookup;
pub use refusal::{PccRefusal, RefusalCode};
pub use schema::{
    refusal, FieldSpec, A_ACTION_TYPE, A_AGENT_RUN_ID, A_DECISION, A_DELEGATION_BYTES,
    A_DELEGATION_ID, A_DIGEST, C_BYTES, C_CAPSULE_DIGEST, C_KIND, C_REQUESTED_PROFILE,
    DURABILITY_FIELDS, D_APPEND_OPERATION_ID, D_DIGEST, D_OPERATION_ID, H_FORMAT, H_HASH_ALGORITHM,
    H_PROFILE, H_REPOSITORY_ID, H_SCHEMA, I_BASE_TREE, I_DIGEST, I_INTEGRATED_RESULT_ID,
    I_INTEGRATED_TREE, POLICY_BYTES, POLICY_DIGEST, POLICY_EPOCH, PUBLICATION_FIELDS, PUB_DIGEST,
    PUB_MAPPING_RECORD, PUB_ORDINAL_HEAD, P_AGENT_RUN_ID, P_CHANGE_ID, P_DELEGATION_ID, P_DIGEST,
    P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, P_PATHS, REPOSITORY_FIELDS, R_GIT_MAPPING,
    R_GIT_ORDINAL_REVISION, R_GIT_PRESENT, R_PREVIOUS_REVISION, R_PREVIOUS_TREE, R_REPOSITORY_ID,
    W_ACTION, W_DELEGATION_ID, W_DIGEST, W_EXPIRY, W_ID, W_NOT_BEFORE, W_PATHS, W_POLICY_DIGEST,
    W_POLICY_EPOCH, W_PRESENT, W_PREVIOUS_REVISION, W_PREVIOUS_TREE, W_PROPOSAL_DIGEST,
    W_REPOSITORY_ID, W_RUN_ID, W_SCHEMA, W_USE_KEY,
};
pub use types::{
    domain_digest, AcceptedProof, DigestDomain, IncompleteProof, MissingDependency,
    PccAuthorizationFacts, PccDecision, PccDecisionOutcome, PccDurabilityFacts,
    PccDurabilityOutcome, PccEvidenceCategory, PccField, PccPublicationFacts,
    PccPublicationOutcome, PccValue, PccWarrantDecision, ProofDigests, ProofEnvelope, ProofRecord,
    ProofVerdict, RecordKind, ValueKind,
};

/// Canonical v1 schema identifier, without the terminating NUL.
pub const CHANGE_PROOF_SCHEMA: &[u8] = b"pqvcs/change-proof/v1";
/// Canonical v2 protected schema identifier, without the terminating NUL.
pub const CHANGE_PROOF_SCHEMA_V2: &[u8] = b"pqvcs/change-proof/v2";
/// Canonical v1 wire tag, including the terminating NUL.
pub const CHANGE_PROOF_TAG: &[u8] = b"pqvcs/change-proof/v1\0";
/// Canonical v2 protected wire tag, including the terminating NUL.
pub const CHANGE_PROOF_TAG_V2: &[u8] = b"pqvcs/change-proof/v2\0";

/// Canonical proof envelope major version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProofVersion {
    /// Original M5/M6 portable proof.
    V1,
    /// M7 protected portable proof with one witness-evidence descriptor.
    V2,
}

impl ProofVersion {
    /// Exact schema string carried in the header record.
    pub const fn schema(self) -> &'static [u8] {
        match self {
            Self::V1 => CHANGE_PROOF_SCHEMA,
            Self::V2 => CHANGE_PROOF_SCHEMA_V2,
        }
    }

    /// Exact outer wire tag.
    pub const fn tag(self) -> &'static [u8] {
        match self {
            Self::V1 => CHANGE_PROOF_TAG,
            Self::V2 => CHANGE_PROOF_TAG_V2,
        }
    }
}
/// Agent-change warrant schema identifier carried by warrant evidence.
pub const AGENT_CHANGE_WARRANT_SCHEMA: &[u8] = b"pqvcs/agent-change-warrant/v1";
/// Strict profile required by the M5 positive fixture shape.
pub const STRICT_PROFILE: &[u8] = b"pqvcs-profile-strict-v1";
/// Largest canonical envelope accepted before parsing.
pub const PCC_MAX_BYTES: usize = 268_435_456;
/// Maximum serialized bytes in one protected `change-proof/v2` envelope.
///
/// v1 retains the historical outer allocation ceiling unchanged.  The v2
/// ceiling is the inclusive compatibility-unit bound and is enforced for both
/// readers and writers.
pub const PCC_V2_MAX_BYTES: usize = 16_777_216;
/// Largest number of framed items in one count.
pub const PCC_MAX_FRAMED_ITEMS: usize = 65_536;
/// Largest number of proposal or warrant paths.
pub const PCC_MAX_PATHS: usize = 4_096;
/// Largest number of input/output object references in one record.
pub const PCC_MAX_OBJECTS: usize = 4_096;
/// Largest structural proof-decoding work units before allocation.
pub const PCC_MAX_PROOF_WORK: usize = 65_536;
/// Number of records in the canonical envelope.
pub const PCC_RECORD_COUNT: usize = 11;

const TYPE_UINT: u64 = 1;
const TYPE_BOOL: u64 = 2;
const TYPE_BYTES: u64 = 3;
const TYPE_BYTES_LIST: u64 = 4;
