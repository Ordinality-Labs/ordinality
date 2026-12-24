use pqvcs_wire::rec_codec::{RecordError, RecordErrorKind};

use super::{
    PccRefusal, ProofVersion, RecordKind, RefusalCode, ValueKind, PCC_MAX_FRAMED_ITEMS,
    PCC_MAX_OBJECTS, PCC_MAX_PATHS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Width {
    Any,
    Exact(usize),
    Range(usize, usize),
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct FieldSpec {
    pub(super) id: u64,
    pub(super) kind: ValueKind,
    pub(super) width: Width,
    pub(super) path_list: bool,
    pub(super) max_items: usize,
    pub(super) name: &'static str,
}

const fn spec(
    id: u64,
    kind: ValueKind,
    width: Width,
    path_list: bool,
    max_items: usize,
    name: &'static str,
) -> FieldSpec {
    FieldSpec {
        id,
        kind,
        width,
        path_list,
        max_items,
        name,
    }
}

const fn bytes_spec(id: u64, width: Width, name: &'static str) -> FieldSpec {
    spec(id, ValueKind::Bytes, width, false, 0, name)
}

const fn uint_spec(id: u64, name: &'static str) -> FieldSpec {
    spec(id, ValueKind::Uint, Width::Any, false, 0, name)
}

const fn bool_spec(id: u64, name: &'static str) -> FieldSpec {
    spec(id, ValueKind::Bool, Width::Any, false, 0, name)
}

const fn list_spec(id: u64, max_items: usize, name: &'static str) -> FieldSpec {
    spec(id, ValueKind::BytesList, Width::Any, false, max_items, name)
}

const fn path_list_spec(id: u64, name: &'static str) -> FieldSpec {
    spec(
        id,
        ValueKind::BytesList,
        Width::Any,
        true,
        PCC_MAX_PATHS,
        name,
    )
}

#[doc(hidden)]
pub const H_SCHEMA: u64 = 1;
#[doc(hidden)]
pub const H_REPOSITORY_ID: u64 = 3;
#[doc(hidden)]
pub const H_FORMAT: u64 = 4;
#[doc(hidden)]
pub const H_HASH_ALGORITHM: u64 = 5;
#[doc(hidden)]
pub const H_PROFILE: u64 = 6;

pub(super) const HEADER_FIELDS: &[FieldSpec] = &[
    bytes_spec(H_SCHEMA, Width::Any, "header.schema"),
    bytes_spec(2, Width::Exact(48), "header.bundleId"),
    bytes_spec(H_REPOSITORY_ID, Width::Exact(16), "header.repositoryId"),
    uint_spec(H_FORMAT, "header.format"),
    bytes_spec(H_HASH_ALGORITHM, Width::Any, "header.hashAlgorithm"),
    bytes_spec(H_PROFILE, Width::Any, "header.profile"),
    uint_spec(7, "header.createdAtClaim"),
    bytes_spec(8, Width::Any, "header.producerBuildId"),
];

#[doc(hidden)]
pub const R_REPOSITORY_ID: u64 = 2;
#[doc(hidden)]
pub const R_PREVIOUS_REVISION: u64 = 5;
#[doc(hidden)]
pub const R_PREVIOUS_TREE: u64 = 7;
#[doc(hidden)]
pub const R_GIT_PRESENT: u64 = 9;
#[doc(hidden)]
pub const R_GIT_MAPPING: u64 = 13;
#[doc(hidden)]
pub const R_GIT_ORDINAL_REVISION: u64 = 14;

#[doc(hidden)]
pub const REPOSITORY_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Exact(16), "repository.authorityDomain"),
    bytes_spec(R_REPOSITORY_ID, Width::Exact(16), "repository.repositoryId"),
    bytes_spec(3, Width::Exact(16), "repository.authorityJournalId"),
    bytes_spec(4, Width::Exact(16), "repository.targetLogId"),
    bytes_spec(
        R_PREVIOUS_REVISION,
        Width::Exact(48),
        "repository.previous.revision",
    ),
    bytes_spec(6, Width::Exact(48), "repository.previous.view"),
    bytes_spec(
        R_PREVIOUS_TREE,
        Width::Exact(48),
        "repository.previous.tree",
    ),
    uint_spec(8, "repository.previous.logPosition"),
    bool_spec(R_GIT_PRESENT, "repository.gitObservation.present"),
    bytes_spec(10, Width::Any, "repository.gitObservation.objectFormat"),
    bytes_spec(11, Width::Any, "repository.gitObservation.branch"),
    bytes_spec(12, Width::Any, "repository.gitObservation.head"),
    bytes_spec(
        R_GIT_MAPPING,
        Width::Any,
        "repository.gitObservation.mappingRecord",
    ),
    bytes_spec(
        R_GIT_ORDINAL_REVISION,
        Width::Any,
        "repository.gitObservation.ordinalRevision",
    ),
    bytes_spec(15, Width::Any, "repository.gitObservation.conversion"),
];

#[doc(hidden)]
pub const P_CHANGE_ID: u64 = 1;
#[doc(hidden)]
pub const P_PATHS: u64 = 3;
#[doc(hidden)]
pub const P_INPUT_OBJECTS: u64 = 4;
#[doc(hidden)]
pub const P_OUTPUT_OBJECTS: u64 = 5;
#[doc(hidden)]
pub const P_AGENT_RUN_ID: u64 = 7;
#[doc(hidden)]
pub const P_DELEGATION_ID: u64 = 8;
#[doc(hidden)]
pub const P_DIGEST: u64 = 9;

pub(super) const PROPOSAL_FIELDS: &[FieldSpec] = &[
    bytes_spec(P_CHANGE_ID, Width::Exact(48), "proposal.changeId"),
    list_spec(2, PCC_MAX_OBJECTS, "proposal.parentIds"),
    path_list_spec(P_PATHS, "proposal.paths"),
    list_spec(P_INPUT_OBJECTS, PCC_MAX_OBJECTS, "proposal.inputObjectIds"),
    list_spec(
        P_OUTPUT_OBJECTS,
        PCC_MAX_OBJECTS,
        "proposal.outputObjectIds",
    ),
    bytes_spec(6, Width::Exact(48), "proposal.intentDigest"),
    bytes_spec(P_AGENT_RUN_ID, Width::Any, "proposal.agentRunId"),
    bytes_spec(P_DELEGATION_ID, Width::Exact(48), "proposal.delegationId"),
    bytes_spec(P_DIGEST, Width::Exact(48), "proposal.proposalDigest"),
];

#[doc(hidden)]
pub const POLICY_EPOCH: u64 = 2;
#[doc(hidden)]
pub const POLICY_BYTES: u64 = 4;
#[doc(hidden)]
pub const POLICY_DIGEST: u64 = 7;

pub(super) const POLICY_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Exact(48), "policy.policyId"),
    uint_spec(POLICY_EPOCH, "policy.epoch"),
    uint_spec(3, "policy.version"),
    bytes_spec(POLICY_BYTES, Width::Any, "policy.bytes"),
    bytes_spec(5, Width::Any, "policy.evidenceObjectId"),
    list_spec(6, PCC_MAX_FRAMED_ITEMS, "policy.ruleDecisions"),
    bytes_spec(POLICY_DIGEST, Width::Exact(48), "policy.policyDigest"),
];

#[doc(hidden)]
pub const W_PRESENT: u64 = 1;
#[doc(hidden)]
pub const W_SCHEMA: u64 = 2;
#[doc(hidden)]
pub const W_ID: u64 = 3;
#[doc(hidden)]
pub const W_REPOSITORY_ID: u64 = 5;
#[doc(hidden)]
pub const W_RUN_ID: u64 = 7;
#[doc(hidden)]
pub const W_DELEGATION_ID: u64 = 8;
#[doc(hidden)]
pub const W_ACTION: u64 = 11;
#[doc(hidden)]
pub const W_PATHS: u64 = 13;
#[doc(hidden)]
pub const W_PREVIOUS_REVISION: u64 = 14;
#[doc(hidden)]
pub const W_PREVIOUS_TREE: u64 = 15;
#[doc(hidden)]
pub const W_PROPOSAL_DIGEST: u64 = 16;
#[doc(hidden)]
pub const W_POLICY_DIGEST: u64 = 17;
#[doc(hidden)]
pub const W_POLICY_EPOCH: u64 = 18;
#[doc(hidden)]
pub const W_NOT_BEFORE: u64 = 19;
#[doc(hidden)]
pub const W_EXPIRY: u64 = 20;
#[doc(hidden)]
pub const W_USE_KEY: u64 = 22;
#[doc(hidden)]
pub const W_DIGEST: u64 = 25;

pub(super) const WARRANT_FIELDS: &[FieldSpec] = &[
    bool_spec(W_PRESENT, "warrant.present"),
    bytes_spec(W_SCHEMA, Width::Any, "warrant.schema"),
    bytes_spec(W_ID, Width::Exact(48), "warrant.warrantId"),
    bytes_spec(4, Width::Range(16, 64), "warrant.nonce"),
    bytes_spec(W_REPOSITORY_ID, Width::Exact(16), "warrant.repositoryId"),
    bytes_spec(6, Width::Any, "warrant.branchOrTarget"),
    bytes_spec(W_RUN_ID, Width::Any, "warrant.runId"),
    bytes_spec(W_DELEGATION_ID, Width::Exact(48), "warrant.delegationId"),
    bytes_spec(9, Width::Exact(48), "warrant.agentKeyId"),
    bytes_spec(10, Width::Exact(48), "warrant.delegatorKeyId"),
    bytes_spec(W_ACTION, Width::Any, "warrant.action"),
    uint_spec(12, "warrant.actionCode"),
    path_list_spec(W_PATHS, "warrant.paths"),
    bytes_spec(
        W_PREVIOUS_REVISION,
        Width::Exact(48),
        "warrant.previousRevision",
    ),
    bytes_spec(W_PREVIOUS_TREE, Width::Exact(48), "warrant.previousTree"),
    bytes_spec(
        W_PROPOSAL_DIGEST,
        Width::Exact(48),
        "warrant.proposalDigest",
    ),
    bytes_spec(W_POLICY_DIGEST, Width::Exact(48), "warrant.policyDigest"),
    uint_spec(W_POLICY_EPOCH, "warrant.policyEpoch"),
    uint_spec(W_NOT_BEFORE, "warrant.notBefore"),
    uint_spec(W_EXPIRY, "warrant.expiry"),
    uint_spec(21, "warrant.maximumOneUseWindow"),
    bytes_spec(W_USE_KEY, Width::Exact(48), "warrant.useKeyId"),
    bytes_spec(23, Width::Any, "warrant.signedAcwBytes"),
    bytes_spec(24, Width::Any, "warrant.deviceSignatureBytes"),
    bytes_spec(W_DIGEST, Width::Exact(48), "warrant.warrantDigest"),
];

#[doc(hidden)]
pub const A_ACTION_TYPE: u64 = 2;
#[doc(hidden)]
pub const A_AGENT_RUN_ID: u64 = 5;
#[doc(hidden)]
pub const A_DELEGATION_ID: u64 = 6;
#[doc(hidden)]
pub const A_DELEGATION_BYTES: u64 = 13;
#[doc(hidden)]
pub const A_DECISION: u64 = 14;
#[doc(hidden)]
pub const A_DIGEST: u64 = 16;

pub(super) const AUTHORIZATION_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Any, "authorization.signedActionBytes"),
    bytes_spec(A_ACTION_TYPE, Width::Any, "authorization.action.actionType"),
    uint_spec(3, "authorization.action.actionCode"),
    bytes_spec(4, Width::Exact(48), "authorization.action.actorKeyId"),
    bytes_spec(
        A_AGENT_RUN_ID,
        Width::Any,
        "authorization.action.agentRunId",
    ),
    bytes_spec(
        A_DELEGATION_ID,
        Width::Exact(48),
        "authorization.delegationId",
    ),
    path_list_spec(7, "authorization.action.paths"),
    list_spec(8, PCC_MAX_OBJECTS, "authorization.action.inputObjectIds"),
    list_spec(9, PCC_MAX_OBJECTS, "authorization.action.outputObjectIds"),
    bytes_spec(10, Width::Exact(48), "authorization.signerKeyId"),
    bytes_spec(11, Width::Any, "authorization.signature.algorithm"),
    bytes_spec(12, Width::Any, "authorization.signature.bytes"),
    bytes_spec(
        A_DELEGATION_BYTES,
        Width::Any,
        "authorization.delegationBytes",
    ),
    bytes_spec(A_DECISION, Width::Any, "authorization.decision"),
    list_spec(15, PCC_MAX_FRAMED_ITEMS, "authorization.reasonSet"),
    bytes_spec(
        A_DIGEST,
        Width::Exact(48),
        "authorization.authorizationDigest",
    ),
];

#[doc(hidden)]
pub const I_BASE_TREE: u64 = 4;
#[doc(hidden)]
pub const I_INTEGRATED_TREE: u64 = 8;
#[doc(hidden)]
pub const I_INTEGRATED_RESULT_ID: u64 = 9;
#[doc(hidden)]
pub const I_DIGEST: u64 = 10;

pub(super) const INTEGRATION_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Any, "integration.mergeEngineId"),
    uint_spec(2, "integration.mergeEngineVersion"),
    list_spec(3, PCC_MAX_OBJECTS, "integration.maximalBases"),
    bytes_spec(I_BASE_TREE, Width::Exact(48), "integration.baseTree"),
    bytes_spec(5, Width::Exact(48), "integration.mainTree"),
    bytes_spec(6, Width::Exact(48), "integration.sourceTree"),
    list_spec(7, PCC_MAX_FRAMED_ITEMS, "integration.conflictSet"),
    bytes_spec(
        I_INTEGRATED_TREE,
        Width::Exact(48),
        "integration.integratedTree",
    ),
    bytes_spec(
        I_INTEGRATED_RESULT_ID,
        Width::Exact(48),
        "integration.integratedResultId",
    ),
    bytes_spec(I_DIGEST, Width::Exact(48), "integration.integrationDigest"),
];

#[doc(hidden)]
pub const D_OPERATION_ID: u64 = 1;
#[doc(hidden)]
pub const D_APPEND_OPERATION_ID: u64 = 4;
#[doc(hidden)]
pub const D_DIGEST: u64 = 16;

#[doc(hidden)]
pub const DURABILITY_FIELDS: &[FieldSpec] = &[
    bytes_spec(D_OPERATION_ID, Width::Exact(48), "durability.operationId"),
    uint_spec(2, "durability.operationPosition"),
    list_spec(3, PCC_MAX_OBJECTS, "durability.objectIds"),
    bytes_spec(
        D_APPEND_OPERATION_ID,
        Width::Exact(48),
        "durability.appendReceipt.operationId",
    ),
    uint_spec(5, "durability.appendReceipt.journalSequence"),
    bytes_spec(6, Width::Exact(48), "durability.appendReceipt.reread"),
    bytes_spec(7, Width::Any, "durability.appendReceipt.status"),
    bytes_spec(8, Width::Exact(48), "durability.generationReceipt.writer"),
    uint_spec(9, "durability.generationReceipt.generation"),
    uint_spec(10, "durability.generationReceipt.fence"),
    bool_spec(11, "durability.generationReceipt.compared"),
    bool_spec(12, "durability.dataSync"),
    bool_spec(13, "durability.directorySync"),
    bytes_spec(14, Width::Exact(48), "durability.stagedReread"),
    bytes_spec(15, Width::Exact(48), "durability.publishedReread"),
    bytes_spec(D_DIGEST, Width::Exact(48), "durability.durabilityDigest"),
];

#[doc(hidden)]
pub const PUB_MAPPING_RECORD: u64 = 7;
#[doc(hidden)]
pub const PUB_ORDINAL_HEAD: u64 = 6;
#[doc(hidden)]
pub const PUB_DIGEST: u64 = 14;

#[doc(hidden)]
pub const PUBLICATION_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Any, "publication.kind"),
    bytes_spec(2, Width::Any, "publication.targetRef"),
    bytes_spec(3, Width::Any, "publication.beforeGitHead"),
    bytes_spec(4, Width::Any, "publication.afterGitCommit"),
    bytes_spec(5, Width::Any, "publication.gitTree"),
    bytes_spec(
        PUB_ORDINAL_HEAD,
        Width::Exact(48),
        "publication.ordinalHead",
    ),
    bytes_spec(
        PUB_MAPPING_RECORD,
        Width::Exact(48),
        "publication.mappingRecord",
    ),
    bytes_spec(8, Width::Any, "publication.publicationReceipt"),
    bool_spec(9, "publication.publicationReread"),
    bytes_spec(10, Width::Any, "publication.publicationStatus"),
    bool_spec(11, "publication.witnessRequirement.required"),
    bool_spec(12, "publication.witnessRequirement.strictRequired"),
    list_spec(13, PCC_MAX_FRAMED_ITEMS, "publication.witnessResults"),
    bytes_spec(
        PUB_DIGEST,
        Width::Exact(48),
        "publication.publicationDigest",
    ),
    bytes_spec(15, Width::Any, "publication.witnessIntakeReconciliation"),
];

pub(super) const PUBLICATION_FIELDS_V2: &[FieldSpec] = &[
    bytes_spec(1, Width::Any, "publication.kind"),
    bytes_spec(2, Width::Any, "publication.targetRef"),
    bytes_spec(3, Width::Any, "publication.beforeGitHead"),
    bytes_spec(4, Width::Any, "publication.afterGitCommit"),
    bytes_spec(5, Width::Any, "publication.gitTree"),
    bytes_spec(
        PUB_ORDINAL_HEAD,
        Width::Exact(48),
        "publication.ordinalHead",
    ),
    bytes_spec(
        PUB_MAPPING_RECORD,
        Width::Exact(48),
        "publication.mappingRecord",
    ),
    bytes_spec(8, Width::Any, "publication.publicationReceipt"),
    bool_spec(9, "publication.publicationReread"),
    bytes_spec(10, Width::Any, "publication.publicationStatus"),
    bool_spec(11, "publication.witnessRequirement.required"),
    bool_spec(12, "publication.witnessRequirement.strictRequired"),
    bytes_spec(13, Width::Any, "publication.evidenceDescriptor"),
    bytes_spec(
        PUB_DIGEST,
        Width::Exact(48),
        "publication.publicationDigest",
    ),
    bytes_spec(15, Width::Any, "publication.witnessIntakeReconciliation"),
];

#[doc(hidden)]
pub const C_KIND: u64 = 1;
#[doc(hidden)]
pub const C_BYTES: u64 = 4;
#[doc(hidden)]
pub const C_CAPSULE_DIGEST: u64 = 5;
#[doc(hidden)]
pub const C_REQUESTED_PROFILE: u64 = 6;

pub(super) const CAPSULE_FIELDS: &[FieldSpec] = &[
    uint_spec(C_KIND, "capsule.kind"),
    bytes_spec(2, Width::Any, "capsule.manifestBytes"),
    bytes_spec(3, Width::Exact(48), "capsule.manifestHash"),
    bytes_spec(C_BYTES, Width::Any, "capsule.bytes"),
    bytes_spec(C_CAPSULE_DIGEST, Width::Exact(48), "capsule.capsuleDigest"),
    bytes_spec(C_REQUESTED_PROFILE, Width::Any, "capsule.requestedProfile"),
];

pub(super) const RESULT_FIELDS: &[FieldSpec] = &[
    bool_spec(1, "result.accepted"),
    bytes_spec(2, Width::Any, "result.code"),
    bytes_spec(3, Width::Any, "result.firstFailedField"),
    list_spec(4, PCC_MAX_FRAMED_ITEMS, "result.missingDependencies"),
    bytes_spec(5, Width::Any, "result.orthogonalVerifierStatus"),
    bytes_spec(
        6,
        Width::Exact(48),
        "result.digests.changeProofEnvelopeDigest",
    ),
    bytes_spec(7, Width::Exact(48), "result.digests.proposalDigest"),
    bytes_spec(8, Width::Exact(48), "result.digests.policyDigest"),
    bytes_spec(9, Width::Exact(48), "result.digests.warrantDigest"),
    bytes_spec(10, Width::Exact(48), "result.digests.authorizationDigest"),
    bytes_spec(11, Width::Exact(48), "result.digests.integrationDigest"),
    bytes_spec(12, Width::Exact(48), "result.digests.durabilityDigest"),
    bytes_spec(13, Width::Exact(48), "result.digests.publicationDigest"),
    bytes_spec(14, Width::Exact(48), "result.digests.capsuleDigest"),
];

pub(super) fn schema(kind: RecordKind, version: ProofVersion) -> &'static [FieldSpec] {
    match kind {
        RecordKind::Header => HEADER_FIELDS,
        RecordKind::Repository => REPOSITORY_FIELDS,
        RecordKind::Proposal => PROPOSAL_FIELDS,
        RecordKind::Policy => POLICY_FIELDS,
        RecordKind::Warrant => WARRANT_FIELDS,
        RecordKind::Authorization => AUTHORIZATION_FIELDS,
        RecordKind::Integration => INTEGRATION_FIELDS,
        RecordKind::Durability => DURABILITY_FIELDS,
        RecordKind::Publication => match version {
            ProofVersion::V1 => PUBLICATION_FIELDS,
            ProofVersion::V2 => PUBLICATION_FIELDS_V2,
        },
        RecordKind::Capsule => CAPSULE_FIELDS,
        RecordKind::Result => RESULT_FIELDS,
    }
}

pub(super) fn field_spec(
    kind: RecordKind,
    version: ProofVersion,
    id: u64,
) -> Option<&'static FieldSpec> {
    schema(kind, version).iter().find(|spec| spec.id == id)
}

pub(super) fn structural_code(kind: RecordKind, unknown: bool) -> RefusalCode {
    match (kind, unknown) {
        (RecordKind::Warrant, true) => RefusalCode::AcwUnknownField,
        (RecordKind::Warrant, false) => RefusalCode::AcwNoncanonical,
        (_, true) => RefusalCode::PccUnknownField,
        (_, false) => RefusalCode::PccNoncanonical,
    }
}

#[doc(hidden)]
pub fn refusal(code: RefusalCode, field: &'static str) -> PccRefusal {
    PccRefusal::new(code, field)
}

pub(super) fn structural_refusal(
    kind: RecordKind,
    field: &'static str,
    unknown: bool,
) -> PccRefusal {
    refusal(structural_code(kind, unknown), field)
}

pub(super) fn map_length_error(
    error: RecordError,
    kind: RecordKind,
    field: &'static str,
) -> PccRefusal {
    if error.kind == RecordErrorKind::Malformed {
        PccRefusal::at_offset(RefusalCode::PccTruncated, field, error.offset)
    } else {
        map_record_error(error, kind, field)
    }
}

pub(super) fn map_record_error(
    error: RecordError,
    kind: RecordKind,
    field: &'static str,
) -> PccRefusal {
    let code = match error.kind {
        RecordErrorKind::UnknownRecord => RefusalCode::PccSchemaUnsupported,
        RecordErrorKind::Truncated => RefusalCode::PccTruncated,
        RecordErrorKind::TrailingBytes => RefusalCode::PccTrailingBytes,
        RecordErrorKind::Malformed | RecordErrorKind::InvalidValue => structural_code(kind, false),
        _ => structural_code(kind, false),
    };
    PccRefusal::at_offset(code, field, error.offset)
}
