use std::collections::BTreeMap;

use pqvcs_wire::merge::{is_supported_merge_engine_version, MERGE_ENGINE_ID};

use super::digests::{
    check_evidence_digest, check_evidence_digest_with_policy, check_protected_v2_evidence,
    intrinsic_missing_dependencies,
};
use super::evaluate_api::{all_items_covered, first_uncovered_item};
use super::{
    bool_field, bytes_field, list_field, projected_envelope_digest, refusal, sha384, stored_digest,
    uint_field, use_key, AcceptedProof, DigestDomain, EvalFailure, PccRefusal, ProofDigests,
    ProofEnvelope, ProofVersion, RecordKind, RefusalCode, AGENT_CHANGE_WARRANT_SCHEMA,
    A_ACTION_TYPE, A_AGENT_RUN_ID, A_DECISION, A_DELEGATION_BYTES, A_DELEGATION_ID, A_DIGEST,
    C_BYTES, C_CAPSULE_DIGEST, C_KIND, C_REQUESTED_PROFILE, D_APPEND_OPERATION_ID, D_DIGEST,
    D_OPERATION_ID, H_FORMAT, H_HASH_ALGORITHM, H_PROFILE, H_REPOSITORY_ID, H_SCHEMA, I_BASE_TREE,
    I_DIGEST, I_INTEGRATED_RESULT_ID, I_INTEGRATED_TREE, POLICY_DIGEST, POLICY_EPOCH, PUB_DIGEST,
    PUB_MAPPING_RECORD, PUB_ORDINAL_HEAD, P_AGENT_RUN_ID, P_CHANGE_ID, P_DELEGATION_ID, P_DIGEST,
    P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, P_PATHS, R_GIT_MAPPING, R_GIT_ORDINAL_REVISION,
    R_GIT_PRESENT, R_PREVIOUS_REVISION, R_PREVIOUS_TREE, R_REPOSITORY_ID, STRICT_PROFILE, W_ACTION,
    W_DELEGATION_ID, W_DIGEST, W_EXPIRY, W_ID, W_NOT_BEFORE, W_PATHS, W_POLICY_DIGEST,
    W_POLICY_EPOCH, W_PRESENT, W_PREVIOUS_REVISION, W_PREVIOUS_TREE, W_PROPOSAL_DIGEST,
    W_REPOSITORY_ID, W_RUN_ID, W_SCHEMA, W_USE_KEY,
};

#[doc(hidden)]
pub fn evaluate_inner_impl(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    permit_explicit_human_warrant_absence: bool,
    policy_bytes_override: Option<&[u8]>,
    defer_integration_conflict: bool,
    evidence_objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
) -> Result<AcceptedProof, EvalFailure> {
    evaluate_inner_impl_with_witness(
        envelope,
        evaluation_time,
        permit_explicit_human_warrant_absence,
        policy_bytes_override,
        defer_integration_conflict,
        evidence_objects,
        None,
    )
}

#[doc(hidden)]
pub fn evaluate_inner_impl_with_witness(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    permit_explicit_human_warrant_absence: bool,
    policy_bytes_override: Option<&[u8]>,
    defer_integration_conflict: bool,
    evidence_objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
    witness: Option<&crate::protected_proof::WitnessReplayContext<'_>>,
) -> Result<AcceptedProof, EvalFailure> {
    // Header and repository scope precede all evidence predicates.
    let header_schema = bytes_field(envelope, RecordKind::Header, H_SCHEMA, "header.schema")?;
    if header_schema != envelope.version.schema() {
        return Err(refusal(RefusalCode::PccSchemaUnsupported, "header.schema").into());
    }
    if uint_field(envelope, RecordKind::Header, H_FORMAT, "header.format")? != 1
        || bytes_field(
            envelope,
            RecordKind::Header,
            H_HASH_ALGORITHM,
            "header.hashAlgorithm",
        )? != b"sha384"
        || bytes_field(envelope, RecordKind::Header, H_PROFILE, "header.profile")? != STRICT_PROFILE
    {
        return Err(refusal(RefusalCode::PccSchemaUnsupported, "header.schema").into());
    }
    let header_repo = bytes_field(
        envelope,
        RecordKind::Header,
        H_REPOSITORY_ID,
        "header.repositoryId",
    )?;
    let repository_id = bytes_field(
        envelope,
        RecordKind::Repository,
        R_REPOSITORY_ID,
        "repository.repositoryId",
    )?;
    if repository_id != header_repo {
        return Err(refusal(
            RefusalCode::PccRepositoryMismatch,
            "repository.repositoryId",
        )
        .into());
    }
    let previous_revision = bytes_field(
        envelope,
        RecordKind::Repository,
        R_PREVIOUS_REVISION,
        "repository.previous.revision",
    )?;
    let git_present = bool_field(
        envelope,
        RecordKind::Repository,
        R_GIT_PRESENT,
        "repository.gitObservation.present",
    )?;
    let git_ordinal = bytes_field(
        envelope,
        RecordKind::Repository,
        R_GIT_ORDINAL_REVISION,
        "repository.gitObservation.ordinalRevision",
    )?;
    if git_present && previous_revision != git_ordinal {
        return Err(refusal(
            RefusalCode::PccStalePrevious,
            "repository.previous.revision",
        )
        .into());
    }

    // Policy bytes and policy digest are verified before warrant and
    // integration semantics, matching the required first-failure order.
    let policy_digest = check_evidence_digest_with_policy(
        envelope,
        RecordKind::Policy,
        DigestDomain::Policy,
        POLICY_DIGEST,
        "policy.bytes",
        RefusalCode::PccPolicyMismatch,
        policy_bytes_override,
    )?;

    // Canonical proposal evidence is domain-separated from all other evidence.
    // Its independent input/output object evaluation belongs to M5-1.4; the
    // digest is needed here because the warrant exactly pins it.
    let proposal_digest = check_evidence_digest(
        envelope,
        RecordKind::Proposal,
        DigestDomain::Proposal,
        P_DIGEST,
        "proposal.proposalDigest",
        RefusalCode::PccProposalMismatch,
    )?;

    // Warrant structure is already closed.  These comparisons are the M5-1.2
    // bindings; cryptographic signature and delegation enforcement belongs to
    // M5-1.3 and is deliberately not faked here.
    let warrant_present = bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present")?;
    if !warrant_present && !permit_explicit_human_warrant_absence {
        return Err(refusal(RefusalCode::AcwRequired, "warrant").into());
    }
    let proposal_run = bytes_field(
        envelope,
        RecordKind::Proposal,
        P_AGENT_RUN_ID,
        "proposal.agentRunId",
    )?;
    let proposal_delegation = bytes_field(
        envelope,
        RecordKind::Proposal,
        P_DELEGATION_ID,
        "proposal.delegationId",
    )?;
    let proposal_paths = list_field(envelope, RecordKind::Proposal, P_PATHS, "proposal.paths")?;
    let authorization_action = bytes_field(
        envelope,
        RecordKind::Authorization,
        A_ACTION_TYPE,
        "authorization.action.actionType",
    )?;
    if authorization_action != b"Land" {
        return Err(refusal(
            RefusalCode::AcwActionMismatch,
            "authorization.action.actionType",
        )
        .into());
    }
    if warrant_present {
        if bytes_field(envelope, RecordKind::Warrant, W_SCHEMA, "warrant.schema")?
            != AGENT_CHANGE_WARRANT_SCHEMA
        {
            return Err(refusal(RefusalCode::AcwSchemaUnsupported, "warrant.schema").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_REPOSITORY_ID,
            "warrant.repositoryId",
        )? != header_repo
        {
            return Err(refusal(RefusalCode::AcwRepositoryMismatch, "warrant.repositoryId").into());
        }
        if bytes_field(envelope, RecordKind::Warrant, W_RUN_ID, "warrant.runId")? != proposal_run {
            return Err(refusal(RefusalCode::AcwRunMismatch, "warrant.runId").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_DELEGATION_ID,
            "warrant.delegationId",
        )? != proposal_delegation
        {
            return Err(refusal(RefusalCode::AcwDelegationMismatch, "warrant.delegationId").into());
        }
        let warrant_action =
            bytes_field(envelope, RecordKind::Warrant, W_ACTION, "warrant.action")?;
        if warrant_action != authorization_action {
            return Err(refusal(
                RefusalCode::AcwActionMismatch,
                "authorization.action.actionType",
            )
            .into());
        }
        let warrant_paths = list_field(envelope, RecordKind::Warrant, W_PATHS, "warrant.paths")?;
        if let Some(path) = first_uncovered_item(proposal_paths, warrant_paths) {
            return Err(PccRefusal::at_path(RefusalCode::AcwScope, "warrant.paths", path).into());
        }
        if warrant_paths.len() != proposal_paths.len() {
            return Err(refusal(RefusalCode::AcwPathSetMismatch, "warrant.paths").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_PREVIOUS_REVISION,
            "warrant.previousRevision",
        )? != previous_revision
            || bytes_field(
                envelope,
                RecordKind::Warrant,
                W_PREVIOUS_TREE,
                "warrant.previousTree",
            )? != bytes_field(
                envelope,
                RecordKind::Repository,
                R_PREVIOUS_TREE,
                "repository.previous.tree",
            )?
        {
            return Err(refusal(RefusalCode::AcwPreviousMismatch, "warrant.previous").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_POLICY_DIGEST,
            "warrant.policyDigest",
        )? != policy_digest.as_slice()
            || uint_field(
                envelope,
                RecordKind::Warrant,
                W_POLICY_EPOCH,
                "warrant.policyEpoch",
            )? != uint_field(envelope, RecordKind::Policy, POLICY_EPOCH, "policy.epoch")?
        {
            return Err(refusal(RefusalCode::AcwPolicyMismatch, "warrant.policy").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_PROPOSAL_DIGEST,
            "warrant.proposalDigest",
        )? != proposal_digest.as_slice()
        {
            return Err(refusal(RefusalCode::AcwResultMismatch, "warrant.proposal").into());
        }
        let warrant_id = bytes_field(envelope, RecordKind::Warrant, W_ID, "warrant.warrantId")?;
        if bytes_field(envelope, RecordKind::Warrant, W_USE_KEY, "warrant.useKeyId")?
            != use_key(header_repo, warrant_id, &proposal_digest).as_slice()
        {
            return Err(refusal(RefusalCode::AcwUseKeyMismatch, "warrant.useKey").into());
        }
        let not_before = uint_field(
            envelope,
            RecordKind::Warrant,
            W_NOT_BEFORE,
            "warrant.notBefore",
        )?;
        let expiry = uint_field(envelope, RecordKind::Warrant, W_EXPIRY, "warrant.expiry")?;
        let maximum_window = uint_field(
            envelope,
            RecordKind::Warrant,
            21,
            "warrant.maximumOneUseWindow",
        )?;
        if not_before > expiry
            || maximum_window == 0
            || expiry.saturating_sub(not_before) > maximum_window
        {
            return Err(refusal(RefusalCode::AcwWindowInvalid, "warrant.notBefore").into());
        }
        if let Some(time) = evaluation_time {
            if time < not_before {
                return Err(refusal(RefusalCode::AcwNotYetValid, "warrant.notBefore").into());
            }
            if time > expiry {
                return Err(refusal(RefusalCode::AcwExpired, "warrant.expiry").into());
            }
        }
    }
    let warrant_digest = check_evidence_digest(
        envelope,
        RecordKind::Warrant,
        DigestDomain::Warrant,
        W_DIGEST,
        "warrant.warrantDigest",
        RefusalCode::PccDigestMismatch,
    )?;

    // Signed-action evidence.  Cryptographic verification is M5-1.3; the
    // envelope still fixes completeness and exact binding predicates.  A
    // device-signed human action has no delegation record, so its empty
    // delegation bytes are valid only when the caller explicitly opted into
    // the human-without-warrant path.
    if !permit_explicit_human_warrant_absence
        && bytes_field(
            envelope,
            RecordKind::Authorization,
            A_DELEGATION_BYTES,
            "authorization.delegationBytes",
        )?
        .is_empty()
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationIncomplete,
            "authorization.delegationBytes",
        )
        .into());
    }
    if !warrant_present && permit_explicit_human_warrant_absence {
        let zero_delegation = [0; 48];
        if !proposal_run.is_empty() || proposal_delegation != zero_delegation {
            return Err(refusal(
                RefusalCode::PccAuthorizationMismatch,
                "authorization.delegation",
            )
            .into());
        }
    }
    if bytes_field(
        envelope,
        RecordKind::Authorization,
        A_DELEGATION_ID,
        "authorization.delegationId",
    )? != proposal_delegation
        || bytes_field(
            envelope,
            RecordKind::Authorization,
            A_AGENT_RUN_ID,
            "authorization.action.agentRunId",
        )? != proposal_run
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.delegation",
        )
        .into());
    }
    if warrant_present
        && bytes_field(
            envelope,
            RecordKind::Authorization,
            4,
            "authorization.action.actorKeyId",
        )? != bytes_field(envelope, RecordKind::Warrant, 9, "warrant.agentKeyId")?
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action.actorKeyId",
        )
        .into());
    }
    if warrant_present
        && bytes_field(
            envelope,
            RecordKind::Authorization,
            10,
            "authorization.signerKeyId",
        )? != bytes_field(envelope, RecordKind::Warrant, 9, "warrant.agentKeyId")?
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.signerKeyId",
        )
        .into());
    }
    if list_field(
        envelope,
        RecordKind::Authorization,
        7,
        "authorization.action.paths",
    )? != proposal_paths
        || list_field(
            envelope,
            RecordKind::Authorization,
            8,
            "authorization.action.inputObjectIds",
        )? != list_field(
            envelope,
            RecordKind::Proposal,
            P_INPUT_OBJECTS,
            "proposal.inputObjectIds",
        )?
        || list_field(
            envelope,
            RecordKind::Authorization,
            9,
            "authorization.action.outputObjectIds",
        )? != list_field(
            envelope,
            RecordKind::Proposal,
            P_OUTPUT_OBJECTS,
            "proposal.outputObjectIds",
        )?
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action.paths",
        )
        .into());
    }
    if bytes_field(
        envelope,
        RecordKind::Authorization,
        A_DECISION,
        "authorization.decision",
    )? != b"allow"
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationDenied,
            "authorization.decision",
        )
        .into());
    }
    let authorization_digest = check_evidence_digest(
        envelope,
        RecordKind::Authorization,
        DigestDomain::Authorization,
        A_DIGEST,
        "authorization.authorizationDigest",
        RefusalCode::PccAuthorizationMismatch,
    )?;

    // Decode the capsule once so integration can compare the recorded result
    // tree with the subject pin.  A decode error is reported only at the
    // capsule stage, preserving the required first-failure order.
    let capsule_bytes = bytes_field(envelope, RecordKind::Capsule, C_BYTES, "capsule.bytes")?;
    let decoded_capsule = pqvcs_wire::capsule::decode(capsule_bytes).ok();

    let merge_engine_version = uint_field(
        envelope,
        RecordKind::Integration,
        2,
        "integration.mergeEngineVersion",
    )?;
    let supported_version = u32::try_from(merge_engine_version)
        .ok()
        .is_some_and(is_supported_merge_engine_version);
    if bytes_field(
        envelope,
        RecordKind::Integration,
        1,
        "integration.mergeEngineId",
    )? != MERGE_ENGINE_ID
        || !supported_version
    {
        return Err(refusal(
            RefusalCode::PccMergeEngineMismatch,
            "integration.mergeEngineId",
        )
        .into());
    }
    if bytes_field(
        envelope,
        RecordKind::Integration,
        I_BASE_TREE,
        "integration.baseTree",
    )? != bytes_field(
        envelope,
        RecordKind::Repository,
        R_PREVIOUS_TREE,
        "repository.previous.tree",
    )? {
        return Err(refusal(RefusalCode::PccIntegrationMismatch, "integration.baseTree").into());
    }
    if bytes_field(envelope, RecordKind::Integration, 5, "integration.mainTree")?
        != bytes_field(
            envelope,
            RecordKind::Repository,
            R_PREVIOUS_TREE,
            "repository.previous.tree",
        )?
    {
        return Err(refusal(RefusalCode::PccIntegrationMismatch, "integration.mainTree").into());
    }
    if list_field(
        envelope,
        RecordKind::Integration,
        3,
        "integration.maximalBases",
    )?
    .len()
        != 1
    {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        )
        .into());
    }
    if !defer_integration_conflict
        && !list_field(
            envelope,
            RecordKind::Integration,
            7,
            "integration.conflictSet",
        )?
        .is_empty()
    {
        return Err(refusal(RefusalCode::PccMergeConflict, "integration.conflictSet").into());
    }
    if bytes_field(
        envelope,
        RecordKind::Integration,
        I_INTEGRATED_RESULT_ID,
        "integration.integratedResultId",
    )? != bytes_field(
        envelope,
        RecordKind::Proposal,
        P_CHANGE_ID,
        "proposal.changeId",
    )? {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.integratedResultId",
        )
        .into());
    }
    let integrated_tree = bytes_field(
        envelope,
        RecordKind::Integration,
        I_INTEGRATED_TREE,
        "integration.integratedTree",
    )?;
    if !list_field(
        envelope,
        RecordKind::Proposal,
        P_OUTPUT_OBJECTS,
        "proposal.outputObjectIds",
    )?
    .iter()
    .any(|object| object.as_slice() == integrated_tree)
    {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.integratedTree",
        )
        .into());
    }
    if let Some(capsule) = decoded_capsule.as_ref()
        && capsule.manifest.result.1 != integrated_tree
    {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.integratedTree",
        )
        .into());
    }
    let integration_digest = check_evidence_digest(
        envelope,
        RecordKind::Integration,
        DigestDomain::Integration,
        I_DIGEST,
        "integration.integrationDigest",
        RefusalCode::PccIntegrationMismatch,
    )?;

    let durable_objects = list_field(envelope, RecordKind::Durability, 3, "durability.objectIds")?;
    let output_objects = list_field(
        envelope,
        RecordKind::Proposal,
        P_OUTPUT_OBJECTS,
        "proposal.outputObjectIds",
    )?;
    if !all_items_covered(output_objects, durable_objects) {
        return Err(refusal(RefusalCode::PccDurabilityMismatch, "durability.objectIds").into());
    }
    if bytes_field(
        envelope,
        RecordKind::Durability,
        D_APPEND_OPERATION_ID,
        "durability.appendReceipt.operationId",
    )? != bytes_field(
        envelope,
        RecordKind::Durability,
        D_OPERATION_ID,
        "durability.operationId",
    )? {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.appendReceipt.operationId",
        )
        .into());
    }
    if !bool_field(envelope, RecordKind::Durability, 12, "durability.dataSync")?
        || !bool_field(
            envelope,
            RecordKind::Durability,
            13,
            "durability.directorySync",
        )?
    {
        return Err(refusal(RefusalCode::PccDurabilityIncomplete, "durability.sync").into());
    }
    let durability_digest = check_evidence_digest(
        envelope,
        RecordKind::Durability,
        DigestDomain::Durability,
        D_DIGEST,
        "durability.durabilityDigest",
        RefusalCode::PccDurabilityMismatch,
    )?;

    if git_present
        && (bytes_field(
            envelope,
            RecordKind::Publication,
            2,
            "publication.targetRef",
        )? != bytes_field(
            envelope,
            RecordKind::Repository,
            11,
            "repository.gitObservation.ref",
        )? || bytes_field(
            envelope,
            RecordKind::Publication,
            3,
            "publication.beforeGitHead",
        )? != bytes_field(
            envelope,
            RecordKind::Repository,
            12,
            "repository.gitObservation.head",
        )?)
    {
        return Err(refusal(RefusalCode::PccPublicationMismatch, "publication.targetRef").into());
    }
    if bytes_field(
        envelope,
        RecordKind::Publication,
        PUB_ORDINAL_HEAD,
        "publication.ordinalHead",
    )? != bytes_field(
        envelope,
        RecordKind::Integration,
        I_INTEGRATED_RESULT_ID,
        "integration.integratedResultId",
    )? {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.ordinalHead",
        )
        .into());
    }
    let publication_mapping = bytes_field(
        envelope,
        RecordKind::Publication,
        PUB_MAPPING_RECORD,
        "publication.mappingRecord",
    )?;
    let publication_receipt = bytes_field(
        envelope,
        RecordKind::Publication,
        8,
        "publication.publicationReceipt",
    )?;
    if publication_mapping
        != bytes_field(
            envelope,
            RecordKind::Repository,
            R_GIT_MAPPING,
            "repository.gitObservation.mappingRecord",
        )?
        && sha384(publication_receipt).as_slice() != publication_mapping
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.mappingRecord",
        )
        .into());
    }
    let publication_digest = check_evidence_digest(
        envelope,
        RecordKind::Publication,
        if envelope.version == ProofVersion::V2 {
            DigestDomain::PublicationV2
        } else {
            DigestDomain::Publication
        },
        PUB_DIGEST,
        "publication.publicationDigest",
        RefusalCode::PccPublicationMismatch,
    )?;
    if envelope.version == ProofVersion::V2 {
        let envelope_digest = projected_envelope_digest(envelope)?;
        if bytes_field(
            envelope,
            RecordKind::Result,
            6,
            "result.digests.changeProofEnvelopeDigest",
        )? != envelope_digest.as_slice()
        {
            return Err(refusal(
                RefusalCode::PccDigestMismatch,
                "result.digests.changeProofEnvelopeDigest",
            )
            .into());
        }
        if bytes_field(
            envelope,
            RecordKind::Result,
            13,
            "result.digests.publicationDigest",
        )? != publication_digest.as_slice()
        {
            return Err(refusal(
                RefusalCode::PccDigestMismatch,
                "result.digests.publicationDigest",
            )
            .into());
        }
    }
    check_protected_v2_evidence(envelope, evaluation_time, evidence_objects, witness)?;

    if uint_field(envelope, RecordKind::Capsule, C_KIND, "capsule.kind")?
        != pqvcs_wire::capsule::KIND_PROVENANCE_RECEIPT
        || bytes_field(
            envelope,
            RecordKind::Capsule,
            C_REQUESTED_PROFILE,
            "capsule.requestedProfile",
        )? != STRICT_PROFILE
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.kind").into());
    }
    let Some(capsule) = decoded_capsule else {
        return Err(refusal(RefusalCode::PccCapsuleMalformed, "capsule.bytes").into());
    };
    if capsule.manifest_bytes
        != bytes_field(envelope, RecordKind::Capsule, 2, "capsule.manifestBytes")?
        || capsule.manifest_hash.as_slice()
            != bytes_field(envelope, RecordKind::Capsule, 3, "capsule.manifestHash")?
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifestBytes").into());
    }
    if capsule.manifest.domain.as_slice()
        != bytes_field(
            envelope,
            RecordKind::Repository,
            1,
            "repository.authorityDomain",
        )?
        || capsule.manifest.repo.as_slice() != repository_id
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifest").into());
    }
    if capsule.manifest.subject.1
        != bytes_field(
            envelope,
            RecordKind::Proposal,
            P_CHANGE_ID,
            "proposal.changeId",
        )?
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifest.subject").into());
    }
    let capsule_digest = sha384(capsule_bytes);
    if capsule_digest
        != stored_digest(
            envelope,
            RecordKind::Capsule,
            C_CAPSULE_DIGEST,
            "capsule.bytes",
        )?
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.bytes").into());
    }
    if sha384(capsule.manifest_bytes) != capsule.manifest_hash {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifestHash").into());
    }
    let missing = intrinsic_missing_dependencies(envelope);
    if !missing.is_empty() {
        return Err(EvalFailure::Incomplete(missing));
    }
    let envelope_digest = projected_envelope_digest(envelope)?;

    Ok(AcceptedProof {
        digests: ProofDigests {
            change_proof_envelope: envelope_digest,
            proposal: proposal_digest,
            policy: policy_digest,
            warrant: warrant_digest,
            authorization: authorization_digest,
            integration: integration_digest,
            durability: durability_digest,
            publication: publication_digest,
            capsule: capsule_digest,
        },
    })
}
