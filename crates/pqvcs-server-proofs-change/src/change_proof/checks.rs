use pqvcs_server_identity::hard_authorization::PolicyDecision;
use pqvcs_server_ops_core::merge::{
    is_supported_merge_engine_version as ok_ver, MergeOutcome, MERGE_ENGINE_ID,
};
use pqvcs_wire_proofs::change_proof::{
    bool_field, bytes_field, domain_digest, list_field, refusal, sha384, stored_digest, uint_field,
    DigestDomain, PccAuthorizationFacts, PccDurabilityFacts, PccDurabilityOutcome,
    PccPublicationFacts, PccPublicationOutcome, PccRefusal, PccWarrantDecision, ProofEnvelope,
    ProofVersion, RecordKind, RefusalCode, D_APPEND_OPERATION_ID, D_OPERATION_ID, I_BASE_TREE,
    I_INTEGRATED_RESULT_ID, I_INTEGRATED_TREE, POLICY_BYTES, POLICY_DIGEST, POLICY_EPOCH,
    PUB_MAPPING_RECORD, PUB_ORDINAL_HEAD, R_REPOSITORY_ID, W_PRESENT,
};

use super::evaluate::fixed16;
use super::integration::{PccIntegrationEvaluation, PccPolicyEvaluation};

pub(super) fn check_build_evidence(
    envelope: &ProofEnvelope,
    producer_build_id: &str,
) -> Result<(), PccRefusal> {
    let recorded = bytes_field(envelope, RecordKind::Header, 8, "header.producerBuildId")?;
    if recorded != producer_build_id.as_bytes() {
        return Err(refusal(
            RefusalCode::PccDigestMismatch,
            "header.producerBuildId",
        ));
    }
    Ok(())
}

pub(super) fn check_policy_facts(
    envelope: &ProofEnvelope,
    facts: PccPolicyEvaluation<'_>,
) -> Result<(), PccRefusal> {
    let canonical = facts
        .policy
        .encode()
        .map_err(|_| refusal(RefusalCode::PccPolicyMismatch, "policy.bytes"))?;
    let domain = bytes_field(
        envelope,
        RecordKind::Repository,
        1,
        "repository.authorityDomain",
    )?;
    let repository = bytes_field(
        envelope,
        RecordKind::Repository,
        R_REPOSITORY_ID,
        "repository.repositoryId",
    )?;
    if facts.policy.domain != fixed16(domain) || facts.policy.repo != Some(fixed16(repository)) {
        return Err(refusal(RefusalCode::PccPolicyMismatch, "policy.policyId"));
    }
    if facts.policy.epoch != uint_field(envelope, RecordKind::Policy, POLICY_EPOCH, "policy.epoch")?
    {
        return Err(refusal(RefusalCode::PccPolicyMismatch, "policy.epoch"));
    }
    let envelope_bytes = bytes_field(envelope, RecordKind::Policy, POLICY_BYTES, "policy.bytes")?;
    if envelope_bytes.is_empty() {
        let evidence_object =
            bytes_field(envelope, RecordKind::Policy, 5, "policy.evidenceObjectId")?;
        if evidence_object != sha384(&canonical).as_slice() {
            return Err(refusal(
                RefusalCode::PccPolicyMismatch,
                "policy.evidenceObjectId",
            ));
        }
    } else if envelope_bytes != canonical.as_slice() {
        return Err(refusal(RefusalCode::PccPolicyMismatch, "policy.bytes"));
    }
    if domain_digest(DigestDomain::Policy, &canonical)
        != stored_digest(
            envelope,
            RecordKind::Policy,
            POLICY_DIGEST,
            "policy.policyDigest",
        )?
    {
        return Err(refusal(
            RefusalCode::PccPolicyMismatch,
            "policy.policyDigest",
        ));
    }
    if !matches!(facts.decision, PolicyDecision::Allowed { .. }) {
        return Err(refusal(
            RefusalCode::PccPolicyDenied,
            "policy.ruleDecisions",
        ));
    }
    Ok(())
}

pub(super) fn check_warrant_decision(
    envelope: &ProofEnvelope,
    decision: &PccWarrantDecision,
    warrant_required: Option<bool>,
) -> Result<(), PccRefusal> {
    if let PccWarrantDecision::Refused(error) = decision {
        return Err(error.clone());
    }
    let present = bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present")?;
    match (present, decision) {
        (true, PccWarrantDecision::Admitted | PccWarrantDecision::ExactRetry { .. }) => Ok(()),
        (false, PccWarrantDecision::HumanWithoutWarrant) => {
            if warrant_required == Some(true) {
                Err(refusal(RefusalCode::AcwRequired, "warrant.present"))
            } else {
                Ok(())
            }
        }
        (true, PccWarrantDecision::HumanWithoutWarrant) => Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "warrant.present",
        )),
        (false, PccWarrantDecision::Admitted | PccWarrantDecision::ExactRetry { .. }) => {
            Err(refusal(RefusalCode::AcwRequired, "warrant.present"))
        }
        (_, PccWarrantDecision::Refused(_)) => unreachable!(),
    }
}

pub(super) fn check_authorization_facts(facts: &PccAuthorizationFacts) -> Result<(), PccRefusal> {
    if !facts.action_signature_valid {
        return Err(refusal(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signature",
        ));
    }
    if facts.delegation_valid == Some(false) {
        return Err(refusal(
            RefusalCode::PccAuthorizationDenied,
            "authorization.delegation",
        ));
    }
    if !facts.decision_allow {
        return Err(refusal(
            RefusalCode::PccAuthorizationDenied,
            "authorization.decision",
        ));
    }
    Ok(())
}

#[doc(hidden)]
pub fn check_integration_facts(
    envelope: &ProofEnvelope,
    facts: &PccIntegrationEvaluation<'_>,
) -> Result<(), PccRefusal> {
    if facts.engine_id != MERGE_ENGINE_ID
        || !u32::try_from(facts.engine_version).is_ok_and(ok_ver)
        || facts.engine_id
            != bytes_field(
                envelope,
                RecordKind::Integration,
                1,
                "integration.mergeEngineId",
            )?
        || facts.engine_version
            != uint_field(
                envelope,
                RecordKind::Integration,
                2,
                "integration.mergeEngineVersion",
            )?
    {
        return Err(refusal(
            RefusalCode::PccMergeEngineMismatch,
            "integration.mergeEngineId",
        ));
    }
    if facts.maximal_bases
        != list_field(
            envelope,
            RecordKind::Integration,
            3,
            "integration.maximalBases",
        )?
    {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        ));
    }
    if facts.base_tree
        != bytes_field(
            envelope,
            RecordKind::Integration,
            I_BASE_TREE,
            "integration.baseTree",
        )?
        || facts.main_tree
            != bytes_field(envelope, RecordKind::Integration, 5, "integration.mainTree")?
        || facts.source_tree
            != bytes_field(
                envelope,
                RecordKind::Integration,
                6,
                "integration.sourceTree",
            )?
    {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.baseTree",
        ));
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
        ));
    }
    let envelope_conflict_set = list_field(
        envelope,
        RecordKind::Integration,
        7,
        "integration.conflictSet",
    )?;
    if facts.conflict_set.as_slice() != envelope_conflict_set {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.conflictSet",
        ));
    }
    match facts.outcome {
        MergeOutcome::Conflict(_) => {
            if facts.conflict_set.is_empty() {
                return Err(refusal(
                    RefusalCode::PccIntegrationMismatch,
                    "integration.conflictSet",
                ));
            }
            Err(refusal(
                RefusalCode::PccMergeConflict,
                "integration.conflictSet",
            ))
        }
        MergeOutcome::Merged(_) => {
            if !facts.conflict_set.is_empty() {
                return Err(refusal(
                    RefusalCode::PccIntegrationMismatch,
                    "integration.conflictSet",
                ));
            }
            if facts.integrated_tree
                != bytes_field(
                    envelope,
                    RecordKind::Integration,
                    I_INTEGRATED_TREE,
                    "integration.integratedTree",
                )?
                || facts.integrated_result_id
                    != bytes_field(
                        envelope,
                        RecordKind::Integration,
                        I_INTEGRATED_RESULT_ID,
                        "integration.integratedResultId",
                    )?
            {
                return Err(refusal(
                    RefusalCode::PccIntegrationMismatch,
                    "integration.integratedTree",
                ));
            }
            Ok(())
        }
    }
}

pub(super) fn check_durability_facts(
    envelope: &ProofEnvelope,
    facts: &PccDurabilityFacts,
) -> Result<(), PccRefusal> {
    match facts.outcome {
        PccDurabilityOutcome::Durable | PccDurabilityOutcome::ExactRetry => {}
        PccDurabilityOutcome::StaleWriter => {
            return Err(refusal(
                RefusalCode::PccStaleWriter,
                "durability.generationReceipt",
            ));
        }
        PccDurabilityOutcome::Indeterminate => {
            return Err(refusal(
                RefusalCode::PccDurabilityIncomplete,
                "durability.appendReceipt",
            ));
        }
    }
    if facts.operation_id
        != bytes_field(
            envelope,
            RecordKind::Durability,
            D_OPERATION_ID,
            "durability.operationId",
        )?
        || facts.operation_position
            != uint_field(
                envelope,
                RecordKind::Durability,
                2,
                "durability.operationPosition",
            )?
        || facts.object_ids.as_slice()
            != list_field(envelope, RecordKind::Durability, 3, "durability.objectIds")?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.operationId",
        ));
    }
    if facts.append_operation_id
        != bytes_field(
            envelope,
            RecordKind::Durability,
            D_APPEND_OPERATION_ID,
            "durability.appendReceipt.operationId",
        )?
        || facts.append_journal_sequence
            != uint_field(
                envelope,
                RecordKind::Durability,
                5,
                "durability.appendReceipt.journalSequence",
            )?
        || facts.append_reread
            != bytes_field(
                envelope,
                RecordKind::Durability,
                6,
                "durability.appendReceipt.reread",
            )?
        || facts.append_status
            != bytes_field(
                envelope,
                RecordKind::Durability,
                7,
                "durability.appendReceipt.status",
            )?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.appendReceipt",
        ));
    }
    if facts.generation_writer
        != bytes_field(
            envelope,
            RecordKind::Durability,
            8,
            "durability.generationReceipt.writer",
        )?
        || facts.generation
            != uint_field(
                envelope,
                RecordKind::Durability,
                9,
                "durability.generationReceipt.generation",
            )?
        || facts.fence
            != uint_field(
                envelope,
                RecordKind::Durability,
                10,
                "durability.generationReceipt.fence",
            )?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.generationReceipt",
        ));
    }
    if facts.compared
        != bool_field(
            envelope,
            RecordKind::Durability,
            11,
            "durability.generationReceipt.compared",
        )?
        || facts.data_sync
            != bool_field(envelope, RecordKind::Durability, 12, "durability.dataSync")?
        || facts.directory_sync
            != bool_field(
                envelope,
                RecordKind::Durability,
                13,
                "durability.directorySync",
            )?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.generationReceipt",
        ));
    }
    if !facts.compared {
        return Err(refusal(
            RefusalCode::PccStaleWriter,
            "durability.generationReceipt.compared",
        ));
    }
    if !facts.data_sync || !facts.directory_sync {
        return Err(refusal(
            RefusalCode::PccDurabilityIncomplete,
            "durability.sync",
        ));
    }
    if facts.staged_reread
        != bytes_field(
            envelope,
            RecordKind::Durability,
            14,
            "durability.stagedReread",
        )?
        || facts.published_reread
            != bytes_field(
                envelope,
                RecordKind::Durability,
                15,
                "durability.publishedReread",
            )?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.publishedReread",
        ));
    }
    Ok(())
}

pub(super) fn check_publication_facts(
    envelope: &ProofEnvelope,
    facts: &PccPublicationFacts,
) -> Result<(), PccRefusal> {
    match facts.outcome {
        PccPublicationOutcome::Published => {}
        PccPublicationOutcome::Race => {
            return Err(refusal(
                RefusalCode::PccPublicationRace,
                "publication.targetRef",
            ));
        }
        PccPublicationOutcome::Indeterminate => {
            return Err(refusal(
                RefusalCode::PccPublicationIndeterminate,
                "publication.publicationReceipt",
            ));
        }
    }
    if facts.kind != bytes_field(envelope, RecordKind::Publication, 1, "publication.kind")?
        || facts.target_ref
            != bytes_field(
                envelope,
                RecordKind::Publication,
                2,
                "publication.targetRef",
            )?
        || facts.before_git_head
            != bytes_field(
                envelope,
                RecordKind::Publication,
                3,
                "publication.beforeGitHead",
            )?
        || facts.after_git_commit
            != bytes_field(
                envelope,
                RecordKind::Publication,
                4,
                "publication.afterGitCommit",
            )?
        || facts.git_tree
            != bytes_field(envelope, RecordKind::Publication, 5, "publication.gitTree")?
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.kind",
        ));
    }
    if facts.ordinal_head
        != bytes_field(
            envelope,
            RecordKind::Publication,
            PUB_ORDINAL_HEAD,
            "publication.ordinalHead",
        )?
        || facts.mapping_record
            != bytes_field(
                envelope,
                RecordKind::Publication,
                PUB_MAPPING_RECORD,
                "publication.mappingRecord",
            )?
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.ordinalHead",
        ));
    }
    if facts.publication_receipt
        != bytes_field(
            envelope,
            RecordKind::Publication,
            8,
            "publication.publicationReceipt",
        )?
        || facts.publication_status
            != bytes_field(
                envelope,
                RecordKind::Publication,
                10,
                "publication.publicationStatus",
            )?
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.publicationReceipt",
        ));
    }
    if facts.publication_reread
        != bool_field(
            envelope,
            RecordKind::Publication,
            9,
            "publication.publicationReread",
        )?
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.publicationReread",
        ));
    }
    if !facts.publication_reread {
        return Err(refusal(
            RefusalCode::PccPublicationMissing,
            "publication.publicationReread",
        ));
    }
    if facts.witness_required
        != bool_field(
            envelope,
            RecordKind::Publication,
            11,
            "publication.witnessRequirement.required",
        )?
        || facts.strict_witness_required
            != bool_field(
                envelope,
                RecordKind::Publication,
                12,
                "publication.witnessRequirement.strictRequired",
            )?
        || facts.witness_intake_reconciliation_evidence.as_slice()
            != bytes_field(
                envelope,
                RecordKind::Publication,
                15,
                "publication.witnessIntakeReconciliation",
            )?
    {
        return Err(refusal(
            RefusalCode::PccWitnessMismatch,
            "publication.witnessResults",
        ));
    }
    if envelope.version == ProofVersion::V1
        && facts.witness_results.as_slice()
            != list_field(
                envelope,
                RecordKind::Publication,
                13,
                "publication.witnessResults",
            )?
    {
        return Err(refusal(
            RefusalCode::PccWitnessMismatch,
            "publication.witnessResults",
        ));
    }
    Ok(())
}

pub(super) fn check_warrant_durability_binding(
    warrant: &PccWarrantDecision,
    durability: &PccDurabilityFacts,
) -> Result<(), PccRefusal> {
    let coherent = match (warrant, durability.outcome) {
        (PccWarrantDecision::Admitted, PccDurabilityOutcome::Durable)
        | (PccWarrantDecision::ExactRetry { .. }, PccDurabilityOutcome::ExactRetry)
        | (PccWarrantDecision::HumanWithoutWarrant, _) => true,
        (PccWarrantDecision::Admitted, PccDurabilityOutcome::ExactRetry)
        | (PccWarrantDecision::ExactRetry { .. }, PccDurabilityOutcome::Durable) => false,
        (PccWarrantDecision::Refused(_), _)
        | (
            PccWarrantDecision::Admitted | PccWarrantDecision::ExactRetry { .. },
            PccDurabilityOutcome::StaleWriter | PccDurabilityOutcome::Indeterminate,
        ) => true,
    };
    if coherent {
        Ok(())
    } else {
        Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.operationId",
        ))
    }
}
