use pqvcs_wire_proofs::change_proof::{
    bool_field, bytes_field, check_witness_intake_reconciliation, evaluate_inner_impl, list_field,
    missing_dependencies, recompute_proof_digests, record_field, refusal, sha384, AcceptedProof,
    EvalFailure, IncompleteProof, MissingDependency, PccAuthorizationFacts, PccDecision,
    PccDecisionOutcome, PccDurabilityFacts, PccEvidenceCategory, PccPublicationFacts, PccRefusal,
    PccWarrantDecision, ProofEnvelope, ProofVerdict, RecordKind, RefusalCode, C_BYTES,
    I_INTEGRATED_TREE, POLICY_BYTES, P_CHANGE_ID, R_REPOSITORY_ID,
};
use std::collections::BTreeSet;
use std::fmt;

use pqvcs_server_identity::verify::{
    ApprovalAssurance, AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound,
    OrderStatus, RedactionStatus, StrictWitnessStatus, TimeTier, VerifierStatus,
    WitnessQuorumStatus,
};
use pqvcs_server_proofs_core::proof_composition::{
    compose_proof, ProofCompositionInput, ProofCompositionObservations,
    ProofCompositionRequirements, ProofSubjectPin, ValidatedProofSection,
};

use super::checks::{
    check_authorization_facts, check_build_evidence, check_durability_facts,
    check_integration_facts, check_policy_facts, check_publication_facts, check_warrant_decision,
    check_warrant_durability_binding,
};
use super::integration::{PccIntegrationEvaluation, PccPolicyEvaluation};

/// Complete sans-I/O input to the M5 PCC decision composer.
///
/// Every typed fact must already have been produced by its owning M4/M5
/// verifier.  This composer never performs I/O, reads a clock, mints evidence,
/// or treats a producer projection as authority.
pub struct PccEvaluationInput<'a> {
    /// Decoded canonical PCC envelope.
    pub envelope: &'a ProofEnvelope,
    /// Caller-supplied logical evaluation time.
    pub evaluation_time: Option<u64>,
    /// Object identifiers available through explicit read-only inputs.
    pub available_objects: &'a BTreeSet<Vec<u8>>,
    /// Independently validated typed M4 proof-section outputs.
    pub proof_sections: &'a [&'a dyn ValidatedProofSection],
    /// Caller-required M4 assurance dimensions.
    pub composition_requirements: ProofCompositionRequirements,
    /// Orthogonal facts observed outside the capsule sections.
    pub composition_observations: ProofCompositionObservations,
    /// Optional validated M4 handoff producer-build identifier (for example
    /// `M5BuildEvidenceInput::producer_build_id()`) for producer-build
    /// provenance. When supplied it must match `header.producerBuildId`; when
    /// absent the proof is still evaluated solely on its per-change evidence.
    /// This input never authorizes a change and its performance qualification
    /// is not an authorization predicate.
    pub build_evidence: Option<&'a str>,
    /// Typed policy evidence and replayed result.
    pub policy: Option<PccPolicyEvaluation<'a>>,
    /// Typed signed-action authorization facts.
    pub authorization: Option<PccAuthorizationFacts>,
    /// Typed deterministic integration result.
    pub integration: Option<PccIntegrationEvaluation<'a>>,
    /// Typed warrant-enforcement decision.
    pub warrant: Option<&'a PccWarrantDecision>,
    /// Typed durable-acceptance facts.
    pub durability: Option<PccDurabilityFacts>,
    /// Typed publication facts.
    pub publication: Option<PccPublicationFacts>,
}

impl fmt::Debug for PccEvaluationInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PccEvaluationInput")
            .field("envelope", self.envelope)
            .field("evaluation_time", &self.evaluation_time)
            .field("available_object_count", &self.available_objects.len())
            .field("proof_section_count", &self.proof_sections.len())
            .field("composition_requirements", &self.composition_requirements)
            .field("composition_observations", &self.composition_observations)
            .field("build_evidence_present", &self.build_evidence.is_some())
            .field("policy_present", &self.policy.is_some())
            .field("authorization_present", &self.authorization.is_some())
            .field("integration_present", &self.integration.is_some())
            .field("warrant_present", &self.warrant.is_some())
            .field("durability_present", &self.durability.is_some())
            .field("publication_present", &self.publication.is_some())
            .finish()
    }
}

/// Complete M5 decision-composition output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccEvaluation {
    /// First hard refusal, acceptance, or incomplete verdict.
    pub verdict: ProofVerdict,
    /// Orthogonal M4 verifier status composed from independently validated sections.
    pub verifier_status: VerifierStatus,
    /// The eight semantic PCC decisions in [`PccEvidenceCategory::ORDER`].
    pub decisions: Vec<PccDecision>,
}

impl PccEvaluation {
    /// Whether the complete proof is affirmatively accepted.
    pub fn accepted(&self) -> bool {
        matches!(self.verdict, ProofVerdict::Accepted(_))
    }
}

fn conservative_verifier_status() -> VerifierStatus {
    VerifierStatus {
        integrity: IntegrityStatus::NotChecked,
        order: OrderStatus::NotChecked,
        authorization: AuthorizationStatus::NotChecked,
        witness_quorum: WitnessQuorumStatus::Unknown,
        strict_witness: StrictWitnessStatus::Missing,
        freshness: FreshnessStatus::Unknown,
        time_interval_ms: None,
        time_tier: TimeTier::Unknown,
        approval_assurance: ApprovalAssurance::Unknown,
        legacy_unbound: LegacyUnbound::NotLegacy,
        redaction_status: RedactionStatus::Unknown,
        flags: BTreeSet::new(),
    }
}

#[doc(hidden)]
pub fn fixed16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (target, source) in out.iter_mut().zip(bytes.iter().copied()) {
        *target = source;
    }
    out
}

struct ComposedM4 {
    status: VerifierStatus,
    missing: BTreeSet<MissingDependency>,
    failure: Option<PccRefusal>,
}

fn compose_m4_sections(envelope: &ProofEnvelope, input: &PccEvaluationInput<'_>) -> ComposedM4 {
    let mut missing = BTreeSet::new();
    let mut failure = None;
    let mut status = conservative_verifier_status();

    let capsule_bytes = match bytes_field(envelope, RecordKind::Capsule, C_BYTES, "capsule.bytes") {
        Ok(bytes) => bytes,
        Err(error) => {
            return ComposedM4 {
                status,
                missing,
                failure: Some(error),
            };
        }
    };
    match pqvcs_wire::capsule::decode(capsule_bytes) {
        Ok(capsule) => {
            let repository_domain = bytes_field(
                envelope,
                RecordKind::Repository,
                1,
                "repository.authorityDomain",
            );
            let repository_id = bytes_field(
                envelope,
                RecordKind::Repository,
                R_REPOSITORY_ID,
                "repository.repositoryId",
            );
            let journal_log = bytes_field(
                envelope,
                RecordKind::Repository,
                3,
                "repository.authorityJournalId",
            );
            let target_log = bytes_field(
                envelope,
                RecordKind::Repository,
                4,
                "repository.targetLogId",
            );
            let proposal_change = bytes_field(
                envelope,
                RecordKind::Proposal,
                P_CHANGE_ID,
                "proposal.changeId",
            );
            let integrated_tree = bytes_field(
                envelope,
                RecordKind::Integration,
                I_INTEGRATED_TREE,
                "integration.integratedTree",
            );
            let manifest_bound = match (
                repository_domain,
                repository_id,
                journal_log,
                target_log,
                proposal_change,
                integrated_tree,
            ) {
                (Ok(domain), Ok(repo), Ok(journal), Ok(target), Ok(change), Ok(result_tree)) => {
                    if capsule.manifest.domain.as_slice() != domain
                        || capsule.manifest.repo.as_slice() != repo
                    {
                        Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifest"))
                    } else if capsule.manifest.subject.1 != change {
                        Err(refusal(
                            RefusalCode::PccCapsuleMismatch,
                            "capsule.manifest.subject",
                        ))
                    } else if capsule.manifest.result.1 != result_tree {
                        Err(refusal(
                            RefusalCode::PccCapsuleMismatch,
                            "capsule.manifest.result",
                        ))
                    } else {
                        ProofSubjectPin::from_manifest(
                            &capsule.manifest,
                            fixed16(journal),
                            fixed16(target),
                        )
                        .map_err(|_| refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifest"))
                    }
                }
                (Err(error), _, _, _, _, _)
                | (_, Err(error), _, _, _, _)
                | (_, _, Err(error), _, _, _)
                | (_, _, _, Err(error), _, _)
                | (_, _, _, _, Err(error), _)
                | (_, _, _, _, _, Err(error)) => Err(error),
            };

            match manifest_bound {
                Ok(pin) => {
                    let composition_input = ProofCompositionInput {
                        subject: &pin,
                        sections: input.proof_sections,
                        requirements: input.composition_requirements,
                        observations: input.composition_observations.clone(),
                    };
                    match compose_proof(&composition_input) {
                        Ok(composition) => {
                            status = composition.status.clone();
                            for dependency in composition.missing_dependencies {
                                missing.insert(MissingDependency::ProofComposition(dependency));
                            }
                        }
                        Err(_) => {
                            failure = Some(refusal(
                                RefusalCode::PccCapsuleMismatch,
                                "capsule.proofSections",
                            ));
                        }
                    }
                }
                Err(error) => failure = Some(error),
            }
        }
        Err(_) => {
            failure = Some(refusal(RefusalCode::PccCapsuleMalformed, "capsule.bytes"));
        }
    }

    ComposedM4 {
        status,
        missing,
        failure,
    }
}

fn refusal_rank(refusal: &PccRefusal) -> u8 {
    let code = refusal.code.as_str();
    if matches!(
        refusal.code,
        RefusalCode::PccSchemaUnsupported
            | RefusalCode::PccUnknownField
            | RefusalCode::PccNoncanonical
            | RefusalCode::PccTruncated
            | RefusalCode::PccTrailingBytes
            | RefusalCode::PccResourceLimit
    ) {
        1
    } else if refusal.code == RefusalCode::PccActionSignatureInvalid
        || refusal.field.starts_with("authorization.action.")
        || refusal.field.starts_with("authorization.signature")
        || refusal.field.starts_with("authorization.delegation")
        || code.starts_with("ERR_ACW_")
    {
        4
    } else if code.starts_with("ERR_PCC_CAPSULE_") {
        9
    } else if code.starts_with("ERR_PCC_WITNESS_") || code.starts_with("ERR_PCC_PUBLICATION_") {
        8
    } else if code.starts_with("ERR_PCC_DURABILITY_") || refusal.code == RefusalCode::PccStaleWriter
    {
        7
    } else if code.starts_with("ERR_PCC_AUTHORIZATION_")
        || refusal.code == RefusalCode::PccActionSignatureInvalid
    {
        6
    } else if code.starts_with("ERR_PCC_MERGE_")
        || code.starts_with("ERR_PCC_INTEGRATION_")
        || refusal.code == RefusalCode::PccProposalMismatch
    {
        5
    } else if code.starts_with("ERR_PCC_POLICY_") {
        3
    } else if code.starts_with("ERR_PCC_REPOSITORY_")
        || refusal.code == RefusalCode::PccStalePrevious
    {
        2
    } else if refusal.field.starts_with("capsule.") {
        9
    } else if refusal.field.starts_with("publication.") {
        8
    } else if refusal.field.starts_with("durability.") {
        7
    } else if refusal.field.starts_with("authorization.") {
        6
    } else if refusal.field.starts_with("integration.") || refusal.field.starts_with("proposal.") {
        5
    } else if refusal.field.starts_with("warrant.") {
        4
    } else if refusal.field.starts_with("policy.") {
        3
    } else if refusal.field.starts_with("repository.") {
        2
    } else {
        1
    }
}

fn refusal_category(refusal: &PccRefusal) -> PccEvidenceCategory {
    let field = refusal.field;
    let code = refusal.code.as_str();
    if code.starts_with("ERR_ACW_") || field.starts_with("warrant.") {
        PccEvidenceCategory::Warrant
    } else if field.starts_with("policy.") || code.starts_with("ERR_PCC_POLICY_") {
        PccEvidenceCategory::Policy
    } else if field.starts_with("integration.")
        || code.starts_with("ERR_PCC_MERGE_")
        || code.starts_with("ERR_PCC_INTEGRATION_")
    {
        PccEvidenceCategory::Integration
    } else if field.starts_with("proposal.") {
        PccEvidenceCategory::Proposal
    } else if field.starts_with("authorization.")
        || code.starts_with("ERR_PCC_AUTHORIZATION_")
        || refusal.code == RefusalCode::PccActionSignatureInvalid
    {
        PccEvidenceCategory::Authorization
    } else if field.starts_with("durability.")
        || code.starts_with("ERR_PCC_DURABILITY_")
        || refusal.code == RefusalCode::PccStaleWriter
    {
        PccEvidenceCategory::Durability
    } else if field.starts_with("publication.")
        || code.starts_with("ERR_PCC_PUBLICATION_")
        || code.starts_with("ERR_PCC_WITNESS_")
    {
        PccEvidenceCategory::Publication
    } else {
        PccEvidenceCategory::Repository
    }
}

fn missing_for_incomplete_refusal(code: RefusalCode) -> Option<MissingDependency> {
    match code {
        RefusalCode::PccPolicyMissing => Some(MissingDependency::PolicyEvidence),
        RefusalCode::PccAuthorizationIncomplete => Some(MissingDependency::AuthorizationEvidence),
        RefusalCode::PccDurabilityIncomplete => Some(MissingDependency::DurabilityEvidence),
        RefusalCode::PccPublicationMissing => Some(MissingDependency::PublicationEvidence),
        RefusalCode::PccWitnessRequired => Some(MissingDependency::WitnessEvidence),
        RefusalCode::PccCapsuleIncomplete => Some(MissingDependency::CapsuleSection(0)),
        _ => None,
    }
}

fn push_hard_or_missing(
    hard: &mut Vec<(u8, PccEvidenceCategory, PccRefusal)>,
    missing: &mut BTreeSet<MissingDependency>,
    category: PccEvidenceCategory,
    error: PccRefusal,
) {
    if let Some(dependency) = missing_for_incomplete_refusal(error.code) {
        missing.insert(dependency);
    } else {
        hard.push((refusal_rank(&error), category, error));
    }
}

fn dependency_owner(dependency: &MissingDependency) -> Option<PccEvidenceCategory> {
    match dependency {
        MissingDependency::Object { field, .. } => {
            if field.starts_with("proposal.") {
                Some(PccEvidenceCategory::Proposal)
            } else if field.starts_with("policy.") {
                Some(PccEvidenceCategory::Policy)
            } else {
                None
            }
        }
        MissingDependency::PolicyEvidence => Some(PccEvidenceCategory::Policy),
        MissingDependency::AuthorizationEvidence => Some(PccEvidenceCategory::Authorization),
        MissingDependency::DurabilityEvidence => Some(PccEvidenceCategory::Durability),
        MissingDependency::PublicationEvidence | MissingDependency::WitnessEvidence => {
            Some(PccEvidenceCategory::Publication)
        }
        MissingDependency::IntegrationEvidence => Some(PccEvidenceCategory::Integration),
        MissingDependency::WarrantEvidence => Some(PccEvidenceCategory::Warrant),
        MissingDependency::CapsuleSection(_) | MissingDependency::ProofComposition(_) => None,
    }
}

/// Evaluates the eight PCC decisions against independently typed evidence.
///
/// This is the M5 core composition boundary.  The envelope supplies the exact
/// canonical claims; the caller supplies validated M4 proof sections and typed
/// policy, warrant, integration, durability, publication, and authorization
/// facts from their owning verifiers.  The result preserves the first hard
/// mismatch in the design-order and keeps the orthogonal M4 verifier status
/// independent of acceptance.  Absent evidence yields [`ProofVerdict::Incomplete`]
/// and can never become an affirmative acceptance.
pub fn evaluate_pcc(input: &PccEvaluationInput<'_>) -> PccEvaluation {
    let envelope = input.envelope;
    let typed_policy_bytes = input
        .policy
        .and_then(|evaluation| evaluation.policy.encode().ok());
    let composed = compose_m4_sections(envelope, input);
    let mut missing = missing_dependencies(envelope, input.available_objects);
    missing.extend(composed.missing.iter().cloned());
    if let Some(canonical) = typed_policy_bytes.as_deref() {
        let inline = bytes_field(envelope, RecordKind::Policy, POLICY_BYTES, "policy.bytes");
        let evidence_object =
            bytes_field(envelope, RecordKind::Policy, 5, "policy.evidenceObjectId");
        if let (Ok(b""), Ok(object_id)) = (inline, evidence_object)
            && object_id == sha384(canonical).as_slice()
        {
            missing.remove(&MissingDependency::Object {
                field: "policy.evidenceObjectId",
                object_id: object_id.to_vec(),
            });
        }
    }

    if input.policy.is_none() {
        missing.insert(MissingDependency::PolicyEvidence);
    }
    let permit_explicit_human_warrant_absence = input
        .warrant
        .is_some_and(|decision| matches!(decision, PccWarrantDecision::HumanWithoutWarrant));
    if input.authorization.is_none()
        || (!permit_explicit_human_warrant_absence
            && input
                .authorization
                .as_ref()
                .is_some_and(|facts| facts.delegation_valid.is_none()))
    {
        missing.insert(MissingDependency::AuthorizationEvidence);
    }
    if input.integration.is_none() {
        missing.insert(MissingDependency::IntegrationEvidence);
    }
    if input.warrant.is_none() {
        missing.insert(MissingDependency::WarrantEvidence);
    }
    if input.durability.is_none() {
        missing.insert(MissingDependency::DurabilityEvidence);
    }
    if input.publication.is_none() {
        missing.insert(MissingDependency::PublicationEvidence);
    }

    let mut hard: Vec<(u8, PccEvidenceCategory, PccRefusal)> = Vec::new();
    match evaluate_inner_impl(
        envelope,
        input.evaluation_time,
        permit_explicit_human_warrant_absence,
        typed_policy_bytes.as_deref(),
        true,
        None,
    ) {
        Ok(_) => {}
        Err(EvalFailure::Incomplete(dependencies)) => {
            missing.extend(dependencies);
        }
        Err(EvalFailure::Refusal(error)) => {
            let category = refusal_category(&error);
            push_hard_or_missing(&mut hard, &mut missing, category, error);
        }
    }
    if let Some(error) = composed.failure {
        let category = refusal_category(&error);
        push_hard_or_missing(&mut hard, &mut missing, category, error);
    }

    if let Some(producer_build_id) = input.build_evidence
        && let Err(error) = check_build_evidence(envelope, producer_build_id)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Repository,
            error,
        );
    }

    if let Some(policy) = input.policy
        && let Err(error) = check_policy_facts(envelope, policy)
    {
        push_hard_or_missing(&mut hard, &mut missing, PccEvidenceCategory::Policy, error);
    }
    if let Some(warrant) = input.warrant {
        let warrant_required = input.policy.map(|policy| policy.warrant_required);
        if let Err(error) = check_warrant_decision(envelope, warrant, warrant_required) {
            push_hard_or_missing(&mut hard, &mut missing, PccEvidenceCategory::Warrant, error);
        }
    }
    if let Some(ref authorization) = input.authorization
        && let Err(error) = check_authorization_facts(authorization)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Authorization,
            error,
        );
    }
    if let Some(ref integration) = input.integration {
        if let Err(error) = check_integration_facts(envelope, integration) {
            push_hard_or_missing(
                &mut hard,
                &mut missing,
                PccEvidenceCategory::Integration,
                error,
            );
        }
    } else if record_field(envelope, RecordKind::Integration)
        .ok()
        .and_then(|record| record.bytes_list(7))
        .is_some_and(|conflict_set| !conflict_set.is_empty())
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Integration,
            refusal(RefusalCode::PccMergeConflict, "integration.conflictSet"),
        );
    }
    if let Some(ref durability) = input.durability
        && let Err(error) = check_durability_facts(envelope, durability)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Durability,
            error,
        );
    }
    if let Some(ref publication) = input.publication
        && let Err(error) = check_publication_facts(envelope, publication)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Publication,
            error,
        );
    }
    if let (Some(warrant), Some(durability)) = (input.warrant, input.durability.as_ref())
        && let Err(error) = check_warrant_durability_binding(warrant, durability)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Durability,
            error,
        );
    }

    let witness_required = bool_field(
        envelope,
        RecordKind::Publication,
        11,
        "publication.witnessRequirement.required",
    )
    .ok()
        == Some(true);
    let strict_required = bool_field(
        envelope,
        RecordKind::Publication,
        12,
        "publication.witnessRequirement.strictRequired",
    )
    .ok()
        == Some(true);
    let witness_evidence_required = witness_required || strict_required;
    if witness_evidence_required {
        if list_field(
            envelope,
            RecordKind::Publication,
            13,
            "publication.witnessResults",
        )
        .is_ok_and(|results| results.is_empty())
        {
            missing.insert(MissingDependency::WitnessEvidence);
        }
        match composed.status.witness_quorum {
            WitnessQuorumStatus::NotMet { .. } => hard.push((
                8,
                PccEvidenceCategory::Publication,
                refusal(
                    RefusalCode::PccWitnessQuorumInsufficient,
                    "publication.witnessResults",
                ),
            )),
            WitnessQuorumStatus::Unknown | WitnessQuorumStatus::NotRequired => {
                missing.insert(MissingDependency::WitnessEvidence);
            }
            WitnessQuorumStatus::Met { .. } => {}
        }
    }
    if witness_evidence_required {
        let result = input.publication.as_ref().map_or_else(
            || check_witness_intake_reconciliation(&[], None),
            |facts| {
                check_witness_intake_reconciliation(
                    &facts.witness_intake_reconciliation_evidence,
                    facts.witness_intake_reconciliation.as_ref(),
                )
            },
        );
        if let Err(error) = result {
            push_hard_or_missing(
                &mut hard,
                &mut missing,
                PccEvidenceCategory::Publication,
                error,
            );
        }
    }
    if strict_required {
        match composed.status.strict_witness {
            StrictWitnessStatus::Failed => hard.push((
                8,
                PccEvidenceCategory::Publication,
                refusal(
                    RefusalCode::PccWitnessMismatch,
                    "publication.witnessResults",
                ),
            )),
            StrictWitnessStatus::Missing | StrictWitnessStatus::NotRequired => {
                missing.insert(MissingDependency::WitnessEvidence);
            }
            StrictWitnessStatus::Verified => {}
        }
    }
    if witness_required && composed.status.freshness == FreshnessStatus::Stale {
        hard.push((
            8,
            PccEvidenceCategory::Publication,
            refusal(RefusalCode::PccWitnessStale, "publication.witnessResults"),
        ));
    }

    hard.sort_by_key(|(rank, category, _)| (*rank, *category));
    let first = hard.into_iter().next();
    let verdict = if let Some((_, _, error)) = first.as_ref() {
        ProofVerdict::Refused(error.clone())
    } else if !missing.is_empty() {
        ProofVerdict::Incomplete(IncompleteProof {
            missing: missing.clone(),
        })
    } else {
        match recompute_proof_digests(envelope, typed_policy_bytes.as_deref()) {
            Ok(digests) => ProofVerdict::Accepted(Box::new(AcceptedProof { digests })),
            Err(error) => ProofVerdict::Refused(error),
        }
    };

    let first_rank = first.as_ref().map(|(rank, _, _)| *rank);
    let first_category = first.as_ref().map(|(_, category, _)| *category);
    let decisions = PccEvidenceCategory::ORDER
        .into_iter()
        .map(|category| {
            let category_missing = missing
                .iter()
                .filter(|dependency| dependency_owner(dependency) == Some(category))
                .cloned()
                .collect::<BTreeSet<_>>();
            let outcome = if Some(category) == first_category {
                match first.as_ref() {
                    Some((_, _, error)) => PccDecisionOutcome::Refused(error.clone()),
                    None => PccDecisionOutcome::NotEvaluated,
                }
            } else if first_rank.is_some_and(|rank| category.evaluation_rank() >= rank) {
                PccDecisionOutcome::NotEvaluated
            } else if category_missing.is_empty() {
                PccDecisionOutcome::Passed
            } else {
                PccDecisionOutcome::Incomplete(category_missing)
            };
            PccDecision { category, outcome }
        })
        .collect();

    PccEvaluation {
        verdict,
        verifier_status: composed.status,
        decisions,
    }
}
