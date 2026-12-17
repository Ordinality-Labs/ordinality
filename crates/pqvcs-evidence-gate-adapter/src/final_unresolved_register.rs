//! JSON adapter for the final unresolved-items register checker.
//!
//! The adapter strictly parses one immutable packet and forwards exact facts to
//! the sans-I/O checker. It never executes review, treats artifact presence as
//! approval, closes an item, or grants deployment/public-release authority.

use std::fs;
use std::path::Path;

use pqvcs_server_qualification::evidence_gate::FreezeTree;
use pqvcs_server_qualification::final_unresolved_register::{
    evaluate_final_unresolved_register, ApprovalDisposition, ApprovalScope, CodingAuthorization,
    EvidenceCoordinate, ExactHashApproval, ExplicitRefusalEvidence, FinalItemStatus,
    FinalUnresolvedItem, FinalUnresolvedItemsRegister, FinalUnresolvedPacket,
    FinalUnresolvedRegisterVerification, PrerequisiteEvidence, ScopeDisposition,
};
use serde_json::Value;

use crate::{array, boolean, count, input, shape, text, AdapterError};

fn require_keys(value: &Value, path: &str, keys: &[&str]) -> Result<(), AdapterError> {
    let object = value
        .as_object()
        .ok_or_else(|| shape(path, "expected object"))?;
    for key in object.keys() {
        if !keys.contains(&key.as_str()) {
            return Err(shape(path, format!("unexpected field {key}")));
        }
    }
    Ok(())
}
fn object<'a>(value: &'a Value, path: &str, key: &str) -> Result<&'a Value, AdapterError> {
    value
        .get(key)
        .filter(|value| value.is_object())
        .ok_or_else(|| shape(path, format!("missing object field {key}")))
}
fn line_number(value: &Value, path: &str, key: &str) -> Result<u64, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| shape(path, format!("missing nonnegative integer field {key}")))
}
fn parse_freeze<'a>(value: &'a Value, path: &str) -> Result<FreezeTree<'a>, AdapterError> {
    require_keys(value, path, &["commit", "tree"])?;
    Ok(FreezeTree {
        commit: text(value, path, "commit")?,
        tree: text(value, path, "tree")?,
    })
}
fn parse_scope(value: &Value, path: &str) -> Result<ApprovalScope, AdapterError> {
    match text(value, path, "scope")? {
        "research-text" => Ok(ApprovalScope::ResearchText),
        "candidate-spec-freeze" => Ok(ApprovalScope::CandidateSpecFreeze),
        "implementation-authorization" => Ok(ApprovalScope::ImplementationAuthorization),
        "deployment-qualification" => Ok(ApprovalScope::DeploymentQualification),
        other => Err(shape(path, format!("unsupported approval scope {other}"))),
    }
}
fn parse_disposition(value: &Value, path: &str) -> Result<ApprovalDisposition, AdapterError> {
    match text(value, path, "disposition")? {
        "approved" => Ok(ApprovalDisposition::Approved),
        "not-approved" => Ok(ApprovalDisposition::NotApproved),
        other => Err(shape(
            path,
            format!("unsupported approval disposition {other}"),
        )),
    }
}
fn parse_scope_row(value: &Value, path: &str) -> Result<ScopeDisposition, AdapterError> {
    require_keys(value, path, &["scope", "disposition"])?;
    Ok(ScopeDisposition {
        scope: parse_scope(value, path)?,
        disposition: parse_disposition(value, path)?,
    })
}
fn parse_status(value: &Value, path: &str) -> Result<FinalItemStatus, AdapterError> {
    match text(value, path, "status")? {
        "open" => Ok(FinalItemStatus::Open),
        "refused" => Ok(FinalItemStatus::Refused),
        other => Err(shape(
            path,
            format!("unsupported final item status {other}"),
        )),
    }
}
fn parse_approval<'a>(
    value: &'a Value,
    path: &str,
) -> Result<(ExactHashApproval<'a>, Vec<ScopeDisposition>), AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "independent_review_artifact_sha256",
            "reviewer_identity",
            "reviewer_key_sha256",
            "reviewer_independence_verified",
            "review_exact_scope_verified",
            "review_precedes_approval_verified",
            "approval_artifact_sha256",
            "founder_identity",
            "founder_key_sha256",
            "founder_human_verified",
            "approval_exact_scope_verified",
            "requirements_sha256",
            "design_sha256",
            "tasks_sha256",
            "decision_log_sha256",
            "evidence_manifest_sha256",
            "capability_dag_sha256",
            "unresolved_decision_register_sha256",
            "scope_dispositions",
            "silent_edits_invalidate_approval",
            "input_digest_changes_reopen_dependents",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let scopes = array(value, path, "scope_dispositions")?
        .iter()
        .enumerate()
        .map(|(index, row)| parse_scope_row(row, &format!("{path}.scope_dispositions[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        ExactHashApproval {
            schema_version: text(value, path, "schema_version")?,
            freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
            independent_review_artifact_sha256: text(
                value,
                path,
                "independent_review_artifact_sha256",
            )?,
            reviewer_identity: text(value, path, "reviewer_identity")?,
            reviewer_key_sha256: text(value, path, "reviewer_key_sha256")?,
            reviewer_independence_verified: boolean(value, path, "reviewer_independence_verified")?,
            review_exact_scope_verified: boolean(value, path, "review_exact_scope_verified")?,
            review_precedes_approval_verified: boolean(
                value,
                path,
                "review_precedes_approval_verified",
            )?,
            approval_artifact_sha256: text(value, path, "approval_artifact_sha256")?,
            founder_identity: text(value, path, "founder_identity")?,
            founder_key_sha256: text(value, path, "founder_key_sha256")?,
            founder_human_verified: boolean(value, path, "founder_human_verified")?,
            approval_exact_scope_verified: boolean(value, path, "approval_exact_scope_verified")?,
            requirements_sha256: text(value, path, "requirements_sha256")?,
            design_sha256: text(value, path, "design_sha256")?,
            tasks_sha256: text(value, path, "tasks_sha256")?,
            decision_log_sha256: text(value, path, "decision_log_sha256")?,
            evidence_manifest_sha256: text(value, path, "evidence_manifest_sha256")?,
            capability_dag_sha256: text(value, path, "capability_dag_sha256")?,
            unresolved_decision_register_sha256: text(
                value,
                path,
                "unresolved_decision_register_sha256",
            )?,
            scope_dispositions: &[],
            silent_edits_invalidate_approval: boolean(
                value,
                path,
                "silent_edits_invalidate_approval",
            )?,
            input_digest_changes_reopen_dependents: boolean(
                value,
                path,
                "input_digest_changes_reopen_dependents",
            )?,
        },
        scopes,
    ))
}
fn parse_coding<'a>(value: &'a Value, path: &str) -> Result<CodingAuthorization<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "artifact_sha256",
            "authorization_sha256",
            "authorizer_identity",
            "authorizer_key_sha256",
            "human_authorizer_verified",
            "exact_scope_verified",
            "separate_from_founder_approval_verified",
            "after_preconditions_verified",
            "implementation_authorization_granted",
            "deployment_qualification_granted",
            "public_release_granted",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    Ok(CodingAuthorization {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        authorization_sha256: text(value, path, "authorization_sha256")?,
        authorizer_identity: text(value, path, "authorizer_identity")?,
        authorizer_key_sha256: text(value, path, "authorizer_key_sha256")?,
        human_authorizer_verified: boolean(value, path, "human_authorizer_verified")?,
        exact_scope_verified: boolean(value, path, "exact_scope_verified")?,
        separate_from_founder_approval_verified: boolean(
            value,
            path,
            "separate_from_founder_approval_verified",
        )?,
        after_preconditions_verified: boolean(value, path, "after_preconditions_verified")?,
        implementation_authorization_granted: boolean(
            value,
            path,
            "implementation_authorization_granted",
        )?,
        deployment_qualification_granted: boolean(value, path, "deployment_qualification_granted")?,
        public_release_granted: boolean(value, path, "public_release_granted")?,
    })
}
fn parse_prerequisite<'a>(
    value: &'a Value,
    path: &str,
) -> Result<PrerequisiteEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "task",
            "freeze",
            "status",
            "artifact_sha256",
            "report_sha256",
            "positive_cases",
            "intended_mutant_cases",
            "exact_error_positions",
            "unchanged_state_verified",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    Ok(PrerequisiteEvidence {
        schema_version: text(value, path, "schema_version")?,
        task: text(value, path, "task")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        status: text(value, path, "status")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        report_sha256: text(value, path, "report_sha256")?,
        positive_cases: count(value, path, "positive_cases")?,
        intended_mutant_cases: count(value, path, "intended_mutant_cases")?,
        exact_error_positions: count(value, path, "exact_error_positions")?,
        unchanged_state_verified: boolean(value, path, "unchanged_state_verified")?,
    })
}
fn parse_coordinate<'a>(
    value: &'a Value,
    path: &str,
) -> Result<EvidenceCoordinate<'a>, AdapterError> {
    let kind = text(value, path, "kind")?;
    match kind {
        "immutable-object" => {
            require_keys(value, path, &["kind", "object_sha256"])?;
            Ok(EvidenceCoordinate::ImmutableObject {
                object_sha256: text(value, path, "object_sha256")?,
            })
        }
        "repository-commit-path" => {
            require_keys(value, path, &["kind", "commit", "path", "object_sha256"])?;
            Ok(EvidenceCoordinate::RepositoryCommitPath {
                commit: text(value, path, "commit")?,
                path: text(value, path, "path")?,
                object_sha256: text(value, path, "object_sha256")?,
            })
        }
        "generated-replacement" => {
            require_keys(
                value,
                path,
                &[
                    "kind",
                    "replacement_text_sha256",
                    "generator_sha256",
                    "input_manifest_sha256",
                    "reproduction_evidence_sha256",
                ],
            )?;
            Ok(EvidenceCoordinate::GeneratedReplacement {
                replacement_text_sha256: text(value, path, "replacement_text_sha256")?,
                generator_sha256: text(value, path, "generator_sha256")?,
                input_manifest_sha256: text(value, path, "input_manifest_sha256")?,
                reproduction_evidence_sha256: text(value, path, "reproduction_evidence_sha256")?,
            })
        }
        "extracted-line-range" => {
            require_keys(
                value,
                path,
                &[
                    "kind",
                    "source_object_sha256",
                    "start_line",
                    "end_line",
                    "extracted_text_sha256",
                ],
            )?;
            Ok(EvidenceCoordinate::ExtractedLineRange {
                source_object_sha256: text(value, path, "source_object_sha256")?,
                start_line: line_number(value, path, "start_line")?,
                end_line: line_number(value, path, "end_line")?,
                extracted_text_sha256: text(value, path, "extracted_text_sha256")?,
            })
        }
        "unavailable-original" => {
            require_keys(
                value,
                path,
                &["kind", "unavailability_declaration_sha256", "replacement"],
            )?;
            let replacement = object(value, path, "replacement")?;
            Ok(EvidenceCoordinate::UnavailableOriginal {
                unavailability_declaration_sha256: text(
                    value,
                    path,
                    "unavailability_declaration_sha256",
                )?,
                replacement: Box::new(parse_coordinate(
                    replacement,
                    &format!("{path}.replacement"),
                )?),
            })
        }
        "live-mutable-reference" => {
            require_keys(value, path, &["kind", "reference"])?;
            Ok(EvidenceCoordinate::LiveMutableReference {
                reference: text(value, path, "reference")?,
            })
        }
        other => Err(shape(
            path,
            format!("unsupported evidence coordinate kind {other}"),
        )),
    }
}
fn parse_refusal<'a>(
    value: &'a Value,
    path: &str,
) -> Result<ExplicitRefusalEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "dependent_claim",
            "artifact_sha256",
            "startup_refusal_cases",
            "profile_refusal_cases",
            "exact_error_positions",
            "unchanged_state_verified",
            "explicit_refusal_verified",
            "not_represented_as_qualified",
        ],
    )?;
    Ok(ExplicitRefusalEvidence {
        schema_version: text(value, path, "schema_version")?,
        dependent_claim: text(value, path, "dependent_claim")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        startup_refusal_cases: count(value, path, "startup_refusal_cases")?,
        profile_refusal_cases: count(value, path, "profile_refusal_cases")?,
        exact_error_positions: count(value, path, "exact_error_positions")?,
        unchanged_state_verified: boolean(value, path, "unchanged_state_verified")?,
        explicit_refusal_verified: boolean(value, path, "explicit_refusal_verified")?,
        not_represented_as_qualified: boolean(value, path, "not_represented_as_qualified")?,
    })
}
fn parse_item<'a>(value: &'a Value, path: &str) -> Result<FinalUnresolvedItem<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "id",
            "owner",
            "gate",
            "evidence_sha256",
            "founder_dependency",
            "closing_evidence",
            "invalidation_rule",
            "coordinate",
            "coordinate_provenance_independently_verified",
            "status",
            "refusal",
        ],
    )?;
    let coordinate = object(value, path, "coordinate")?;
    let refusal = object(value, path, "refusal")?;
    Ok(FinalUnresolvedItem {
        id: text(value, path, "id")?,
        owner: text(value, path, "owner")?,
        gate: text(value, path, "gate")?,
        evidence_sha256: text(value, path, "evidence_sha256")?,
        founder_dependency: text(value, path, "founder_dependency")?,
        closing_evidence: text(value, path, "closing_evidence")?,
        invalidation_rule: text(value, path, "invalidation_rule")?,
        coordinate: parse_coordinate(coordinate, &format!("{path}.coordinate"))?,
        coordinate_provenance_independently_verified: boolean(
            value,
            path,
            "coordinate_provenance_independently_verified",
        )?,
        status: parse_status(value, path)?,
        refusal: parse_refusal(refusal, &format!("{path}.refusal"))?,
    })
}

struct RegisterParts<'a> {
    register: FinalUnresolvedItemsRegister<'a>,
    items: Vec<FinalUnresolvedItem<'a>>,
}
fn parse_register<'a>(value: &'a Value, path: &str) -> Result<RegisterParts<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "register_sha256",
            "review_artifact_sha256",
            "reviewer_identity",
            "reviewer_key_sha256",
            "reviewer_independence_verified",
            "exact_register_hash_reviewed",
            "items",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let items = array(value, path, "items")?
        .iter()
        .enumerate()
        .map(|(index, item)| parse_item(item, &format!("{path}.items[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RegisterParts {
        register: FinalUnresolvedItemsRegister {
            schema_version: text(value, path, "schema_version")?,
            freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
            register_sha256: text(value, path, "register_sha256")?,
            review_artifact_sha256: text(value, path, "review_artifact_sha256")?,
            reviewer_identity: text(value, path, "reviewer_identity")?,
            reviewer_key_sha256: text(value, path, "reviewer_key_sha256")?,
            reviewer_independence_verified: boolean(value, path, "reviewer_independence_verified")?,
            exact_register_hash_reviewed: boolean(value, path, "exact_register_hash_reviewed")?,
            items: &[],
        },
        items,
    })
}

struct PacketParts<'a> {
    approval: ExactHashApproval<'a>,
    scopes: Vec<ScopeDisposition>,
    coding: CodingAuthorization<'a>,
    prerequisites: Vec<PrerequisiteEvidence<'a>>,
    register: FinalUnresolvedItemsRegister<'a>,
    items: Vec<FinalUnresolvedItem<'a>>,
    schema_version: &'a str,
    freeze: FreezeTree<'a>,
    evidence_manifest_sha256: &'a str,
}

fn parse_packet<'a>(value: &'a Value) -> Result<PacketParts<'a>, AdapterError> {
    let path = "final_unresolved_packet";
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "evidence_manifest_sha256",
            "exact_hash_approval",
            "coding_authorization",
            "prerequisites",
            "register",
        ],
    )?;
    let freeze_value = object(value, path, "freeze")?;
    let approval_value = object(value, path, "exact_hash_approval")?;
    let coding_value = object(value, path, "coding_authorization")?;
    let register_value = object(value, path, "register")?;
    let (mut approval, scopes) =
        parse_approval(approval_value, &format!("{path}.exact_hash_approval"))?;
    let coding = parse_coding(coding_value, &format!("{path}.coding_authorization"))?;
    let prerequisites = array(value, path, "prerequisites")?
        .iter()
        .enumerate()
        .map(|(index, row)| parse_prerequisite(row, &format!("{path}.prerequisites[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    let register_parts = parse_register(register_value, &format!("{path}.register"))?;
    approval.scope_dispositions = &[];
    Ok(PacketParts {
        approval,
        scopes,
        coding,
        prerequisites,
        register: register_parts.register,
        items: register_parts.items,
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze_value, &format!("{path}.freeze"))?,
        evidence_manifest_sha256: text(value, path, "evidence_manifest_sha256")?,
    })
}

/// Parse and evaluate one final unresolved-items packet against exact freeze IDs.
pub fn verify_final_unresolved_register_packet(
    path: &Path,
    commit: &str,
    tree: &str,
) -> Result<FinalUnresolvedRegisterVerification, AdapterError> {
    let bytes = fs::read(path).map_err(|error| input(path, error))?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|error| input(path, error))?;
    let mut parts = parse_packet(&value)?;
    parts.approval.scope_dispositions = &parts.scopes;
    parts.register.items = &parts.items;
    let packet = FinalUnresolvedPacket {
        schema_version: parts.schema_version,
        freeze: parts.freeze,
        evidence_manifest_sha256: parts.evidence_manifest_sha256,
        exact_hash_approval: parts.approval,
        coding_authorization: parts.coding,
        prerequisites: &parts.prerequisites,
        register: parts.register,
    };
    evaluate_final_unresolved_register(FreezeTree { commit, tree }, &packet)
        .map_err(AdapterError::FinalUnresolvedRegister)
}
