//! Shared proof output dispatcher for `ord proof create` and `ord proof verify`.
//!
//! Formats accepted results, refusals, parse failures, and incomplete proofs as
//! stable JSON schemas when `--json` is set, and as readable plain human text
//! when `--json` is absent.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pqvcs_wire::change_proof::{
    IncompleteProof, MissingDependency, PccRefusal, ProofDigests, ProofVersion, RefusalCode,
};

use crate::display::escape;
use crate::error::CliError;
use crate::json::Json;

pub(crate) const CREATE_SCHEMA: &str = "pqvcs/proof-create-result/v1";
const VERIFY_CONTRACT: &str = "pqvcs/read-only-verifier-contract/v1";
const VERIFY_RESULT_SCHEMA: &str = "pqvcs/proof-verify-result/v1";
const REFUSAL_SCHEMA: &str = "pqvcs/proof-refusal/v1";
const INCOMPLETE_SCHEMA: &str = "pqvcs/proof-incomplete/v1";

fn budget_json() -> Json {
    Json::Object(vec![
        ("max_bytes", Json::Number(268_435_456)),
        ("max_framed_items", Json::Number(65_536)),
        ("max_paths", Json::Number(4_096)),
        ("max_objects", Json::Number(4_096)),
        ("max_path_bytes", Json::Number(4_096)),
        ("max_path_segment_bytes", Json::Number(255)),
        ("max_nesting", Json::Number(32)),
        ("max_proof_path_nodes", Json::Number(64)),
        ("max_proof_work", Json::Number(65_536)),
    ])
}

fn input_json(version: ProofVersion) -> Json {
    let (format, digest_basis) = match version {
        ProofVersion::V1 => (
            "pqvcs/change-proof/v1",
            "pqvcs/change-proof/envelope-transport-digest/v1",
        ),
        ProofVersion::V2 => (
            "pqvcs/change-proof/v2",
            "pqvcs/change-proof/envelope-digest/v2",
        ),
    };
    Json::Object(vec![
        ("format", Json::text(format)),
        ("canonical", Json::Bool(true)),
        ("digest_basis", Json::text(digest_basis)),
    ])
}

fn evidence(status: &str) -> Json {
    Json::Object(vec![("status", Json::text(status))])
}

fn evidence_map(statuses: [&str; 8]) -> Json {
    let [repository, proposal, policy, warrant, authorization, integration, durability, publication] =
        statuses;
    Json::Object(vec![
        ("repository", evidence(repository)),
        ("proposal", evidence(proposal)),
        ("policy", evidence(policy)),
        ("warrant", evidence(warrant)),
        ("authorization", evidence(authorization)),
        ("integration", evidence(integration)),
        ("durability", evidence(durability)),
        ("publication", evidence(publication)),
    ])
}

fn digest(bytes: &[u8; 48]) -> Json {
    Json::text(format!("sha384:{}", hex::encode(bytes)))
}

fn missing_dependency_field(item: &MissingDependency) -> &'static str {
    match item {
        MissingDependency::Object { field, .. } => field,
        MissingDependency::CapsuleSection(_) => "capsule.sections",
        MissingDependency::PolicyEvidence => "policy.evidence",
        MissingDependency::AuthorizationEvidence => "authorization.trustAnchors",
        MissingDependency::DurabilityEvidence => "durability.evidence",
        MissingDependency::PublicationEvidence => "publication.evidence",
        MissingDependency::IntegrationEvidence => "integration.evidence",
        MissingDependency::WarrantEvidence => "warrant.evaluationTime",
        MissingDependency::WitnessEvidence => "publication.witness",
        MissingDependency::ProofComposition(_) => "proof.evidence",
    }
}

fn missing_dependency_code(item: &MissingDependency) -> RefusalCode {
    match item {
        MissingDependency::Object { .. }
        | MissingDependency::IntegrationEvidence
        | MissingDependency::ProofComposition(_) => RefusalCode::PccMissingObject,
        MissingDependency::CapsuleSection(_) => RefusalCode::PccCapsuleIncomplete,
        MissingDependency::PolicyEvidence => RefusalCode::PccPolicyMissing,
        MissingDependency::AuthorizationEvidence | MissingDependency::WarrantEvidence => {
            RefusalCode::PccAuthorizationIncomplete
        }
        MissingDependency::DurabilityEvidence => RefusalCode::PccDurabilityIncomplete,
        MissingDependency::PublicationEvidence => RefusalCode::PccPublicationMissing,
        MissingDependency::WitnessEvidence => RefusalCode::PccWitnessRequired,
    }
}

fn missing_json(missing: &BTreeSet<MissingDependency>) -> Json {
    Json::Array(
        missing
            .iter()
            .map(|item| match item {
                MissingDependency::Object { field, object_id } => Json::Object(vec![
                    ("category", Json::text("object")),
                    ("field", Json::text(*field)),
                    ("object_id", Json::text(hex::encode(object_id))),
                ]),
                MissingDependency::CapsuleSection(section) => Json::Object(vec![
                    ("category", Json::text("capsule-section")),
                    ("section", Json::Number(*section)),
                ]),
                other => Json::Object(vec![
                    ("category", Json::text(other.category())),
                    ("field", Json::text(missing_dependency_field(other))),
                ]),
            })
            .collect(),
    )
}

fn create_refusal_next_action(refusal: &PccRefusal, path_text: Option<&str>) -> String {
    path_text.map_or_else(
        || refusal.next_action().to_owned(),
        |path| {
            format!(
                "reissue the agent change warrant with {path} in its canonical path list, or remove that path from the proposal"
            )
        },
    )
}

/// Formats an `ord proof create` refusal in either JSON or plain human text.
pub(crate) fn format_create_refusal(
    refusal: &PccRefusal,
    expected_scope: &[Vec<u8>],
    json: bool,
) -> String {
    if json {
        let path_text = refusal
            .path
            .as_ref()
            .map(|path| String::from_utf8_lossy(path).into_owned());
        let next_action = create_refusal_next_action(refusal, path_text.as_deref());
        return Json::Object(vec![
            ("schema", Json::text(REFUSAL_SCHEMA)),
            ("accepted", Json::Bool(false)),
            ("code", Json::text(refusal.code_str())),
            ("field", Json::text(refusal.field)),
            ("path", path_text.map_or(Json::Null, Json::text)),
            ("rule", Json::text("canonical-path-coverage")),
            (
                "expected_scope",
                Json::Array(
                    expected_scope
                        .iter()
                        .map(|path| Json::text(String::from_utf8_lossy(path).into_owned()))
                        .collect(),
                ),
            ),
            ("next_action", Json::text(next_action)),
            (
                "evidence",
                evidence_map([
                    "verified",
                    "verified",
                    "verified",
                    "refused",
                    "not_checked",
                    "not_checked",
                    "not_checked",
                    "not_checked",
                ]),
            ),
        ])
        .render()
            + "\n";
    }

    let escaped_path = refusal.path.as_deref().map(escape);
    let next_action = create_refusal_next_action(refusal, escaped_path.as_deref());
    let mut out = String::new();
    let _ = write!(
        out,
        "proof refused: {} at {}",
        refusal.code_str(),
        refusal.field
    );
    if let Some(path) = &escaped_path {
        let _ = write!(out, " (path: {path})");
    }
    out.push('\n');
    if !expected_scope.is_empty() {
        let scope_list: Vec<String> = expected_scope.iter().map(|path| escape(path)).collect();
        let _ = writeln!(out, "expected scope: {}", scope_list.join(", "));
    }
    let _ = writeln!(out, "next action: {next_action}");
    out
}

/// Prints a formatted `ord proof create` refusal and returns exit code 1.
pub(crate) fn create_refused(output: String) -> CliError {
    print!("{output}");
    CliError::ProofCreate { exit_code: 1 }
}

/// Formats an accepted `ord proof verify` result in either JSON or plain human text.
pub(crate) fn format_verify_accepted(
    digests: &ProofDigests,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    if !json {
        return "proof accepted\n".to_owned();
    }
    Json::Object(vec![
        ("schema", Json::text(VERIFY_RESULT_SCHEMA)),
        ("contract", Json::text(VERIFY_CONTRACT)),
        ("accepted", Json::Bool(true)),
        ("status", Json::text("accepted")),
        ("code", Json::text("OK")),
        ("proof_digest", digest(&digests.change_proof_envelope)),
        ("capsule_digest", digest(&digests.capsule)),
        ("evidence", evidence_map(["verified"; 8])),
        (
            "verifier_status",
            Json::Object(vec![
                ("integrity", Json::text("verified")),
                ("authorization", Json::text("verified")),
                (
                    "witness_quorum",
                    Json::text(match version {
                        ProofVersion::V1 => "not_required",
                        ProofVersion::V2 => "verified",
                    }),
                ),
            ]),
        ),
        ("missing_dependencies", Json::Array(Vec::new())),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json(version)),
    ])
    .render()
        + "\n"
}

/// Formats an `ord proof verify` refusal (including parse failures) in either JSON or plain human text.
pub(crate) fn format_verify_refusal(
    refusal: &PccRefusal,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    if json {
        let mut statuses = ["not_checked"; 8];
        let category = if refusal.field.starts_with("repository.") {
            0
        } else if refusal.field.starts_with("proposal.") {
            1
        } else if refusal.field.starts_with("policy.") {
            2
        } else if refusal.field.starts_with("warrant.") {
            3
        } else if refusal.field.starts_with("authorization.") {
            4
        } else if refusal.field.starts_with("integration.") {
            5
        } else if refusal.field.starts_with("durability.") {
            6
        } else if refusal.field.starts_with("publication.") {
            7
        } else {
            0
        };
        for status in statuses.iter_mut().take(category) {
            *status = "verified";
        }
        if let Some(status) = statuses.get_mut(category) {
            *status = "refused";
        }
        return Json::Object(vec![
            ("schema", Json::text(REFUSAL_SCHEMA)),
            ("contract", Json::text(VERIFY_CONTRACT)),
            ("accepted", Json::Bool(false)),
            ("status", Json::text("refused")),
            ("code", Json::text(refusal.code_str())),
            ("field", Json::text(refusal.field)),
            (
                "path",
                refusal
                    .path
                    .as_ref()
                    .map_or(Json::Null, |path| Json::text(String::from_utf8_lossy(path))),
            ),
            ("next_action", Json::text(refusal.next_action())),
            ("evidence", evidence_map(statuses)),
            ("missing_dependencies", Json::Array(Vec::new())),
            ("resource_budget", budget_json()),
            (
                "evaluation_time",
                evaluation_time.map_or(Json::Null, Json::Number),
            ),
            ("input", input_json(version)),
            (
                "offset",
                refusal
                    .offset
                    .map_or(Json::Null, |offset| Json::Number(offset as u64)),
            ),
        ])
        .render()
            + "\n";
    }

    let mut out = String::new();
    let _ = write!(
        out,
        "proof refused: {} at {}",
        refusal.code_str(),
        refusal.field
    );
    if let Some(path) = &refusal.path {
        let _ = write!(out, " (path: {})", escape(path));
    }
    out.push('\n');
    let _ = writeln!(out, "next action: {}", refusal.next_action());
    out
}

fn incomplete_human_next_action(missing: &BTreeSet<MissingDependency>) -> String {
    let mut actions = Vec::new();
    if missing
        .iter()
        .any(|item| matches!(item, MissingDependency::Object { .. }))
    {
        actions.push("supply missing objects via --repo or --object-root");
    }
    if missing.contains(&MissingDependency::AuthorizationEvidence) {
        actions.push("supply signer trust anchors via --trust-anchors or --repo");
    }
    if missing.contains(&MissingDependency::WarrantEvidence) {
        actions.push("supply an explicit logical evaluation time via --evaluation-time");
    }
    if missing.contains(&MissingDependency::WitnessEvidence) {
        actions.push("supply witness evidence and --witness-trust-anchors");
    }
    if actions.is_empty() {
        "supply the missing evidence via --repo or --object-root".to_owned()
    } else {
        actions.join("; ")
    }
}

/// Formats an `ord proof verify` incomplete verdict in either JSON or plain human text.
pub(crate) fn format_verify_incomplete(
    incomplete: &IncompleteProof,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    let primary_code = incomplete
        .missing
        .iter()
        .next()
        .map_or(RefusalCode::PccMissingObject, missing_dependency_code);
    let primary_field = incomplete
        .missing
        .iter()
        .next()
        .map_or("proof.evidence", missing_dependency_field);

    if json {
        return Json::Object(vec![
            ("schema", Json::text(INCOMPLETE_SCHEMA)),
            ("contract", Json::text(VERIFY_CONTRACT)),
            ("accepted", Json::Bool(false)),
            ("status", Json::text("incomplete")),
            ("code", Json::text(primary_code.as_str())),
            ("field", Json::text(primary_field)),
            ("path", Json::Null),
            ("next_action", Json::text(primary_code.next_action())),
            ("evidence", evidence_map(["not_checked"; 8])),
            ("missing_dependencies", missing_json(&incomplete.missing)),
            ("resource_budget", budget_json()),
            (
                "evaluation_time",
                evaluation_time.map_or(Json::Null, Json::Number),
            ),
            ("input", input_json(version)),
            ("offset", Json::Null),
        ])
        .render()
            + "\n";
    }

    let mut out = String::from("proof incomplete: supply the missing evidence\n");
    for item in &incomplete.missing {
        match item {
            MissingDependency::Object { field, object_id } => {
                let _ = writeln!(out, "missing object: {field} ({})", hex::encode(object_id));
            }
            MissingDependency::CapsuleSection(section) => {
                let _ = writeln!(out, "missing capsule section: {section}");
            }
            MissingDependency::AuthorizationEvidence => {
                let _ = writeln!(
                    out,
                    "missing dependency: authorization-evidence (signer trust anchors)"
                );
            }
            MissingDependency::WarrantEvidence => {
                let _ = writeln!(
                    out,
                    "missing dependency: warrant-evidence (logical evaluation time)"
                );
            }
            other => {
                let _ = writeln!(out, "missing dependency: {}", other.category());
            }
        }
    }
    let _ = writeln!(
        out,
        "next action: {}",
        incomplete_human_next_action(&incomplete.missing)
    );
    out
}

/// Wraps a formatted verifier failure in [`CliError::ProofVerify`].
pub(crate) fn verify_error(output: String, exit_code: u8) -> CliError {
    CliError::ProofVerify { output, exit_code }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_wire::change_proof::RefusalCode;

    #[test]
    fn create_refusal_formats_human_and_json_modes() {
        let mut refusal = PccRefusal::new(RefusalCode::AcwScope, "warrant.paths");
        refusal.path = Some(b"demo/out-of-scope.txt".to_vec());
        let scope = vec![b"demo/allowed.txt".to_vec()];

        let json = format_create_refusal(&refusal, &scope, true);
        assert!(json.starts_with('{'));
        assert!(json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""));
        assert!(json.contains("\"code\":\"ERR_ACW_SCOPE\""));

        let human = format_create_refusal(&refusal, &scope, false);
        assert!(!human.trim_start().starts_with('{'), "{human}");
        assert!(human.contains("ERR_ACW_SCOPE"), "{human}");
        assert!(human.contains("warrant.paths"), "{human}");
        assert!(human.contains("demo/out-of-scope.txt"), "{human}");
        assert!(human.contains("demo/allowed.txt"), "{human}");
        assert!(human.contains("next action:"), "{human}");
    }

    #[test]
    fn verify_refusal_and_incomplete_format_human_and_json_modes() {
        let refusal = PccRefusal::new(RefusalCode::PccCapsuleMismatch, "envelope.bytes");
        let json = format_verify_refusal(&refusal, None, ProofVersion::V1, true);
        assert!(json.contains("pqvcs/proof-refusal/v1"));
        assert!(json.contains("pqvcs/change-proof/v1"));
        let json_v2 = format_verify_refusal(&refusal, None, ProofVersion::V2, true);
        assert!(json_v2.contains("pqvcs/change-proof/v2"));
        assert!(json_v2.contains("pqvcs/change-proof/envelope-digest/v2"));
        let human = format_verify_refusal(&refusal, None, ProofVersion::V1, false);
        assert!(!human.trim_start().starts_with('{'), "{human}");
        assert!(human.contains("ERR_PCC_CAPSULE_MISMATCH"), "{human}");
        assert!(human.contains("envelope.bytes"), "{human}");
        assert!(human.contains("next action:"), "{human}");

        let mut missing = BTreeSet::new();
        missing.insert(MissingDependency::Object {
            field: "proposal.outputObjectIds",
            object_id: vec![0xab; 48],
        });
        let incomplete = IncompleteProof { missing };
        let inc_json = format_verify_incomplete(&incomplete, None, ProofVersion::V1, true);
        assert!(inc_json.contains("pqvcs/proof-incomplete/v1"));
        let inc_human = format_verify_incomplete(&incomplete, None, ProofVersion::V1, false);
        assert!(!inc_human.trim_start().starts_with('{'), "{inc_human}");
        assert!(inc_human.contains("proof incomplete"), "{inc_human}");
        assert!(
            inc_human.contains("proposal.outputObjectIds"),
            "{inc_human}"
        );
        assert!(inc_human.contains("next action:"), "{inc_human}");
    }

    #[test]
    fn verify_accepted_reports_witness_quorum_by_version() {
        let digests = ProofDigests {
            change_proof_envelope: [0x11; 48],
            proposal: [0x22; 48],
            policy: [0x33; 48],
            warrant: [0x44; 48],
            authorization: [0x55; 48],
            integration: [0x66; 48],
            durability: [0x77; 48],
            publication: [0x88; 48],
            capsule: [0x99; 48],
        };
        let v1_json = format_verify_accepted(&digests, Some(150), ProofVersion::V1, true);
        assert!(
            v1_json.contains("\"witness_quorum\":\"not_required\""),
            "{v1_json}"
        );
        let v2_json = format_verify_accepted(&digests, Some(150), ProofVersion::V2, true);
        assert!(
            v2_json.contains("\"witness_quorum\":\"verified\""),
            "{v2_json}"
        );
    }

    #[test]
    fn verify_incomplete_reports_specific_codes_and_next_actions() {
        let mut missing_auth = BTreeSet::new();
        missing_auth.insert(MissingDependency::AuthorizationEvidence);
        let auth_json = format_verify_incomplete(
            &IncompleteProof {
                missing: missing_auth.clone(),
            },
            Some(150),
            ProofVersion::V1,
            true,
        );
        assert!(
            auth_json.contains("\"code\":\"ERR_PCC_AUTHORIZATION_INCOMPLETE\""),
            "{auth_json}"
        );
        assert!(
            auth_json.contains("\"field\":\"authorization.trustAnchors\""),
            "{auth_json}"
        );
        assert!(
            auth_json.contains("\"next_action\":\"supply-authorization-evidence\""),
            "{auth_json}"
        );
        let auth_human = format_verify_incomplete(
            &IncompleteProof {
                missing: missing_auth,
            },
            Some(150),
            ProofVersion::V1,
            false,
        );
        assert!(auth_human.contains("--trust-anchors"), "{auth_human}");

        let mut missing_time = BTreeSet::new();
        missing_time.insert(MissingDependency::WarrantEvidence);
        let time_json = format_verify_incomplete(
            &IncompleteProof {
                missing: missing_time.clone(),
            },
            None,
            ProofVersion::V1,
            true,
        );
        assert!(
            time_json.contains("\"code\":\"ERR_PCC_AUTHORIZATION_INCOMPLETE\""),
            "{time_json}"
        );
        assert!(
            time_json.contains("\"field\":\"warrant.evaluationTime\""),
            "{time_json}"
        );
        let time_human = format_verify_incomplete(
            &IncompleteProof {
                missing: missing_time,
            },
            None,
            ProofVersion::V1,
            false,
        );
        assert!(time_human.contains("--evaluation-time"), "{time_human}");
    }
}
