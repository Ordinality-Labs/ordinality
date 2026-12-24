//! Shared proof output dispatcher for `ord proof create` and `ord proof verify`.
//!
//! Formats accepted results, refusals, parse failures, and incomplete proofs as
//! stable JSON schemas when `--json` is set, and as readable plain human text
//! when `--json` is absent.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pqvcs_wire_proofs::change_proof::{
    IncompleteProof, MissingDependency, PccRefusal, ProofDigests, ProofVersion, RefusalCode,
};
use pqvcs_wire_proofs::proof_composition::ProofDependency;

use crate::display::escape;
use crate::error::CliError;
use crate::json::Json;
use crate::term::Style;

/// Verified witness-quorum status for an accepted proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum WitnessQuorumState {
    /// Policy did not require witness-quorum evidence.
    NotRequired,
    /// Required witness-quorum evidence was verified.
    Verified,
}

impl WitnessQuorumState {
    /// Stable snake_case projection used in verifier JSON output.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "not_required",
            Self::Verified => "verified",
        }
    }
}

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

fn refusal_evidence_statuses(field: &str) -> [&'static str; 8] {
    if field.starts_with("header.") || field.starts_with("envelope.") {
        return ["not_checked"; 8];
    }
    if field.starts_with("capsule.") || field.starts_with("result.") {
        return ["verified"; 8];
    }
    let mut statuses = ["not_checked"; 8];
    let category = if field.starts_with("repository.") {
        0
    } else if field.starts_with("proposal.") {
        1
    } else if field.starts_with("policy.") {
        2
    } else if field.starts_with("warrant.") {
        3
    } else if field.starts_with("authorization.") {
        4
    } else if field.starts_with("integration.") {
        5
    } else if field.starts_with("durability.") {
        6
    } else if field.starts_with("publication.") {
        7
    } else {
        return statuses;
    };
    for status in statuses.iter_mut().take(category) {
        *status = "verified";
    }
    if let Some(status) = statuses.get_mut(category) {
        *status = "refused";
    }
    statuses
}

fn sorted_scope_json(expected_scope: &[Vec<u8>]) -> Json {
    let mut ordered: Vec<&[u8]> = expected_scope.iter().map(Vec::as_slice).collect();
    ordered.sort_unstable();
    Json::Array(
        ordered
            .into_iter()
            .map(|path| Json::text(String::from_utf8_lossy(path).into_owned()))
            .collect(),
    )
}

fn digest(bytes: &[u8; 48]) -> Json {
    Json::text(format!("sha384:{}", hex::encode(bytes)))
}

fn missing_dependency_field(item: &MissingDependency) -> &'static str {
    match item {
        MissingDependency::Object { field, .. } => field,
        MissingDependency::CapsuleSection(_) => "capsule.sections",
        MissingDependency::PolicyEvidence => "policy.policyBytes",
        MissingDependency::AuthorizationEvidence => "authorization.actionBytes",
        MissingDependency::DurabilityEvidence => "durability.operationReceipt",
        MissingDependency::PublicationEvidence => "publication.publicationReceipt",
        MissingDependency::IntegrationEvidence => "integration.evidence",
        MissingDependency::WarrantEvidence => "warrant.present",
        MissingDependency::WitnessEvidence => "publication.witness",
        MissingDependency::ProofComposition(
            ProofDependency::WitnessQuorum | ProofDependency::StrictWitness,
        ) => "publication.witness",
        MissingDependency::ProofComposition(_) => "capsule.composition",
    }
}

fn incomplete_primary(missing: &BTreeSet<MissingDependency>) -> (RefusalCode, &'static str) {
    match missing.iter().next() {
        Some(MissingDependency::Object { field, .. }) => (RefusalCode::PccMissingObject, field),
        Some(MissingDependency::CapsuleSection(_)) => {
            (RefusalCode::PccCapsuleIncomplete, "capsule.sections")
        }
        Some(MissingDependency::PolicyEvidence) => {
            (RefusalCode::PccPolicyMissing, "policy.policyBytes")
        }
        Some(MissingDependency::AuthorizationEvidence) => (
            RefusalCode::PccAuthorizationIncomplete,
            "authorization.actionBytes",
        ),
        Some(MissingDependency::DurabilityEvidence) => (
            RefusalCode::PccDurabilityIncomplete,
            "durability.operationReceipt",
        ),
        Some(MissingDependency::PublicationEvidence) => (
            RefusalCode::PccPublicationMissing,
            "publication.publicationReceipt",
        ),
        Some(MissingDependency::IntegrationEvidence) => {
            (RefusalCode::PccMissingObject, "integration.evidence")
        }
        Some(MissingDependency::WarrantEvidence) => (RefusalCode::AcwRequired, "warrant.present"),
        Some(MissingDependency::WitnessEvidence) => {
            (RefusalCode::PccWitnessRequired, "publication.witness")
        }
        Some(MissingDependency::ProofComposition(
            ProofDependency::WitnessQuorum | ProofDependency::StrictWitness,
        )) => (RefusalCode::PccWitnessRequired, "publication.witness"),
        Some(MissingDependency::ProofComposition(_)) => {
            (RefusalCode::PccCapsuleIncomplete, "capsule.composition")
        }
        None => (RefusalCode::PccMissingObject, "proof.evidence"),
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

const ACW_REQUIRED_HUMAN_NEXT_ACTION: &str = "ord proof warrant --run <run_id> --output <path>";

fn human_refusal_next_action(refusal: &PccRefusal) -> &str {
    match refusal.code {
        RefusalCode::AcwRequired => ACW_REQUIRED_HUMAN_NEXT_ACTION,
        _ => refusal.next_action(),
    }
}

fn create_refusal_next_action(refusal: &PccRefusal, path_text: Option<&str>, json: bool) -> String {
    path_text.map_or_else(
        || {
            if json {
                refusal.next_action().to_owned()
            } else {
                human_refusal_next_action(refusal).to_owned()
            }
        },
        |path| {
            format!(
                "reissue the agent change warrant with {path} in its canonical path list, or remove that path from the proposal"
            )
        },
    )
}

/// Formats an `ord proof create` refusal in either JSON or plain human text.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_create_refusal(
    refusal: &PccRefusal,
    expected_scope: &[Vec<u8>],
    json: bool,
) -> String {
    format_create_refusal_styled(refusal, expected_scope, json, Style::plain())
}

/// Formats an `ord proof create` refusal in either JSON or human text styled with [`Style`].
pub(crate) fn format_create_refusal_styled(
    refusal: &PccRefusal,
    expected_scope: &[Vec<u8>],
    json: bool,
    style: Style,
) -> String {
    if json {
        let path_text = refusal
            .path
            .as_ref()
            .map(|path| String::from_utf8_lossy(path).into_owned());
        let next_action = create_refusal_next_action(refusal, path_text.as_deref(), true);
        let mut fields = vec![
            ("schema", Json::text(REFUSAL_SCHEMA)),
            ("contract", Json::text(VERIFY_CONTRACT)),
            ("accepted", Json::Bool(false)),
            ("status", Json::text("refused")),
            ("code", Json::text(refusal.code_str())),
            ("field", Json::text(refusal.field)),
            ("path", path_text.map_or(Json::Null, Json::text)),
        ];
        if refusal.code == RefusalCode::AcwScope {
            fields.push(("rule", Json::text("canonical-path-coverage")));
            fields.push(("expected_scope", sorted_scope_json(expected_scope)));
        }
        fields.extend([
            ("next_action", Json::text(next_action)),
            (
                "evidence",
                evidence_map(refusal_evidence_statuses(refusal.field)),
            ),
            ("missing_dependencies", Json::Array(Vec::new())),
            ("resource_budget", budget_json()),
            ("evaluation_time", Json::Null),
            ("input", input_json(ProofVersion::V1)),
            (
                "offset",
                refusal
                    .offset
                    .map_or(Json::Null, |offset| Json::Number(offset as u64)),
            ),
            ("cause", Json::Null),
        ]);
        return Json::Object(fields).render() + "\n";
    }

    let escaped_path = refusal.path.as_deref().map(escape);
    let next_action = create_refusal_next_action(refusal, escaped_path.as_deref(), false);
    let mut out = String::new();
    let _ = write!(
        out,
        "{} {} at {}",
        style.conflict("proof refused:"),
        style.conflict(refusal.code_str()),
        style.header(refusal.field),
    );
    if let Some(path) = &escaped_path {
        let _ = write!(out, " (path: {})", style.path(path));
    }
    out.push('\n');
    if !expected_scope.is_empty() {
        let scope_list: Vec<String> = expected_scope
            .iter()
            .map(|path| style.path(&escape(path)))
            .collect();
        let _ = writeln!(
            out,
            "{} {}",
            style.header("expected scope:"),
            scope_list.join(", ")
        );
    }
    let _ = writeln!(out, "{} {next_action}", style.header("next action:"));
    out
}

/// Prints a formatted `ord proof create` refusal and returns exit code 1.
pub(crate) fn create_refused(ctx: &super::RunContext, output: String) -> CliError {
    let _ = ctx.print_stdout(&output);
    CliError::ProofCreate { exit_code: 1 }
}

/// Formats an accepted `ord proof verify` result in either JSON or plain human text.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_verify_accepted(
    digests: &ProofDigests,
    witness_quorum: WitnessQuorumState,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    format_verify_accepted_styled(
        digests,
        witness_quorum,
        evaluation_time,
        version,
        json,
        Style::plain(),
    )
}

/// Formats an accepted `ord proof verify` result in either JSON or human text styled with [`Style`].
pub(crate) fn format_verify_accepted_styled(
    digests: &ProofDigests,
    witness_quorum: WitnessQuorumState,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
    style: Style,
) -> String {
    if !json {
        return format!("{}\n", style.ok("proof accepted"));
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
                ("witness_quorum", Json::text(witness_quorum.as_str())),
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
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_verify_refusal(
    refusal: &PccRefusal,
    expected_scope: Option<&[Vec<u8>]>,
    cause: Option<Json>,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    format_verify_refusal_styled(
        refusal,
        expected_scope,
        cause,
        evaluation_time,
        version,
        json,
        Style::plain(),
    )
}

/// Formats an `ord proof verify` refusal (including parse failures) in either JSON or human text styled with [`Style`].
pub(crate) fn format_verify_refusal_styled(
    refusal: &PccRefusal,
    expected_scope: Option<&[Vec<u8>]>,
    cause: Option<Json>,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
    style: Style,
) -> String {
    if json {
        let mut fields = vec![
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
        ];
        if refusal.code == RefusalCode::AcwScope {
            fields.push(("rule", Json::text("canonical-path-coverage")));
            fields.push((
                "expected_scope",
                sorted_scope_json(expected_scope.unwrap_or(&[])),
            ));
        }
        fields.extend([
            ("next_action", Json::text(refusal.next_action())),
            (
                "evidence",
                evidence_map(refusal_evidence_statuses(refusal.field)),
            ),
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
            ("cause", cause.unwrap_or(Json::Null)),
        ]);
        return Json::Object(fields).render() + "\n";
    }

    let mut out = String::new();
    let _ = write!(
        out,
        "{} {} at {}",
        style.conflict("proof refused:"),
        style.conflict(refusal.code_str()),
        style.header(refusal.field),
    );
    if let Some(path) = &refusal.path {
        let _ = write!(out, " (path: {})", style.path(&escape(path)));
    }
    out.push('\n');
    let _ = writeln!(
        out,
        "{} {}",
        style.header("next action:"),
        human_refusal_next_action(refusal),
    );
    out
}

/// Formats an `ord proof verify` incomplete verdict in either JSON or plain human text.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_verify_incomplete(
    incomplete: &IncompleteProof,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    format_verify_incomplete_styled(incomplete, evaluation_time, version, json, Style::plain())
}

/// Formats an `ord proof verify` incomplete verdict in either JSON or human text styled with [`Style`].
pub(crate) fn format_verify_incomplete_styled(
    incomplete: &IncompleteProof,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
    style: Style,
) -> String {
    if json {
        let (code, field) = incomplete_primary(&incomplete.missing);
        return Json::Object(vec![
            ("schema", Json::text(INCOMPLETE_SCHEMA)),
            ("contract", Json::text(VERIFY_CONTRACT)),
            ("accepted", Json::Bool(false)),
            ("status", Json::text("incomplete")),
            ("code", Json::text(code.as_str())),
            ("field", Json::text(field)),
            ("path", Json::Null),
            ("next_action", Json::text(code.next_action())),
            ("evidence", evidence_map(["not_checked"; 8])),
            ("missing_dependencies", missing_json(&incomplete.missing)),
            ("resource_budget", budget_json()),
            (
                "evaluation_time",
                evaluation_time.map_or(Json::Null, Json::Number),
            ),
            ("input", input_json(version)),
            ("offset", Json::Null),
            ("cause", Json::Null),
        ])
        .render()
            + "\n";
    }

    let mut out = format!(
        "{} supply the missing evidence\n",
        style.warning("proof incomplete:")
    );
    for item in &incomplete.missing {
        match item {
            MissingDependency::Object { field, object_id } => {
                let _ = writeln!(
                    out,
                    "{} {field} ({})",
                    style.warning("missing object:"),
                    style.revision_id_unique(&hex::encode(object_id)),
                );
            }
            MissingDependency::CapsuleSection(section) => {
                let _ = writeln!(
                    out,
                    "{} {section}",
                    style.warning("missing capsule section:"),
                );
            }
            other => {
                let _ = writeln!(
                    out,
                    "{} {}",
                    style.warning("missing dependency:"),
                    other.category(),
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "{} supply the missing evidence via --repo or --object-root",
        style.header("next action:"),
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
    use pqvcs_wire_proofs::change_proof::RefusalCode;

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
        let json = format_verify_refusal(&refusal, None, None, None, ProofVersion::V1, true);
        assert!(json.contains("pqvcs/proof-refusal/v1"));
        assert!(json.contains("pqvcs/change-proof/v1"));
        assert!(json.contains("\"cause\":null"), "{json}");
        let json_v2 = format_verify_refusal(&refusal, None, None, None, ProofVersion::V2, true);
        assert!(json_v2.contains("pqvcs/change-proof/v2"));
        assert!(json_v2.contains("pqvcs/change-proof/envelope-digest/v2"));
        let human = format_verify_refusal(&refusal, None, None, None, ProofVersion::V1, false);
        assert!(!human.trim_start().starts_with('{'), "{human}");
        assert!(human.contains("ERR_PCC_CAPSULE_MISMATCH"), "{human}");
        assert!(human.contains("envelope.bytes"), "{human}");
        assert!(human.contains("next action:"), "{human}");

        let mut scope_refusal = PccRefusal::at_path(
            RefusalCode::AcwScope,
            "warrant.paths",
            b"demo/out-of-scope.txt",
        );
        scope_refusal.offset = None;
        let scope = vec![b"demo/z.txt".to_vec(), b"demo/a.txt".to_vec()];
        let scope_json = format_verify_refusal(
            &scope_refusal,
            Some(&scope),
            None,
            None,
            ProofVersion::V1,
            true,
        );
        assert!(
            scope_json.contains("\"code\":\"ERR_ACW_SCOPE\""),
            "{scope_json}"
        );
        assert!(
            scope_json.contains("\"rule\":\"canonical-path-coverage\""),
            "{scope_json}"
        );
        assert!(
            scope_json.contains("\"expected_scope\":[\"demo/a.txt\",\"demo/z.txt\"]"),
            "{scope_json}"
        );
        assert!(scope_json.contains("\"cause\":null"), "{scope_json}");
        assert!(
            scope_json.contains("\"next_action\":\"narrow-change-or-reissue\""),
            "{scope_json}"
        );

        let mut missing = BTreeSet::new();
        missing.insert(MissingDependency::Object {
            field: "proposal.outputObjectIds",
            object_id: vec![0xab; 48],
        });
        let incomplete = IncompleteProof { missing };
        let inc_json = format_verify_incomplete(&incomplete, None, ProofVersion::V1, true);
        assert!(inc_json.contains("pqvcs/proof-incomplete/v1"));
        assert!(
            inc_json.contains("\"code\":\"ERR_PCC_MISSING_OBJECT\""),
            "{inc_json}"
        );
        assert!(
            inc_json.contains("\"field\":\"proposal.outputObjectIds\""),
            "{inc_json}"
        );
        assert!(
            inc_json.contains("\"next_action\":\"supply-evidence-object\""),
            "{inc_json}"
        );
        assert!(inc_json.contains("\"cause\":null"), "{inc_json}");
        let inc_human = format_verify_incomplete(&incomplete, None, ProofVersion::V1, false);
        assert!(!inc_human.trim_start().starts_with('{'), "{inc_human}");
        assert!(inc_human.contains("proof incomplete"), "{inc_human}");
        assert!(
            inc_human.contains("proposal.outputObjectIds"),
            "{inc_human}"
        );
        assert!(inc_human.contains("next action:"), "{inc_human}");

        let witness_incomplete = IncompleteProof {
            missing: BTreeSet::from([MissingDependency::WitnessEvidence]),
        };
        let witness_json =
            format_verify_incomplete(&witness_incomplete, None, ProofVersion::V2, true);
        assert!(
            witness_json.contains("\"code\":\"ERR_PCC_WITNESS_REQUIRED\""),
            "{witness_json}"
        );
        assert!(
            witness_json.contains("\"field\":\"publication.witness\""),
            "{witness_json}"
        );
        assert!(
            witness_json.contains("\"next_action\":\"supply-required-witness\""),
            "{witness_json}"
        );
        assert!(
            witness_json.contains(
                "\"missing_dependencies\":[{\"category\":\"witness-evidence\",\"field\":\"publication.witness\"}]"
            ),
            "{witness_json}"
        );

        let capsule_incomplete = IncompleteProof {
            missing: BTreeSet::from([MissingDependency::CapsuleSection(11)]),
        };
        let capsule_json =
            format_verify_incomplete(&capsule_incomplete, None, ProofVersion::V1, true);
        assert!(
            capsule_json.contains("\"code\":\"ERR_PCC_CAPSULE_INCOMPLETE\""),
            "{capsule_json}"
        );
        assert!(
            capsule_json.contains("\"field\":\"capsule.sections\""),
            "{capsule_json}"
        );
        assert!(
            capsule_json.contains("\"next_action\":\"supply-complete-capsule\""),
            "{capsule_json}"
        );
        assert!(
            capsule_json.contains(
                "\"missing_dependencies\":[{\"category\":\"capsule-section\",\"section\":11}]"
            ),
            "{capsule_json}"
        );
    }

    #[test]
    fn verify_accepted_reflects_witness_quorum_state() {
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
        let not_req = format_verify_accepted(
            &digests,
            WitnessQuorumState::NotRequired,
            None,
            ProofVersion::V1,
            true,
        );
        assert!(
            not_req.contains("\"witness_quorum\":\"not_required\""),
            "{not_req}"
        );
        let verified = format_verify_accepted(
            &digests,
            WitnessQuorumState::Verified,
            Some(150),
            ProofVersion::V2,
            true,
        );
        assert!(
            verified.contains("\"witness_quorum\":\"verified\""),
            "{verified}"
        );
    }

    #[test]
    fn acw_required_refusal_prints_runnable_warrant_command_in_human_mode() {
        use clap::Parser;

        #[derive(Debug, Parser)]
        struct WarrantHarness {
            #[command(flatten)]
            args: super::super::proof_create::ProofWarrantArgs,
        }

        let refusal = PccRefusal::new(RefusalCode::AcwRequired, "warrant");

        let create_json = format_create_refusal(&refusal, &[], true);
        assert!(
            create_json.contains("\"next_action\":\"issue-warrant\""),
            "{create_json}"
        );

        let create_human = format_create_refusal(&refusal, &[], false);
        assert!(
            create_human.contains("next action: ord proof warrant --run <run_id> --output <path>"),
            "{create_human}"
        );

        let verify_json = format_verify_refusal(&refusal, None, None, None, ProofVersion::V1, true);
        assert!(
            verify_json.contains("\"next_action\":\"issue-warrant\""),
            "{verify_json}"
        );

        let verify_human =
            format_verify_refusal(&refusal, None, None, None, ProofVersion::V1, false);
        assert!(
            verify_human.contains("next action: ord proof warrant --run <run_id> --output <path>"),
            "{verify_human}"
        );

        let parsed = WarrantHarness::try_parse_from([
            "warrant",
            "--run",
            "01234567",
            "--output",
            "warrant.acw",
        ])
        .expect("printed ord proof warrant command should parse with clap");
        assert_eq!(parsed.args.run.as_deref(), Some("01234567"));
        assert!(!parsed.args.latest);
    }

    #[test]
    fn styled_proof_formatters_emit_ansi_in_color_mode_and_none_in_plain_or_json() {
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
        let accepted_plain = format_verify_accepted_styled(
            &digests,
            WitnessQuorumState::NotRequired,
            None,
            ProofVersion::V1,
            false,
            Style::plain(),
        );
        assert_eq!(accepted_plain, "proof accepted\n");
        assert!(!accepted_plain.contains('\x1b'));
        let accepted_colored = format_verify_accepted_styled(
            &digests,
            WitnessQuorumState::NotRequired,
            None,
            ProofVersion::V1,
            false,
            Style::colored(),
        );
        assert_eq!(accepted_colored, "\x1b[1;32mproof accepted\x1b[0m\n");
        let accepted_json = format_verify_accepted_styled(
            &digests,
            WitnessQuorumState::NotRequired,
            None,
            ProofVersion::V1,
            true,
            Style::colored(),
        );
        assert!(!accepted_json.contains('\x1b'));

        let mut refusal = PccRefusal::new(RefusalCode::AcwScope, "warrant.paths");
        refusal.path = Some(b"src/\x1b[31mevil.rs".to_vec());
        let scope = vec![b"src/allowed.rs".to_vec()];
        let create_plain = format_create_refusal_styled(&refusal, &scope, false, Style::plain());
        assert_eq!(create_plain, format_create_refusal(&refusal, &scope, false));
        assert!(!create_plain.contains('\x1b'));
        let create_colored =
            format_create_refusal_styled(&refusal, &scope, false, Style::colored());
        assert!(create_colored.contains("\x1b[1;31mproof refused:\x1b[0m"));
        assert!(create_colored.contains("\x1b[1;31mERR_ACW_SCOPE\x1b[0m"));
        assert!(create_colored.contains("\x1b[35msrc/allowed.rs\x1b[0m"));
        assert!(!create_colored.contains("\x1b[31mevil.rs"));
        assert!(
            !format_create_refusal_styled(&refusal, &scope, true, Style::colored())
                .contains('\x1b')
        );

        let verify_refusal_plain = format_verify_refusal_styled(
            &refusal,
            Some(&scope),
            None,
            None,
            ProofVersion::V1,
            false,
            Style::plain(),
        );
        assert_eq!(
            verify_refusal_plain,
            format_verify_refusal(&refusal, Some(&scope), None, None, ProofVersion::V1, false)
        );
        assert!(!verify_refusal_plain.contains('\x1b'));
        let verify_refusal_colored = format_verify_refusal_styled(
            &refusal,
            Some(&scope),
            None,
            None,
            ProofVersion::V1,
            false,
            Style::colored(),
        );
        assert!(verify_refusal_colored.contains("\x1b[1;31mproof refused:\x1b[0m"));
        assert!(!format_verify_refusal_styled(
            &refusal,
            Some(&scope),
            None,
            None,
            ProofVersion::V1,
            true,
            Style::colored(),
        )
        .contains('\x1b'));

        let incomplete = IncompleteProof {
            missing: BTreeSet::from([MissingDependency::Object {
                field: "proposal.outputObjectIds",
                object_id: vec![0xab; 48],
            }]),
        };
        let inc_plain = format_verify_incomplete_styled(
            &incomplete,
            None,
            ProofVersion::V1,
            false,
            Style::plain(),
        );
        assert_eq!(
            inc_plain,
            format_verify_incomplete(&incomplete, None, ProofVersion::V1, false)
        );
        assert!(!inc_plain.contains('\x1b'));
        let inc_colored = format_verify_incomplete_styled(
            &incomplete,
            None,
            ProofVersion::V1,
            false,
            Style::colored(),
        );
        assert!(inc_colored.contains("\x1b[1;33mproof incomplete:\x1b[0m"));
        assert!(inc_colored.contains("\x1b[1;33mmissing object:\x1b[0m"));
        assert!(!format_verify_incomplete_styled(
            &incomplete,
            None,
            ProofVersion::V1,
            true,
            Style::colored(),
        )
        .contains('\x1b'));
    }
}
