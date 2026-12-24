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
use crate::json::{self, Json};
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

/// Returns whether the compatibility switch `ORD_LEGACY_PROOF_JSON=1` is active.
///
/// When enabled, `ord proof create` and `ord proof verify` emit the legacy
/// `pqvcs/proof-*-v1` JSON objects directly to stdout instead of wrapping them
/// in `ordinality.cli.v1`.
pub(crate) fn legacy_proof_json() -> bool {
    crate::env::var_os("ORD_LEGACY_PROOF_JSON")
        .and_then(|v| v.into_string().ok())
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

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
        let mut extra = vec![
            ("contract", Json::text(VERIFY_CONTRACT)),
            ("accepted", Json::Bool(false)),
            ("status", Json::text("refused")),
            ("code", Json::text(refusal.code_str())),
            ("field", Json::text(refusal.field)),
            ("path", path_text.clone().map_or(Json::Null, Json::text)),
        ];
        if refusal.code == RefusalCode::AcwScope {
            extra.push(("rule", Json::text("canonical-path-coverage")));
            extra.push(("expected_scope", sorted_scope_json(expected_scope)));
        }
        extra.extend([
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
        if legacy_proof_json() {
            let mut legacy = vec![("schema", Json::text(REFUSAL_SCHEMA))];
            legacy.extend(extra);
            return Json::Object(legacy).render() + "\n";
        }
        let mut message = format!("proof refused: {} at {}", refusal.code_str(), refusal.field);
        if let Some(path) = &path_text {
            let _ = write!(message, " (path: {path})");
        }
        return json::error_with_fields("proof create", "proof_refused", &message, extra);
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

/// Wraps a formatted `ord proof create` refusal in [`CliError::ProofCreate`].
pub(crate) fn create_refused(output: String, json: bool) -> CliError {
    CliError::ProofCreate {
        output,
        exit_code: 1,
        to_stderr: json && !legacy_proof_json(),
    }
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
    let fields = vec![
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
    ];
    if legacy_proof_json() {
        let mut legacy = vec![("schema", Json::text(VERIFY_RESULT_SCHEMA))];
        legacy.extend(fields);
        return Json::Object(legacy).render() + "\n";
    }
    json::success("proof verify", Json::Object(fields))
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
        if legacy_proof_json() {
            let mut legacy = vec![("schema", Json::text(REFUSAL_SCHEMA))];
            legacy.extend(fields);
            return Json::Object(legacy).render() + "\n";
        }
        let mut message = format!("proof refused: {} at {}", refusal.code_str(), refusal.field);
        if let Some(path) = &refusal.path {
            let _ = write!(message, " (path: {})", String::from_utf8_lossy(path));
        }
        return json::error_with_fields("proof verify", "proof_refused", &message, fields);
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
        let extra = vec![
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
        ];
        if legacy_proof_json() {
            let mut legacy = vec![("schema", Json::text(INCOMPLETE_SCHEMA))];
            legacy.extend(extra);
            return Json::Object(legacy).render() + "\n";
        }
        return json::error_with_fields(
            "proof verify",
            "proof_incomplete",
            "proof incomplete: supply the missing evidence",
            extra,
        );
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
pub(crate) fn verify_error(output: String, exit_code: u8, json: bool) -> CliError {
    CliError::ProofVerify {
        output,
        exit_code,
        to_stderr: json && !legacy_proof_json(),
    }
}

#[cfg(test)]
mod tests;
