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
use crate::json::{self, Json};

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

fn digest(bytes: &[u8; 48]) -> Json {
    Json::text(format!("sha384:{}", hex::encode(bytes)))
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
                other => Json::Object(vec![("category", Json::text(other.category()))]),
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
        let next_action = create_refusal_next_action(refusal, path_text.as_deref(), true);
        let extra = vec![
            ("accepted", Json::Bool(false)),
            ("status", Json::text("refused")),
            ("code", Json::text(refusal.code_str())),
            ("field", Json::text(refusal.field)),
            ("path", path_text.clone().map_or(Json::Null, Json::text)),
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
        ];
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

/// Wraps a formatted `ord proof create` refusal in [`CliError::ProofCreate`].
pub(crate) fn create_refused(output: String, json: bool) -> CliError {
    CliError::ProofCreate {
        output,
        exit_code: 1,
        to_stderr: json && !legacy_proof_json(),
    }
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
                ("witness_quorum", Json::text("not_required")),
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
        let extra = vec![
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
        ];
        if legacy_proof_json() {
            let mut legacy = vec![("schema", Json::text(REFUSAL_SCHEMA))];
            legacy.extend(extra);
            return Json::Object(legacy).render() + "\n";
        }
        let mut message = format!("proof refused: {} at {}", refusal.code_str(), refusal.field);
        if let Some(path) = &refusal.path {
            let _ = write!(message, " (path: {})", String::from_utf8_lossy(path));
        }
        return json::error_with_fields("proof verify", "proof_refused", &message, extra);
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
    let _ = writeln!(out, "next action: {}", human_refusal_next_action(refusal));
    out
}

/// Formats an `ord proof verify` incomplete verdict in either JSON or plain human text.
pub(crate) fn format_verify_incomplete(
    incomplete: &IncompleteProof,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    if json {
        let extra = vec![
            ("contract", Json::text(VERIFY_CONTRACT)),
            ("accepted", Json::Bool(false)),
            ("status", Json::text("incomplete")),
            ("code", Json::text("ERR_PCC_MISSING_OBJECT")),
            ("field", Json::text("proof.evidence")),
            ("path", Json::Null),
            ("next_action", Json::text("supply-evidence-object")),
            ("evidence", evidence_map(["not_checked"; 8])),
            ("missing_dependencies", missing_json(&incomplete.missing)),
            ("resource_budget", budget_json()),
            (
                "evaluation_time",
                evaluation_time.map_or(Json::Null, Json::Number),
            ),
            ("input", input_json(version)),
            ("offset", Json::Null),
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

    let mut out = String::from("proof incomplete: supply the missing evidence\n");
    for item in &incomplete.missing {
        match item {
            MissingDependency::Object { field, object_id } => {
                let _ = writeln!(out, "missing object: {field} ({})", hex::encode(object_id));
            }
            MissingDependency::CapsuleSection(section) => {
                let _ = writeln!(out, "missing capsule section: {section}");
            }
            other => {
                let _ = writeln!(out, "missing dependency: {}", other.category());
            }
        }
    }
    out.push_str("next action: supply the missing evidence via --repo or --object-root\n");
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
        assert!(json.contains("\"schema\":\"ordinality.cli.v1\""));
        assert!(json.contains("\"command\":\"proof create\""));
        assert!(json.contains("\"ok\":false"));
        assert!(json.contains("\"kind\":\"proof_refused\""));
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
        assert!(json.contains("\"schema\":\"ordinality.cli.v1\""));
        assert!(json.contains("\"kind\":\"proof_refused\""));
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
        assert!(inc_json.contains("\"schema\":\"ordinality.cli.v1\""));
        assert!(inc_json.contains("\"kind\":\"proof_incomplete\""));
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

        let verify_json = format_verify_refusal(&refusal, None, ProofVersion::V1, true);
        assert!(
            verify_json.contains("\"next_action\":\"issue-warrant\""),
            "{verify_json}"
        );

        let verify_human = format_verify_refusal(&refusal, None, ProofVersion::V1, false);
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
}
