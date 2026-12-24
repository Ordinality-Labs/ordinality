//! Shared proof output dispatcher for `ord proof create` and `ord proof verify`.
//!
//! Formats accepted results, refusals, parse failures, and incomplete proofs as
//! stable JSON schemas when `--json` is set, and as readable plain human text
//! when `--json` is absent.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pqvcs_wire::change_proof::{
    IncompleteProof, MissingDependency, PccRefusal, ProofDigests, ProofVersion,
};

use crate::display::escape;
use crate::error::CliError;
use crate::json::{JsonArray, JsonObject, JsonSink, JsonWriter};

pub(crate) const CREATE_SCHEMA: &str = "pqvcs/proof-create-result/v1";
const VERIFY_CONTRACT: &str = "pqvcs/read-only-verifier-contract/v1";
const VERIFY_RESULT_SCHEMA: &str = "pqvcs/proof-verify-result/v1";
const REFUSAL_SCHEMA: &str = "pqvcs/proof-refusal/v1";
const INCOMPLETE_SCHEMA: &str = "pqvcs/proof-incomplete/v1";

fn write_budget<S: JsonSink>(w: &mut JsonObject<'_, S>) {
    w.field_u64("max_bytes", 268_435_456);
    w.field_u64("max_framed_items", 65_536);
    w.field_u64("max_paths", 4_096);
    w.field_u64("max_objects", 4_096);
    w.field_u64("max_path_bytes", 4_096);
    w.field_u64("max_path_segment_bytes", 255);
    w.field_u64("max_nesting", 32);
    w.field_u64("max_proof_path_nodes", 64);
    w.field_u64("max_proof_work", 65_536);
}

fn write_input<S: JsonSink>(w: &mut JsonObject<'_, S>, version: ProofVersion) {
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
    w.field_str("format", format);
    w.field_bool("canonical", true);
    w.field_str("digest_basis", digest_basis);
}

fn write_evidence_map<S: JsonSink>(w: &mut JsonObject<'_, S>, statuses: [&str; 8]) {
    let [repository, proposal, policy, warrant, authorization, integration, durability, publication] =
        statuses;
    for (name, status) in [
        ("repository", repository),
        ("proposal", proposal),
        ("policy", policy),
        ("warrant", warrant),
        ("authorization", authorization),
        ("integration", integration),
        ("durability", durability),
        ("publication", publication),
    ] {
        w.field_object(name, |obj| obj.field_str("status", status));
    }
}

fn format_digest(bytes: &[u8; 48]) -> String {
    format!("sha384:{}", hex::encode(bytes))
}

fn write_missing<S: JsonSink>(arr: &mut JsonArray<'_, S>, missing: &BTreeSet<MissingDependency>) {
    for item in missing {
        arr.object(|obj| match item {
            MissingDependency::Object { field, object_id } => {
                obj.field_str("category", "object");
                obj.field_str("field", field);
                obj.field_str("object_id", &hex::encode(object_id));
            }
            MissingDependency::CapsuleSection(section) => {
                obj.field_str("category", "capsule-section");
                obj.field_u64("section", *section);
            }
            other => {
                obj.field_str("category", other.category());
            }
        });
    }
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
            .map(|path| String::from_utf8_lossy(path));
        let next_action = create_refusal_next_action(refusal, path_text.as_deref());
        let mut w = JsonWriter::with_capacity(512);
        w.object(|obj| {
            obj.field_str("schema", REFUSAL_SCHEMA);
            obj.field_bool("accepted", false);
            obj.field_str("code", refusal.code_str());
            obj.field_str("field", refusal.field);
            obj.field_opt_str("path", path_text.as_deref());
            obj.field_str("rule", "canonical-path-coverage");
            obj.field_array("expected_scope", |arr| {
                for path in expected_scope {
                    arr.str(&String::from_utf8_lossy(path));
                }
            });
            obj.field_str("next_action", &next_action);
            obj.field_object("evidence", |ev| {
                write_evidence_map(
                    ev,
                    [
                        "verified",
                        "verified",
                        "verified",
                        "refused",
                        "not_checked",
                        "not_checked",
                        "not_checked",
                        "not_checked",
                    ],
                );
            });
        });
        w.newline();
        return w.into_string();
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
    let _ = crate::term::print_direct(&output);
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
    let mut w = JsonWriter::with_capacity(1024);
    w.object(|obj| {
        obj.field_str("schema", VERIFY_RESULT_SCHEMA);
        obj.field_str("contract", VERIFY_CONTRACT);
        obj.field_bool("accepted", true);
        obj.field_str("status", "accepted");
        obj.field_str("code", "OK");
        obj.field_str(
            "proof_digest",
            &format_digest(&digests.change_proof_envelope),
        );
        obj.field_str("capsule_digest", &format_digest(&digests.capsule));
        obj.field_object("evidence", |ev| write_evidence_map(ev, ["verified"; 8]));
        obj.field_object("verifier_status", |vs| {
            vs.field_str("integrity", "verified");
            vs.field_str("authorization", "verified");
            vs.field_str("witness_quorum", "not_required");
        });
        obj.field_array("missing_dependencies", |_| {});
        obj.field_object("resource_budget", write_budget);
        obj.field_opt_u64("evaluation_time", evaluation_time);
        obj.field_object("input", |inp| write_input(inp, version));
    });
    w.newline();
    w.into_string()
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
        let path_text = refusal.path.as_deref().map(String::from_utf8_lossy);
        let mut w = JsonWriter::with_capacity(1024);
        w.object(|obj| {
            obj.field_str("schema", REFUSAL_SCHEMA);
            obj.field_str("contract", VERIFY_CONTRACT);
            obj.field_bool("accepted", false);
            obj.field_str("status", "refused");
            obj.field_str("code", refusal.code_str());
            obj.field_str("field", refusal.field);
            obj.field_opt_str("path", path_text.as_deref());
            obj.field_str("next_action", refusal.next_action());
            obj.field_object("evidence", |ev| write_evidence_map(ev, statuses));
            obj.field_array("missing_dependencies", |_| {});
            obj.field_object("resource_budget", write_budget);
            obj.field_opt_u64("evaluation_time", evaluation_time);
            obj.field_object("input", |inp| write_input(inp, version));
            obj.field_opt_u64("offset", refusal.offset.map(|offset| offset as u64));
        });
        w.newline();
        return w.into_string();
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

/// Formats an `ord proof verify` incomplete verdict in either JSON or plain human text.
pub(crate) fn format_verify_incomplete(
    incomplete: &IncompleteProof,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    if json {
        let mut w = JsonWriter::with_capacity(1024);
        w.object(|obj| {
            obj.field_str("schema", INCOMPLETE_SCHEMA);
            obj.field_str("contract", VERIFY_CONTRACT);
            obj.field_bool("accepted", false);
            obj.field_str("status", "incomplete");
            obj.field_str("code", "ERR_PCC_MISSING_OBJECT");
            obj.field_str("field", "proof.evidence");
            obj.field_null("path");
            obj.field_str("next_action", "supply-evidence-object");
            obj.field_object("evidence", |ev| write_evidence_map(ev, ["not_checked"; 8]));
            obj.field_array("missing_dependencies", |arr| {
                write_missing(arr, &incomplete.missing);
            });
            obj.field_object("resource_budget", write_budget);
            obj.field_opt_u64("evaluation_time", evaluation_time);
            obj.field_object("input", |inp| write_input(inp, version));
            obj.field_null("offset");
        });
        w.newline();
        return w.into_string();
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
}
