#![forbid(unsafe_code)]

use pqvcs_evidence_gate_adapter::final_unresolved_register::verify_final_unresolved_register_packet;
use pqvcs_evidence_gate_adapter::AdapterError;
use pqvcs_server_qualification::final_unresolved_register::{
    canonical_final_unresolved_items_sha256, EvidenceCoordinate, ExplicitRefusalEvidence,
    FinalItemStatus, FinalUnresolvedItem, EXPLICIT_REFUSAL_EVIDENCE_SCHEMA,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const TREE: &str = "89abcdef0123456789abcdef0123456789abcdef";

fn sha(byte: char) -> String {
    std::iter::repeat_n(byte, 64).collect()
}
fn freeze() -> Value {
    json!({"commit":COMMIT,"tree":TREE})
}
fn approval() -> Value {
    json!({
        "schema_version":"m4-exact-hash-approval/v1",
        "freeze":freeze(),
        "independent_review_artifact_sha256":sha('1'),
        "reviewer_identity":"independent-reviewer-01",
        "reviewer_key_sha256":sha('2'),
        "reviewer_independence_verified":true,
        "review_exact_scope_verified":true,
        "review_precedes_approval_verified":true,
        "approval_artifact_sha256":sha('3'),
        "founder_identity":"founder-01",
        "founder_key_sha256":sha('4'),
        "founder_human_verified":true,
        "approval_exact_scope_verified":true,
        "requirements_sha256":sha('a'),
        "design_sha256":sha('b'),
        "tasks_sha256":sha('c'),
        "decision_log_sha256":sha('d'),
        "evidence_manifest_sha256":sha('e'),
        "capability_dag_sha256":sha('f'),
        "unresolved_decision_register_sha256":sha('1'),
        "scope_dispositions":[
            {"scope":"research-text","disposition":"approved"},
            {"scope":"candidate-spec-freeze","disposition":"approved"},
            {"scope":"implementation-authorization","disposition":"not-approved"},
            {"scope":"deployment-qualification","disposition":"not-approved"}
        ],
        "silent_edits_invalidate_approval":true,
        "input_digest_changes_reopen_dependents":true
    })
}
fn coding() -> Value {
    json!({
        "schema_version":"m4-coding-authorization/v1",
        "freeze":freeze(),
        "artifact_sha256":sha('a'),
        "authorization_sha256":sha('b'),
        "authorizer_identity":"founder-01",
        "authorizer_key_sha256":sha('4'),
        "human_authorizer_verified":true,
        "exact_scope_verified":true,
        "separate_from_founder_approval_verified":true,
        "after_preconditions_verified":true,
        "implementation_authorization_granted":true,
        "deployment_qualification_granted":false,
        "public_release_granted":false
    })
}
fn prerequisite(task: &str, artifact: char, report: char) -> Value {
    json!({
        "schema_version":"m4-final-register-prerequisite/v1",
        "task":task,
        "freeze":freeze(),
        "status":"closed",
        "artifact_sha256":sha(artifact),
        "report_sha256":sha(report),
        "positive_cases":2,
        "intended_mutant_cases":1,
        "exact_error_positions":1,
        "unchanged_state_verified":true
    })
}
fn prerequisites() -> Value {
    json!([
        prerequisite("0.5", 'a', 'c'),
        prerequisite("0.6", 'b', 'd'),
        prerequisite("6.11", 'a', 'c'),
        prerequisite("7.5", 'b', 'd'),
        prerequisite("8.1", 'a', 'c'),
        prerequisite("8.2", 'b', 'd'),
        prerequisite("8.3", 'a', 'c'),
        prerequisite("8.4", 'b', 'd')
    ])
}
fn item_json() -> Value {
    json!({
        "id":"EV-FORMAL-RERUN",
        "owner":"formal-lead",
        "gate":"8.100-closure-review",
        "evidence_sha256":sha('a'),
        "founder_dependency":"none",
        "closing_evidence":"exact-hash-independent-rerun-evidence",
        "invalidation_rule":"any input digest change invalidates dependent closure",
        "coordinate":{"kind":"immutable-object","object_sha256":sha('a')},
        "coordinate_provenance_independently_verified":true,
        "status":"open",
        "refusal":{
            "schema_version":"m4-explicit-refusal-evidence/v1",
            "dependent_claim":"production-deployment",
            "artifact_sha256":sha('c'),
            "startup_refusal_cases":1,
            "profile_refusal_cases":2,
            "exact_error_positions":3,
            "unchanged_state_verified":true,
            "explicit_refusal_verified":true,
            "not_represented_as_qualified":true
        }
    })
}
fn canonical_item() -> FinalUnresolvedItem<'static> {
    FinalUnresolvedItem {
        id: "EV-FORMAL-RERUN",
        owner: "formal-lead",
        gate: "8.100-closure-review",
        evidence_sha256: Box::leak(sha('a').into_boxed_str()),
        founder_dependency: "none",
        closing_evidence: "exact-hash-independent-rerun-evidence",
        invalidation_rule: "any input digest change invalidates dependent closure",
        coordinate: EvidenceCoordinate::ImmutableObject {
            object_sha256: Box::leak(sha('a').into_boxed_str()),
        },
        coordinate_provenance_independently_verified: true,
        status: FinalItemStatus::Open,
        refusal: ExplicitRefusalEvidence {
            schema_version: EXPLICIT_REFUSAL_EVIDENCE_SCHEMA,
            dependent_claim: "production-deployment",
            artifact_sha256: Box::leak(sha('c').into_boxed_str()),
            startup_refusal_cases: 1,
            profile_refusal_cases: 2,
            exact_error_positions: 3,
            unchanged_state_verified: true,
            explicit_refusal_verified: true,
            not_represented_as_qualified: true,
        },
    }
}
fn register_hash() -> String {
    canonical_final_unresolved_items_sha256(&[canonical_item()])
}
fn valid_packet() -> Value {
    json!({
        "schema_version":"m4-final-unresolved-items-packet/v1",
        "freeze":freeze(),
        "evidence_manifest_sha256":sha('e'),
        "exact_hash_approval":approval(),
        "coding_authorization":coding(),
        "prerequisites":prerequisites(),
        "register":{
            "schema_version":"m4-final-unresolved-items-register/v1",
            "freeze":freeze(),
            "register_sha256":register_hash(),
            "review_artifact_sha256":sha('d'),
            "reviewer_identity":"register-reviewer-01",
            "reviewer_key_sha256":sha('2'),
            "reviewer_independence_verified":true,
            "exact_register_hash_reviewed":true,
            "items":[item_json()]
        }
    })
}
fn write_packet(name: &str, packet: &Value) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "pqvcs-final-unresolved-{name}-{}.json",
        std::process::id()
    ));
    std::fs::write(&path, serde_json::to_vec_pretty(packet).unwrap()).unwrap();
    path
}
fn adapter_binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-evidence-gate-adapter")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter")))
}
fn run_cli(path: &PathBuf, commit: &str, tree: &str) -> std::process::Output {
    Command::new(adapter_binary())
        .args([
            "verify-final-unresolved-register",
            "--commit",
            commit,
            "--tree",
            tree,
        ])
        .arg(path)
        .output()
        .unwrap()
}

#[test]
fn valid_packet_passes_adapter_without_closing_or_qualifying_items() {
    let path = write_packet("valid", &valid_packet());
    let verified = verify_final_unresolved_register_packet(&path, COMMIT, TREE).unwrap();
    assert_eq!(verified.prerequisites, 8);
    assert_eq!(verified.unresolved_items, 1);
    assert_eq!(verified.open_items, 1);
    assert_eq!(verified.explicit_refusal_cases, 3);
    assert!(!verified.closes_unresolved_items());
    assert!(!verified.qualifies_dependent_claims());
    let _ = std::fs::remove_file(path);
}

#[test]
fn cli_exit_zero_reports_register_verification_not_item_closure() {
    let path = write_packet("cli-valid", &valid_packet());
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("final unresolved-items register verified"));
    assert!(stdout.contains("no item is closed"));
    assert!(stdout.contains("no dependent claim is qualified"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn live_mutable_coordinate_mutant_exits_one_with_exact_error() {
    let mut mutant = valid_packet();
    mutant["register"]["items"][0]["coordinate"] =
        json!({"kind":"live-mutable-reference","reference":"branch:main"});
    let path = write_packet("cli-live-mutable", &mutant);
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("ERR_FINAL_UNRESOLVED_REGISTER_INCOMPLETE"));
    assert!(stderr.contains("coordinate_failures=2"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn missing_prerequisite_mutant_preserves_exact_refusal_position() {
    let mut mutant = valid_packet();
    mutant["prerequisites"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["task"] != json!("8.4"));
    let path = write_packet("missing-prerequisite", &mutant);
    let error = verify_final_unresolved_register_packet(&path, COMMIT, TREE).unwrap_err();
    let AdapterError::FinalUnresolvedRegister(
        pqvcs_server_qualification::final_unresolved_register::FinalUnresolvedRegisterError::Incomplete(
            report,
        ),
    ) = error
    else {
        panic!("missing prerequisite must reach the final register checker")
    };
    assert_eq!(report.missing_prerequisites, vec!["8.4"]);
    let _ = std::fs::remove_file(path);
}

#[test]
fn closed_item_status_is_rejected_as_shape_before_evaluation() {
    let mut malformed = valid_packet();
    malformed["register"]["items"][0]["status"] = json!("closed");
    let path = write_packet("closed-status", &malformed);
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("unsupported final item status closed"));
    assert!(!stderr.contains("ERR_FINAL_UNRESOLVED_REGISTER_INCOMPLETE"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_declares_nh11_coordinates_refusal_and_exact_hash_authority() {
    const SCHEMA: &str = include_str!(
        "../../../artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json"
    );
    assert!(SCHEMA.contains("m4-final-unresolved-items-packet/v1"));
    assert!(SCHEMA.contains("m4-final-unresolved-items-register/v1"));
    assert!(SCHEMA.contains("immutable-object"));
    assert!(SCHEMA.contains("repository-commit-path"));
    assert!(SCHEMA.contains("generated-replacement"));
    assert!(SCHEMA.contains("extracted-line-range"));
    assert!(SCHEMA.contains("unavailable-original"));
    assert!(SCHEMA.contains("live-mutable-reference"));
    assert!(SCHEMA.contains("narrative consensus is not closure evidence"));
    assert!(SCHEMA.contains("not-approved"));
}
