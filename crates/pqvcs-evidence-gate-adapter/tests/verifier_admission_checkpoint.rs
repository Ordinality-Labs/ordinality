#![forbid(unsafe_code)]

use pqvcs_evidence_gate_adapter::verifier_admission::verify_verifier_admission_packet;
use pqvcs_evidence_gate_adapter::AdapterError;
use pqvcs_server_qualification::verifier_admission_checkpoint::{
    verifier_admission_case_inventory, VerifierAdmissionCheckpointError, EXACT_PASS,
    INVENTORY_SCHEMA_VERSION, PACKET_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const TREE: &str = "89abcdef0123456789abcdef0123456789abcdef";

fn sha(byte: char) -> String {
    std::iter::repeat_n(byte, 64).collect()
}
fn freeze() -> Value {
    json!({"commit":COMMIT,"tree":TREE})
}
fn positive() -> Value {
    json!({
        "selector":"checkpoint::positive",
        "platform":"linux",
        "comparison":EXACT_PASS,
        "assertions":3,
        "artifact_sha256":sha('a')
    })
}
fn mutant(id: &str) -> Value {
    json!({
        "mutant_id":id,
        "selector":"checkpoint::intended_mutant",
        "platform":"linux",
        "detected":true,
        "expected_error":"ERR_INTENDED_MUTANT",
        "actual_error":"ERR_INTENDED_MUTANT",
        "expected_position":17,
        "actual_position":17,
        "durable_state_before_sha256":sha('b'),
        "durable_state_after_sha256":sha('b'),
        "artifact_sha256":sha('c')
    })
}
fn comparison() -> Value {
    json!({
        "linux_artifact_sha256":sha('a'),
        "windows_artifact_sha256":sha('d'),
        "linux_output_sha256":sha('e'),
        "windows_output_sha256":sha('e'),
        "comparison":EXACT_PASS
    })
}
fn cases() -> Vec<Value> {
    verifier_admission_case_inventory()
        .iter()
        .map(|spec| {
            let mutants = spec
                .mutant_cases
                .iter()
                .map(|id| mutant(id))
                .collect::<Vec<_>>();
            let mut row = json!({
                "case_id":spec.case_id,
                "positive":positive(),
                "mutants":mutants
            });
            if spec.requires_cross_platform_comparison {
                row["cross_platform_comparison"] = comparison();
            }
            row
        })
        .collect()
}
fn closed_packet() -> Value {
    json!({
        "schema_version":PACKET_SCHEMA_VERSION,
        "inventory_schema_version":INVENTORY_SCHEMA_VERSION,
        "freeze":freeze(),
        "cases":cases()
    })
}
fn write_packet(name: &str, packet: &Value) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "pqvcs-verifier-admission-{name}-{}.json",
        std::process::id()
    ));
    std::fs::write(&path, serde_json::to_vec_pretty(packet).unwrap()).unwrap();
    path
}
fn remove(path: &Path) {
    let _ = std::fs::remove_file(path);
}
fn adapter_binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-evidence-gate-adapter")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter")))
}
fn run_cli(path: &Path, commit: &str, tree: &str) -> std::process::Output {
    Command::new(adapter_binary())
        .args([
            "verify-verifier-admission",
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
fn closed_packet_passes_library_and_cli_with_exact_counts() {
    let path = write_packet("closed", &closed_packet());
    let verified = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap();
    assert_eq!(verified.capabilities, 5);
    assert_eq!(
        verified.positive_cases,
        verifier_admission_case_inventory().len()
    );
    assert_eq!(verified.requirements, 30);
    assert_eq!(verified.cross_platform_comparisons, 4);

    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("verifier/admission checkpoint evidence closed"));
    assert!(stdout.contains("mutant_cases=50"));
    remove(&path);
}

#[test]
fn intended_error_position_and_refusal_state_mutants_fail_closed() {
    let mut packet = closed_packet();
    packet["cases"][0]["mutants"][0]["actual_error"] = json!("ERR_OTHER");
    packet["cases"][0]["mutants"][0]["actual_position"] = json!(18);
    packet["cases"][0]["mutants"][0]["durable_state_after_sha256"] = json!(sha('d'));
    let path = write_packet("mutant-exactness", &packet);
    let error = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap_err();
    let AdapterError::VerifierAdmissionCheckpoint(VerifierAdmissionCheckpointError::Incomplete(
        report,
    )) = error
    else {
        panic!("mutant exactness failure must reach the checkpoint gate")
    };
    assert_eq!(report.inexact_error_mutants.len(), 1);
    assert_eq!(report.inexact_position_mutants.len(), 1);
    assert_eq!(report.changed_refusal_state_mutants.len(), 1);

    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("ERR_VERIFIER_ADMISSION_CHECKPOINT_INCOMPLETE"));
    remove(&path);
}

#[test]
fn missing_and_unknown_cases_fail_closed() {
    let mut packet = closed_packet();
    packet["cases"].as_array_mut().unwrap().remove(0);
    let path = write_packet("missing-case", &packet);
    let error = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(error.to_string().contains("missing_cases=1"));
    remove(&path);

    let mut packet = closed_packet();
    packet["cases"][0]["case_id"] = json!("producer-invented-case");
    let path = write_packet("unknown-case", &packet);
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    remove(&path);
}

#[test]
fn cross_platform_copy_and_output_mismatch_are_refused() {
    let index = verifier_admission_case_inventory()
        .iter()
        .position(|spec| spec.case_id == "exact-tree-merge-cross-platform")
        .unwrap();
    let mut packet = closed_packet();
    packet["cases"][index]["cross_platform_comparison"]["windows_output_sha256"] = json!(sha('b'));
    let path = write_packet("cross-mismatch", &packet);
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    remove(&path);

    let mut packet = closed_packet();
    packet["cases"][index]["cross_platform_comparison"]["windows_artifact_sha256"] =
        json!(sha('a'));
    let path = write_packet("cross-copy", &packet);
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    remove(&path);
}

#[test]
fn wrong_freeze_and_unknown_shape_are_rejected() {
    let path = write_packet("wrong-freeze", &closed_packet());
    let output = run_cli(&path, TREE, COMMIT);
    assert_eq!(output.status.code(), Some(1));
    remove(&path);

    let mut malformed = closed_packet();
    malformed["cases"][0]["positive"]["unexpected"] = json!(true);
    let path = write_packet("malformed", &malformed);
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("unexpected field unexpected"));
    assert!(!stderr.contains("ERR_VERIFIER_ADMISSION_CHECKPOINT_INCOMPLETE"));
    remove(&path);
}

#[test]
fn schema_declares_exactness_state_and_cross_platform_bindings() {
    const SCHEMA: &str = include_str!(
        "../../../artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json"
    );
    assert!(SCHEMA.contains("m4-verifier-admission-packet/v1"));
    assert!(SCHEMA.contains("m4-verifier-admission-inventory/v1"));
    assert!(SCHEMA.contains("durable_state_before_sha256"));
    assert!(SCHEMA.contains("durable_state_after_sha256"));
    assert!(SCHEMA.contains("expected_position"));
    assert!(SCHEMA.contains("cross_platform_comparison"));
    assert!(SCHEMA.contains("linux_output_sha256"));
}
