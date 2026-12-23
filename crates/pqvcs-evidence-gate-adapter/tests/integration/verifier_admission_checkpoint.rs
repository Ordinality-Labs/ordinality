#![forbid(unsafe_code)]

use crate::common;

use pqvcs_evidence_gate_adapter::verifier_admission::verify_verifier_admission_packet;
use pqvcs_evidence_gate_adapter::AdapterError;
use pqvcs_server_qualification::verifier_admission_checkpoint::{
    verifier_admission_case_inventory, VerifierAdmissionCheckpointError, EXACT_PASS,
    INVENTORY_SCHEMA_VERSION, PACKET_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::path::Path;

use common::{freeze, sha, COMMIT, TREE};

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
fn remove(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[test]
fn closed_packet_passes_library_with_exact_counts() {
    let path = common::write_packet("verifier-admission", "closed", &closed_packet());
    let verified = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap();
    assert_eq!(verified.capabilities, 5);
    assert_eq!(
        verified.positive_cases,
        verifier_admission_case_inventory().len()
    );
    assert_eq!(verified.mutant_cases, 50);
    assert_eq!(verified.requirements, 30);
    assert_eq!(verified.cross_platform_comparisons, 4);
    remove(&path);
}

#[test]
fn intended_error_position_and_refusal_state_mutants_fail_closed() {
    let mut packet = closed_packet();
    packet["cases"][0]["mutants"][0]["actual_error"] = json!("ERR_OTHER");
    packet["cases"][0]["mutants"][0]["actual_position"] = json!(18);
    packet["cases"][0]["mutants"][0]["durable_state_after_sha256"] = json!(sha('d'));
    let path = common::write_packet("verifier-admission", "mutant-exactness", &packet);
    let error = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(error
        .to_string()
        .contains("ERR_VERIFIER_ADMISSION_CHECKPOINT_INCOMPLETE"));
    let AdapterError::VerifierAdmissionCheckpoint(VerifierAdmissionCheckpointError::Incomplete(
        report,
    )) = error
    else {
        panic!("mutant exactness failure must reach the checkpoint gate")
    };
    assert_eq!(report.inexact_error_mutants.len(), 1);
    assert_eq!(report.inexact_position_mutants.len(), 1);
    assert_eq!(report.changed_refusal_state_mutants.len(), 1);
    remove(&path);
}

#[test]
fn missing_and_unknown_cases_fail_closed() {
    let mut packet = closed_packet();
    packet["cases"].as_array_mut().unwrap().remove(0);
    let path = common::write_packet("verifier-admission", "missing-case", &packet);
    let error = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(error.to_string().contains("missing_cases=1"));
    remove(&path);

    let mut packet = closed_packet();
    packet["cases"][0]["case_id"] = json!("producer-invented-case");
    let path = common::write_packet("verifier-admission", "unknown-case", &packet);
    let error = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(matches!(
        error,
        AdapterError::VerifierAdmissionCheckpoint(_)
    ));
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
    let path = common::write_packet("verifier-admission", "cross-mismatch", &packet);
    let error = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(matches!(
        error,
        AdapterError::VerifierAdmissionCheckpoint(_)
    ));
    remove(&path);

    let mut packet = closed_packet();
    packet["cases"][index]["cross_platform_comparison"]["windows_artifact_sha256"] =
        json!(sha('a'));
    let path = common::write_packet("verifier-admission", "cross-copy", &packet);
    let error = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(matches!(
        error,
        AdapterError::VerifierAdmissionCheckpoint(_)
    ));
    remove(&path);
}

#[test]
fn wrong_freeze_and_unknown_shape_are_rejected() {
    let path = common::write_packet("verifier-admission", "wrong-freeze", &closed_packet());
    let error = verify_verifier_admission_packet(&path, TREE, COMMIT).unwrap_err();
    assert!(matches!(
        error,
        AdapterError::VerifierAdmissionCheckpoint(_)
    ));
    remove(&path);

    let mut malformed = closed_packet();
    malformed["cases"][0]["positive"]["unexpected"] = json!(true);
    let path = common::write_packet("verifier-admission", "malformed", &malformed);
    let error = verify_verifier_admission_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(matches!(error, AdapterError::Shape(_)));
    let rendered = error.to_string();
    assert!(rendered.contains("unexpected field unexpected"));
    assert!(!rendered.contains("ERR_VERIFIER_ADMISSION_CHECKPOINT_INCOMPLETE"));
    remove(&path);
}

#[test]
fn schema_declares_exactness_state_and_cross_platform_bindings() {
    const SCHEMA: &str = include_str!(
        "../../../../artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json"
    );
    assert!(SCHEMA.contains("m4-verifier-admission-packet/v1"));
    assert!(SCHEMA.contains("m4-verifier-admission-inventory/v1"));
    assert!(SCHEMA.contains("durable_state_before_sha256"));
    assert!(SCHEMA.contains("durable_state_after_sha256"));
    assert!(SCHEMA.contains("expected_position"));
    assert!(SCHEMA.contains("cross_platform_comparison"));
    assert!(SCHEMA.contains("linux_output_sha256"));
}
