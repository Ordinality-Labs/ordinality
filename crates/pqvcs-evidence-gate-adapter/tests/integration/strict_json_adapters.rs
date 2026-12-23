#![forbid(unsafe_code)]

use crate::common;

use std::fs;

use pqvcs_evidence_gate_adapter::contract_vector::verify_checkpoint_packet;
use pqvcs_evidence_gate_adapter::final_unresolved_register::verify_final_unresolved_register_packet;
use pqvcs_evidence_gate_adapter::independent_acceptance::verify_independent_acceptance_packet;
use pqvcs_evidence_gate_adapter::m5_handoff::verify_m5_handoff_packet;
use pqvcs_evidence_gate_adapter::public_release::verify_public_release_packet;
use pqvcs_evidence_gate_adapter::verifier_admission::verify_verifier_admission_packet;
use pqvcs_evidence_gate_adapter::{verify_artifact_dir, AdapterError};

use common::{COMMIT, TREE};

fn assert_duplicate_key_rejected<T: std::fmt::Debug>(
    adapter: &str,
    result: Result<T, AdapterError>,
) {
    let err = result.unwrap_err();
    assert!(
        matches!(err, AdapterError::Input(_)),
        "{adapter} should reject duplicate keys as AdapterError::Input, got {err:?}"
    );
    assert!(
        err.to_string().contains("duplicate object key"),
        "{adapter} error should mention duplicate object key, got: {err}"
    );
}

#[test]
fn all_seven_artifact_adapters_reject_duplicate_json_keys() {
    let duplicate_payload =
        br#"{"schema_version":"v1","freeze":{"commit":"a","commit":"b","tree":"c"}}"#;

    // 1. evidence-gate (platform-artifact)
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-strict-json-evidence-gate-{}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("linux.json"), duplicate_payload).unwrap();
    fs::write(dir.join("windows.json"), duplicate_payload).unwrap();
    assert_duplicate_key_rejected("evidence-gate", verify_artifact_dir(&dir, COMMIT, TREE));
    let _ = fs::remove_file(dir.join("linux.json"));
    let _ = fs::remove_file(dir.join("windows.json"));
    let _ = fs::remove_dir(&dir);

    // 2. contract-vector-checkpoint
    let p2 = common::write_raw_packet("strict-json-adapter", "contract-vector", duplicate_payload);
    assert_duplicate_key_rejected(
        "contract-vector-checkpoint",
        verify_checkpoint_packet(&p2, COMMIT, TREE),
    );
    let _ = fs::remove_file(&p2);

    // 3. public-release-gate
    let p3 = common::write_raw_packet("strict-json-adapter", "public-release", duplicate_payload);
    assert_duplicate_key_rejected(
        "public-release-gate",
        verify_public_release_packet(&p3, COMMIT, TREE),
    );
    let _ = fs::remove_file(&p3);

    // 4. verifier-admission-checkpoint
    let p4 = common::write_raw_packet(
        "strict-json-adapter",
        "verifier-admission",
        duplicate_payload,
    );
    assert_duplicate_key_rejected(
        "verifier-admission-checkpoint",
        verify_verifier_admission_packet(&p4, COMMIT, TREE),
    );
    let _ = fs::remove_file(&p4);

    // 5. m5-handoff
    let p5 = common::write_raw_packet("strict-json-adapter", "m5-handoff", duplicate_payload);
    assert_duplicate_key_rejected("m5-handoff", verify_m5_handoff_packet(&p5, COMMIT, TREE));
    let _ = fs::remove_file(&p5);

    // 6. independent-acceptance
    let p6 = common::write_raw_packet(
        "strict-json-adapter",
        "independent-acceptance",
        duplicate_payload,
    );
    assert_duplicate_key_rejected(
        "independent-acceptance",
        verify_independent_acceptance_packet(&p6, COMMIT, TREE),
    );
    let _ = fs::remove_file(&p6);

    // 7. final-unresolved-items-register
    let p7 = common::write_raw_packet(
        "strict-json-adapter",
        "final-unresolved-register",
        duplicate_payload,
    );
    assert_duplicate_key_rejected(
        "final-unresolved-items-register",
        verify_final_unresolved_register_packet(&p7, COMMIT, TREE),
    );
    let _ = fs::remove_file(&p7);
}
