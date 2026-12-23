#![forbid(unsafe_code)]

use crate::common;

use pqvcs_evidence_gate_adapter::final_unresolved_register::verify_final_unresolved_register_packet;
use pqvcs_evidence_gate_adapter::AdapterError;
use serde_json::json;

use common::{final_unresolved_valid_packet, COMMIT, TREE};

#[test]
fn valid_packet_passes_adapter_without_closing_or_qualifying_items() {
    let path = common::write_packet(
        "final-unresolved",
        "valid",
        &final_unresolved_valid_packet(),
    );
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
fn live_mutable_coordinate_mutant_fails_closed_with_exact_error() {
    let mut mutant = final_unresolved_valid_packet();
    mutant["register"]["items"][0]["coordinate"] =
        json!({"kind":"live-mutable-reference","reference":"branch:main"});
    let path = common::write_packet("final-unresolved", "live-mutable", &mutant);
    let error = verify_final_unresolved_register_packet(&path, COMMIT, TREE).unwrap_err();
    let rendered = error.to_string();
    assert!(rendered.contains("ERR_FINAL_UNRESOLVED_REGISTER_INCOMPLETE"));
    assert!(rendered.contains("coordinate_failures=2"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn missing_prerequisite_mutant_preserves_exact_refusal_position() {
    let mut mutant = final_unresolved_valid_packet();
    mutant["prerequisites"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["task"] != json!("8.4"));
    let path = common::write_packet("final-unresolved", "missing-prerequisite", &mutant);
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
    let mut malformed = final_unresolved_valid_packet();
    malformed["register"]["items"][0]["status"] = json!("closed");
    let path = common::write_packet("final-unresolved", "closed-status", &malformed);
    let error = verify_final_unresolved_register_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(matches!(error, AdapterError::Shape(_)));
    let rendered = error.to_string();
    assert!(rendered.contains("unsupported final item status closed"));
    assert!(!rendered.contains("ERR_FINAL_UNRESOLVED_REGISTER_INCOMPLETE"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_declares_nh11_coordinates_refusal_and_exact_hash_authority() {
    const SCHEMA: &str = include_str!(
        "../../../../artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json"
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
