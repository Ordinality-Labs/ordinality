#![forbid(unsafe_code)]

use crate::common;

use pqvcs_evidence_gate_adapter::public_release::verify_public_release_packet;
use pqvcs_evidence_gate_adapter::AdapterError;
use pqvcs_server_qualification::public_release_gate::PublicReleaseError;
use serde_json::json;

use common::{public_release_closed_packet, public_release_pending_packet, COMMIT, TREE};

#[test]
fn closed_packet_passes_adapter_without_implying_publication_rights() {
    let path = common::write_packet("public-release", "closed", &public_release_closed_packet());
    let verified = verify_public_release_packet(&path, COMMIT, TREE).unwrap();
    assert_eq!(verified.platforms(), 2);
    assert_eq!(verified.external_signoffs(), 2);
    assert!(!verified.implies_publication_rights());
    let _ = std::fs::remove_file(path);
}

#[test]
fn pending_packet_is_explicitly_external_pending_not_missing_or_fabricated() {
    let path = common::write_packet(
        "public-release",
        "pending",
        &public_release_pending_packet(),
    );
    let error = verify_public_release_packet(&path, COMMIT, TREE).unwrap_err();
    let AdapterError::PublicReleaseGate(PublicReleaseError::Incomplete(report)) = error else {
        panic!("pending packet must reach the public release gate")
    };
    assert_eq!(report.pending_signoffs.len(), 2);
    assert_eq!(report.naming_hold_pending, vec!["naming_hold.state:active"]);
    assert!(report.missing_signoffs.is_empty());
    assert!(report.invalid_signoffs.is_empty());
    assert!(report.is_only_external_pending());
    let _ = std::fs::remove_file(path);
}

#[test]
fn mutated_sanitization_and_wrong_freeze_are_refused() {
    let mut dirty = public_release_closed_packet();
    dirty["source_sanitization"]["verdict"] = json!("unknown");
    dirty["source_sanitization"]["tier2_findings"] = json!(1);
    let path = common::write_packet("public-release", "dirty", &dirty);
    let error = verify_public_release_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(error
        .to_string()
        .contains("ERR_PUBLIC_RELEASE_GATE_INCOMPLETE"));
    let _ = std::fs::remove_file(&path);

    let path = common::write_packet(
        "public-release",
        "wrong-freeze",
        &public_release_closed_packet(),
    );
    let error = verify_public_release_packet(&path, TREE, COMMIT).unwrap_err();
    assert!(error
        .to_string()
        .contains("ERR_PUBLIC_RELEASE_GATE_INCOMPLETE"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn unknown_shape_is_rejected_before_gate_evaluation() {
    let mut malformed = public_release_closed_packet();
    malformed["signoffs"][0]["decision"]["unexpected"] = json!(true);
    let path = common::write_packet("public-release", "malformed", &malformed);
    let error = verify_public_release_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(matches!(error, AdapterError::Shape(_)));
    let rendered = error.to_string();
    assert!(rendered.contains("unexpected field unexpected"));
    assert!(!rendered.contains("ERR_PUBLIC_RELEASE_GATE_INCOMPLETE"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_declares_pending_and_no_implied_publication_rights() {
    const SCHEMA: &str =
        include_str!("../../../../artifacts/public-release-gate/public-release-packet.schema.json");
    assert!(SCHEMA.contains("m4-public-release-packet/v1"));
    assert!(SCHEMA.contains("none-implied"));
    assert!(SCHEMA.contains("\"pending\""));
    assert!(SCHEMA.contains("\"active\""));
    assert!(SCHEMA.contains("legal-counsel"));
    assert!(SCHEMA.contains("release-clearance"));
}
