#![forbid(unsafe_code)]

use crate::common;

use std::fs;

use pqvcs_evidence_gate_adapter::contract_vector::verify_checkpoint_packet;
use pqvcs_evidence_gate_adapter::AdapterError;
use pqvcs_server_qualification::contract_vector_checkpoint::{
    CANONICAL_VECTOR_ERRORS, CHECKPOINT_SCHEMA_VERSION, REQUIRED_OPERATIONAL_CONTEXTS,
    REQUIRED_VECTOR_FAMILIES,
};
use serde_json::{json, Value};

use common::{contract_vector_valid_packet, COMMIT, TREE};

#[test]
fn valid_packet_closes_through_the_adapter() {
    let path = common::write_packet("contract-vector", "valid", &contract_vector_valid_packet());
    let verified = verify_checkpoint_packet(&path, COMMIT, TREE).unwrap();
    assert_eq!(verified.record_types, 35);
    assert_eq!(verified.negative_cases, 90);
    let _ = fs::remove_file(&path);
}

#[test]
fn substitute_source_mutant_fails_closed() {
    let mut packet = contract_vector_valid_packet();
    packet["supply_chain"]["substitute_source_negative_detected"] = json!(false);
    let path = common::write_packet("contract-vector", "substitute-negative", &packet);
    let err = verify_checkpoint_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(matches!(err, AdapterError::Checkpoint(_)));
    let rendered = err.to_string();
    assert!(rendered.contains("contract-vector checkpoint incomplete"));
    assert!(rendered.contains("supply_chain=1"));
    let _ = fs::remove_file(&path);
}

#[test]
fn wrong_freeze_is_refused_before_closure() {
    let packet = contract_vector_valid_packet();
    let path = common::write_packet("contract-vector", "wrong-freeze", &packet);
    let err = verify_checkpoint_packet(&path, "ffffffffffffffffffffffffffffffffffffffff", TREE)
        .unwrap_err();
    assert!(err.to_string().contains("wrong_freeze"));
    let _ = fs::remove_file(&path);
}

#[test]
fn malformed_packet_shape_is_an_input_refusal() {
    let packet = json!({"schema_version": CHECKPOINT_SCHEMA_VERSION});
    let path = common::write_packet("contract-vector", "malformed", &packet);
    let err = verify_checkpoint_packet(&path, COMMIT, TREE).unwrap_err();
    assert!(matches!(err, AdapterError::Shape(_)));
    assert!(err
        .to_string()
        .contains("packet: missing object field freeze"));
    let _ = fs::remove_file(&path);
}

#[test]
fn schema_closed_enums_match_checkpoint_constants() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../../../artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json"
    ))
    .unwrap();
    let enum_at = |pointer: &str| {
        schema
            .pointer(pointer)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("missing enum at {pointer}"))
    };
    let families = REQUIRED_VECTOR_FAMILIES
        .iter()
        .map(|family| json!(family))
        .collect::<Vec<_>>();
    assert_eq!(
        enum_at("/$defs/familyCoverage/properties/family/enum"),
        &families
    );
    let errors = CANONICAL_VECTOR_ERRORS
        .iter()
        .map(|error| json!(error))
        .collect::<Vec<_>>();
    assert_eq!(
        enum_at("/properties/error_matrix/properties/rows/items/properties/error/enum"),
        &errors
    );
    let contexts = REQUIRED_OPERATIONAL_CONTEXTS
        .iter()
        .map(|context| json!(context))
        .collect::<Vec<_>>();
    assert_eq!(
        enum_at("/properties/corpus/properties/operational_contexts/items/enum"),
        &contexts
    );
    assert_eq!(
        schema.pointer("/properties/corpus/properties/family_coverage/minItems"),
        Some(&json!(REQUIRED_VECTOR_FAMILIES.len()))
    );
    assert_eq!(
        schema.pointer("/properties/corpus/properties/family_coverage/maxItems"),
        Some(&json!(REQUIRED_VECTOR_FAMILIES.len()))
    );
    assert_eq!(
        schema.pointer("/properties/error_matrix/properties/rows/items/properties/offset/type"),
        Some(&json!(["integer", "null"]))
    );
}
