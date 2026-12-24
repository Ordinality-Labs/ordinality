use pqvcs_hosted_service::daemon_witness::WITNESS_STATUS_TAG;
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::{
    validate_distinct_endpoint_identities, validate_required_topology_refs, PostgresObservation,
};
use pqvcs_server_foundation::rec_codec::put_b;
use serde_json::Value;
use std::collections::BTreeMap;

use serde_json::json;

use crate::unit::m8_adapter_test_support::{
    digest_with_byte, empty_runtime, full_refs, request_with_pins,
};
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::witness::*;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "witness",
        "topologyRefs": REQUIRED_TOPOLOGY_REFS,
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

#[test]
fn wit_001_through_005_dispatch_and_require_runtime_prerequisites() {
    let req = request_with_pins(vec![
        json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
        json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
        json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
        json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
        json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
        json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("14")}),
    ]);
    for case_id in [
        "M8Q-WIT-001",
        "M8Q-WIT-002",
        "M8Q-WIT-003",
        "M8Q-WIT-004",
        "M8Q-WIT-005",
    ] {
        let err = execute(&test_case(case_id), &req, &empty_runtime())
            .expect_err("without runtime config, witness case must fail on prerequisites");
        assert!(
            err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
            "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
        );
        assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }
}

#[test]
fn unknown_witness_case_fails_closed() {
    let err = execute(&test_case("M8Q-WIT-999"), &json!({}), &empty_runtime())
        .expect_err("unknown witness case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-WIT-999"));
}

#[test]
fn unknown_witness_assertion_fails_closed() {
    let mut case = test_case("M8Q-WIT-001");
    case["assertions"] = json!([{"id": "unknown-assertion-id", "expect": "nope"}]);
    let pg = PostgresObservation {
        resolution_digest: digest_with_byte("aa"),
        state_digest: digest_with_byte("bb"),
        fresh_fact: "fresh".to_owned(),
        tls_endpoint_digest: digest_with_byte("cc"),
        tls_session_digest: digest_with_byte("dd"),
        tls_fact: "tls".to_owned(),
    };
    let err =
        build_witness_case_execution(&case, &pg, &pg, &[], &[], 0, BTreeMap::new(), Vec::new())
            .expect_err("unknown assertion must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
}

#[test]
fn witness_status_decode_validates_tag_and_fields() {
    let mut payload = Vec::from(WITNESS_STATUS_TAG);
    let _ = put_b(&mut payload, &[0x11; 16]);
    pqvcs_server_foundation::rec_codec::put_u64(&mut payload, 1);
    let _ = put_b(&mut payload, b"WITNESS-OP-01");
    let _ = put_b(&mut payload, b"custody-01");
    let _ = put_b(&mut payload, b"fd-01");
    let _ = put_b(&mut payload, &[0x22; 48]);
    let decoded = decode_witness_status("WITNESS-OP-01", &payload).expect("valid status");
    assert_eq!(decoded.active_epoch, 1);
    assert_eq!(decoded.operator, [0x11; 16]);

    assert!(decode_witness_status("WITNESS-OP-02", &payload).is_err());
    assert!(decode_witness_status("WITNESS-OP-01", b"bad-tag").is_err());
}

#[test]
fn required_topology_refs_accepts_full_and_rejects_missing() {
    let refs = full_refs(REQUIRED_TOPOLOGY_REFS);
    validate_required_topology_refs(&refs, "witness", REQUIRED_TOPOLOGY_REFS)
        .expect("full topology should pass");

    let mut missing_witness = refs.clone();
    missing_witness.retain(|id| id != "WITNESS-OP-04");
    let err = validate_required_topology_refs(&missing_witness, "witness", REQUIRED_TOPOLOGY_REFS)
        .expect_err("missing witness operator must fail");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    assert!(err.contains("WITNESS-OP-04"));

    let mut missing_pg = refs;
    missing_pg.retain(|id| id != "STORE-PG-01");
    let err = validate_required_topology_refs(&missing_pg, "witness", REQUIRED_TOPOLOGY_REFS)
        .expect_err("missing postgres must fail");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    assert!(err.contains("STORE-PG-01"));
}

#[test]
fn distinct_endpoint_identities_accepts_unique_and_rejects_duplicates() {
    let refs = full_refs(REQUIRED_TOPOLOGY_REFS);
    let unique_pins = vec![
        json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
        json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
        json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
        json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
        json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
        json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("14")}),
    ];
    validate_distinct_endpoint_identities(&request_with_pins(unique_pins), &refs)
        .expect("distinct endpoint identities should pass");

    let dup_pins = vec![
        json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
        json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
        json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
        json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
        json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
        json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("11")}),
    ];
    let err = validate_distinct_endpoint_identities(&request_with_pins(dup_pins), &refs)
        .expect_err("duplicate endpoint identity must fail");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    assert!(err.contains("not distinct"));
}
