use serde_json::Value;

use serde_json::json;

use crate::unit::m8_adapter_test_support::empty_runtime;
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::{
    unsupported_assertion, validate_distinct_endpoint_identities,
};
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::rollout::*;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "rollout",
        "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

#[test]
fn rollout_pin_constants_match_frozen_profile() {
    assert_eq!(ROLLOUT_WINDOW_DURATION_MS, 1_800_000);
    assert_eq!(MIN_ELIGIBLE_OPERATIONS, 1_000);
    assert_eq!(SAMPLE_INTERVAL_MS, 15_000);
    assert_eq!(PLANNED_NEGATIVE_COUNT, 36);
    assert_eq!(WORKLOAD_OPERATION_FAMILIES.len(), 9);

    let digest = validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS)
        .expect("exact pinned constants must pass");
    assert!(digest.starts_with("sha384:"));
    assert_eq!(digest.len(), 103);
}

#[test]
fn rollout_window_pins_reject_shortened_window_and_denominator() {
    let short_window =
        validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS - 1, MIN_ELIGIBLE_OPERATIONS)
            .expect_err("shortened window must fail closed");
    assert!(short_window.starts_with("ERR_M8_ADAPTER_CASE"));
    assert!(short_window.contains("1800000"));

    let short_ops =
        validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS - 1)
            .expect_err("shortened op denominator must fail closed");
    assert!(short_ops.starts_with("ERR_M8_ADAPTER_CASE"));
    assert!(short_ops.contains("1000"));
}

#[test]
fn roll_001_through_005_require_live_prerequisites_without_unsupported() {
    for case_id in [
        "M8Q-ROLL-001",
        "M8Q-ROLL-002",
        "M8Q-ROLL-003",
        "M8Q-ROLL-004",
        "M8Q-ROLL-005",
    ] {
        let err = execute(
            &test_case(case_id),
            &json!({"runId": "r1"}),
            &empty_runtime(),
        )
        .expect_err("rollout case must fail closed without live runtime prerequisites");
        assert!(
            err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
            "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
        );
        assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }
}

#[test]
fn unknown_rollout_case_and_assertion_fail_closed() {
    let err = execute(&test_case("M8Q-ROLL-999"), &json!({}), &empty_runtime())
        .expect_err("unknown rollout case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-ROLL-999"));

    let err = unsupported_assertion("rollout", "unknown-assertion-id")
        .expect_err("unknown assertion must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
}

#[test]
fn distinct_endpoint_identities_rejects_duplicates() {
    let digest = format!("sha384:{}", "a".repeat(96));
    let request = json!({
        "profile": {
            "endpointPins": [
                {"logicalId": "SVC-HOSTED-01", "identityDigest": digest},
                {"logicalId": "STORE-PG-01", "identityDigest": digest}
            ]
        }
    });
    let refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
    let err = validate_distinct_endpoint_identities(&request, &refs)
        .expect_err("duplicate endpoint identities must be rejected");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    assert!(err.contains("not distinct"));
}
