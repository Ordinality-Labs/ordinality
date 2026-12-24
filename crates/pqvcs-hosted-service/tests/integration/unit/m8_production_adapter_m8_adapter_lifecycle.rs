use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::build_execution;
use serde_json::Value;
use std::collections::BTreeMap;

use serde_json::json;

use crate::unit::m8_adapter_test_support::empty_runtime;
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::{
    LiveTopologyObservation, PostgresObservation,
};
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::lifecycle::*;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "lifecycle",
        "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01"],
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

#[test]
fn all_lifecycle_cases_require_live_prerequisites_without_unsupported() {
    for case_id in [
        "M8Q-LIFE-001",
        "M8Q-LIFE-002",
        "M8Q-LIFE-003",
        "M8Q-LIFE-004",
    ] {
        let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
            .expect_err("lifecycle case must require live runtime prerequisites");
        assert!(
            !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
            "unexpected unsupported error for {case_id}: {err}"
        );
    }
}

#[test]
fn unknown_lifecycle_case_fails_closed() {
    let err = execute(&test_case("M8Q-LIFE-999"), &json!({}), &empty_runtime())
        .expect_err("unknown lifecycle case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-LIFE-999"));
}

#[test]
fn unknown_lifecycle_assertion_fails_closed() {
    let obs = LiveTopologyObservation {
        before_pg: PostgresObservation {
            resolution_digest: format!("sha384:{}", "0".repeat(96)),
            state_digest: format!("sha384:{}", "1".repeat(96)),
            fresh_fact: "before".to_owned(),
            tls_endpoint_digest: format!("sha384:{}", "2".repeat(96)),
            tls_session_digest: format!("sha384:{}", "3".repeat(96)),
            tls_fact: "tls".to_owned(),
        },
        channels: Vec::new(),
        after_pg: PostgresObservation {
            resolution_digest: format!("sha384:{}", "4".repeat(96)),
            state_digest: format!("sha384:{}", "5".repeat(96)),
            fresh_fact: "after".to_owned(),
            tls_endpoint_digest: format!("sha384:{}", "6".repeat(96)),
            tls_session_digest: format!("sha384:{}", "7".repeat(96)),
            tls_fact: "tls".to_owned(),
        },
    };
    let case = json!({
        "caseId": "M8Q-LIFE-001",
        "suite": "lifecycle",
        "assertions": [{"id": "unknown-assertion", "expect": "nope"}]
    });
    let err = build_execution(
        &case,
        &obs,
        &format!("sha384:{}", "8".repeat(96)),
        "test",
        0,
        BTreeMap::new(),
        Vec::new(),
    )
    .expect_err("unknown assertion must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("unknown-assertion"));
}

#[test]
fn cutoff_matrix_enforces_equality_and_plus_one_ms_for_both_orderings() {
    let digest = validate_logical_cutoff_matrix().expect("cutoff matrix holds");
    assert!(digest.starts_with("sha384:"));
    assert_eq!(digest.len(), 103);
}

#[test]
fn revocation_purge_and_cancel_clock_checks_hold() {
    assert!(validate_revocation_clock_order().is_ok());
    assert!(validate_purge_lag_clock().is_ok());
    assert!(validate_cancellation_exit_window().is_ok());
    assert!(!is_purge_eligible(
        DELETE_JOB_MS - 1,
        RETENTION_EXPIRY_MS,
        DELETION_LAG_MS
    ));
    assert!(is_purge_eligible(
        DELETE_JOB_MS,
        RETENTION_EXPIRY_MS,
        DELETION_LAG_MS
    ));
    assert!(validate_suppression_horizon(DELETION_LAG_MS, DELETION_LAG_MS).is_ok());
    assert!(validate_suppression_horizon(DELETION_LAG_MS - 1, DELETION_LAG_MS).is_err());
}
