use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::validate_backup_custody_separation;
use serde_json::Value;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::unit::m8_adapter_test_support::{
    digest, empty_runtime, request_with_four_pins as request_with_pins,
};
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::unsupported_assertion;
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::incident::*;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "incident",
        "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

#[test]
fn inc_001_through_005_require_live_prerequisites_without_unsupported() {
    for case_id in [
        "M8Q-INC-001",
        "M8Q-INC-002",
        "M8Q-INC-003",
        "M8Q-INC-004",
        "M8Q-INC-005",
    ] {
        let err = execute(
            &test_case(case_id),
            &json!({"runId": "r1"}),
            &empty_runtime(),
        )
        .expect_err("incident case must fail closed without live runtime prerequisites");
        assert!(
            err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
            "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
        );
        assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }
}

#[test]
fn unknown_incident_case_and_assertion_fail_closed() {
    let err = execute(&test_case("M8Q-INC-999"), &json!({}), &empty_runtime())
        .expect_err("unknown incident case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-INC-999"));

    let err = unsupported_assertion("incident", "unknown-assertion-id")
        .expect_err("unknown assertion must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
}

#[test]
fn sev1_and_sev2_budgets_are_enforced_as_deadlines() {
    assert_eq!(SEV1_BUDGET, Duration::from_secs(300));
    assert_eq!(SEV2_BUDGET, Duration::from_secs(900));
    ensure_within_budget(Instant::now() + SEV1_BUDGET, "SEV1 (5m)", "M8Q-INC-001")
        .expect("future SEV1 deadline must pass");
    ensure_within_budget(Instant::now() + SEV2_BUDGET, "SEV2 (15m)", "M8Q-INC-002")
        .expect("future SEV2 deadline must pass");
    let expired = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("instant minus 1s");
    let err = ensure_within_budget(expired, "SEV1 (5m)", "M8Q-INC-001")
        .expect_err("expired SEV1 deadline must fail");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    assert!(err.contains("SEV1 (5m)"));
}

#[test]
fn backup_custody_separation_accepts_distinct_pins_and_rejects_overlap_or_absence() {
    let refs = vec![
        "SVC-HOSTED-01".to_owned(),
        "STORE-PG-01".to_owned(),
        "BACKUP-CUSTODY-01".to_owned(),
        "TELEMETRY-01".to_owned(),
    ];
    let distinct = request_with_pins(&digest('a'), &digest('b'), &digest('c'), &digest('d'));
    validate_backup_custody_separation(&distinct, &refs, "incident")
        .expect("distinct BACKUP-CUSTODY-01 identity must pass");

    let shared_with_telemetry =
        request_with_pins(&digest('a'), &digest('b'), &digest('c'), &digest('c'));
    let err = validate_backup_custody_separation(&shared_with_telemetry, &refs, "incident")
        .expect_err("shared BACKUP-CUSTODY-01 identity must fail");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));

    let missing_custody_refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
    let err = validate_backup_custody_separation(&distinct, &missing_custody_refs, "incident")
        .expect_err("missing BACKUP-CUSTODY-01 must fail");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    assert!(err.contains("BACKUP-CUSTODY-01"));
}
