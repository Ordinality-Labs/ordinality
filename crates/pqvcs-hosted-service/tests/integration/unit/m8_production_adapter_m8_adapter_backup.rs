use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::validate_backup_custody_separation;
use serde_json::Value;

use serde_json::json;

use crate::unit::m8_adapter_test_support::{
    digest, empty_runtime, request_with_four_pins as request_with_pins,
};
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::backup::*;
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::unsupported_assertion;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "backup",
        "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

#[test]
fn back_001_through_004_require_live_prerequisites_without_unsupported() {
    for case_id in [
        "M8Q-BACK-001",
        "M8Q-BACK-002",
        "M8Q-BACK-003",
        "M8Q-BACK-004",
    ] {
        let err = execute(
            &test_case(case_id),
            &json!({"runId": "r1"}),
            &empty_runtime(),
        )
        .expect_err("backup case must fail closed without live runtime prerequisites");
        assert!(
            err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
            "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
        );
        assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }
}

#[test]
fn unknown_backup_case_and_assertion_fail_closed() {
    let err = execute(&test_case("M8Q-BACK-999"), &json!({}), &empty_runtime())
        .expect_err("unknown backup case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-BACK-999"));

    let err = unsupported_assertion("backup", "unknown-assertion-id")
        .expect_err("unknown assertion must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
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
    validate_backup_custody_separation(&distinct, &refs, "backup")
        .expect("distinct BACKUP-CUSTODY-01 identity must pass");

    let shared_with_hosted =
        request_with_pins(&digest('a'), &digest('b'), &digest('a'), &digest('d'));
    let err = validate_backup_custody_separation(&shared_with_hosted, &refs, "backup")
        .expect_err("shared BACKUP-CUSTODY-01 identity must fail");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));

    let missing_custody_refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
    let err = validate_backup_custody_separation(&distinct, &missing_custody_refs, "backup")
        .expect_err("missing BACKUP-CUSTODY-01 must fail");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    assert!(err.contains("BACKUP-CUSTODY-01"));
}
