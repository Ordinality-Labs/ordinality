use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::{
    map_assertions, validate_distinct_endpoint_identities,
};
use serde_json::Value;
use std::collections::BTreeMap;

use serde_json::json;

use crate::unit::m8_adapter_test_support::empty_runtime;
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::review::*;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "review",
        "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

#[test]
fn all_review_cases_require_runtime_prerequisites_without_unsupported() {
    for case_id in ["M8Q-REV-001", "M8Q-REV-002", "M8Q-REV-003", "M8Q-REV-004"] {
        let err = execute(
            &test_case(case_id),
            &json!({"runId": "test-run"}),
            &empty_runtime(),
        )
        .expect_err("review case must require runtime prerequisites");
        assert!(
            !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
            "unexpected unsupported error for {case_id}: {err}"
        );
    }
}

#[test]
fn unknown_review_case_fails_closed() {
    let err = execute(&test_case("M8Q-REV-999"), &json!({}), &empty_runtime())
        .expect_err("unknown review case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-REV-999"));
}

#[test]
fn unknown_review_assertion_fails_closed() {
    let case = json!({
        "caseId": "M8Q-REV-001",
        "suite": "review",
        "assertions": [{"id": "unknown-assertion", "expect": "nope"}]
    });
    let err = map_assertions(&case, &BTreeMap::new(), "review")
        .expect_err("unknown assertion must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
}

#[test]
fn duplicate_endpoint_identities_are_rejected() {
    let dup = format!("sha384:{}", "cc".repeat(48));
    let request = json!({
        "profile": {
            "endpointPins": [
                {"logicalId": "SVC-HOSTED-01", "identityDigest": dup},
                {"logicalId": "TELEMETRY-01", "identityDigest": dup}
            ]
        }
    });
    let err = validate_distinct_endpoint_identities(
        &request,
        &["SVC-HOSTED-01".to_owned(), "TELEMETRY-01".to_owned()],
    )
    .expect_err("duplicate endpoint identities must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
}
