use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::{
    map_assertions, validate_distinct_endpoint_identities,
};
use serde_json::Value;
use std::collections::BTreeMap;

use serde_json::json;

use crate::unit::m8_adapter_test_support::{assert_frame_limit_bounds, empty_runtime, test_scope};
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::foreign_scope_copy;
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::store::*;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "store",
        "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

#[test]
fn all_store_cases_require_runtime_prerequisites_without_unsupported() {
    for case_id in [
        "M8Q-STORE-001",
        "M8Q-STORE-002",
        "M8Q-STORE-003",
        "M8Q-STORE-004",
        "M8Q-STORE-005",
        "M8Q-STORE-006",
    ] {
        let err = execute(
            &test_case(case_id),
            &json!({"runId": "test-run"}),
            &empty_runtime(),
        )
        .expect_err("store case must require runtime prerequisites");
        assert!(
            !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
            "unexpected unsupported error for {case_id}: {err}"
        );
    }
}

#[test]
fn unknown_store_case_fails_closed() {
    let err = execute(&test_case("M8Q-STORE-999"), &json!({}), &empty_runtime())
        .expect_err("unknown store case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-STORE-999"));
}

#[test]
fn unknown_store_assertion_fails_closed() {
    let case = json!({
        "caseId": "M8Q-STORE-001",
        "suite": "store",
        "assertions": [{"id": "unknown-assertion", "expect": "nope"}]
    });
    let resolved = BTreeMap::new();
    let err =
        map_assertions(&case, &resolved, "store").expect_err("unknown assertion must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
}

#[test]
fn frame_limit_bounds_accepts_exact_limit_and_rejects_one_over() {
    assert_frame_limit_bounds(
        b"m8-store-frame-at-limit",
        b"m8-store-frame-one-over",
        "m8-store-frame-bounds/v1",
    );
}

#[test]
fn foreign_scope_copy_differs_in_team_and_target() {
    let scope = test_scope();
    let foreign = foreign_scope_copy(&scope).expect("foreign scope");
    assert_ne!(foreign.team, scope.team);
    assert_eq!(foreign.repository, scope.repository);
    assert_eq!(foreign.authority_journal, scope.authority_journal);
    assert_eq!(foreign.target_log, scope.target_log);
    assert_ne!(foreign.target, scope.target);
}

#[test]
fn duplicate_endpoint_identities_are_rejected() {
    let dup = format!("sha384:{}", "aa".repeat(48));
    let request = json!({
        "profile": {
            "endpointPins": [
                {"logicalId": "SVC-HOSTED-01", "identityDigest": dup},
                {"logicalId": "STORE-PG-01", "identityDigest": dup}
            ]
        }
    });
    let err = validate_distinct_endpoint_identities(
        &request,
        &["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()],
    )
    .expect_err("duplicate endpoint identities must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
}

#[test]
fn audit_loss_and_rollback_floor_checks_hold() {
    let audit_digest = audit_loss_blocks_mutation_check().expect("audit loss check");
    assert!(audit_digest.starts_with("sha384:"));
    let rollback_digest = rollback_write_floor_check().expect("rollback floor check");
    assert!(rollback_digest.starts_with("sha384:"));
}
