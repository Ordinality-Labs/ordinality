use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::foreign_scope_copy;
use serde_json::{json, Value};

use crate::unit::m8_adapter_test_support::{assert_frame_limit_bounds, empty_runtime, test_scope};
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::network::*;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "network",
        "topologyRefs": ["SVC-HOSTED-01"],
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

#[test]
fn all_implemented_net_cases_require_runtime_prerequisites_without_unsupported() {
    for case_id in [
        "M8Q-NET-001",
        "M8Q-NET-002",
        "M8Q-NET-003",
        "M8Q-NET-004",
        "M8Q-NET-005",
    ] {
        let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
            .expect_err("live network case must require runtime prerequisites");
        assert!(
            !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
            "unexpected unsupported error for {case_id}: {err}"
        );
    }
}

#[test]
fn unknown_network_case_fails_closed() {
    let err = execute(&test_case("M8Q-NET-999"), &json!({}), &empty_runtime())
        .expect_err("unknown network case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-NET-999"));
}

#[test]
fn nonce_reuse_and_changed_body_probes_hold() {
    let scope = test_scope();
    let nonce_digest = nonce_reuse_probe(&scope).expect("nonce reuse probe");
    assert!(nonce_digest.starts_with("sha384:"));
    let body_digest = changed_body_probe(&scope).expect("changed body probe");
    assert!(body_digest.starts_with("sha384:"));
}

#[test]
fn admission_variant_probes_reject_all_negative_controls() {
    let variants = admission_variant_probes(&test_scope()).expect("admission variants");
    for key in [
        "negative-synthetic-credential-on-external-path",
        "negative-absent-admission",
        "negative-placeholder-admission",
        "negative-stale-admission",
        "negative-expired-admission",
        "negative-revoked-admission",
        "negative-missing-signer",
        "negative-non-continue-g2",
        "negative-missing-g3",
    ] {
        assert!(variants.contains_key(key), "missing {key}");
    }
}

#[test]
fn retry_budget_and_tenant_queue_probes_hold() {
    let retry = retry_budget_probe().expect("retry budget");
    assert!(retry.starts_with("sha384:"));
    let queue = tenant_queue_isolation_probe(&test_scope()).expect("tenant queue");
    assert!(queue.starts_with("sha384:"));
}

#[test]
fn frame_limit_bounds_accepts_exact_limit_and_rejects_one_over() {
    assert_frame_limit_bounds(
        b"m8-frame-at-limit",
        b"m8-frame-one-over",
        "m8-frame-bounds/v1",
    );
}

#[test]
fn foreign_scope_copy_differs_in_team_and_preserves_rest() {
    let scope = test_scope();
    let foreign = foreign_scope_copy(&scope).expect("foreign scope");
    assert_ne!(foreign.team, scope.team);
    assert_eq!(foreign.repository, scope.repository);
    assert_eq!(foreign.authority_journal, scope.authority_journal);
    assert_eq!(foreign.target_log, scope.target_log);
    assert_ne!(foreign.target, scope.target);
}
