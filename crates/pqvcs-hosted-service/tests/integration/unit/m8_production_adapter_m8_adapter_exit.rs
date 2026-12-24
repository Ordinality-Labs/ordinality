use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::build_execution;
use serde_json::Value;
use std::collections::BTreeMap;

use serde_json::json;

use crate::unit::m8_adapter_test_support::empty_runtime;
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::{
    LiveTopologyObservation, PostgresObservation,
};
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::exit::*;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "exit",
        "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01"],
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

#[test]
fn all_exit_cases_require_live_prerequisites_without_unsupported() {
    for case_id in [
        "M8Q-EXIT-001",
        "M8Q-EXIT-002",
        "M8Q-EXIT-003",
        "M8Q-EXIT-004",
    ] {
        let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
            .expect_err("exit case must require live runtime prerequisites");
        assert!(
            !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
            "unexpected unsupported error for {case_id}: {err}"
        );
    }
}

#[test]
fn unknown_exit_case_fails_closed() {
    let err = execute(&test_case("M8Q-EXIT-999"), &json!({}), &empty_runtime())
        .expect_err("unknown exit case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-EXIT-999"));
}

#[test]
fn unknown_exit_assertion_fails_closed() {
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
        "caseId": "M8Q-EXIT-001",
        "suite": "exit",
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
fn eval_time_pin_and_post_purge_clocks_hold() {
    assert!(validate_self_contained_clock_bounds().is_ok());
    assert!(validate_object_root_isolation().is_ok());
    assert!(validate_post_purge_clock_order().is_ok());
    assert!(validate_eval_time_pin(EXPORT_CUTOFF_MS, EXPORT_CUTOFF_MS.checked_add(1)).is_err());
    assert!(validate_eval_time_pin(EXPORT_CUTOFF_MS, None).is_err());
}

#[test]
fn inventory_path_validation_rejects_unsafe_and_colliding_names() {
    assert!(validate_inventory_names(&["manifest.json", "objects/aa"]).is_ok());
    for bad in [
        "",
        "/abs/path",
        "../escape",
        "objects/../escape",
        "objects/./self",
        "objects\\slash",
        "c:/drive",
        "bad\0name",
    ] {
        assert!(
            !is_safe_inventory_path(bad),
            "expected unsafe path rejection for {bad:?}"
        );
    }
    assert!(validate_inventory_names(&["objects/Item", "objects/item"]).is_err());
}
