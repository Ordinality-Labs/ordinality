use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::{
    map_assertions, validate_distinct_endpoint_identities,
};
use pqvcs_kernel::crypto::keys::{KeyPair, Profile};
use pqvcs_wire::hosted_enrollment::{HostedPolicyPin, HostedScope as CoreScope};
use serde_json::Value;
use std::collections::BTreeMap;

use pqvcs_wire::hosted_enrollment::HostedRepositoryIdentity;
use serde_json::json;

use crate::unit::m8_adapter_test_support::empty_runtime;
use pqvcs_hosted_service::m8_production_adapter::m8_adapter::policy::*;

fn test_case(case_id: &str) -> Value {
    json!({
        "caseId": case_id,
        "suite": "policy",
        "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
        "assertions": [
            {"id": "positive-exact-effect", "expect": "exact positive effect"}
        ]
    })
}

fn test_core_scope() -> CoreScope {
    let repo = HostedRepositoryIdentity::new(
        [2; 16],
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-strict-v1".to_vec(),
    )
    .expect("repo");
    CoreScope::new([1; 16], repo, [3; 16], [4; 16], b"refs/heads/main".to_vec()).expect("scope")
}

#[test]
fn all_policy_cases_require_runtime_prerequisites_without_unsupported() {
    for case_id in ["M8Q-POL-001", "M8Q-POL-002", "M8Q-POL-003", "M8Q-POL-004"] {
        let err = execute(
            &test_case(case_id),
            &json!({"runId": "test-run"}),
            &empty_runtime(),
        )
        .expect_err("policy case must require runtime prerequisites");
        assert!(
            !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
            "unexpected unsupported error for {case_id}: {err}"
        );
    }
}

#[test]
fn unknown_policy_case_fails_closed() {
    let err = execute(&test_case("M8Q-POL-999"), &json!({}), &empty_runtime())
        .expect_err("unknown policy case must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    assert!(err.contains("M8Q-POL-999"));
}

#[test]
fn unknown_policy_assertion_fails_closed() {
    let case = json!({
        "caseId": "M8Q-POL-001",
        "suite": "policy",
        "assertions": [{"id": "unknown-assertion", "expect": "nope"}]
    });
    let err = map_assertions(&case, &BTreeMap::new(), "policy")
        .expect_err("unknown assertion must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
}

#[test]
fn signed_policy_chain_and_drift_rejection_work() {
    let scope = test_core_scope();
    let key = KeyPair::generate(Profile::Strict).expect("keygen");
    let v1 =
        build_signed_policy(&key, &scope, [1; 48], 0, 1, b"pol-v1".to_vec(), None).expect("v1");
    let pin1 = verify_and_activate_policy(&v1.release_bytes, &key, &scope, None).expect("act1");
    assert_eq!(pin1, v1.pin);
    let drifted = HostedPolicyPin {
        digest: [0xaa; 48],
        ..pin1
    };
    assert!(verify_and_activate_policy(&v1.release_bytes, &key, &scope, Some(drifted)).is_err());
}

#[test]
fn duplicate_endpoint_identities_are_rejected() {
    let dup = format!("sha384:{}", "bb".repeat(48));
    let request = json!({
        "profile": {
            "endpointPins": [
                {"logicalId": "SVC-HOSTED-01", "identityDigest": dup},
                {"logicalId": "BACKUP-CUSTODY-01", "identityDigest": dup}
            ]
        }
    });
    let err = validate_distinct_endpoint_identities(
        &request,
        &["SVC-HOSTED-01".to_owned(), "BACKUP-CUSTODY-01".to_owned()],
    )
    .expect_err("duplicate endpoint identities must fail closed");
    assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
}
