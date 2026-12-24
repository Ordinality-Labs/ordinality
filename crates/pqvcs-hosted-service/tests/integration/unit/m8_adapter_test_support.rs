use pqvcs_hosted_net::HostedScope;
use serde_json::{json, Value};

use pqvcs_hosted_service::m8_production_adapter::m8_adapter::common::{
    validate_frame_limit_bounds, RuntimeConfig,
};

pub(crate) fn empty_runtime() -> RuntimeConfig {
    RuntimeConfig {
        services: Vec::new(),
        scope: None,
        core_scope: None,
        postgres: None,
        client_bindings: Vec::new(),
        revoked_worker_binding_id: None,
    }
}

pub(crate) fn digest(byte: char) -> String {
    format!(
        "sha384:{}",
        std::iter::repeat_n(byte, 96).collect::<String>()
    )
}

pub(crate) fn digest_with_byte(hex_pair: &str) -> String {
    format!("sha384:{}", hex_pair.repeat(48))
}

pub(crate) fn full_refs(required: &[&str]) -> Vec<String> {
    required.iter().map(|id| (*id).to_owned()).collect()
}

pub(crate) fn test_scope() -> HostedScope {
    HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("scope")
}

pub(crate) fn request_with_four_pins(
    hosted: &str,
    pg: &str,
    custody: &str,
    telemetry: &str,
) -> Value {
    json!({
        "runId": "test-run-1",
        "profile": {
            "endpointPins": [
                {"logicalId": "SVC-HOSTED-01", "identityDigest": hosted},
                {"logicalId": "STORE-PG-01", "identityDigest": pg},
                {"logicalId": "BACKUP-CUSTODY-01", "identityDigest": custody},
                {"logicalId": "TELEMETRY-01", "identityDigest": telemetry}
            ]
        }
    })
}

pub(crate) fn request_with_pins(pins: Vec<Value>) -> Value {
    json!({
        "profile": {
            "endpointPins": pins
        }
    })
}

pub(crate) fn assert_frame_limit_bounds(
    at_limit_request_id: &[u8],
    one_over_request_id: &[u8],
    fact_prefix: &str,
) {
    let digest = validate_frame_limit_bounds(
        &test_scope(),
        at_limit_request_id,
        one_over_request_id,
        fact_prefix,
    )
    .expect("frame bounds hold");
    assert!(digest.starts_with("sha384:"));
    assert_eq!(digest.len(), 103);
}
