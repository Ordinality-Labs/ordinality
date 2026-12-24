use m8_adapter::common::{digest_json, digest_text, endpoint_socket, RuntimeConfig};
use m8_adapter::execute_case;
use serde_json::{json, Value};
use std::collections::BTreeSet;

use pqvcs_hosted_service::m8_production_adapter::*;

fn empty_runtime_config() -> RuntimeConfig {
    RuntimeConfig {
        services: Vec::new(),
        scope: None,
        core_scope: None,
        postgres: None,
        client_bindings: Vec::new(),
        revoked_worker_binding_id: None,
    }
}

#[test]
fn repo_paths_reject_simulated_labels() {
    assert!(validate_repo_relative_path("target/debug/pqvcs-m8-production-adapter").is_ok());
    assert!(validate_repo_relative_path("target/debug/mock-adapter").is_err());
    assert!(validate_repo_relative_path("../adapter").is_err());
    assert!(validate_repo_relative_path("/tmp/adapter").is_err());
}

#[test]
fn endpoint_parser_accepts_numeric_loopback_only() {
    assert_eq!(
        endpoint_socket("https://127.0.0.1:54443/p").expect("endpoint"),
        "127.0.0.1:54443".parse().expect("socket")
    );
    assert!(endpoint_socket("https://localhost:54443").is_err());
    assert!(endpoint_socket("https://192.0.2.1:54443").is_err());
}

#[test]
fn digest_json_is_stable() {
    let value = json!({"b":1,"a":2});
    assert_eq!(
        digest_json(&value).expect("digest"),
        digest_json(&json!({"a":2,"b":1})).expect("digest")
    );
}

fn digest48(label: &str) -> String {
    digest_text(format!("digest-{label}").as_bytes())
}

fn valid_test_request() -> Value {
    let case = json!({
        "caseId": "M8Q-NET-001",
        "suite": "network",
        "mode": "real",
        "nativeSet": null,
        "ownerTask": "M8-3.2",
        "status": "registered-real-case",
        "title": "mutually authenticated TLS",
        "acceptanceCriteria": ["AC-03"],
        "verificationLabel": "NETWORK",
        "command": "python scripts/m7-qualify.py network --mode real",
        "expectedOutcome": "host-accepted",
        "prerequisites": ["PREREQ-OPERATOR-PROFILE"],
        "topologyRefs": ["SVC-HOSTED-01"],
        "scope": {"tenants": ["TEAM-ALPHA"]},
        "inheritedM7Cases": [],
        "expectedEffect": {
            "positive": "positive",
            "negativeControls": [{"id":"wrong-peer-pin","effect":"refused","expectedOutcome":"refused-before-effect","zeroDurableEffect":true}],
            "requiredObservations": ["independent-process", "network-event"],
            "effectAccounting": {"positive":"exactly-one","negative":"zero","retryDelta":"zero","uncertain":"reread"}
        },
        "assertions": [{"id":"positive-exact-effect","expect":"exact positive effect"}],
        "evidenceRequirements": ["independent-process"]
    });
    let independence = json!({"SVC-HOSTED-01":{"administration":"a","access":"b","failureDomain":"c","keyCustody":"d"}});
    let resolutions = json!({"SVC-HOSTED-01":["127.0.0.1"]});
    let adapter_sha = digest48("adapter");
    let service_sha = digest48("service");
    let overlay = json!({
        "schema":"pqvcs/m8-adapter-profile/v1",
        "overlay":"m8-disposable-local-lab",
        "adapterRunner":{"kind":"production-adapter","path":"target/debug/pqvcs-m8-production-adapter","sha384":adapter_sha},
        "binaryPins":{"pqvcs-hosted-service":{"path":"target/debug/pqvcs-m8-production-service","sha384":service_sha}},
        "independence": independence,
        "resolutions": resolutions,
    });
    let operator = json!({
        "schema":"pqvcs/m7-test-profile/v1",
        "production":false,
        "externalRoute":"none",
        "authorizationRef":"authzref://m7q/test",
        "environment":"m7-disposable-qualification",
        "services":{"hostedService":{"logicalId":"SVC-HOSTED-01","endpoint":"https://127.0.0.1:54443","identityDigest":digest48("identity"),"credentialRef":"secretref://m7q/test/hosted"}},
        "m8": overlay,
    });
    let profile_digest = digest_json(&operator).expect("profile digest");
    let independence_digest =
        digest_json(&operator["m8"]["independence"]).expect("independence digest");
    let resolution_digest = digest_json(&operator["m8"]["resolutions"]).expect("resolution digest");
    let input_digest = digest_json(&json!({
        "suite":"network",
        "cases":[{"caseId":"M8Q-NET-001","expectedOutcome":"host-accepted","assertionIds":["positive-exact-effect"]}],
        "profileDigest":profile_digest,
    })).expect("input digest");
    let configuration_digest = digest_json(&json!({
        "adapterRunner":{"path":"target/debug/pqvcs-m8-production-adapter","sha384":adapter_sha},
        "binaryPins":{"pqvcs-hosted-service":{"path":"target/debug/pqvcs-m8-production-service","sha384":service_sha}},
        "independenceDigest":independence_digest,
        "resolutionDigest":resolution_digest,
        "overlay":"m8-disposable-local-lab",
    })).expect("configuration digest");
    json!({
        "schema":"pqvcs/m8-production-adapter-request/v1",
        "runId":"run-test",
        "suite":"network",
        "mode":"real",
        "task":"M8-3.2",
        "generatedAtMs":1,
        "boundary":{"overlay":"m8-disposable-local-lab","environment":"m7-disposable-qualification","syntheticOnly":true,"externalTenantData":false,"g1":"closed","g3":"ineligible"},
        "registry":{"path":"docs/m8/qualification-case-registry.json","digest":digest48("registry")},
        "fragment":{"path":"docs/m8/case-fragments/network.json","digest":digest48("fragment")},
        "cases":[case],
        "profile":{
            "profileDigest":profile_digest,
            "environment":"m7-disposable-qualification",
            "authorizationRef":"authzref://m7q/test",
            "endpointPins":[{"service":"hostedService","logicalId":"SVC-HOSTED-01","identityDigest":digest48("identity"),"hostClass":"loopback"}],
            "independenceDigest":independence_digest,
            "resolutionDigest":resolution_digest,
        },
        "operatorProfile":operator,
        "candidatePins":{
            "sourceRevision":"0123456789abcdef0123456789abcdef01234567",
            "inputDigest":input_digest,
            "configurationDigest":configuration_digest,
            "lockfileDigest":digest48("lockfile"),
            "toolchainDigest":digest48("toolchain"),
            "caseRegistryDigest":digest48("registry"),
            "binaryDigests":{"adapter-runner":adapter_sha,"pqvcs-hosted-service":service_sha},
        }
    })
}

#[test]
fn validates_and_recomputes_real_request_pins() {
    let request = valid_test_request();
    let required = validate_request(&request).expect("valid request");
    assert_eq!(required, BTreeSet::from(["SVC-HOSTED-01".to_owned()]));
    recompute_request_pins(&request).expect("pins recompute");
}

#[test]
fn rejects_external_boundary_and_secret_shapes() {
    let mut request = valid_test_request();
    request["boundary"]["externalTenantData"] = Value::Bool(true);
    assert!(validate_request(&request).is_err());

    let request = valid_test_request();
    let mut attacked = request.clone();
    attacked["operatorProfile"]["password"] = Value::String("not empty".to_owned());
    assert!(scan_for_secrets(&attacked).is_err());
    attacked = request;
    attacked["operatorProfile"]["note"] = Value::String("token=abc123".to_owned());
    assert!(scan_for_secrets(&attacked).is_err());
}
#[test]
fn unimplemented_case_fails_closed_instead_of_fabricating_pass() {
    let request = valid_test_request();
    let mut case = request["cases"][0].clone();
    case["caseId"] = Value::String("M8Q-UNKNOWN-999".to_owned());
    let error = execute_case(&case, &request, &empty_runtime_config())
        .expect_err("case execution is explicitly incomplete");
    assert!(error.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
}

#[test]
fn registered_network_case_is_not_reported_as_unimplemented_before_prerequisites() {
    let request = valid_test_request();
    let mut case = request["cases"][0].clone();
    case["caseId"] = Value::String("M8Q-NET-005".to_owned());
    let error = execute_case(&case, &request, &empty_runtime_config())
        .expect_err("without a runtime config the real case must fail closed");
    assert!(
        error.starts_with("ERR_M8_ADAPTER_PREREQUISITE")
            || error.starts_with("ERR_M8_ADAPTER_CONFIG")
            || error.starts_with("ERR_M8_ADAPTER_CASE"),
        "unexpected error class: {error}"
    );
    assert!(!error.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
}
