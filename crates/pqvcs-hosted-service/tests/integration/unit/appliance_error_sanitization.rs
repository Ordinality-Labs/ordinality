use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_saml, BootstrapOptions, OidcExchangeServer, OidcGroupBinding,
    SamlConfig, SiemPushConfig,
};
use pqvcs_hosted_service::JsonlAuditExporter;
use serde_json::{json, Value};

use super::appliance::{random_bytes, tls13_http_request};

#[test]
fn readyz_sanitizes_unreachable_siem_and_dependency_errors() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-readyz-sanitize-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        service_identity: "127.0.0.1".to_owned(),
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let closed_siem_port = {
        let l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        l.local_addr().expect("addr").port()
    };

    // Write an audit record so the SIEM forwarder actively hits the unreachable syslog sink.
    let exporter = JsonlAuditExporter::new(&out.audit_jsonl_path);
    exporter
        .append_governance_event(
            1_750_000_030_000,
            "alice",
            &[0xABu8; 48],
            "probe-event",
            "host-accepted",
        )
        .expect("append audit event");

    let mut siem_cfg = SiemPushConfig::new(
        out.audit_jsonl_path.clone(),
        dir.join("data/audit/siem-offset.json"),
        format!("syslog://127.0.0.1:{closed_siem_port}"),
    );
    siem_cfg.poll_interval = Duration::from_millis(20);
    siem_cfg.initial_backoff = Duration::from_millis(20);
    siem_cfg.max_backoff = Duration::from_millis(50);
    siem_cfg.request_timeout = Duration::from_millis(200);

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_siem_push(siem_cfg)
        .with_postgres_url("not-a-postgres-url".to_owned())
        .with_readyz_cache_ttl(Duration::ZERO)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // Wait until the SIEM forwarder records at least one retryable connection error.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_retryable = false;
    while Instant::now() < deadline {
        let (st, body) = tls13_http_request(
            server.addr(),
            &ca_der,
            "127.0.0.1",
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        if st == 200
            && body.lines().any(|l| {
                l.strip_prefix("ordinality_siem_retryable_errors_total ")
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .is_some_and(|n| n >= 1)
            })
        {
            saw_retryable = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        saw_retryable,
        "expected SIEM forwarder to record a retryable error against closed port"
    );

    // Remove license file so license check also fails.
    fs::remove_file(&out.license_file).expect("remove license");

    let (rz_status, rz_body) = tls13_http_request(
        server.addr(),
        &ca_der,
        "127.0.0.1",
        "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(rz_status, 503, "expected 503 /readyz: {rz_body}");
    let rz_json: Value = serde_json::from_str(&rz_body).expect("readyz json");

    // SIEM forwarder check must not expose last_error, sink address, port, or OS socket error.
    assert!(
        rz_json["checks"]["siem_forwarder"]
            .get("last_error")
            .is_none(),
        "/readyz must omit checks.siem_forwarder.last_error: {rz_body}"
    );
    let port_str = closed_siem_port.to_string();
    for forbidden in [
        "127.0.0.1",
        port_str.as_str(),
        "connect SIEM sink",
        "Connection refused",
        "not-a-postgres-url",
        "postgres://",
        "postgresql://",
    ] {
        assert!(
            !rz_body.contains(forbidden),
            "/readyz leaked internal detail '{forbidden}': {rz_body}"
        );
    }

    // License and PostgreSQL checks must return only coarse status with no raw error field or paths.
    assert_eq!(
        rz_json["checks"]["license"],
        json!({"status": "error"}),
        "expected coarse license status without raw error: {rz_body}"
    );
    assert_eq!(
        rz_json["checks"]["postgres"],
        json!({"status": "error"}),
        "expected coarse postgres status without raw error: {rz_body}"
    );
    let dir_str = dir.to_string_lossy();
    assert!(
        !rz_body.contains(dir_str.as_ref()),
        "/readyz must not leak appliance filesystem path: {rz_body}"
    );

    server.shutdown();

    // Also verify unreachable PostgreSQL returns only coarse unreachable status without error field.
    let closed_pg_port = {
        let l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        l.local_addr().expect("addr").port()
    };
    let server2 = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_postgres_url(format!("postgres://127.0.0.1:{closed_pg_port}/ordinality"))
        .with_readyz_cache_ttl(Duration::ZERO)
        .spawn()
        .expect("spawn");
    let (rz2_status, rz2_body) = tls13_http_request(
        server2.addr(),
        &ca_der,
        "127.0.0.1",
        "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(rz2_status, 503);
    let rz2_json: Value = serde_json::from_str(&rz2_body).expect("readyz2 json");
    assert_eq!(
        rz2_json["checks"]["postgres"],
        json!({"status": "unreachable"}),
        "expected coarse unreachable postgres status without raw error: {rz2_body}"
    );

    server2.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn saml_endpoints_sanitize_acs_metadata_and_login_errors() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-saml-sanitize-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");
    configure_saml(
        &dir,
        SamlConfig {
            sp_entity_id: "https://appliance.ordinality.local/v1/saml/metadata".to_owned(),
            acs_url: "https://appliance.ordinality.local:8448/v1/saml/acs".to_owned(),
            idp_entity_id: "https://idp.example.com/saml/metadata".to_owned(),
            idp_sso_url: "https://idp.example.com/saml/sso".to_owned(),
            idp_signing_certs_der: vec![ca_der.clone()],
            groups_attribute: "groups".to_owned(),
            email_attribute: "email".to_owned(),
            cert_ttl_secs: 3600,
            clock_skew_secs: 60,
            allow_idp_initiated: true,
            group_bindings: vec![OidcGroupBinding {
                group: "eng".to_owned(),
                grants: vec!["enrolled-reader".to_owned()],
                repository_ids: Vec::new(),
            }],
        },
        1_750_000_030_000,
    )
    .expect("configure saml");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .spawn()
        .expect("spawn");

    // 1. Malformed base64 on POST /v1/saml/acs returns HTTP 403 with sanitized error.
    let bad_body = json!({"saml_response": "not-base64!"}).to_string();
    let acs_req = format!(
        "POST /v1/saml/acs HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_body}",
        bad_body.len()
    );
    let (st_acs, body_acs) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &acs_req,
    );
    assert_eq!(
        st_acs, 403,
        "expected 403 on malformed SAMLResponse: {body_acs}"
    );
    let acs_json: Value = serde_json::from_str(&body_acs).expect("acs json");
    assert_eq!(
        acs_json["error"].as_str(),
        Some("host-deny-scope: SAML authentication denied")
    );
    for forbidden in ["base64", "decode", "invalid base64 byte", "0x2d"] {
        assert!(
            !body_acs.contains(forbidden),
            "POST /v1/saml/acs leaked parser detail '{forbidden}': {body_acs}"
        );
    }

    // 2. Corrupt iam-state.json -> GET /v1/saml/metadata and GET /v1/saml/login return generic 500.
    fs::write(dir.join("iam-state.json"), b"{corrupt-json").expect("corrupt iam-state.json");
    let dir_str = dir.to_string_lossy();

    let (st_meta, body_meta) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /v1/saml/metadata HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_meta, 500, "expected 500 on corrupt state: {body_meta}");
    let meta_json: Value = serde_json::from_str(&body_meta).expect("meta json");
    assert_eq!(meta_json["error"].as_str(), Some("internal server error"));
    assert!(
        !body_meta.contains(dir_str.as_ref()) && !body_meta.contains("iam-state.json"),
        "GET /v1/saml/metadata leaked internal path: {body_meta}"
    );

    let (st_login, body_login) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /v1/saml/login HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_login, 500, "expected 500 on corrupt state: {body_login}");
    let login_json: Value = serde_json::from_str(&body_login).expect("login json");
    assert_eq!(login_json["error"].as_str(), Some("internal server error"));
    assert!(
        !body_login.contains(dir_str.as_ref()) && !body_login.contains("iam-state.json"),
        "GET /v1/saml/login leaked internal path: {body_login}"
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
