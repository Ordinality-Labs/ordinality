use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_saml, remote_configure_saml, sign_saml_response_ecdsa_p256,
    AdminAuthConfig, BootstrapOptions, OidcExchangeServer, OidcGroupBinding,
    RemoteAdminClientConfig, SamlConfig,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};

use super::appliance::{random_bytes, tls13_http_request};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn load_p256_cert_and_key_from_creds(path: &Path) -> (Vec<u8>, Vec<u8>) {
    let text = fs::read_to_string(path).expect("read credentials");
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    let cert_der = hex::decode(map.get("cert_chain_der_hex").expect("cert")).expect("hex cert");
    let pkcs8_der =
        hex::decode(map.get("private_key_pkcs8_der_hex").expect("key")).expect("hex key");
    (pkcs8_der, cert_der)
}

fn tls13_raw_http_request(
    addr: SocketAddr,
    ca_der: &[u8],
    server_name: &str,
    raw_request: &str,
) -> (u16, String, String) {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("add CA");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let sni = ServerName::try_from(server_name.to_owned()).expect("SNI");
    let conn = ClientConnection::new(Arc::new(cfg), sni).expect("client conn");
    let tcp = TcpStream::connect(addr).expect("connect");
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(raw_request.as_bytes()).expect("write");
    tls.flush().expect("flush");
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp);
    let text = String::from_utf8(resp).expect("utf8");
    let (head, body) = text.split_once("\r\n\r\n").expect("HTTP separator");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status");
    (status, head.to_owned(), body.to_owned())
}

fn url_encode_form(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 32);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn post_saml_acs_form(addr: SocketAddr, ca_der: &[u8], saml_response_b64: &str) -> (u16, String) {
    let body = format!("SAMLResponse={}", url_encode_form(saml_response_b64));
    let req = format!(
        "POST /v1/saml/acs HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tls13_http_request(addr, ca_der, "appliance.ordinality.local", &req)
}

fn verify_audit_chain(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path).expect("read audit jsonl");
    let records: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonl"))
        .collect();
    assert!(!records.is_empty());
    let mut prev = "0".repeat(96);
    for (idx, rec) in records.iter().enumerate() {
        assert_eq!(rec["revision"].as_u64(), Some((idx + 1) as u64));
        assert_eq!(rec["prev_digest"].as_str(), Some(prev.as_str()));
        prev = rec["event_digest"].as_str().expect("digest").to_owned();
    }
    records
}

#[test]
fn saml_sp_configure_metadata_sp_initiated_and_idp_initiated_acs_with_scim_groups() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-saml-sp-e2e-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let (idp_pkcs8, idp_cert_der) = load_p256_cert_and_key_from_creds(&out.client_credentials);
    let auth = AdminAuthConfig::default()
        .with_scim_token("okta-scim", "saml-scim-tok")
        .expect("scim token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    let sp_entity_id = "https://appliance.ordinality.local/v1/saml/metadata";
    let acs_url = "https://appliance.ordinality.local:8448/v1/saml/acs";
    let idp_entity_id = "https://idp.example.com/saml/metadata";
    let idp_sso_url = "https://idp.example.com/saml/sso";

    let saml_cfg = SamlConfig {
        sp_entity_id: sp_entity_id.to_owned(),
        acs_url: acs_url.to_owned(),
        idp_entity_id: idp_entity_id.to_owned(),
        idp_sso_url: idp_sso_url.to_owned(),
        idp_signing_certs_der: vec![idp_cert_der.clone()],
        groups_attribute: "groups".to_owned(),
        email_attribute: "email".to_owned(),
        cert_ttl_secs: 3600,
        clock_skew_secs: 60,
        allow_idp_initiated: true,
        group_bindings: vec![
            OidcGroupBinding {
                group: "eng".to_owned(),
                grants: vec!["enrolled-reader".to_owned(), "evidence-writer".to_owned()],
                repository_ids: Vec::new(),
            },
            OidcGroupBinding {
                group: "scim-only-group".to_owned(),
                grants: vec!["enrolled-reader".to_owned(), "audit-reader".to_owned()],
                repository_ids: Vec::new(),
            },
        ],
    };

    // Configure SAML remotely via operator mTLS (`PUT /v1/admin/saml`).
    let remote_cfg = RemoteAdminClientConfig {
        admin_endpoint: format!("https://{}", server.addr()),
        ca_cert_file: Some(out.ca_cert_der.clone()),
        operator_credentials_file: Some(out.operator_credentials.clone()),
        admin_token: None,
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    remote_configure_saml(&remote_cfg, &saml_cfg).expect("remote_configure_saml");

    // 1. GET /v1/saml/metadata returns valid SP XML metadata.
    let (st_meta, head_meta, body_meta) = tls13_raw_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /v1/saml/metadata HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_meta, 200);
    assert!(head_meta.contains("application/samlmetadata+xml"));
    assert!(body_meta.contains(sp_entity_id));
    assert!(body_meta.contains(acs_url));

    // 2. GET /v1/saml/login initiates SP-initiated AuthnRequest (302 + X-SAML-Request-ID).
    let (st_login, head_login, _) = tls13_raw_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /v1/saml/login?RelayState=cli-session-1 HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_login, 302);
    let location = head_login
        .lines()
        .find_map(|l| {
            l.strip_prefix("Location: ")
                .or_else(|| l.strip_prefix("location: "))
        })
        .expect("Location header");
    assert!(location.starts_with(idp_sso_url));
    assert!(location.contains("SAMLRequest="));
    assert!(location.contains("RelayState=cli-session-1"));
    let req_id = head_login
        .lines()
        .find_map(|l| {
            l.strip_prefix("X-SAML-Request-ID: ")
                .or_else(|| l.strip_prefix("x-saml-request-id: "))
        })
        .expect("X-SAML-Request-ID header")
        .trim()
        .to_owned();

    // 3. SP-initiated Response-signed (Okta-style) SAMLResponse succeeds at POST /v1/saml/acs.
    let now_s = now_ms() / 1000;
    let resp_b64 = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        "_assert_sp_init_001",
        Some(&req_id),
        now_s,
        false,
    )
    .expect("sign response");
    let (st_acs1, body_acs1) = post_saml_acs_form(server.addr(), &ca_der, &resp_b64);
    assert_eq!(st_acs1, 200, "SP-initiated ACS failed: {body_acs1}");
    let acs1_json: Value = serde_json::from_str(&body_acs1).expect("acs1 json");
    let creds_conf = acs1_json["credentials_conf"]
        .as_str()
        .expect("credentials_conf");
    assert!(
        creds_conf.contains("cert_chain_der_hex = ")
            && creds_conf.contains("private_key_pkcs8_der_hex = "),
        "unexpected credentials_conf: {creds_conf}"
    );
    assert_eq!(acs1_json["subject"], "alice@example.com");

    // 4. Pre-provision Bob via SCIM + add to `scim-only-group`, then verify Assertion-signed
    //    (Entra-style) IdP-initiated SAMLResponse merges SCIM groups.
    let create_bob = json!({ "userName": "bob@example.com", "active": true }).to_string();
    let (st_u, body_u) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &format!(
            "POST /scim/v2/Users HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer saml-scim-tok\r\nContent-Type: application/scim+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{create_bob}",
            create_bob.len()
        ),
    );
    assert_eq!(st_u, 201);
    let bob_id = serde_json::from_str::<Value>(&body_u).expect("bob")["id"]
        .as_str()
        .expect("bob id")
        .to_owned();

    let create_grp = json!({
        "displayName": "scim-only-group",
        "members": [{"value": bob_id}]
    })
    .to_string();
    let (st_g, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &format!(
            "POST /scim/v2/Groups HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer saml-scim-tok\r\nContent-Type: application/scim+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{create_grp}",
            create_grp.len()
        ),
    );
    assert_eq!(st_g, 201);

    let bob_resp_b64 = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "bob@example.com",
        Some("bob@example.com"),
        &[],
        "_assert_idp_init_002",
        None,
        now_s,
        true,
    )
    .expect("sign assertion");
    let (st_acs2, body_acs2) = post_saml_acs_form(server.addr(), &ca_der, &bob_resp_b64);
    assert_eq!(
        st_acs2, 200,
        "Assertion-signed ACS with SCIM group failed: {body_acs2}"
    );
    let acs2_json: Value = serde_json::from_str(&body_acs2).expect("acs2 json");
    let grants = acs2_json["grants"].as_array().expect("grants");
    assert!(grants.iter().any(|g| g == "audit-reader"));

    // 5. Deactivate Bob via SCIM -> SAML login must be blocked with 403.
    let deact_body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{"op": "replace", "path": "active", "value": false}]
    })
    .to_string();
    let (st_p, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &format!(
            "PATCH /scim/v2/Users/{bob_id} HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer saml-scim-tok\r\nContent-Type: application/scim+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{deact_body}",
            deact_body.len()
        ),
    );
    assert_eq!(st_p, 200);

    let bob_resp_b64_2 = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "bob@example.com",
        Some("bob@example.com"),
        &["eng"],
        "_assert_bob_deactivated_003",
        None,
        now_s,
        true,
    )
    .expect("sign assertion");
    let (st_blocked, _) = post_saml_acs_form(server.addr(), &ca_der, &bob_resp_b64_2);
    assert_eq!(
        st_blocked, 403,
        "deactivated SCIM user must be blocked on SAML ACS"
    );

    // Verify SIEM audit chain contains saml-configure and saml-login.
    let events = verify_audit_chain(&dir.join("data/audit/events.jsonl"));
    assert!(events.iter().any(|e| e["action"] == "saml-configure"));
    assert!(events.iter().any(|e| e["action"] == "saml-login"));

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn saml_acs_rejects_tampered_xxe_xsw_wrong_audience_recipient_expired_and_replay() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-saml-security-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let (idp_pkcs8, idp_cert_der) = load_p256_cert_and_key_from_creds(&out.client_credentials);
    let sp_entity_id = "https://appliance.ordinality.local/v1/saml/metadata";
    let acs_url = "https://appliance.ordinality.local:8448/v1/saml/acs";
    let idp_entity_id = "https://idp.example.com/saml/metadata";

    configure_saml(
        &dir,
        SamlConfig {
            sp_entity_id: sp_entity_id.to_owned(),
            acs_url: acs_url.to_owned(),
            idp_entity_id: idp_entity_id.to_owned(),
            idp_sso_url: "https://idp.example.com/saml/sso".to_owned(),
            idp_signing_certs_der: vec![idp_cert_der.clone()],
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
        now_ms(),
    )
    .expect("configure saml");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");
    let now_s = now_ms() / 1000;

    // 1. Valid assertion succeeds once, then replay with same Assertion/@ID is rejected.
    let valid_b64 = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        "_assert_replay_unique_001",
        None,
        now_s,
        true,
    )
    .expect("sign valid");
    let (st_ok, _) = post_saml_acs_form(server.addr(), &ca_der, &valid_b64);
    assert_eq!(st_ok, 200);
    let (st_replay, body_replay) = post_saml_acs_form(server.addr(), &ca_der, &valid_b64);
    assert!(
        st_replay == 401 || st_replay == 403,
        "replayed assertion must fail: {st_replay} {body_replay}"
    );

    // 2. Tampered NameID after signing -> rejected.
    let tampered_xml = String::from_utf8(base64_decode_test(&valid_b64))
        .expect("utf8")
        .replace("alice@example.com", "admin@example.com")
        .replace("_assert_replay_unique_001", "_assert_tampered_002");
    let (st_tamper, _) = post_saml_acs_form(
        server.addr(),
        &ca_der,
        &base64_encode_test(tampered_xml.as_bytes()),
    );
    assert!(st_tamper == 401 || st_tamper == 403);

    // 3. XXE (DOCTYPE / ENTITY) -> rejected.
    let xxe_xml = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#;
    let (st_xxe, _) = post_saml_acs_form(
        server.addr(),
        &ca_der,
        &base64_encode_test(xxe_xml.as_bytes()),
    );
    assert!(st_xxe == 401 || st_xxe == 403);

    // 4. XSW (appending an unsigned second Assertion alongside a signed Assertion) -> rejected.
    let valid_for_xsw = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        "_assert_xsw_003",
        None,
        now_s,
        true,
    )
    .expect("sign xsw base");
    let xsw_xml = String::from_utf8(base64_decode_test(&valid_for_xsw))
        .expect("utf8")
        .replace(
            "</samlp:Response>",
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_evil_xsw\"><saml:Subject><saml:NameID>evil@example.com</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>",
        );
    let (st_xsw, _) = post_saml_acs_form(
        server.addr(),
        &ca_der,
        &base64_encode_test(xsw_xml.as_bytes()),
    );
    assert!(st_xsw == 401 || st_xsw == 403);

    // 5. Wrong Audience -> rejected.
    let wrong_aud = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        "https://wrong-sp.example.com",
        acs_url,
        "alice@example.com",
        None,
        &["eng"],
        "_assert_wrong_aud_004",
        None,
        now_s,
        true,
    )
    .expect("sign wrong aud");
    let (st_aud, _) = post_saml_acs_form(server.addr(), &ca_der, &wrong_aud);
    assert!(st_aud == 401 || st_aud == 403);

    // 6. Wrong Recipient -> rejected.
    let wrong_recip = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        "https://evil.example.com/acs",
        "alice@example.com",
        None,
        &["eng"],
        "_assert_wrong_recip_005",
        None,
        now_s,
        true,
    )
    .expect("sign wrong recip");
    let (st_recip, _) = post_saml_acs_form(server.addr(), &ca_der, &wrong_recip);
    assert!(st_recip == 401 || st_recip == 403);

    // 7. Expired NotOnOrAfter -> rejected.
    let expired = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        None,
        &["eng"],
        "_assert_expired_006",
        None,
        now_s.saturating_sub(3600),
        true,
    )
    .expect("sign expired");
    let (st_exp, _) = post_saml_acs_form(server.addr(), &ca_der, &expired);
    assert!(st_exp == 401 || st_exp == 403);

    // 8. Unknown InResponseTo -> rejected.
    let bad_irt = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        None,
        &["eng"],
        "_assert_bad_irt_007",
        Some("_unknown_req_id_999"),
        now_s,
        true,
    )
    .expect("sign bad irt");
    let (st_irt, _) = post_saml_acs_form(server.addr(), &ca_der, &bad_irt);
    assert!(st_irt == 401 || st_irt == 403);

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn saml_sp_login_request_id_is_single_use_and_stateless_under_unauthenticated_requests() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-saml-stateless-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let (idp_pkcs8, idp_cert_der) = load_p256_cert_and_key_from_creds(&out.client_credentials);
    let (rogue_pkcs8, rogue_cert_der) =
        load_p256_cert_and_key_from_creds(&out.operator_credentials);
    let sp_entity_id = "https://appliance.ordinality.local/v1/saml/metadata";
    let acs_url = "https://appliance.ordinality.local:8448/v1/saml/acs";
    let idp_entity_id = "https://idp.example.com/saml/metadata";

    configure_saml(
        &dir,
        SamlConfig {
            sp_entity_id: sp_entity_id.to_owned(),
            acs_url: acs_url.to_owned(),
            idp_entity_id: idp_entity_id.to_owned(),
            idp_sso_url: "https://idp.example.com/saml/sso".to_owned(),
            idp_signing_certs_der: vec![idp_cert_der.clone()],
            groups_attribute: "groups".to_owned(),
            email_attribute: "email".to_owned(),
            cert_ttl_secs: 3600,
            clock_skew_secs: 60,
            allow_idp_initiated: false,
            group_bindings: vec![OidcGroupBinding {
                group: "eng".to_owned(),
                grants: vec!["enrolled-reader".to_owned()],
                repository_ids: Vec::new(),
            }],
        },
        now_ms(),
    )
    .expect("configure saml");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // 1. Capture a legitimate SP-initiated request ID.
    let (st_login, head_login, _) = tls13_raw_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /v1/saml/login HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_login, 302);
    let req_legit = head_login
        .lines()
        .find_map(|l| {
            l.strip_prefix("X-SAML-Request-ID: ")
                .or_else(|| l.strip_prefix("x-saml-request-id: "))
        })
        .expect("X-SAML-Request-ID header")
        .trim()
        .to_owned();
    assert!(req_legit.starts_with("_ord_"));
    assert!(req_legit.len() < 128);

    // 2. An unauthenticated caller submitting a rogue-signed assertion with
    //    req_legit must be rejected and must NOT consume req_legit.
    let now_s = now_ms() / 1000;
    let rogue_resp = sign_saml_response_ecdsa_p256(
        &rogue_pkcs8,
        &rogue_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        "_assert_http_rogue_001",
        Some(&req_legit),
        now_s,
        true,
    )
    .expect("sign rogue");
    let (st_rogue, _) = post_saml_acs_form(server.addr(), &ca_der, &rogue_resp);
    assert!(st_rogue == 401 || st_rogue == 403);

    // 3. Valid IdP-signed SAMLResponse referencing req_legit succeeds with HTTP 200.
    let legit_resp = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        "_assert_http_legit_001",
        Some(&req_legit),
        now_s,
        true,
    )
    .expect("sign legit");
    let (st_ok, body_ok) = post_saml_acs_form(server.addr(), &ca_der, &legit_resp);
    assert_eq!(
        st_ok, 200,
        "expected 200 for valid SP-initiated ACS: {body_ok}"
    );

    // 4. Reusing req_legit with a fresh Assertion/@ID is rejected as already consumed.
    let replay_irt = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        "_assert_http_legit_002",
        Some(&req_legit),
        now_s,
        true,
    )
    .expect("sign replay irt");
    let (st_replay, body_replay) = post_saml_acs_form(server.addr(), &ca_der, &replay_irt);
    assert!(
        st_replay == 401 || st_replay == 403,
        "reused InResponseTo must be rejected: {st_replay} {body_replay}"
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

fn base64_encode_test(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode_test(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad base64 byte"),
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}
