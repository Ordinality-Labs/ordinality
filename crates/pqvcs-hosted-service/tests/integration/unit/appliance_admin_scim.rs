use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, generate_es256_signing_key, load_iam_state,
    remote_configure_oidc, remote_export_audit, remote_register_repository, remote_revoke_user,
    sign_es256_jwt, AdminAuthConfig, BootstrapOptions, OidcConfig, OidcExchangeServer,
    OidcGroupBinding, RegisterRepoOptions, RemoteAdminClientConfig,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};

use super::appliance::{random_bytes, tls13_http_request};

fn read_and_verify_audit_chain(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path).expect("read audit jsonl");
    let records: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid audit jsonl line"))
        .collect();
    assert!(!records.is_empty(), "expected non-empty audit log");
    let mut prev_digest = "0".repeat(96);
    for (idx, rec) in records.iter().enumerate() {
        assert_eq!(
            rec["revision"].as_u64(),
            Some((idx + 1) as u64),
            "audit revisions must be contiguous"
        );
        assert_eq!(
            rec["prev_digest"].as_str(),
            Some(prev_digest.as_str()),
            "audit SHA-384 chain linkage must match previous event_digest"
        );
        prev_digest = rec["event_digest"]
            .as_str()
            .expect("event_digest")
            .to_owned();
        assert_eq!(prev_digest.len(), 96);
    }
    records
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn load_creds_der(path: &Path) -> (Vec<u8>, Vec<u8>) {
    let text = fs::read_to_string(path).expect("read credentials");
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    let cert = hex::decode(map.get("cert_chain_der_hex").expect("cert")).expect("hex cert");
    let key = hex::decode(map.get("private_key_pkcs8_der_hex").expect("key")).expect("hex key");
    (cert, key)
}

fn tls13_mtls_http_request(
    addr: SocketAddr,
    ca_der: &[u8],
    server_name: &str,
    client_cert_der: Vec<u8>,
    client_key_der: Vec<u8>,
    raw_request: &str,
) -> (u16, String) {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("add appliance CA");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(client_cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key_der)),
        )
        .expect("client auth");
    let sni = ServerName::try_from(server_name.to_owned()).expect("SNI");
    let conn = ClientConnection::new(Arc::new(cfg), sni).expect("client conn");
    let tcp = TcpStream::connect(addr).expect("connect server");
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
    (status, body.to_owned())
}

#[test]
fn admin_and_scim_endpoints_fail_closed_without_valid_operator_or_scoped_token() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-admin-failclosed-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let auth = AdminAuthConfig::default()
        .with_admin_token("ci-admin", "super-secret-admin-tok")
        .expect("admin token")
        .with_scim_token("okta-scim", "super-secret-scim-tok")
        .expect("scim token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");
    let initial_repos = load_iam_state(&dir).expect("iam state").repositories.len();

    // Health endpoints remain accessible without authentication.
    let (st, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);

    // 1. Unauthenticated requests to /v1/admin/* and /scim/v2/* fail closed with 401.
    for req in [
        "GET /v1/admin/repos HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
        "POST /v1/admin/repos HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        "GET /scim/v2/Users HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    ] {
        let (status, _) =
            tls13_http_request(server.addr(), &ca_der, "appliance.ordinality.local", req);
        assert_eq!(status, 401, "expected 401 for unauthenticated request: {req}");
    }

    // 2. Wrong bearer token -> 401.
    let (status, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /v1/admin/repos HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer wrong-token\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 401);

    // 3. SCIM-only token on /v1/admin/* -> 403 Forbidden.
    let (status, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "POST /v1/admin/repos HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer super-secret-scim-tok\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(status, 403);

    // 4. Non-admin client mTLS cert on /v1/admin/* and /scim/v2/* -> 403 Forbidden.
    let (client_cert, client_key) = load_creds_der(&out.client_credentials);
    let (status_admin, _) = tls13_mtls_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        client_cert.clone(),
        client_key.clone(),
        "GET /v1/admin/repos HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_admin, 403);
    let (status_scim, _) = tls13_mtls_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        client_cert,
        client_key,
        "GET /scim/v2/Users HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_scim, 403);

    // 5. Strict JSON validation rejects unknown fields with 400.
    let bad_body = r#"{"unknown_field": true}"#;
    let (status_bad, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &format!(
            "POST /v1/admin/repos HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer super-secret-admin-tok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bad_body.len(),
            bad_body
        ),
    );
    assert_eq!(status_bad, 400);

    // Confirm zero state mutation occurred.
    assert_eq!(
        load_iam_state(&dir).expect("iam state").repositories.len(),
        initial_repos
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn remote_admin_cli_and_https_endpoints_end_to_end_with_mtls_and_tokens() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-admin-cli-e2e-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let auth = AdminAuthConfig::default()
        .with_admin_token("ops-cli", "admin-bearer-secret-42")
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let endpoint = format!("https://{}", server.addr());
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    let mtls_client = RemoteAdminClientConfig {
        admin_endpoint: endpoint.clone(),
        ca_cert_file: Some(out.ca_cert_der.clone()),
        operator_credentials_file: Some(out.operator_credentials.clone()),
        admin_token: None,
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let token_client = RemoteAdminClientConfig {
        admin_endpoint: endpoint,
        ca_cert_file: Some(out.ca_cert_der.clone()),
        operator_credentials_file: None,
        admin_token: Some("admin-bearer-secret-42".to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };

    // 1. Remote `repo-add` using operator mTLS credentials.
    let registered = remote_register_repository(
        &mtls_client,
        &RegisterRepoOptions {
            target: "refs/heads/release".to_owned(),
            ..RegisterRepoOptions::default()
        },
    )
    .expect("remote repo-add");
    assert_eq!(registered.target, "refs/heads/release");

    // 2. Verify GET /v1/admin/repos with admin bearer token lists 2 repositories.
    let (status, body) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /v1/admin/repos HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer admin-bearer-secret-42\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    let list_json: Value = serde_json::from_str(&body).expect("repos json");
    assert_eq!(list_json["count"].as_u64(), Some(2));

    // 3. Remote `oidc-configure` using operator mTLS credentials.
    let signing_pkcs8 = generate_es256_signing_key().expect("es256 key");
    let now_secs = now_ms() / 1000;
    let (id_token, jwk) = sign_es256_jwt(
        &signing_pkcs8,
        "remote-k1",
        &json!({
            "iss": "https://idp.remote.example",
            "aud": "ordinality-remote",
            "sub": "alice-sub-001",
            "email": "alice@example.com",
            "email_verified": true,
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("sign jwt");
    let oidc_cfg = OidcConfig {
        issuer: "https://idp.remote.example".to_owned(),
        audience: "ordinality-remote".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 3600,
        jwks: vec![jwk],
        jwks_uri: None,
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: None,
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned(), "evidence-writer".to_owned()],
            repository_ids: Vec::new(),
        }],
    };
    remote_configure_oidc(&mtls_client, &oidc_cfg).expect("remote oidc-configure");

    // 4. Developer logs in via /v1/oidc/exchange (without client cert).
    let exchange_body = serde_json::to_string(&json!({ "id_token": id_token })).expect("body");
    let (ex_status, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &format!(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            exchange_body.len(),
            exchange_body
        ),
    );
    assert_eq!(ex_status, 200);

    // 5. Remote `user-revoke` using scoped admin bearer token.
    let revoke_res =
        remote_revoke_user(&token_client, "alice@example.com").expect("remote user-revoke");
    assert_eq!(revoke_res.revoked_leaf_digests_hex.len(), 1);

    // 6. Remote `audit-export` writes chained JSONL to output file (requests `format=jsonl`).
    let exported_path = dir.join("remote-exported-audit.jsonl");
    let exported_inline =
        remote_export_audit(&mtls_client, Some(&exported_path)).expect("remote audit-export");
    assert!(!exported_inline.trim().is_empty());
    assert!(
        exported_inline.ends_with('\n'),
        "non-empty exported jsonl must preserve trailing newline"
    );

    let exported = fs::read_to_string(&exported_path).expect("read exported audit");
    assert_eq!(exported, exported_inline);

    // 7. Verify `format=jsonl`, `format=events`, omitted `format`, `format=both`,
    // invalid `format`, `since_revision`, and `limit` on `GET /v1/admin/audit`.
    let query_audit = |qs: &str| -> (u16, Value) {
        let req = format!(
            "GET /v1/admin/audit{qs} HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer admin-bearer-secret-42\r\nConnection: close\r\n\r\n"
        );
        let (st, body) =
            tls13_http_request(server.addr(), &ca_der, "appliance.ordinality.local", &req);
        let val: Value = serde_json::from_str(&body).expect("audit response json");
        (st, val)
    };

    let (st, jsonl_only) = query_audit("?format=jsonl");
    assert_eq!(st, 200);
    assert_eq!(
        jsonl_only["schema"].as_str(),
        Some("pqvcs/admin-audit-export/v1")
    );
    assert!(jsonl_only
        .get("jsonl")
        .and_then(Value::as_str)
        .is_some_and(|s| s.ends_with('\n')));
    assert!(
        jsonl_only.get("events").is_none(),
        "format=jsonl must omit `events`"
    );
    let jsonl_count = jsonl_only["count"].as_u64().expect("count") as usize;
    assert!(jsonl_count >= 4);

    let (st, events_only) = query_audit("?format=events");
    assert_eq!(st, 200);
    assert_eq!(
        events_only["schema"].as_str(),
        Some("pqvcs/admin-audit-export/v1")
    );
    assert!(
        events_only.get("jsonl").is_none(),
        "format=events must omit `jsonl`"
    );
    let events_arr = events_only["events"].as_array().expect("events array");
    assert_eq!(
        events_arr.len(),
        events_only["count"].as_u64().expect("count") as usize
    );
    assert!(events_arr.len() > jsonl_count);

    let (st, default_both) = query_audit("");
    assert_eq!(st, 200);
    assert!(default_both
        .get("events")
        .and_then(Value::as_array)
        .is_some());
    assert!(default_both.get("jsonl").and_then(Value::as_str).is_some());

    let (st, explicit_both) = query_audit("?format=both");
    assert_eq!(st, 200);
    assert!(explicit_both
        .get("events")
        .and_then(Value::as_array)
        .is_some());
    assert!(explicit_both.get("jsonl").and_then(Value::as_str).is_some());

    let (st, filtered) = query_audit("?format=jsonl&since_revision=2&limit=2");
    assert_eq!(st, 200);
    assert_eq!(filtered["count"].as_u64(), Some(2));
    assert!(filtered.get("events").is_none());
    let filtered_lines: Vec<Value> = filtered["jsonl"]
        .as_str()
        .expect("jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid jsonl line"))
        .collect();
    assert_eq!(filtered_lines.len(), 2);
    assert_eq!(filtered_lines[0]["revision"].as_u64(), Some(3));
    assert_eq!(filtered_lines[1]["revision"].as_u64(), Some(4));

    let (st, bad_fmt) = query_audit("?format=xml");
    assert_eq!(st, 400);
    assert!(bad_fmt.get("error").and_then(Value::as_str).is_some());

    let records = read_and_verify_audit_chain(&out.audit_jsonl_path);
    assert!(records
        .iter()
        .any(|r| r["action"].as_str() == Some("repo-register")
            && r["principal_identity"].as_str()
                == Some("mtls:appliance-operator.ordinality.local")));
    assert!(records
        .iter()
        .any(|r| r["action"].as_str() == Some("oidc-configure")
            && r["principal_identity"].as_str()
                == Some("mtls:appliance-operator.ordinality.local")));
    assert!(records
        .iter()
        .any(|r| r["action"].as_str() == Some("grant-revoke")
            && r["principal_identity"]
                .as_str()
                .is_some_and(|p| p.contains("token:ops-cli"))));
    assert!(records
        .iter()
        .any(|r| r["action"].as_str() == Some("audit-export")
            && r["principal_identity"].as_str()
                == Some("mtls:appliance-operator.ordinality.local")));

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scim_v2_lookup_patch_deactivation_and_delete_revoke_credentials_and_audit() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-scim-e2e-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let signing_pkcs8 = generate_es256_signing_key().expect("key");
    let now_secs = now_ms() / 1000;
    let (bob_tok, jwk) = sign_es256_jwt(
        &signing_pkcs8,
        "scim-k1",
        &json!({
            "iss": "https://idp.scim.example",
            "aud": "ordinality-scim",
            "sub": "user-bob",
            "email": "bob@example.com",
            "email_verified": true,
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("jwt");
    let cfg = OidcConfig {
        issuer: "https://idp.scim.example".to_owned(),
        audience: "ordinality-scim".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 3600,
        jwks: vec![jwk],
        jwks_uri: None,
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: None,
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned(), "evidence-writer".to_owned()],
            repository_ids: Vec::new(),
        }],
    };
    configure_oidc(&dir, cfg, now_ms()).expect("configure oidc");

    let auth = AdminAuthConfig::default()
        .with_scim_token("okta-scim", "scim-provisioner-secret")
        .expect("scim token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // Issue active OIDC mTLS credentials for Alice (two sessions) and Bob (one session).
    let mut alice_digests = Vec::new();
    for _ in 0..2 {
        let (tok, _) = sign_es256_jwt(
            &signing_pkcs8,
            "scim-k1",
            &json!({
                "iss": "https://idp.scim.example",
                "aud": "ordinality-scim",
                "sub": "alice",
                "email": "alice@example.com",
                "email_verified": true,
                "groups": ["engineering"],
                "iat": now_secs,
                "exp": now_secs + 600,
            }),
        )
        .expect("jwt");
        let body = serde_json::to_string(&json!({ "id_token": tok })).expect("body");
        let (st, resp) = tls13_http_request(
            server.addr(),
            &ca_der,
            "appliance.ordinality.local",
            &format!(
                "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        );
        assert_eq!(st, 200);
        let parsed: Value = serde_json::from_str(&resp).expect("resp");
        alice_digests.push(
            parsed["leaf_digest_hex"]
                .as_str()
                .expect("leaf digest")
                .to_owned(),
        );
    }

    let bob_body = serde_json::to_string(&json!({ "id_token": bob_tok })).expect("body");
    let (st, bob_resp) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &format!(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bob_body.len(),
            bob_body
        ),
    );
    assert_eq!(st, 200);
    let bob_digest = serde_json::from_str::<Value>(&bob_resp).expect("resp")["leaf_digest_hex"]
        .as_str()
        .expect("bob digest")
        .to_owned();

    // 1. SCIM GET /scim/v2/Users with filter finds Alice.
    let (st, body) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /scim/v2/Users?filter=userName%20eq%20%22alice@example.com%22 HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer scim-provisioner-secret\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    let list_val: Value = serde_json::from_str(&body).expect("scim list");
    assert_eq!(list_val["totalResults"].as_u64(), Some(1));
    assert_eq!(list_val["Resources"][0]["id"].as_str(), Some("alice"));
    assert_eq!(list_val["Resources"][0]["active"].as_bool(), Some(true));

    // 2. SCIM PATCH /scim/v2/Users/alice setting active: false revokes all of Alice's leaf digests.
    let patch_body = serde_json::to_string(&json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [
            { "op": "replace", "path": "active", "value": false }
        ]
    }))
    .expect("patch json");
    let (st, patch_resp) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &format!(
            "PATCH /scim/v2/Users/alice HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer scim-provisioner-secret\r\nContent-Type: application/scim+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            patch_body.len(),
            patch_body
        ),
    );
    assert_eq!(st, 200, "PATCH failed: {patch_resp}");
    let patch_val: Value = serde_json::from_str(&patch_resp).expect("patch resp");
    assert_eq!(patch_val["active"].as_bool(), Some(false));

    // Verify all of Alice's leaf digests are revoked in service-config.json and iam-state.json.
    let svc_cfg: Value =
        serde_json::from_slice(&fs::read(&out.service_config).expect("svc cfg")).expect("json");
    let revoked_arr = svc_cfg["tls"]["revokedLeafDigestsHex"]
        .as_array()
        .expect("revoked array");
    for digest in &alice_digests {
        assert!(
            revoked_arr
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(digest))),
            "expected Alice leaf digest {digest} to be revoked"
        );
    }

    // 3. SCIM DELETE /scim/v2/Users/bob@example.com returns 204 and revokes Bob's leaf digest.
    let (st, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "DELETE /scim/v2/Users/bob%40example.com HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer scim-provisioner-secret\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 204);

    let svc_cfg_after: Value =
        serde_json::from_slice(&fs::read(&out.service_config).expect("svc cfg")).expect("json");
    let revoked_after = svc_cfg_after["tls"]["revokedLeafDigestsHex"]
        .as_array()
        .expect("revoked array");
    assert!(revoked_after.iter().any(|v| v
        .as_str()
        .is_some_and(|s| s.eq_ignore_ascii_case(&bob_digest))));

    // 4. Verify chained grant-revoke events with SCIM client identity in events.jsonl.
    let records = read_and_verify_audit_chain(&out.audit_jsonl_path);
    let scim_revokes: Vec<_> = records
        .iter()
        .filter(|r| {
            r["action"].as_str() == Some("grant-revoke")
                && r["principal_identity"]
                    .as_str()
                    .is_some_and(|p| p.starts_with("scim:okta-scim:"))
        })
        .collect();
    assert_eq!(scim_revokes.len(), 2);

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_query_handles_missing_file_and_skips_blank_or_malformed_lines() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-audit-edges-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let auth = AdminAuthConfig::default()
        .with_admin_token("audit-edge", "audit-edge-secret")
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn server");
    let ca_der = fs::read(&out.ca_cert_der).expect("read ca");

    let query = |qs: &str| -> (u16, Value) {
        let req = format!(
            "GET /v1/admin/audit{qs} HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer audit-edge-secret\r\nConnection: close\r\n\r\n"
        );
        let (st, body) =
            tls13_http_request(server.addr(), &ca_der, "appliance.ordinality.local", &req);
        (st, serde_json::from_str(&body).expect("json"))
    };

    // 1. Missing audit file returns empty result with count=0.
    let _ = fs::remove_file(&out.audit_jsonl_path);
    let (st, empty_jsonl) = query("?format=jsonl");
    assert_eq!(st, 200);
    assert_eq!(empty_jsonl["count"].as_u64(), Some(0));
    assert_eq!(empty_jsonl["jsonl"].as_str(), Some(""));
    assert!(empty_jsonl.get("events").is_none());

    // Remove the audit-export event just written so we test missing file for `format=events` too.
    let _ = fs::remove_file(&out.audit_jsonl_path);
    let (st, empty_events) = query("?format=events");
    assert_eq!(st, 200);
    assert_eq!(empty_events["count"].as_u64(), Some(0));
    assert_eq!(empty_events["events"].as_array().map(Vec::len), Some(0));
    assert!(empty_events.get("jsonl").is_none());

    // 2. Blank and malformed lines are skipped consistently across formats.
    let synthetic = concat!(
        "\n",
        "   \n",
        "{not-valid-json\n",
        "{\"revision\":1,\"action\":\"first\"}\n",
        "truncated-line\n",
        "{\"revision\":2,\"action\":\"second\"}\n",
        "{\"revision\":3,\"action\":\"third\"}\n",
    );
    fs::write(&out.audit_jsonl_path, synthetic).expect("write synthetic audit log");

    let (st, jsonl_res) = query("?format=jsonl&since_revision=1&limit=1");
    assert_eq!(st, 200);
    assert_eq!(jsonl_res["count"].as_u64(), Some(1));
    assert_eq!(
        jsonl_res["jsonl"].as_str(),
        Some("{\"revision\":2,\"action\":\"second\"}\n")
    );

    // Overwrite back to synthetic (since the previous query appended an audit-export line).
    fs::write(&out.audit_jsonl_path, synthetic).expect("rewrite synthetic audit log");
    let (st, events_res) = query("?format=events&since_revision=1&limit=1");
    assert_eq!(st, 200);
    assert_eq!(events_res["count"].as_u64(), Some(1));
    assert_eq!(events_res["events"][0]["revision"].as_u64(), Some(2));
    assert_eq!(events_res["events"][0]["action"].as_str(), Some("second"));

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_query_format_jsonl_reduces_payload_and_limit_stops_early_on_large_log() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-audit-bench-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    // Generate a multi-megabyte (~2.6 MiB) synthetic JSONL audit log.
    let total_records: u64 = 6_000;
    let padding = "a".repeat(256);
    let mut raw_log = String::with_capacity(3 * 1024 * 1024);
    for rev in 1..=total_records {
        raw_log.push_str(&format!(
            "{{\"revision\":{rev},\"timestamp_ms\":1750000000000,\"principal_identity\":\"user-{rev}@example.com\",\"action\":\"oidc-login\",\"outcome\":\"host-accepted\",\"detail\":\"{padding}\"}}\n"
        ));
    }
    assert!(
        raw_log.len() > 2 * 1024 * 1024,
        "synthetic log must be multi-megabyte (got {} bytes)",
        raw_log.len()
    );
    fs::write(&out.audit_jsonl_path, &raw_log).expect("write multi-MiB audit log");

    let auth = AdminAuthConfig::default()
        .with_admin_token("audit-bench", "audit-bench-secret")
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn server");
    let ca_der = fs::read(&out.ca_cert_der).expect("read ca");

    let fetch_raw = |qs: &str| -> (u16, String, std::time::Duration) {
        let req = format!(
            "GET /v1/admin/audit{qs} HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer audit-bench-secret\r\nConnection: close\r\n\r\n"
        );
        let t0 = Instant::now();
        let (st, body) =
            tls13_http_request(server.addr(), &ca_der, "appliance.ordinality.local", &req);
        (st, body, t0.elapsed())
    };

    // Baseline: omitted format (`both`) embeds both `events` and `jsonl`.
    let (st_both, body_both, dur_both) = fetch_raw("");
    assert_eq!(st_both, 200);

    // Reset log so record counts are identical across measurements.
    fs::write(&out.audit_jsonl_path, &raw_log).expect("rewrite multi-MiB audit log");
    let (st_jsonl, body_jsonl, dur_jsonl) = fetch_raw("?format=jsonl");
    assert_eq!(st_jsonl, 200);

    fs::write(&out.audit_jsonl_path, &raw_log).expect("rewrite multi-MiB audit log");
    let (st_events, body_events, dur_events) = fetch_raw("?format=events");
    assert_eq!(st_events, 200);

    fs::write(&out.audit_jsonl_path, &raw_log).expect("rewrite multi-MiB audit log");
    let (st_limit, body_limit, dur_limit) = fetch_raw("?format=jsonl&limit=5");
    assert_eq!(st_limit, 200);

    // Verify `format=jsonl` eliminates the duplicate `events` representation (~50% smaller).
    assert!(
        body_jsonl.len() < (body_both.len() * 55) / 100,
        "expected format=jsonl ({} bytes) to be ~half of default both ({} bytes)",
        body_jsonl.len(),
        body_both.len()
    );
    assert!(
        body_events.len() * 2 < body_both.len(),
        "expected format=events ({} bytes) to be less than half of default both ({} bytes)",
        body_events.len(),
        body_both.len()
    );

    let limit_val: Value = serde_json::from_str(&body_limit).expect("limit json");
    assert_eq!(limit_val["count"].as_u64(), Some(5));
    assert!(limit_val.get("events").is_none());
    let limit_jsonl = limit_val["jsonl"].as_str().expect("jsonl");
    assert_eq!(limit_jsonl.lines().count(), 5);
    assert!(body_limit.len() * 100 < body_jsonl.len());
    // Trailing invalid UTF-8 proves `limit=5` stops early without scanning to EOF.
    let sentinel = [raw_log.as_bytes(), b"\xff\xfe\n"].concat();
    fs::write(&out.audit_jsonl_path, &sentinel).expect("write sentinel");
    let (st_early, body_early, _) = fetch_raw("?format=jsonl&limit=5");
    assert_eq!(st_early, 200);
    assert_eq!(body_early, body_limit);
    assert_eq!(fetch_raw("?format=jsonl").0, 500);

    // Verify `remote_export_audit` (which requests `format=jsonl`) succeeds on the multi-MiB log.
    fs::write(&out.audit_jsonl_path, &raw_log).expect("rewrite multi-MiB audit log");
    let token_client = RemoteAdminClientConfig {
        admin_endpoint: format!("https://{}", server.addr()),
        ca_cert_file: Some(out.ca_cert_der.clone()),
        operator_credentials_file: None,
        admin_token: Some("audit-bench-secret".to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let exported = remote_export_audit(&token_client, None).expect("remote export large log");
    assert_eq!(exported.lines().count(), total_records as usize);

    eprintln!(
        "audit benchmark (raw={} B): both={} B ({dur_both:?}), jsonl={} B ({dur_jsonl:?}), events={} B ({dur_events:?}), jsonl&limit=5={} B ({dur_limit:?})",
        raw_log.len(),
        body_both.len(),
        body_jsonl.len(),
        body_events.len(),
        body_limit.len(),
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn remote_admin_client_rejects_crlf_and_control_chars_before_connecting() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-admin-crlf-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let auth = AdminAuthConfig::default()
        .with_admin_token("ops-cli", "admin-bearer-secret-42")
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let endpoint = format!("https://{}", server.addr());

    // 1. Embedded CRLF in admin_token is rejected without echoing the secret.
    let bad_token_client = RemoteAdminClientConfig {
        admin_endpoint: endpoint.clone(),
        ca_cert_file: Some(out.ca_cert_der.clone()),
        operator_credentials_file: None,
        admin_token: Some("admin-bearer-secret-42\r\nX-Injected-Token: marker-1".to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let err = remote_export_audit(&bad_token_client, None)
        .expect_err("expected CRLF admin_token to be rejected");
    assert!(!err.contains("admin-bearer-secret-42"));
    assert!(!err.contains("marker-1"));

    // 2. Embedded CRLF, NUL, or whitespace in admin_endpoint is rejected.
    for bad_endpoint in [
        format!("{endpoint}/base\r\nX-Injected-Path: marker-2"),
        format!("{endpoint}/base\0nul"),
        format!("{endpoint}/base path"),
    ] {
        let bad_endpoint_client = RemoteAdminClientConfig {
            admin_endpoint: bad_endpoint,
            ca_cert_file: Some(out.ca_cert_der.clone()),
            operator_credentials_file: None,
            admin_token: Some("admin-bearer-secret-42".to_owned()),
            server_name: Some("appliance.ordinality.local".to_owned()),
        };
        assert!(remote_export_audit(&bad_endpoint_client, None).is_err());
    }

    // 3. Clean endpoint and token with trailing env-file newline still succeed.
    let clean_client = RemoteAdminClientConfig {
        admin_endpoint: format!("  {endpoint}/ \n"),
        ca_cert_file: Some(out.ca_cert_der.clone()),
        operator_credentials_file: None,
        admin_token: Some("admin-bearer-secret-42\n".to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let _exported = remote_export_audit(&clean_client, None).expect("clean request should succeed");
    let records = read_and_verify_audit_chain(&out.audit_jsonl_path);
    assert_eq!(
        records
            .iter()
            .filter(|r| r["action"].as_str() == Some("audit-export"))
            .count(),
        1,
        "only the clean request should have reached the server"
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
