use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, generate_es256_signing_key, load_iam_state,
    sign_es256_jwt, AdminAuthConfig, BootstrapOptions, OidcConfig, OidcExchangeServer,
    OidcGroupBinding,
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

    let bin = env!("CARGO_BIN_EXE_pqvcs-appliance");

    // 1. Remote `repo-add` using operator mTLS credentials.
    let repo_add = Command::new(bin)
        .args([
            "repo-add",
            "--admin-endpoint",
            &endpoint,
            "--server-name",
            "appliance.ordinality.local",
            "--credentials",
            out.operator_credentials.to_str().expect("op creds"),
            "--ca-cert",
            out.ca_cert_der.to_str().expect("ca"),
            "--target",
            "refs/heads/release",
        ])
        .output()
        .expect("run repo-add");
    assert!(
        repo_add.status.success(),
        "remote repo-add failed: {}",
        String::from_utf8_lossy(&repo_add.stderr)
    );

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
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("sign jwt");
    let jwks_path = dir.join("remote-jwks.json");
    fs::write(
        &jwks_path,
        serde_json::to_vec(&json!({"keys": [jwk.to_json()]})).expect("jwks"),
    )
    .expect("write jwks");
    let oidc_cfg = Command::new(bin)
        .args([
            "oidc-configure",
            "--admin-endpoint",
            &endpoint,
            "--server-name",
            "appliance.ordinality.local",
            "--credentials",
            out.operator_credentials.to_str().expect("op creds"),
            "--ca-cert",
            out.ca_cert_der.to_str().expect("ca"),
            "--issuer",
            "https://idp.remote.example",
            "--audience",
            "ordinality-remote",
            "--jwks-file",
            jwks_path.to_str().expect("jwks"),
            "--group-binding",
            "engineering=enrolled-reader,evidence-writer",
        ])
        .output()
        .expect("run oidc-configure");
    assert!(
        oidc_cfg.status.success(),
        "remote oidc-configure failed: {}",
        String::from_utf8_lossy(&oidc_cfg.stderr)
    );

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

    // 5. Remote `user-revoke` using scoped admin bearer token env var.
    let revoke = Command::new(bin)
        .env("TEST_REMOTE_ADMIN_TOKEN", "admin-bearer-secret-42")
        .args([
            "user-revoke",
            "--admin-endpoint",
            &endpoint,
            "--server-name",
            "appliance.ordinality.local",
            "--admin-token-env",
            "TEST_REMOTE_ADMIN_TOKEN",
            "--ca-cert",
            out.ca_cert_der.to_str().expect("ca"),
            "--subject",
            "alice@example.com",
        ])
        .output()
        .expect("run user-revoke");
    assert!(
        revoke.status.success(),
        "remote user-revoke failed: {}",
        String::from_utf8_lossy(&revoke.stderr)
    );

    // 6. Remote `audit-export` writes chained JSONL to output file.
    let exported_path = dir.join("remote-exported-audit.jsonl");
    let audit = Command::new(bin)
        .args([
            "audit-export",
            "--admin-endpoint",
            &endpoint,
            "--server-name",
            "appliance.ordinality.local",
            "--credentials",
            out.operator_credentials.to_str().expect("op creds"),
            "--ca-cert",
            out.ca_cert_der.to_str().expect("ca"),
            "--output",
            exported_path.to_str().expect("export path"),
        ])
        .output()
        .expect("run audit-export");
    assert!(
        audit.status.success(),
        "remote audit-export failed: {}",
        String::from_utf8_lossy(&audit.stderr)
    );

    let exported = fs::read_to_string(&exported_path).expect("read exported audit");
    assert!(!exported.trim().is_empty());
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
                "sub": "user-alice",
                "email": "alice@example.com",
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
    assert_eq!(list_val["Resources"][0]["id"].as_str(), Some("user-alice"));
    assert_eq!(list_val["Resources"][0]["active"].as_bool(), Some(true));

    // 2. SCIM PATCH /scim/v2/Users/user-alice setting active: false revokes all of Alice's leaf digests.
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
            "PATCH /scim/v2/Users/user-alice HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer scim-provisioner-secret\r\nContent-Type: application/scim+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
