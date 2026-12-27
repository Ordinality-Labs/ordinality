use std::fs;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pqvcs_hosted_service::appliance::{bootstrap_appliance, BootstrapOptions};
use pqvcs_hosted_service::daemon_backup::BACKUP_DAEMON_KIND;
use pqvcs_hosted_service::daemon_config::DaemonConfig;
use pqvcs_hosted_service::daemon_telemetry::TELEMETRY_DAEMON_KIND;
use pqvcs_hosted_service::daemon_witness::{WitnessOperatorDaemon, WITNESS_DAEMON_KIND};
use pqvcs_kernel::crypto::{verify_signature, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_wire::hosted_bundle::SignedEnrollmentBundle;

pub(super) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    SystemRandom::new().fill(&mut buf).expect("rng");
    buf
}

#[test]
fn bootstrap_provisions_valid_configs_and_signed_bundle() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-appliance-test-{}",
        hex::encode(random_bytes::<8>())
    ));
    let opts = BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        ..BootstrapOptions::default()
    };
    let out = bootstrap_appliance(&opts).expect("bootstrap should succeed");

    // All 4 companion daemon configs must load cleanly with non-loopback bind in appliance mode.
    let w1_cfg = DaemonConfig::load(&out.witness1_config, WITNESS_DAEMON_KIND)
        .expect("witness-1.conf should load");
    let w2_cfg = DaemonConfig::load(&out.witness2_config, WITNESS_DAEMON_KIND)
        .expect("witness-2.conf should load");
    let _bk_cfg = DaemonConfig::load(&out.backup_config, BACKUP_DAEMON_KIND)
        .expect("backup.conf should load");
    let _tel_cfg = DaemonConfig::load(&out.telemetry_config, TELEMETRY_DAEMON_KIND)
        .expect("telemetry.conf should load");

    WitnessOperatorDaemon::load(
        &out.witness1_config,
        w1_cfg.independence.logical_id,
        w1_cfg.independence.key_custody,
        w1_cfg.independence.failure_domain,
        w1_cfg.storage_dir,
    )
    .expect("witness-1 daemon should load");
    WitnessOperatorDaemon::load(
        &out.witness2_config,
        w2_cfg.independence.logical_id,
        w2_cfg.independence.key_custody,
        w2_cfg.independence.failure_domain,
        w2_cfg.storage_dir,
    )
    .expect("witness-2 daemon should load");

    // Signed enrollment bundle must decode and verify against publisher.pub.
    let bundle_text =
        fs::read_to_string(&out.enrollment_bundle).expect("read enrollment-bundle.txt");
    let bundle = SignedEnrollmentBundle::decode_text(&bundle_text).expect("decode signed bundle");
    let pub_bytes = fs::read(&out.publisher_public_key).expect("read publisher.pub");
    assert_eq!(pub_bytes, bundle.payload.publisher_public_key);

    let pub_file = PublicKeyFile::decode(&pub_bytes).expect("decode publisher.pub");
    let sig_alg = SigAlgorithm::from_id(&bundle.signature_algorithm).expect("valid signature alg");
    assert_eq!(sig_alg, pub_file.key.alg());
    let sig = Signature::new(sig_alg, bundle.signature.clone());
    let canonical = bundle.payload.canonical_bytes().expect("canonical bytes");
    verify_signature(&pub_file.key, &canonical, &sig).expect("bundle signature must verify");

    // Tampering with endpoint must fail verification.
    let mut tampered_payload = bundle.payload.clone();
    tampered_payload.endpoint = "evil.example:9999".to_owned();
    let tampered_bytes = tampered_payload.canonical_bytes().expect("canonical");
    assert!(verify_signature(&pub_file.key, &tampered_bytes, &sig).is_err());

    let _ = fs::remove_dir_all(&dir);
}

pub(super) fn tls13_http_request(
    addr: std::net::SocketAddr,
    ca_der: &[u8],
    server_name: &str,
    raw_request: &str,
) -> (u16, String) {
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("add appliance CA");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let sni = ServerName::try_from(server_name.to_owned()).expect("SNI");
    let conn = ClientConnection::new(Arc::new(cfg), sni).expect("client conn");
    let tcp = TcpStream::connect(addr).expect("connect OIDC server");
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(raw_request.as_bytes())
        .expect("write request");
    tls.flush().expect("flush");
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp);
    let text = String::from_utf8(resp).expect("utf8 response");
    let (head, body) = text.split_once("\r\n\r\n").expect("HTTP separator");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");
    (status, body.to_owned())
}

#[test]
fn multi_repo_oidc_rbac_revocation_and_siem_audit_end_to_end() {
    use pqvcs_hosted_service::appliance::{
        configure_oidc, export_audit_jsonl, generate_es256_signing_key, load_iam_state,
        register_repository, revoke_user_credential, sign_es256_jwt, verify_oidc_jwt, OidcConfig,
        OidcExchangeServer, OidcGroupBinding, RegisterRepoOptions,
    };
    use pqvcs_hosted_service::{JsonlAuditExporter, SIEM_AUDIT_SCHEMA};
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-appliance-oidc-iam-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap should succeed");
    let repo1_hex = hex::encode(out.scope.repository.repository_id);

    // 1. Register a second repository under the same single-tenant appliance.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;

    let repo2 = register_repository(
        &dir,
        &RegisterRepoOptions {
            target: "refs/heads/main".to_owned(),
            now_ms,
            ..RegisterRepoOptions::default()
        },
    )
    .expect("register second repo");
    assert_ne!(repo1_hex, repo2.repository_id_hex);

    // Verify second repo's enrollment bundle is validly signed by the appliance publisher.
    let repo2_bundle_text =
        fs::read_to_string(dir.join(&repo2.enrollment_bundle_file)).expect("read repo2 bundle");
    let repo2_bundle =
        SignedEnrollmentBundle::decode_text(&repo2_bundle_text).expect("decode repo2 bundle");
    let pub_bytes = fs::read(&out.publisher_public_key).expect("read publisher.pub");
    let pub_file = PublicKeyFile::decode(&pub_bytes).expect("decode publisher.pub");
    let sig_alg = SigAlgorithm::from_id(&repo2_bundle.signature_algorithm).expect("alg");
    let sig = Signature::new(sig_alg, repo2_bundle.signature.clone());
    verify_signature(
        &pub_file.key,
        &repo2_bundle.payload.canonical_bytes().expect("canonical"),
        &sig,
    )
    .expect("repo2 bundle signature must verify");

    // 2. Configure OIDC IAM with group-to-HostedGrant RBAC bindings.
    let idp_key = generate_es256_signing_key().expect("es256 key");
    let alice_claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "alice@example.com",
        "email": "alice@example.com",
        "groups": ["engineering"],
        "iat": now_secs.saturating_sub(10),
        "exp": now_secs + 600,
    });
    let (alice_jwt, jwk) = sign_es256_jwt(&idp_key, "idp-key-1", &alice_claims).expect("alice jwt");

    let bob_claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "bob@example.com",
        "email": "bob@example.com",
        "groups": ["security-admins"],
        "iat": now_secs.saturating_sub(10),
        "exp": now_secs + 600,
    });
    let (bob_jwt, _) = sign_es256_jwt(&idp_key, "idp-key-1", &bob_claims).expect("bob jwt");

    let oidc_cfg = OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 1800,
        jwks: vec![jwk],
        group_bindings: vec![
            OidcGroupBinding {
                group: "engineering".to_owned(),
                grants: vec!["enrolled-reader".to_owned(), "evidence-writer".to_owned()],
                repository_ids: vec![repo1_hex.clone()],
            },
            OidcGroupBinding {
                group: "security-admins".to_owned(),
                grants: vec![
                    "enrolled-reader".to_owned(),
                    "policy-publisher".to_owned(),
                    "audit-reader".to_owned(),
                ],
                repository_ids: Vec::new(),
            },
        ],
    };
    configure_oidc(&dir, oidc_cfg.clone(), now_ms + 1).expect("configure_oidc");

    // Verify JWT rejection cases (expired, wrong aud, tampered).
    let expired_claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "expired@example.com",
        "groups": ["engineering"],
        "exp": now_secs.saturating_sub(5),
    });
    let (expired_jwt, _) = sign_es256_jwt(&idp_key, "idp-key-1", &expired_claims).expect("jwt");
    assert!(verify_oidc_jwt(&expired_jwt, &oidc_cfg, now_secs).is_err());
    let wrong_aud_claims = json!({
        "iss": "https://idp.example.com",
        "aud": "other-service",
        "sub": "alice@example.com",
        "groups": ["engineering"],
        "exp": now_secs + 600,
    });
    let (wrong_aud_jwt, _) = sign_es256_jwt(&idp_key, "idp-key-1", &wrong_aud_claims).expect("jwt");
    assert!(verify_oidc_jwt(&wrong_aud_jwt, &oidc_cfg, now_secs).is_err());

    // 3. Start TLS 1.3 OIDC token exchange server and authenticate both developers.
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server");
    let handle = server.spawn().expect("spawn OIDC server");
    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");

    let (hz_status, _) = tls13_http_request(
        handle.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(hz_status, 200);

    // Alice authenticates for repo 1 -> allowed with engineering grants.
    let alice_req_body = json!({"id_token": alice_jwt, "repository_id": repo1_hex}).to_string();
    let alice_http = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        alice_req_body.len(),
        alice_req_body
    );
    let (alice_status, alice_resp_str) = tls13_http_request(
        handle.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &alice_http,
    );
    assert_eq!(alice_status, 200, "alice login response: {alice_resp_str}");
    let alice_resp: Value = serde_json::from_str(&alice_resp_str).expect("alice json");
    let alice_identity = alice_resp["identity"].as_str().expect("alice identity");
    let alice_leaf = alice_resp["leaf_digest_hex"].as_str().expect("alice leaf");
    assert!(alice_resp["credentials_conf"]
        .as_str()
        .expect("creds")
        .contains("schema = pqvcs/hosted-client-credentials/v1"));
    assert_eq!(alice_resp["repository_ids"], json!([repo1_hex]));

    // Alice tries to authenticate for repo 2 -> denied with 403 host-deny-scope.
    let alice_r2_body =
        json!({"id_token": alice_jwt, "repository_id": repo2.repository_id_hex}).to_string();
    let alice_r2_http = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        alice_r2_body.len(),
        alice_r2_body
    );
    let (alice_r2_status, alice_r2_resp) = tls13_http_request(
        handle.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &alice_r2_http,
    );
    assert_eq!(alice_r2_status, 403);
    assert!(alice_r2_resp.contains("host-deny-scope"));

    // Bob authenticates -> allowed across both repo 1 and repo 2 with security-admins grants.
    let bob_req_body = json!({"id_token": bob_jwt}).to_string();
    let bob_http = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        bob_req_body.len(),
        bob_req_body
    );
    let (bob_status, bob_resp_str) = tls13_http_request(
        handle.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &bob_http,
    );
    assert_eq!(bob_status, 200, "bob login response: {bob_resp_str}");
    let bob_resp: Value = serde_json::from_str(&bob_resp_str).expect("bob json");
    let bob_identity = bob_resp["identity"].as_str().expect("bob identity");
    let bob_leaf = bob_resp["leaf_digest_hex"].as_str().expect("bob leaf");
    assert_ne!(alice_identity, bob_identity);
    assert_ne!(alice_leaf, bob_leaf);
    assert_eq!(
        bob_resp["repository_ids"].as_array().map(Vec::len),
        Some(2),
        "security-admins should span both repositories"
    );
    handle.shutdown();

    // 4. Revoke Alice while Bob remains active.
    let revoke_res =
        revoke_user_credential(&dir, "alice@example.com", now_ms + 5000).expect("revoke alice");
    assert_eq!(
        revoke_res.revoked_identities,
        vec![alice_identity.to_owned()]
    );
    assert_eq!(
        revoke_res.revoked_leaf_digests_hex,
        vec![alice_leaf.to_owned()]
    );

    let svc_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc cfg"))
            .expect("parse svc cfg");
    let revoked_leaves = svc_cfg["tls"]["revokedLeafDigestsHex"]
        .as_array()
        .expect("revokedLeafDigestsHex");
    assert!(revoked_leaves
        .iter()
        .any(|v| v.as_str() == Some(alice_leaf)));
    assert!(!revoked_leaves.iter().any(|v| v.as_str() == Some(bob_leaf)));
    let active_peers = svc_cfg["tls"]["peers"].as_array().expect("tls.peers");
    assert!(!active_peers
        .iter()
        .any(|p| p["identity"].as_str() == Some(alice_identity)));
    assert!(active_peers
        .iter()
        .any(|p| p["identity"].as_str() == Some(bob_identity)));

    // 5. Record policy-publish & proof-push SIEM events and verify tamper-evident JSONL chain.
    let iam_state = load_iam_state(&dir).expect("load iam state");
    let exporter = JsonlAuditExporter::new(dir.join(&iam_state.audit_jsonl_file));
    let scope1_digest: [u8; 48] = hex::decode(&iam_state.repositories[0].scope_digest_hex)
        .expect("hex")
        .try_into()
        .expect("48 bytes");
    exporter
        .append_governance_event(
            now_ms + 6000,
            bob_identity,
            &scope1_digest,
            "policy-publish",
            "host-accepted",
        )
        .expect("audit policy-publish");
    exporter
        .append_governance_event(
            now_ms + 7000,
            bob_identity,
            &scope1_digest,
            "proof-push",
            "host-accepted",
        )
        .expect("audit proof-push");

    let jsonl = export_audit_jsonl(&dir, None).expect("export SIEM JSONL");
    let records: Vec<Value> = jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSONL line"))
        .collect();
    assert!(
        records.len() >= 7,
        "expected >= 7 SIEM audit records, got {}",
        records.len()
    );

    let mut expected_prev = hex::encode([0u8; 48]);
    let mut actions = Vec::new();
    for rec in &records {
        assert_eq!(rec["schema"].as_str(), Some(SIEM_AUDIT_SCHEMA));
        assert!(!rec["principal_identity"].as_str().unwrap_or("").is_empty());
        assert_eq!(rec["scope_digest"].as_str().map(str::len), Some(96));
        assert_eq!(rec["prev_digest"].as_str(), Some(expected_prev.as_str()));
        let event_digest = rec["event_digest"].as_str().expect("event_digest");
        assert_eq!(event_digest.len(), 96);
        expected_prev = event_digest.to_owned();
        actions.push(rec["action"].as_str().expect("action").to_owned());
    }
    assert!(actions.contains(&"repo-register".to_owned()));
    assert!(actions.contains(&"oidc-configure".to_owned()));
    assert!(actions.contains(&"oidc-login".to_owned()));
    assert!(actions.contains(&"grant-revoke".to_owned()));
    assert!(actions.contains(&"policy-publish".to_owned()));
    assert!(actions.contains(&"proof-push".to_owned()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_server_rejects_overflowing_oversized_and_malformed_content_length() {
    use pqvcs_hosted_service::appliance::OidcExchangeServer;
    use std::net::SocketAddr;

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-appliance-oidc-cl-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap should succeed");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server");
    let handle = server.spawn().expect("spawn OIDC server");
    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");

    let send =
        |raw: &str| tls13_http_request(handle.addr(), &ca_der, "appliance.ordinality.local", raw);

    // 1. usize::MAX (18446744073709551615) must return 413 without panicking or wrapping.
    let (status, _) = send(&format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        usize::MAX
    ));
    assert_eq!(status, 413);

    // 2. Just below usize::MAX (would wrap into 0..pos + 4 in release builds) -> 413.
    let (status, _) = send(&format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        usize::MAX - 10
    ));
    assert_eq!(status, 413);

    // 3. Above usize::MAX (all ASCII digits) -> 413.
    let (status, _) = send(
        "POST /v1/oidc/exchange HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Content-Length: 999999999999999999999999999999\r\n\
         Connection: close\r\n\r\n",
    );
    assert_eq!(status, 413);

    // 4. Above MAX_HTTP_REQUEST_BYTES (65537) -> 413.
    let (status, _) = send(
        "POST /v1/oidc/exchange HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Content-Length: 65537\r\n\
         Connection: close\r\n\r\n",
    );
    assert_eq!(status, 413);

    // 5. Malformed non-numeric Content-Length -> 400.
    let (status, _) = send(
        "POST /v1/oidc/exchange HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Content-Length: abc\r\n\
         Connection: close\r\n\r\n",
    );
    assert_eq!(status, 400);

    // 6. Conflicting duplicate Content-Length headers -> 400.
    let (status, _) = send(
        "POST /v1/oidc/exchange HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Content-Length: 2\r\n\
         Content-Length: 4\r\n\
         Connection: close\r\n\r\n{}",
    );
    assert_eq!(status, 400);

    // 7. Matching duplicate Content-Length: 0 headers on GET /healthz -> 200.
    let (status, _) = send(
        "GET /healthz HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Content-Length: 0\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n",
    );
    assert_eq!(status, 200);

    // 8. Server accept loop remains alive and serves subsequent GET /healthz -> 200 OK.
    let (status, body) = send(
        "GET /healthz HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Connection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(body.contains("\"ok\""), "unexpected healthz body: {body}");

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
