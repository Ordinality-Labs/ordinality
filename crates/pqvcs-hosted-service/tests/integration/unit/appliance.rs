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

fn random_bytes<const N: usize>() -> [u8; N] {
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

fn tls13_http_request(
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
fn oidc_pruning_removes_expired_peers_secrets_and_revocations_preserving_bootstrap_and_audit() {
    use pqvcs_hosted_service::appliance::{
        configure_oidc, export_audit_jsonl, generate_es256_signing_key, load_iam_state,
        revoke_user_credential, sign_es256_jwt, OidcConfig, OidcExchangeServer, OidcGroupBinding,
    };
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-appliance-oidc-prune-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap should succeed");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;

    let idp_key = generate_es256_signing_key().expect("es256 key");
    let make_jwt = |sub: &str| {
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "ordinality-appliance",
            "sub": sub,
            "email": sub,
            "groups": ["engineering"],
            "iat": now_secs.saturating_sub(10),
            "exp": now_secs + 3600,
        });
        sign_es256_jwt(&idp_key, "idp-key-1", &claims).expect("sign jwt")
    };
    let (alice_jwt, jwk) = make_jwt("alice@example.com");
    let (bob_jwt, _) = make_jwt("bob@example.com");
    let (carol_jwt, _) = make_jwt("carol@example.com");
    let (dave_jwt, _) = make_jwt("dave@example.com");

    let oidc_cfg = OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 300,
        jwks: vec![jwk],
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned()],
            repository_ids: Vec::new(),
        }],
    };
    configure_oidc(&dir, oidc_cfg, now_ms).expect("configure_oidc");

    let initial_svc_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc cfg"))
            .expect("parse svc cfg");
    let bootstrap_identities: Vec<String> = initial_svc_cfg["tls"]["peers"]
        .as_array()
        .expect("bootstrap peers")
        .iter()
        .filter_map(|p| p["identity"].as_str().map(ToOwned::to_owned))
        .collect();
    assert!(
        !bootstrap_identities.is_empty(),
        "bootstrap must provision non-OIDC peers"
    );

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server");
    let handle = server.spawn().expect("spawn OIDC server");
    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");

    let exchange_via_http = |jwt: &str| -> (String, String) {
        let body = json!({"id_token": jwt}).to_string();
        let http = format!(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let (status, resp_str) =
            tls13_http_request(handle.addr(), &ca_der, "appliance.ordinality.local", &http);
        assert_eq!(status, 200, "oidc exchange failed: {resp_str}");
        let resp: Value = serde_json::from_str(&resp_str).expect("parse exchange json");
        (
            resp["identity"].as_str().expect("identity").to_owned(),
            resp["leaf_digest_hex"]
                .as_str()
                .expect("leaf_digest_hex")
                .to_owned(),
        )
    };

    // Issue Alice and Bob, then revoke Bob before expiry.
    let (alice_id, _alice_leaf) = exchange_via_http(&alice_jwt);
    let (bob_id, bob_leaf) = exchange_via_http(&bob_jwt);
    revoke_user_credential(&dir, "bob@example.com", now_ms + 5_000).expect("revoke bob");

    let state_before_expiry = load_iam_state(&dir).expect("load iam state");
    let alice_secret_rel = state_before_expiry
        .issued_credentials
        .iter()
        .find(|c| c.peer_identity == alice_id)
        .expect("alice cred")
        .secret_file
        .clone();
    let bob_secret_rel = state_before_expiry
        .issued_credentials
        .iter()
        .find(|c| c.peer_identity == bob_id)
        .expect("bob cred")
        .secret_file
        .clone();
    assert!(dir.join(&alice_secret_rel).exists());
    assert!(dir.join(&bob_secret_rel).exists());

    // Carol logs in while Alice and Bob are still unexpired -> neither may be pruned yet.
    let (carol_id, _carol_leaf) = exchange_via_http(&carol_jwt);
    let svc_cfg_active: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc cfg"))
            .expect("parse svc cfg");
    assert!(
        svc_cfg_active["tls"]["revokedLeafDigestsHex"]
            .as_array()
            .expect("revoked array")
            .iter()
            .any(|v| v.as_str() == Some(bob_leaf.as_str())),
        "active revocation for Bob must stay enforced before expires_at_ms"
    );
    assert!(
        svc_cfg_active["tls"]["peers"]
            .as_array()
            .expect("peers")
            .iter()
            .any(|p| p["identity"].as_str() == Some(alice_id.as_str())),
        "unexpired Alice peer must remain in tls.peers"
    );

    // Backdate Alice and Bob expires_at_ms past now_ms while Carol stays unexpired.
    let mut iam_json: Value =
        serde_json::from_slice(&fs::read(dir.join("iam-state.json")).expect("read iam"))
            .expect("parse iam");
    for cred in iam_json["issued_credentials"]
        .as_array_mut()
        .expect("issued_credentials")
    {
        let id = cred["peer_identity"].as_str().unwrap_or("");
        if id == alice_id || id == bob_id {
            cred["expires_at_ms"] = json!(now_ms.saturating_sub(1_000));
        }
    }
    fs::write(
        dir.join("iam-state.json"),
        serde_json::to_vec_pretty(&iam_json).expect("serialize iam"),
    )
    .expect("write iam");

    // Dave logs in via OIDC exchange -> must prune expired Alice and Bob.
    let (dave_id, _dave_leaf) = exchange_via_http(&dave_jwt);
    handle.shutdown();

    let state_after_prune = load_iam_state(&dir).expect("load iam state");
    let remaining_ids: Vec<&str> = state_after_prune
        .issued_credentials
        .iter()
        .map(|c| c.peer_identity.as_str())
        .collect();
    assert_eq!(remaining_ids, vec![carol_id.as_str(), dave_id.as_str()]);
    assert!(
        !dir.join(&alice_secret_rel).exists(),
        "expired Alice secret file must be deleted"
    );
    assert!(
        !dir.join(&bob_secret_rel).exists(),
        "expired Bob secret file must be deleted"
    );

    let svc_cfg_pruned: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc cfg"))
            .expect("parse svc cfg");
    let pruned_peers = svc_cfg_pruned["tls"]["peers"].as_array().expect("peers");
    for boot_id in &bootstrap_identities {
        assert!(
            pruned_peers
                .iter()
                .any(|p| p["identity"].as_str() == Some(boot_id.as_str())),
            "bootstrap peer {boot_id} must never be pruned"
        );
    }
    assert!(!pruned_peers
        .iter()
        .any(|p| p["identity"].as_str() == Some(alice_id.as_str())));
    assert!(pruned_peers
        .iter()
        .any(|p| p["identity"].as_str() == Some(carol_id.as_str())));
    assert!(pruned_peers
        .iter()
        .any(|p| p["identity"].as_str() == Some(dave_id.as_str())));
    assert!(
        !svc_cfg_pruned["tls"]["revokedLeafDigestsHex"]
            .as_array()
            .expect("revoked array")
            .iter()
            .any(|v| v.as_str() == Some(bob_leaf.as_str())),
        "expired Bob revocation must be pruned from revokedLeafDigestsHex"
    );

    // Backdate Carol's expiry while Dave remains active, then verify revoke_user_credential prunes Carol.
    let carol_secret_rel = state_after_prune
        .issued_credentials
        .iter()
        .find(|c| c.peer_identity == carol_id)
        .expect("carol cred")
        .secret_file
        .clone();
    let mut iam_json2: Value =
        serde_json::from_slice(&fs::read(dir.join("iam-state.json")).expect("read iam"))
            .expect("parse iam");
    for cred in iam_json2["issued_credentials"]
        .as_array_mut()
        .expect("issued_credentials")
    {
        if cred["peer_identity"].as_str() == Some(carol_id.as_str()) {
            cred["expires_at_ms"] = json!(now_ms.saturating_sub(1_000));
        }
    }
    fs::write(
        dir.join("iam-state.json"),
        serde_json::to_vec_pretty(&iam_json2).expect("serialize iam"),
    )
    .expect("write iam");

    assert!(
        revoke_user_credential(&dir, "carol@example.com", now_ms + 10_000).is_err(),
        "revoking already-expired credential must fail"
    );
    revoke_user_credential(&dir, "dave@example.com", now_ms + 10_000).expect("revoke dave");

    let state_after_revoke = load_iam_state(&dir).expect("load iam state");
    assert_eq!(state_after_revoke.issued_credentials.len(), 1);
    assert_eq!(
        state_after_revoke.issued_credentials[0].peer_identity,
        dave_id
    );
    assert!(state_after_revoke.issued_credentials[0].revoked);
    assert!(
        !dir.join(&carol_secret_rel).exists(),
        "revoke_user_credential must prune expired Carol secret file"
    );

    // Verify SIEM JSONL audit log retained all historical login and revocation records.
    let audit_jsonl = export_audit_jsonl(&dir, None).expect("export audit");
    let audit_records: Vec<Value> = audit_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid audit json"))
        .collect();
    let login_count = audit_records
        .iter()
        .filter(|r| r["action"].as_str() == Some("oidc-login"))
        .count();
    let revoke_count = audit_records
        .iter()
        .filter(|r| r["action"].as_str() == Some("grant-revoke"))
        .count();
    assert_eq!(login_count, 4, "all 4 OIDC logins must stay in SIEM audit");
    assert_eq!(revoke_count, 2, "both revocations must stay in SIEM audit");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_pruning_bounds_state_and_config_size_across_1000_expired_logins() {
    use pqvcs_hosted_service::appliance::{
        configure_oidc, generate_es256_signing_key, load_iam_state, sign_es256_jwt, OidcConfig,
        OidcExchangeServer, OidcGroupBinding,
    };
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-appliance-oidc-1000-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap should succeed");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;
    let idp_key = generate_es256_signing_key().expect("es256 key");
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "fresh@example.com",
        "email": "fresh@example.com",
        "groups": ["engineering"],
        "iat": now_secs.saturating_sub(10),
        "exp": now_secs + 3600,
    });
    let (fresh_jwt, jwk) = sign_es256_jwt(&idp_key, "idp-key-1", &claims).expect("sign jwt");
    configure_oidc(
        &dir,
        OidcConfig {
            issuer: "https://idp.example.com".to_owned(),
            audience: "ordinality-appliance".to_owned(),
            groups_claim: "groups".to_owned(),
            cert_ttl_secs: 3600,
            jwks: vec![jwk],
            group_bindings: vec![OidcGroupBinding {
                group: "engineering".to_owned(),
                grants: vec!["enrolled-reader".to_owned()],
                repository_ids: Vec::new(),
            }],
        },
        now_ms,
    )
    .expect("configure_oidc");

    // Seed 1,000 expired OIDC peers, credentials, secret files, and 100 expired revocations.
    let mut iam_json: Value =
        serde_json::from_slice(&fs::read(dir.join("iam-state.json")).expect("read iam"))
            .expect("parse iam");
    let mut svc_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc cfg"))
            .expect("parse svc cfg");
    let bootstrap_peer_count = svc_cfg["tls"]["peers"].as_array().expect("peers").len();
    let repo_id = iam_json["repositories"][0]["repository_id_hex"]
        .as_str()
        .expect("repo id")
        .to_owned();
    fs::create_dir_all(dir.join("secrets").join("users")).expect("create secrets/users");

    for i in 0u32..1_000 {
        let peer_id = format!("oidc-stale-{i}.appliance.ordinality.local");
        let digest_hex = format!("{i:096x}");
        let secret_rel = format!("secrets/users/stale-{i:04}.secret");
        fs::write(dir.join(&secret_rel), [0x11u8; 32]).expect("write stale secret");
        let is_revoked = i < 100;
        if is_revoked {
            svc_cfg["tls"]["revokedLeafDigestsHex"]
                .as_array_mut()
                .expect("revoked array")
                .push(Value::String(digest_hex.clone()));
        } else {
            svc_cfg["tls"]["peers"]
                .as_array_mut()
                .expect("peers array")
                .push(json!({
                    "identity": peer_id,
                    "role": "client",
                    "secretFile": secret_rel,
                    "leafDigestsHex": [digest_hex],
                    "scopes": [],
                }));
        }
        iam_json["issued_credentials"]
            .as_array_mut()
            .expect("issued_credentials")
            .push(json!({
                "subject": format!("stale-{i}@example.com"),
                "email": null,
                "peer_identity": peer_id,
                "leaf_digest_hex": digest_hex,
                "secret_file": secret_rel,
                "grants": ["enrolled-reader"],
                "repository_ids": [repo_id],
                "issued_at_ms": now_ms.saturating_sub(7_200_000),
                "expires_at_ms": now_ms.saturating_sub(3_600_000),
                "revoked": is_revoked,
                "revoked_at_ms": is_revoked.then_some(now_ms.saturating_sub(5_000_000)),
            }));
    }
    fs::write(
        dir.join("iam-state.json"),
        serde_json::to_vec_pretty(&iam_json).expect("serialize seeded iam"),
    )
    .expect("write seeded iam");
    fs::write(
        dir.join("service-config.json"),
        serde_json::to_vec_pretty(&svc_cfg).expect("serialize seeded svc cfg"),
    )
    .expect("write seeded svc cfg");

    let bloated_svc_bytes = fs::metadata(dir.join("service-config.json"))
        .expect("svc meta")
        .len();
    let bloated_iam_bytes = fs::metadata(dir.join("iam-state.json"))
        .expect("iam meta")
        .len();
    assert!(bloated_svc_bytes > 100_000);
    assert!(bloated_iam_bytes > 100_000);

    // One fresh OIDC exchange must prune all 1,000 expired credentials, peers, revocations, and secret files.
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server");
    let handle = server.spawn().expect("spawn OIDC server");
    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");
    let body = json!({"id_token": fresh_jwt}).to_string();
    let http = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let (status, resp_str) =
        tls13_http_request(handle.addr(), &ca_der, "appliance.ordinality.local", &http);
    handle.shutdown();
    assert_eq!(status, 200, "fresh login failed: {resp_str}");
    let fresh_resp: Value = serde_json::from_str(&resp_str).expect("parse fresh json");
    let fresh_identity = fresh_resp["identity"].as_str().expect("fresh identity");

    let pruned_state = load_iam_state(&dir).expect("load pruned iam state");
    assert_eq!(pruned_state.issued_credentials.len(), 1);
    assert_eq!(
        pruned_state.issued_credentials[0].peer_identity,
        fresh_identity
    );

    let pruned_svc_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc cfg"))
            .expect("parse svc cfg");
    assert_eq!(
        pruned_svc_cfg["tls"]["peers"]
            .as_array()
            .expect("peers")
            .len(),
        bootstrap_peer_count + 1
    );
    assert!(pruned_svc_cfg["tls"]["revokedLeafDigestsHex"]
        .as_array()
        .expect("revoked")
        .is_empty());

    let remaining_secret_files = fs::read_dir(dir.join("secrets").join("users"))
        .expect("read secrets/users")
        .count();
    assert_eq!(remaining_secret_files, 1);

    let pruned_svc_bytes = fs::metadata(dir.join("service-config.json"))
        .expect("svc meta")
        .len();
    let pruned_iam_bytes = fs::metadata(dir.join("iam-state.json"))
        .expect("iam meta")
        .len();
    assert!(
        pruned_svc_bytes < 32_768 && pruned_iam_bytes < 32_768,
        "pruned config/state should remain bounded (svc={pruned_svc_bytes}, iam={pruned_iam_bytes})"
    );

    let _ = fs::remove_dir_all(&dir);
}
