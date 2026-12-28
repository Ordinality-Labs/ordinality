use std::fs;

use pqvcs_hosted_service::appliance::{bootstrap_appliance, BootstrapOptions};

use super::appliance::{random_bytes, tls13_http_request};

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
        local_evaluation_pilot: true,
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
        jwks_uri: None,
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: None,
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
        local_evaluation_pilot: true,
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
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_ca_cert_file: None,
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
