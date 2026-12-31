use std::fs;

use pqvcs_hosted_service::appliance::{bootstrap_appliance, BootstrapOptions};

use super::appliance::{random_bytes, tls13_http_request};

fn setup_oidc_appliance(
    prefix: &str,
    user_count: usize,
) -> (
    std::path::PathBuf,
    Vec<u8>,
    Vec<String>,
    pqvcs_hosted_service::appliance::OidcConfig,
    u64,
) {
    use pqvcs_hosted_service::appliance::{
        configure_oidc, generate_es256_signing_key, sign_es256_jwt, OidcConfig, OidcGroupBinding,
    };
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(random_bytes::<8>())));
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
    let idp_key = generate_es256_signing_key().expect("es256 key");
    let mut jwts = Vec::with_capacity(user_count);
    let mut jwk_opt = None;
    for i in 0..user_count {
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "ordinality-appliance",
            "sub": format!("dev-{i}@example.com"),
            "email": format!("dev-{i}@example.com"),
            "groups": ["engineering"],
            "iat": now_secs.saturating_sub(10),
            "exp": now_secs + 600,
        });
        let (jwt, jwk) = sign_es256_jwt(&idp_key, "idp-key-1", &claims).expect("sign jwt");
        jwk_opt = Some(jwk);
        jwts.push(jwt);
    }
    let oidc_cfg = OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 1800,
        jwks: vec![jwk_opt.expect("jwk")],
        jwks_uri: None,
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: None,
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned(), "evidence-writer".to_owned()],
            repository_ids: Vec::new(),
        }],
    };
    configure_oidc(&dir, oidc_cfg.clone(), now_secs * 1000).expect("configure_oidc");
    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");
    (dir, ca_der, jwts, oidc_cfg, now_secs * 1000)
}

#[test]
fn oidc_server_health_probes_respond_promptly_under_stalled_client() {
    use pqvcs_hosted_service::appliance::OidcExchangeServer;
    use std::net::{SocketAddr, TcpStream};
    use std::thread;
    use std::time::{Duration, Instant};

    let (dir, ca_der, _jwts, _cfg, _now_ms) = setup_oidc_appliance("pqvcs-oidc-stalled", 1);
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server");
    let handle = server.spawn().expect("spawn OIDC server");
    let addr = handle.addr();

    // Open a raw TCP client that sends no bytes and holds the socket open.
    let _stalled = TcpStream::connect(addr).expect("connect stalled client");
    thread::sleep(Duration::from_millis(50));

    let healthz_start = Instant::now();
    let (hz_status, hz_body) = tls13_http_request(
        addr,
        &ca_der,
        "appliance.ordinality.local",
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    let healthz_elapsed = healthz_start.elapsed();
    assert_eq!(hz_status, 200);
    assert!(hz_body.contains("\"ok\""));
    assert!(
        healthz_elapsed < Duration::from_millis(500),
        "/healthz took {:?} under stalled client (expected < 500ms)",
        healthz_elapsed
    );

    let readyz_start = Instant::now();
    let (rz_status, rz_body) = tls13_http_request(
        addr,
        &ca_der,
        "appliance.ordinality.local",
        "GET /readyz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    let readyz_elapsed = readyz_start.elapsed();
    assert_eq!(rz_status, 200);
    assert!(rz_body.contains("\"ready\""));
    assert!(
        readyz_elapsed < Duration::from_millis(500),
        "/readyz took {:?} under stalled client (expected < 500ms)",
        readyz_elapsed
    );

    // Shutdown must join all workers promptly even while the stalled socket is still open.
    let shutdown_start = Instant::now();
    handle.shutdown();
    let shutdown_elapsed = shutdown_start.elapsed();
    assert!(
        shutdown_elapsed < Duration::from_secs(2),
        "shutdown took {:?} with stalled client open (expected < 2s)",
        shutdown_elapsed
    );

    drop(_stalled);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_server_concurrent_exchanges_issue_unique_credentials_and_valid_state() {
    use pqvcs_hosted_service::appliance::{export_audit_jsonl, load_iam_state, OidcExchangeServer};
    use serde_json::{json, Value};
    use std::collections::BTreeSet;
    use std::net::SocketAddr;
    use std::sync::{Arc, Barrier};
    use std::thread;

    const CONCURRENCY: usize = 8;
    let (dir, ca_der, jwts, _cfg, _now_ms) =
        setup_oidc_appliance("pqvcs-oidc-concurrent", CONCURRENCY);
    let initial_serial = load_iam_state(&dir)
        .expect("load initial iam state")
        .next_cert_serial;

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server");
    let handle = server.spawn().expect("spawn OIDC server");
    let addr = handle.addr();
    let ca_der = Arc::new(ca_der);
    let barrier = Arc::new(Barrier::new(CONCURRENCY));

    let workers: Vec<_> = jwts
        .into_iter()
        .map(|jwt| {
            let ca = Arc::clone(&ca_der);
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                let body = json!({"id_token": jwt}).to_string();
                let req = format!(
                    "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                b.wait();
                tls13_http_request(addr, &ca, "appliance.ordinality.local", &req)
            })
        })
        .collect();

    let mut identities = BTreeSet::new();
    let mut leaf_digests = BTreeSet::new();
    let mut serials = BTreeSet::new();
    for w in workers {
        let (status, resp_str) = w.join().expect("client thread");
        assert_eq!(status, 200, "unexpected login failure: {resp_str}");
        let resp: Value = serde_json::from_str(&resp_str).expect("valid JSON response");
        let identity = resp["identity"].as_str().expect("identity").to_owned();
        let leaf = resp["leaf_digest_hex"].as_str().expect("leaf").to_owned();
        let serial_str = identity
            .strip_suffix(".appliance.ordinality.local")
            .and_then(|prefix| prefix.rsplit_once('-'))
            .map(|(_, s)| s)
            .expect("serial embedded in peer_identity");
        let serial: u64 = serial_str.parse().expect("numeric cert serial");
        assert!(
            identities.insert(identity),
            "duplicate peer_identity issued"
        );
        assert!(leaf_digests.insert(leaf), "duplicate leaf digest issued");
        assert!(serials.insert(serial), "duplicate cert serial issued");
    }

    handle.shutdown();

    assert_eq!(identities.len(), CONCURRENCY);
    assert_eq!(serials.len(), CONCURRENCY);

    // Verify iam-state.json is valid and has every issued credential and incremented serial.
    let iam_state = load_iam_state(&dir).expect("load final iam state");
    assert_eq!(
        iam_state.next_cert_serial,
        initial_serial + CONCURRENCY as u64
    );
    assert_eq!(iam_state.issued_credentials.len(), CONCURRENCY);

    // Verify service-config.json is valid JSON and contains all newly issued peers.
    let svc_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc cfg"))
            .expect("valid service-config.json");
    let peers = svc_cfg["tls"]["peers"].as_array().expect("tls.peers");
    for id in &identities {
        assert!(
            peers.iter().any(|p| p["identity"].as_str() == Some(id)),
            "missing peer {id} in service-config.json"
        );
    }

    // Verify SIEM JSONL audit chain remained completely unbroken under concurrent logins.
    let jsonl = export_audit_jsonl(&dir, None).expect("export SIEM JSONL");
    let records: Vec<Value> = jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSONL line"))
        .collect();
    assert!(records.len() > CONCURRENCY);
    let mut expected_prev = hex::encode([0u8; 48]);
    for rec in &records {
        assert_eq!(rec["prev_digest"].as_str(), Some(expected_prev.as_str()));
        expected_prev = rec["event_digest"]
            .as_str()
            .expect("event_digest")
            .to_owned();
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_server_overload_rejects_excess_connections_promptly() {
    use pqvcs_hosted_service::appliance::OidcExchangeServer;
    use std::io::Read;
    use std::net::{SocketAddr, TcpStream};
    use std::thread;
    use std::time::{Duration, Instant};

    let (dir, _ca_der, _jwts, _cfg, _now_ms) = setup_oidc_appliance("pqvcs-oidc-overload", 1);
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server")
        .with_worker_pool(2, 2);
    let handle = server.spawn().expect("spawn OIDC server");
    let addr = handle.addr();

    // 1. Occupy both workers first and wait for them to enter TLS read loops.
    let mut saturated = Vec::new();
    for _ in 0..2 {
        saturated.push(TcpStream::connect(addr).expect("connect worker-saturating socket"));
    }
    thread::sleep(Duration::from_millis(80));

    // 2. Fill both bounded queue slots now that both workers are busy.
    for _ in 0..2 {
        saturated.push(TcpStream::connect(addr).expect("connect queue-saturating socket"));
    }
    thread::sleep(Duration::from_millis(80));

    // 3. Excess connections must be closed promptly by the accept loop (EOF/reset, not timeout).
    let mut rejected_promptly = 0usize;
    for _ in 0..6 {
        let start = Instant::now();
        match TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut byte = [0u8; 1];
                match stream.read(&mut byte) {
                    Ok(0) => {
                        assert!(
                            start.elapsed() < Duration::from_millis(500),
                            "excess connection took {:?} to close",
                            start.elapsed()
                        );
                        rejected_promptly += 1;
                    }
                    Err(err)
                        if !matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        assert!(
                            start.elapsed() < Duration::from_millis(500),
                            "excess connection took {:?} to reset",
                            start.elapsed()
                        );
                        rejected_promptly += 1;
                    }
                    Err(err) => panic!(
                        "excess connection timed out instead of closing promptly: {err} ({:?})",
                        start.elapsed()
                    ),
                    Ok(_) => panic!("excess connection unexpectedly received data"),
                }
            }
            Err(_) => {
                rejected_promptly += 1;
            }
        }
    }
    assert_eq!(
        rejected_promptly, 6,
        "all excess connections should close promptly under overload"
    );

    let shutdown_start = Instant::now();
    handle.shutdown();
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(2),
        "overload server shutdown took {:?}",
        shutdown_start.elapsed()
    );

    drop(saturated);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_server_concurrent_login_and_user_revoke_preserve_state_integrity() {
    use pqvcs_hosted_service::appliance::{
        export_audit_jsonl, load_iam_state, revoke_user_credential, OidcExchangeServer,
    };
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use std::sync::{Arc, Barrier};
    use std::thread;

    let (dir, ca_der, jwts, _cfg, now_ms) = setup_oidc_appliance("pqvcs-oidc-revoke-race", 5);
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server");
    let handle = server.spawn().expect("spawn OIDC server");
    let addr = handle.addr();

    // First issue a credential for dev-0@example.com so we can revoke it concurrently.
    let init_body = json!({"id_token": jwts[0]}).to_string();
    let init_req = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        init_body.len(),
        init_body
    );
    let (init_status, init_resp_str) =
        tls13_http_request(addr, &ca_der, "appliance.ordinality.local", &init_req);
    assert_eq!(init_status, 200, "initial login failed: {init_resp_str}");
    let init_resp: Value = serde_json::from_str(&init_resp_str).expect("init json");
    let revoked_leaf = init_resp["leaf_digest_hex"]
        .as_str()
        .expect("leaf")
        .to_owned();

    // Concurrently revoke dev-0 while dev-1..dev-4 log in over HTTPS.
    let barrier = Arc::new(Barrier::new(5));
    let ca_arc = Arc::new(ca_der);
    let mut login_threads = Vec::new();
    for jwt in jwts.into_iter().skip(1) {
        let ca = Arc::clone(&ca_arc);
        let b = Arc::clone(&barrier);
        login_threads.push(thread::spawn(move || {
            let body = json!({"id_token": jwt}).to_string();
            let req = format!(
                "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            b.wait();
            tls13_http_request(addr, &ca, "appliance.ordinality.local", &req)
        }));
    }
    let dir_for_revoke = dir.clone();
    let b_revoke = Arc::clone(&barrier);
    let revoke_thread = thread::spawn(move || {
        b_revoke.wait();
        revoke_user_credential(&dir_for_revoke, "dev-0@example.com", now_ms + 5000)
    });

    for t in login_threads {
        let (st, body) = t.join().expect("login thread");
        assert_eq!(st, 200, "concurrent login failed: {body}");
    }
    let revoke_res = revoke_thread
        .join()
        .expect("revoke thread")
        .expect("revoke_user_credential should succeed");
    assert_eq!(
        revoke_res.revoked_leaf_digests_hex,
        vec![revoked_leaf.clone()]
    );

    handle.shutdown();

    let iam_state = load_iam_state(&dir).expect("load iam state");
    assert_eq!(iam_state.issued_credentials.len(), 5);
    assert_eq!(
        iam_state
            .issued_credentials
            .iter()
            .filter(|c| c.revoked)
            .count(),
        1
    );

    let svc_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc cfg"))
            .expect("valid service-config.json");
    assert!(svc_cfg["tls"]["revokedLeafDigestsHex"]
        .as_array()
        .expect("revokedLeafDigestsHex")
        .iter()
        .any(|v| v.as_str() == Some(revoked_leaf.as_str())));

    let jsonl = export_audit_jsonl(&dir, None).expect("export SIEM JSONL");
    let mut expected_prev = hex::encode([0u8; 48]);
    for line in jsonl.lines().filter(|l| !l.trim().is_empty()) {
        let rec: Value = serde_json::from_str(line).expect("valid JSONL");
        assert_eq!(rec["prev_digest"].as_str(), Some(expected_prev.as_str()));
        expected_prev = rec["event_digest"]
            .as_str()
            .expect("event_digest")
            .to_owned();
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_denied_logins_record_audit_events_without_acquiring_iam_lock() {
    use pqvcs_hosted_service::appliance::{
        exchange_oidc_token, export_audit_jsonl, generate_es256_signing_key, sign_es256_jwt,
    };
    use serde_json::{json, Value};
    use std::fs::OpenOptions;

    let (dir, _ca_der, jwts, _cfg, now_ms) = setup_oidc_appliance("pqvcs-oidc-deny-unlocked", 1);
    let now_secs = now_ms / 1000;

    // Hold an exclusive OS file lock on `.iam-state.lock` to prove denied logins
    // record `host-deny-scope` and `host-deny-license` without acquiring it.
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(dir.join(".iam-state.lock"))
        .expect("open .iam-state.lock");
    lock_file
        .lock()
        .expect("acquire exclusive lock on .iam-state.lock");

    // 1. Invalid JWT -> host-deny-scope without touching .iam-state.lock.
    let err_jwt = exchange_oidc_token(&dir, "not.a.valid.jwt", None, now_ms)
        .expect_err("invalid JWT must be denied");
    assert!(
        err_jwt.contains("host-deny-scope"),
        "expected host-deny-scope, got: {err_jwt}"
    );

    // 2. Valid JWT signed by wrong key -> host-deny-scope without touching .iam-state.lock.
    let rogue_key = generate_es256_signing_key().expect("es256 key");
    let rogue_claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "outsider@example.com",
        "email": "outsider@example.com",
        "groups": ["contractors"],
        "iat": now_secs.saturating_sub(10),
        "exp": now_secs + 600,
    });
    let (rogue_jwt, _) = sign_es256_jwt(&rogue_key, "idp-key-1", &rogue_claims).expect("sign");
    let err_rogue =
        exchange_oidc_token(&dir, &rogue_jwt, None, now_ms).expect_err("rogue JWT must be denied");
    assert!(
        err_rogue.contains("host-deny-scope"),
        "expected host-deny-scope, got: {err_rogue}"
    );

    // 3. Valid JWT with missing license file -> host-deny-license without touching .iam-state.lock.
    fs::remove_file(dir.join("license.txt")).expect("remove license.txt");
    let err_lic = exchange_oidc_token(&dir, &jwts[0], None, now_ms)
        .expect_err("missing license must be denied");
    assert!(
        err_lic.contains("ERR_LICENSE_MISSING"),
        "expected ERR_LICENSE_MISSING, got: {err_lic}"
    );

    drop(lock_file);

    let jsonl = export_audit_jsonl(&dir, None).expect("export SIEM JSONL");
    let records: Vec<Value> = jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSONL"))
        .collect();
    let deny_scope_count = records
        .iter()
        .filter(|r| {
            r["action"].as_str() == Some("oidc-login")
                && r["outcome"].as_str() == Some("host-deny-scope")
        })
        .count();
    let deny_license_count = records
        .iter()
        .filter(|r| {
            r["action"].as_str() == Some("oidc-login")
                && r["outcome"].as_str() == Some("host-deny-license")
        })
        .count();
    assert_eq!(deny_scope_count, 2);
    assert_eq!(deny_license_count, 1);

    let mut expected_prev = hex::encode([0u8; 48]);
    for rec in &records {
        assert_eq!(rec["prev_digest"].as_str(), Some(expected_prev.as_str()));
        expected_prev = rec["event_digest"]
            .as_str()
            .expect("event_digest")
            .to_owned();
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_concurrent_logins_strictly_enforce_seat_quota_and_preserve_audit_chain() {
    use pqvcs_hosted_service::appliance::{export_audit_jsonl, load_iam_state, OidcExchangeServer};
    use pqvcs_hosted_service::license::{
        ApplianceLicensePayload, EnterpriseEntitlement, LicenseTier, SignedApplianceLicense,
    };
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::record::PublicKeyFile;
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use std::sync::{Arc, Barrier};
    use std::thread;

    const CONCURRENCY: usize = 6;
    const MAX_SEATS: u64 = 2;
    let (dir, ca_der, jwts, _cfg, now_ms) =
        setup_oidc_appliance("pqvcs-oidc-seat-quota", CONCURRENCY);
    let initial_state = load_iam_state(&dir).expect("load initial iam state");
    let team_id: [u8; 16] = hex::decode(&initial_state.team_id_hex)
        .expect("team_id hex")
        .try_into()
        .expect("16 bytes");

    // Replace pilot license with a 2-seat enterprise license.
    let issuer = KeyPair::generate_exportable(Profile::Strict)
        .expect("ml-dsa-87 keygen")
        .0;
    let pub_bytes = PublicKeyFile {
        key: issuer.public().clone(),
    }
    .encode()
    .expect("encode issuer public key");
    fs::write(dir.join("keys").join("license-issuer.pub"), pub_bytes).expect("write issuer pub");
    let payload = ApplianceLicensePayload {
        tenant_id: team_id,
        tier: LicenseTier::Enterprise,
        max_seats: MAX_SEATS,
        max_repos: 10,
        issued_at_ms: now_ms.saturating_sub(60_000),
        expires_at_ms: now_ms + 86_400_000,
        grace_window_ms: 86_400_000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: std::collections::BTreeMap::new(),
    };
    let signed = SignedApplianceLicense::sign(payload, &issuer).expect("sign license");
    fs::write(
        dir.join("license.txt"),
        signed.encode_text().expect("encode license"),
    )
    .expect("write license.txt");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC server");
    let handle = server.spawn().expect("spawn OIDC server");
    let addr = handle.addr();
    let ca_der = Arc::new(ca_der);
    let barrier = Arc::new(Barrier::new(CONCURRENCY));

    let workers: Vec<_> = jwts
        .into_iter()
        .map(|jwt| {
            let ca = Arc::clone(&ca_der);
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                let body = json!({"id_token": jwt}).to_string();
                let req = format!(
                    "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                b.wait();
                tls13_http_request(addr, &ca, "appliance.ordinality.local", &req)
            })
        })
        .collect();

    let mut accepted = 0usize;
    let mut quota_denied = 0usize;
    for w in workers {
        let (status, body) = w.join().expect("worker thread");
        if status == 200 {
            accepted += 1;
        } else if status == 403 && body.contains("ERR_LICENSE_QUOTA_EXCEEDED") {
            quota_denied += 1;
        } else {
            panic!("unexpected response ({status}): {body}");
        }
    }
    handle.shutdown();

    assert_eq!(accepted, MAX_SEATS as usize);
    assert_eq!(quota_denied, CONCURRENCY - MAX_SEATS as usize);

    let final_state = load_iam_state(&dir).expect("load final iam state");
    assert_eq!(final_state.issued_credentials.len(), MAX_SEATS as usize);
    assert_eq!(
        final_state.next_cert_serial,
        initial_state.next_cert_serial + MAX_SEATS
    );

    let jsonl = export_audit_jsonl(&dir, None).expect("export SIEM JSONL");
    let records: Vec<Value> = jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSONL"))
        .collect();
    let accepted_audit = records
        .iter()
        .filter(|r| {
            r["action"].as_str() == Some("oidc-login")
                && r["outcome"].as_str() == Some("host-accepted")
        })
        .count();
    let denied_audit = records
        .iter()
        .filter(|r| {
            r["action"].as_str() == Some("oidc-login")
                && r["outcome"].as_str() == Some("host-deny-license")
        })
        .count();
    assert_eq!(accepted_audit, MAX_SEATS as usize);
    assert_eq!(denied_audit, CONCURRENCY - MAX_SEATS as usize);

    let mut expected_prev = hex::encode([0u8; 48]);
    for rec in &records {
        assert_eq!(rec["prev_digest"].as_str(), Some(expected_prev.as_str()));
        expected_prev = rec["event_digest"]
            .as_str()
            .expect("event_digest")
            .to_owned();
    }

    let _ = fs::remove_dir_all(&dir);
}
