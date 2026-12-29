use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, generate_es256_signing_key, sign_es256_jwt,
    verify_oidc_jwt, with_allowed_private_jwks_hosts, BootstrapOptions, JwkKey, OidcConfig,
    OidcGroupBinding,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};

use super::appliance::random_bytes;

struct MockJwksServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    fetches: Arc<AtomicUsize>,
    jwks_body: Arc<Mutex<Vec<u8>>>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockJwksServer {
    fn start(cert_der: Vec<u8>, key_der: Vec<u8>, initial_keys: Vec<JwkKey>) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert_der)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
                )
                .expect("server cert"),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock jwks");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let fetches = Arc::new(AtomicUsize::new(0));
        let initial_body = serde_json::to_vec(&json!({
            "keys": initial_keys.iter().map(JwkKey::to_json).collect::<Vec<_>>()
        }))
        .expect("serialize jwks");
        let jwks_body = Arc::new(Mutex::new(initial_body));

        let stop_flag = Arc::clone(&stop);
        let fetch_counter = Arc::clone(&fetches);
        let body_ref = Arc::clone(&jwks_body);
        let join = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = incoming else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let Ok(conn) = ServerConnection::new(Arc::clone(&tls_cfg)) else {
                    continue;
                };
                let mut tls = StreamOwned::new(conn, stream);
                let mut req_buf = [0u8; 2048];
                if tls.read(&mut req_buf).is_err() {
                    continue;
                }
                fetch_counter.fetch_add(1, Ordering::SeqCst);
                let payload = body_ref.lock().expect("lock body").clone();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.write_all(&payload);
                let _ = tls.flush();
            }
        });
        Self {
            addr,
            stop,
            fetches,
            jwks_body,
            join: Some(join),
        }
    }

    fn set_keys(&self, keys: Vec<JwkKey>) {
        let payload = serde_json::to_vec(&json!({
            "keys": keys.iter().map(JwkKey::to_json).collect::<Vec<_>>()
        }))
        .expect("serialize jwks");
        *self.jwks_body.lock().expect("lock body") = payload;
    }

    fn fetch_count(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

impl Drop for MockJwksServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[test]
fn oidc_jwks_discovery_refreshes_on_kid_miss_and_enforces_rate_limit() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-oidc-jwks-rot-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let cert_der = fs::read(dir.join("tls").join("service.der")).expect("service.der");
    let key_der = fs::read(dir.join("tls").join("service.key.der")).expect("service.key.der");
    let ca_path = out.ca_cert_der.to_string_lossy().into_owned();

    let key1 = generate_es256_signing_key().expect("key1");
    let key2 = generate_es256_signing_key().expect("key2");
    let key3 = generate_es256_signing_key().expect("key3");

    let base_secs = 2_000_000_000u64;
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "alice@example.com",
        "groups": ["engineering"],
        "iat": base_secs - 10,
        "exp": base_secs + 3600,
    });
    let (jwt_k1, jwk1) = sign_es256_jwt(&key1, "kid-1", &claims).expect("jwt1");
    let (jwt_k2, jwk2) = sign_es256_jwt(&key2, "kid-2", &claims).expect("jwt2");
    let (jwt_k3, jwk3) = sign_es256_jwt(&key3, "kid-3", &claims).expect("jwt3");

    let server = MockJwksServer::start(cert_der, key_der, vec![jwk1]);
    let jwks_uri = format!(
        "https://localhost:{}/.well-known/jwks.json",
        server.addr.port()
    );

    let cfg = OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 1800,
        jwks: Vec::new(),
        jwks_uri: Some(jwks_uri),
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: Some(ca_path),
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned()],
            repository_ids: Vec::new(),
        }],
    };
    // Loopback JWKS discovery requires explicit host-side allowlisting.
    assert!(
        cfg.validate().is_err(),
        "localhost jwks_uri must be rejected by default without host-side allowlist"
    );

    with_allowed_private_jwks_hosts(&["localhost"], || {
        cfg.validate().expect("dynamic jwks_uri config valid");

        // 1. Initial verification populates cache from local TLS 1.3 JWKS server (1 fetch).
        let verified1 = verify_oidc_jwt(&jwt_k1, &cfg, base_secs).expect("verify kid-1");
        assert_eq!(verified1.subject, "alice@example.com");
        assert_eq!(server.fetch_count(), 1);

        // 2. Subsequent verification within TTL hits cache (still 1 fetch).
        verify_oidc_jwt(&jwt_k1, &cfg, base_secs + 5).expect("cached verify kid-1");
        assert_eq!(server.fetch_count(), 1);

        // 3. IdP rotates to kid-2, but within the 30s rate-limit cooldown (+10s) a kid-miss
        //    MUST NOT trigger an upstream fetch.
        server.set_keys(vec![jwk2]);
        assert!(
            verify_oidc_jwt(&jwt_k2, &cfg, base_secs + 10).is_err(),
            "kid-miss within 30s cooldown must be rate-limited"
        );
        assert_eq!(
            server.fetch_count(),
            1,
            "rate limit must prevent IdP fetch flood"
        );

        // 4. After the 30s cooldown (+31s), kid-miss refreshes keys and verifies kid-2 seamlessly.
        let verified2 = verify_oidc_jwt(&jwt_k2, &cfg, base_secs + 31).expect("refresh on kid-2");
        assert_eq!(verified2.subject, "alice@example.com");
        assert_eq!(server.fetch_count(), 2);

        // 5. Another immediate rotation (+40s, only 9s after previous fetch) is rate-limited again,
        //    then succeeds after cooldown (+62s).
        server.set_keys(vec![jwk3]);
        assert!(verify_oidc_jwt(&jwt_k3, &cfg, base_secs + 40).is_err());
        assert_eq!(server.fetch_count(), 2);
        verify_oidc_jwt(&jwt_k3, &cfg, base_secs + 62).expect("refresh on kid-3 after cooldown");
        assert_eq!(server.fetch_count(), 3);

        // 6. Plaintext http:// jwks_uri is rejected fail-closed.
        let mut insecure = cfg.clone();
        insecure.jwks_uri = Some("http://idp.example.com/jwks.json".to_owned());
        assert!(insecure.validate().is_err());
    });

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_iam_writes_produce_valid_json_without_corruption() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-iam-atomic-{}",
        hex::encode(random_bytes::<8>())
    ));
    let _out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let key = generate_es256_signing_key().expect("key");
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "concurrent-user@example.com",
        "groups": ["engineering"],
        "iat": now_secs - 10,
        "exp": now_secs + 600,
    });
    let (jwt, jwk) = sign_es256_jwt(&key, "k1", &claims).expect("jwt");
    let cfg = OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 1800,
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
    configure_oidc(&dir, cfg, now_ms).expect("configure_oidc");

    let mut handles = Vec::new();
    for i in 0..8u64 {
        let dir_clone = dir.clone();
        let jwt_clone = jwt.clone();
        handles.push(thread::spawn(move || {
            pqvcs_hosted_service::appliance::exchange_oidc_token(
                &dir_clone,
                &jwt_clone,
                None,
                now_ms + i + 1,
            )
            .expect("concurrent exchange_oidc_token");
            // Concurrent readers must always observe valid, complete JSON.
            let bytes = fs::read(dir_clone.join("service-config.json")).expect("read config");
            let _: Value = serde_json::from_slice(&bytes).expect("valid service-config.json");
        }));
    }
    for h in handles {
        h.join().expect("worker joined");
    }

    let final_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read final"))
            .expect("valid final service-config.json");
    let peers = final_cfg["tls"]["peers"].as_array().expect("peers array");
    // 2 bootstrap peers + 8 concurrently minted OIDC peers (no lost updates!).
    assert!(
        peers.len() >= 10,
        "expected >= 10 peers after 8 concurrent logins, got {}",
        peers.len()
    );

    let _ = fs::remove_dir_all(&dir);
}
