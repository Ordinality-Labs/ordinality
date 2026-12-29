use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, exchange_oidc_token, generate_es256_signing_key,
    sign_es256_jwt, verify_oidc_jwt, with_allowed_private_jwks_hosts, AdminAuthConfig,
    BootstrapOptions, JwkKey, OidcConfig, OidcExchangeServer, OidcGroupBinding,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};

use super::appliance::{random_bytes, tls13_http_request};

fn base_oidc_config(jwks_uri: Option<&str>, ca_cert_file: Option<String>) -> OidcConfig {
    OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 1800,
        jwks: Vec::new(),
        jwks_uri: jwks_uri.map(ToOwned::to_owned),
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: ca_cert_file,
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned()],
            repository_ids: Vec::new(),
        }],
    }
}

struct CanaryTlsListener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl CanaryTlsListener {
    fn start(cert_der: Vec<u8>, key_der: Vec<u8>, keys: Vec<JwkKey>) -> Self {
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
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind canary");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let payload = serde_json::to_vec(&json!({
            "keys": keys.iter().map(JwkKey::to_json).collect::<Vec<_>>()
        }))
        .expect("serialize jwks");

        let stop_flag = Arc::clone(&stop);
        let hits_counter = Arc::clone(&hits);
        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        hits_counter.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        if let Ok(conn) = ServerConnection::new(Arc::clone(&tls_cfg)) {
                            let mut tls = StreamOwned::new(conn, stream);
                            let mut req = [0u8; 2048];
                            if tls.read(&mut req).is_ok() {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    payload.len()
                                );
                                let _ = tls.write_all(resp.as_bytes());
                                let _ = tls.write_all(&payload);
                                let _ = tls.flush();
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            hits,
            join: Some(join),
        }
    }

    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for CanaryTlsListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[test]
fn jwks_uri_rejects_non_public_hosts_and_ips_while_allowing_public_idps() {
    let blocked_uris = [
        // Local hostnames
        "https://localhost/.well-known/jwks.json",
        "https://LOCALHOST./.well-known/jwks.json",
        "https://sub.localhost/jwks.json",
        "https://idp.local/jwks.json",
        "https://idp.LOCAL./jwks.json",
        // Single-label / numeric hostnames
        "https://metadata/computeMetadata/v1/",
        "https://2130706433/jwks.json",
        "https://0x7f000001/jwks.json",
        // Loopback IPv4 & IPv6
        "https://127.0.0.1/jwks.json",
        "https://127.0.0.1:8443/ssrf-canary",
        "https://127.255.255.254/jwks.json",
        "https://[::1]/jwks.json",
        "https://[::1]:8443/jwks.json",
        // Private IPv4
        "https://10.0.0.1/jwks.json",
        "https://172.16.0.1/jwks.json",
        "https://192.168.1.10/jwks.json",
        // Link-local / cloud metadata IPv4 & IPv6
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/jwks.json",
        "https://[fe80::1%eth0]/jwks.json",
        // Unspecified & multicast
        "https://0.0.0.0/jwks.json",
        "https://[::]/jwks.json",
        "https://224.0.0.1/jwks.json",
        "https://[ff02::1]/jwks.json",
        // CGNAT 100.64.0.0/10
        "https://100.64.0.1/jwks.json",
        "https://100.127.255.254/jwks.json",
        // Unique-local IPv6 fc00::/7
        "https://[fc00::1]/jwks.json",
        "https://[fd12:3456:789a::1]/jwks.json",
        // IPv4-mapped IPv6 wrapping blocked IPv4 ranges
        "https://[::ffff:127.0.0.1]/jwks.json",
        "https://[::ffff:7f00:1]/jwks.json",
        "https://[::ffff:169.254.169.254]/jwks.json",
        "https://[::ffff:10.0.0.1]/jwks.json",
        "https://[::ffff:100.64.0.1]/jwks.json",
        "https://[::ffff:192.168.1.1]/jwks.json",
    ];
    for uri in blocked_uris {
        let cfg = base_oidc_config(Some(uri), None);
        assert!(
            cfg.validate().is_err(),
            "expected non-public jwks_uri to be rejected: {uri}"
        );
    }

    let allowed_uris = [
        "https://dev-12345.okta.com/oauth2/default/v1/keys",
        "https://login.microsoftonline.com/common/discovery/v2.0/keys",
        "https://example.auth0.com/.well-known/jwks.json",
        "https://keycloak.example.org:8443/realms/prod/protocol/openid-connect/certs",
        "https://93.184.216.34/.well-known/jwks.json",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/.well-known/jwks.json",
        "https://[::ffff:93.184.216.34]/.well-known/jwks.json",
    ];
    for uri in allowed_uris {
        let cfg = base_oidc_config(Some(uri), None);
        assert!(
            cfg.validate().is_ok(),
            "expected public jwks_uri to be accepted: {uri} ({:?})",
            cfg.validate()
        );
    }
}

#[test]
fn remote_admin_oidc_rejects_ca_cert_file_and_loopback_ssrf_targets() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-admin-oidc-ssrf-{}",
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
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");
    let canary_existing = dir.join("canary-non-cert.txt");
    fs::write(&canary_existing, b"not-a-certificate").expect("write canary");

    let key = generate_es256_signing_key().expect("key");
    let (_, jwk) = sign_es256_jwt(
        &key,
        "kid-1",
        &json!({
            "iss": "https://idp.example.com",
            "aud": "ord-test",
            "sub": "alice@example.com",
            "groups": ["eng"],
            "exp": 2_000_000_000u64,
        }),
    )
    .expect("jwt");
    let canary = CanaryTlsListener::start(cert_der, key_der, vec![jwk]);

    let auth = AdminAuthConfig::default()
        .with_admin_token("ci-admin", "admin-ssrf-test-token")
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");

    let put_oidc = |body: &Value| -> (u16, String) {
        let s = body.to_string();
        let req = format!(
            "PUT /v1/admin/oidc HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer admin-ssrf-test-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            s.len(),
            s
        );
        tls13_http_request(server.addr(), &ca_der, "appliance.ordinality.local", &req)
    };

    // 1. File probe via arbitrary jwks_ca_cert_file + loopback jwks_uri -> HTTP 400.
    let (status1, body1) = put_oidc(&json!({
        "issuer": "https://idp.local",
        "audience": "ord-test",
        "jwks_uri": format!("https://127.0.0.1:{}/probe-existing", canary.addr.port()),
        "jwks_ca_cert_file": canary_existing.to_string_lossy(),
        "group_bindings": [{"group": "eng", "grants": ["enrolled-reader"]}],
    }));
    assert_eq!(status1, 400, "file probe PUT must return 400: {body1}");

    // 2. Arbitrary jwks_ca_cert_file even with a public jwks_uri -> HTTP 400.
    let (status2, body2) = put_oidc(&json!({
        "issuer": "https://idp.example.com",
        "audience": "ord-test",
        "jwks_uri": "https://idp.example.com/.well-known/jwks.json",
        "jwks_ca_cert_file": "/etc/passwd",
        "group_bindings": [{"group": "eng", "grants": ["enrolled-reader"]}],
    }));
    assert_eq!(
        status2, 400,
        "remote jwks_ca_cert_file must return 400: {body2}"
    );

    // 3. Loopback SSRF via jwks_uri without ca file -> HTTP 400.
    let (status3, body3) = put_oidc(&json!({
        "issuer": "https://idp.example.com",
        "audience": "ord-test",
        "jwks_uri": format!("https://127.0.0.1:{}/ssrf-canary", canary.addr.port()),
        "group_bindings": [{"group": "eng", "grants": ["enrolled-reader"]}],
    }));
    assert_eq!(status3, 400, "loopback jwks_uri must return 400: {body3}");

    // 4. POST /v1/oidc/exchange must not trigger any outbound request to the canary listener.
    let probe_key = generate_es256_signing_key().expect("probe key");
    let (probe_jwt, _probe_jwk) = sign_es256_jwt(&probe_key, "probe-kid", &json!({})).expect("jwt");
    let ex_body = json!({"id_token": probe_jwt}).to_string();
    let ex_req = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ex_body.len(),
        ex_body
    );
    let (ex_status, _ex_resp) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &ex_req,
    );
    assert_eq!(ex_status, 403);
    assert_eq!(
        canary.hit_count(),
        0,
        "no outbound request may reach the local TLS listener"
    );

    // 5. Public HTTPS IdP config without jwks_ca_cert_file still succeeds with HTTP 200.
    let (status_ok, body_ok) = put_oidc(&json!({
        "issuer": "https://idp.example.com",
        "audience": "ord-test",
        "jwks_uri": "https://idp.example.com/.well-known/jwks.json",
        "group_bindings": [{"group": "eng", "grants": ["enrolled-reader"]}],
    }));
    assert_eq!(
        status_ok, 200,
        "public OIDC config should succeed: {body_ok}"
    );

    // 6. Direct verify_oidc_jwt against loopback without allowlist also refuses to connect.
    let direct_cfg = base_oidc_config(
        Some(&format!(
            "https://127.0.0.1:{}/ssrf-canary",
            canary.addr.port()
        )),
        Some(out.ca_cert_der.to_string_lossy().into_owned()),
    );
    assert!(verify_oidc_jwt(&probe_jwt, &direct_cfg, 2_000_000_000).is_err());
    assert_eq!(canary.hit_count(), 0);

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn confined_ca_loader_blocks_out_of_tree_and_symlink_escape_and_sanitizes_exchange_errors() {
    let base = std::env::temp_dir().join(format!(
        "pqvcs-ca-confine-{}",
        hex::encode(random_bytes::<8>())
    ));
    let dir = base.join("appliance");
    let outside = base.join("outside");
    fs::create_dir_all(&outside).expect("create outside dir");

    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let cert_der = fs::read(dir.join("tls").join("service.der")).expect("service.der");
    let key_der = fs::read(dir.join("tls").join("service.key.der")).expect("service.key.der");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // Write a valid CA cert outside appliance_dir and a symlink inside appliance_dir pointing to it.
    let outside_ca = outside.join("escaped-ca.der");
    fs::write(&outside_ca, &ca_der).expect("write outside ca");
    let non_cert_inside = dir.join("tls").join("not-a-cert.txt");
    fs::write(&non_cert_inside, b"plain-text-not-der-or-pem").expect("write non-cert");
    let missing_inside = dir.join("tls").join("does-not-exist.pem");

    #[cfg(unix)]
    let symlink_escape = {
        let link = dir.join("tls").join("symlink-escape.der");
        std::os::unix::fs::symlink(&outside_ca, &link).expect("create escape symlink");
        link
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;
    let key = generate_es256_signing_key().expect("key");
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "alice@example.com",
        "groups": ["engineering"],
        "iat": now_secs - 10,
        "exp": now_secs + 600,
    });
    let (jwt, jwk) = sign_es256_jwt(&key, "kid-1", &claims).expect("jwt");
    let canary = CanaryTlsListener::start(cert_der, key_der, vec![jwk]);
    let local_jwks_uri = format!(
        "https://localhost:{}/.well-known/jwks.json",
        canary.addr.port()
    );

    with_allowed_private_jwks_hosts(&["localhost"], || {
        // 1. Out-of-tree absolute CA path is rejected by exchange_oidc_token.
        let cfg_outside = base_oidc_config(
            Some(&local_jwks_uri),
            Some(outside_ca.to_string_lossy().into_owned()),
        );
        configure_oidc(&dir, cfg_outside, now_ms).expect("configure outside");
        let err_outside = exchange_oidc_token(&dir, &jwt, None, now_ms + 1)
            .expect_err("outside CA path must be rejected");
        assert!(
            err_outside.contains("outside the trusted appliance directory"),
            "unexpected outside error: {err_outside}"
        );

        // 2. Relative traversal escaping appliance_dir is rejected.
        let cfg_traversal = base_oidc_config(
            Some(&local_jwks_uri),
            Some("../outside/escaped-ca.der".to_owned()),
        );
        configure_oidc(&dir, cfg_traversal, now_ms + 2).expect("configure traversal");
        let err_traversal = exchange_oidc_token(&dir, &jwt, None, now_ms + 3)
            .expect_err("traversal CA path must be rejected");
        assert!(
            err_traversal.contains("outside the trusted appliance directory"),
            "unexpected traversal error: {err_traversal}"
        );

        // 3. Symlink inside appliance_dir pointing outside appliance_dir is rejected.
        #[cfg(unix)]
        {
            let cfg_symlink = base_oidc_config(
                Some(&local_jwks_uri),
                Some(symlink_escape.to_string_lossy().into_owned()),
            );
            configure_oidc(&dir, cfg_symlink, now_ms + 4).expect("configure symlink");
            let err_symlink = exchange_oidc_token(&dir, &jwt, None, now_ms + 5)
                .expect_err("symlink escape CA path must be rejected");
            assert!(
                err_symlink.contains("outside the trusted appliance directory"),
                "unexpected symlink error: {err_symlink}"
            );
        }

        // 4. Valid CA file inside appliance_dir succeeds.
        let cfg_inside = base_oidc_config(Some(&local_jwks_uri), Some("tls/ca.der".to_owned()));
        configure_oidc(&dir, cfg_inside, now_ms + 6).expect("configure inside");
        let ok = exchange_oidc_token(&dir, &jwt, None, now_ms + 7)
            .expect("in-tree CA path should succeed");
        assert_eq!(ok.subject, "alice@example.com");
    });

    // 5. POST /v1/oidc/exchange sanitizes errors so missing vs invalid CA files produce
    //    the exact same generic client response without leaking filesystem/DER details.
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_allowed_private_jwks_hosts(vec!["localhost".to_owned()])
        .spawn()
        .expect("spawn");

    let send_exchange = || -> (u16, Value) {
        let body = json!({"id_token": jwt}).to_string();
        let req = format!(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let (st, resp) =
            tls13_http_request(server.addr(), &ca_der, "appliance.ordinality.local", &req);
        (st, serde_json::from_str(&resp).expect("json error body"))
    };

    with_allowed_private_jwks_hosts(&["localhost"], || {
        configure_oidc(
            &dir,
            base_oidc_config(
                Some(&local_jwks_uri),
                Some(missing_inside.to_string_lossy().into_owned()),
            ),
            now_ms + 10,
        )
        .expect("configure missing");
    });
    let (st_missing, body_missing) = send_exchange();

    with_allowed_private_jwks_hosts(&["localhost"], || {
        configure_oidc(
            &dir,
            base_oidc_config(
                Some(&local_jwks_uri),
                Some(non_cert_inside.to_string_lossy().into_owned()),
            ),
            now_ms + 11,
        )
        .expect("configure non-cert");
    });
    let (st_non_cert, body_non_cert) = send_exchange();

    assert_eq!(st_missing, 403);
    assert_eq!(st_non_cert, 403);
    assert_eq!(
        body_missing, body_non_cert,
        "missing file and invalid DER file must yield identical generic client error"
    );
    let err_msg = body_missing["error"].as_str().unwrap_or("");
    assert!(
        !err_msg.contains("No such file"),
        "leaked fs error: {err_msg}"
    );
    assert!(
        !err_msg.contains("invalid DER"),
        "leaked cert error: {err_msg}"
    );
    assert!(
        !err_msg.contains("does-not-exist"),
        "leaked path in error: {err_msg}"
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&base);
}
