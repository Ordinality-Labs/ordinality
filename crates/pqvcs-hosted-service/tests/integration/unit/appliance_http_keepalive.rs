use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::KeepAliveConfig;
use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, generate_es256_signing_key, remote_export_audit,
    sign_es256_jwt, AdminAuthConfig, BootstrapOptions, OidcConfig, OidcExchangeServer,
    OidcGroupBinding, RemoteAdminClientConfig,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::json;

use super::appliance::random_bytes;

struct PersistentTlsClient {
    tls: StreamOwned<ClientConnection, TcpStream>,
    leftover: Vec<u8>,
}

impl PersistentTlsClient {
    fn connect(addr: SocketAddr, ca_der: &[u8], server_name: &str) -> Self {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_der.to_vec()))
            .expect("add CA");
        let cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let sn = ServerName::try_from(server_name.to_owned()).expect("SNI");
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("write timeout");
        let conn = ClientConnection::new(cfg, sn).expect("client conn");
        Self {
            tls: StreamOwned::new(conn, stream),
            leftover: Vec::new(),
        }
    }

    fn send_and_read(&mut self, request: &str) -> (u16, String, String) {
        self.tls
            .write_all(request.as_bytes())
            .and_then(|()| self.tls.flush())
            .expect("write request");
        self.read_one_response()
    }

    fn read_one_response(&mut self) -> (u16, String, String) {
        let mut raw = std::mem::take(&mut self.leftover);
        let mut buf = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = self.tls.read(&mut buf).expect("read header");
            assert!(n > 0, "unexpected EOF before headers");
            raw.extend_from_slice(&buf[..n]);
        };
        let head = String::from_utf8(raw[..header_end].to_vec()).expect("utf8 head");
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .expect("status code");
        let content_length = head
            .lines()
            .skip(1)
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().expect("cl"))
            })
            .unwrap_or(0);
        let mut body = raw[header_end + 4..].to_vec();
        while body.len() < content_length {
            let remaining = content_length - body.len();
            let cap = remaining.min(buf.len());
            let n = self.tls.read(&mut buf[..cap]).expect("read body");
            assert!(n > 0, "unexpected EOF mid-body");
            body.extend_from_slice(&buf[..n]);
        }
        if body.len() > content_length {
            self.leftover = body.split_off(content_length);
        }
        (status, head, String::from_utf8(body).expect("utf8 body"))
    }

    fn expect_closed(&mut self) {
        let mut byte = [0u8; 1];
        match self.tls.read(&mut byte) {
            Ok(0) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) => {}
            other => panic!("expected server to close connection, got: {other:?}"),
        }
    }
}

fn setup_keepalive_appliance(prefix: &str) -> (PathBuf, Vec<u8>, PathBuf, PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(random_bytes::<8>())));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let idp_key = generate_es256_signing_key().expect("es256");
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "keepalive-dev@example.com",
        "email": "keepalive-dev@example.com",
        "email_verified": true,
        "groups": ["engineering"],
        "iat": now_secs.saturating_sub(10),
        "exp": now_secs + 600,
    });
    let (jwt, jwk) = sign_es256_jwt(&idp_key, "ka-key-1", &claims).expect("jwt");
    let oidc_cfg = OidcConfig {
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
    configure_oidc(&dir, oidc_cfg, now_secs * 1000).expect("configure_oidc");
    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");
    (dir, ca_der, out.ca_cert_der, out.operator_credentials, jwt)
}

#[test]
fn persistent_tls13_client_reuses_single_connection_across_healthz_admin_scim_and_oidc() {
    let (dir, ca_der, _ca_path, _op_creds, jwt) = setup_keepalive_appliance("pqvcs-ka-multi-route");
    let admin_tok = "admin-tok-keepalive-test-0123456789";
    let auth = AdminAuthConfig::default()
        .with_admin_token("ka-admin", admin_tok)
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth);
    let handle = server.spawn().expect("spawn");
    let addr = handle.addr();

    let mut client = PersistentTlsClient::connect(addr, &ca_der, "appliance.ordinality.local");

    // 1. /healthz
    let (s1, h1, b1) = client.send_and_read(
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: keep-alive\r\n\r\n",
    );
    assert_eq!(s1, 200);
    assert!(h1.to_ascii_lowercase().contains("connection: keep-alive"));
    assert!(b1.contains("\"ok\""));

    // 2. /v1/admin/audit
    let (s2, h2, _) = client.send_and_read(&format!(
        "GET /v1/admin/audit?format=jsonl HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Authorization: Bearer {admin_tok}\r\n\
         Connection: keep-alive\r\n\r\n"
    ));
    assert_eq!(s2, 200);
    assert!(h2.to_ascii_lowercase().contains("connection: keep-alive"));

    // 3. /scim/v2/ServiceProviderConfig
    let (s3, h3, _) = client.send_and_read(&format!(
        "GET /scim/v2/ServiceProviderConfig HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Authorization: Bearer {admin_tok}\r\n\
         Connection: keep-alive\r\n\r\n"
    ));
    assert_eq!(s3, 200);
    assert!(h3.to_ascii_lowercase().contains("connection: keep-alive"));

    // 4. /v1/oidc/exchange
    let oidc_body = serde_json::to_string(&json!({ "id_token": jwt })).expect("json");
    let oidc_req = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n\
         {oidc_body}",
        oidc_body.len()
    );
    let (s4, h4, b4) = client.send_and_read(&oidc_req);
    assert_eq!(s4, 200, "oidc exchange failed: {b4}");
    assert!(h4.to_ascii_lowercase().contains("connection: keep-alive"));
    assert!(b4.contains("pqvcs/oidc-exchange-response/v1"));

    assert_eq!(
        handle.accepted_connections(),
        1,
        "all 4 requests across routes must reuse a single TCP connection"
    );
    assert_eq!(
        handle.tls_handshakes(),
        1,
        "all 4 requests across routes must reuse a single TLS 1.3 handshake"
    );

    drop(client);
    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn idle_keep_alive_connections_exceeding_worker_count_do_not_starve_active_requests() {
    let (dir, ca_der, _ca_path, _op_creds, _jwt) = setup_keepalive_appliance("pqvcs-ka-no-starve");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_worker_pool(2, 16)
        .with_max_idle_connections(32);
    let handle = server.spawn().expect("spawn");
    let addr = handle.addr();

    // Open 8 persistent clients (> worker_count = 2) and leave them idle.
    let mut idle_clients = Vec::new();
    for _ in 0..8 {
        let mut c = PersistentTlsClient::connect(addr, &ca_der, "appliance.ordinality.local");
        let (status, head, _) = c.send_and_read(
            "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: keep-alive\r\n\r\n",
        );
        assert_eq!(status, 200);
        assert!(head.to_ascii_lowercase().contains("connection: keep-alive"));
        idle_clients.push(c);
    }

    // Active request on a 9th client must complete promptly without stalling.
    let start = Instant::now();
    let mut active = PersistentTlsClient::connect(addr, &ca_der, "appliance.ordinality.local");
    let (status, _, body) = active.send_and_read(
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    let elapsed = start.elapsed();
    assert_eq!(status, 200);
    assert!(body.contains("\"ok\""));
    assert!(
        elapsed < Duration::from_millis(500),
        "active request took {elapsed:?} while 8 idle keep-alive sockets were parked"
    );

    // One of the parked idle clients can still wake up and serve a second request.
    let (status2, _, _) = idle_clients[0].send_and_read(
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status2, 200);

    drop(idle_clients);
    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn connection_close_malformed_framing_and_max_requests_terminate_cleanly() {
    let (dir, ca_der, _ca_path, _op_creds, _jwt) =
        setup_keepalive_appliance("pqvcs-ka-close-rules");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_secs(5),
            max_requests: 3,
            max_lifetime: Duration::from_secs(30),
        });
    let handle = server.spawn().expect("spawn");
    let addr = handle.addr();

    // 1. Explicit Connection: close
    let mut c1 = PersistentTlsClient::connect(addr, &ca_der, "appliance.ordinality.local");
    let (s, h, _) = c1.send_and_read(
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(s, 200);
    assert!(h.to_ascii_lowercase().contains("connection: close"));
    c1.expect_closed();

    // 2. HTTP/1.0 without keep-alive
    let mut c2 = PersistentTlsClient::connect(addr, &ca_der, "appliance.ordinality.local");
    let (s, h, _) =
        c2.send_and_read("GET /healthz HTTP/1.0\r\nHost: appliance.ordinality.local\r\n\r\n");
    assert_eq!(s, 200);
    assert!(h.to_ascii_lowercase().contains("connection: close"));
    c2.expect_closed();

    // 3. Malformed framing (Transfer-Encoding: chunked) forces Connection: close
    let mut c3 = PersistentTlsClient::connect(addr, &ca_der, "appliance.ordinality.local");
    let (s, h, _) = c3.send_and_read(
        "POST /v1/oidc/exchange HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: keep-alive\r\n\r\n",
    );
    assert_eq!(s, 501);
    assert!(h.to_ascii_lowercase().contains("connection: close"));
    c3.expect_closed();

    // 4. max_requests = 3 closes on the 3rd response
    let mut c4 = PersistentTlsClient::connect(addr, &ca_der, "appliance.ordinality.local");
    for req_num in 1..=3 {
        let (s, h, _) = c4.send_and_read(
            "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: keep-alive\r\n\r\n",
        );
        assert_eq!(s, 200);
        if req_num < 3 {
            assert!(
                h.to_ascii_lowercase().contains("connection: keep-alive"),
                "request {req_num} should stay open"
            );
        } else {
            assert!(
                h.to_ascii_lowercase().contains("connection: close"),
                "final max_requests response must emit Connection: close"
            );
        }
    }
    c4.expect_closed();

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn back_to_back_pipelined_requests_do_not_stall_in_reactor() {
    let (dir, ca_der, _ca_path, _op_creds, _jwt) = setup_keepalive_appliance("pqvcs-ka-pipelined");
    let server =
        OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
    let handle = server.spawn().expect("spawn");
    let addr = handle.addr();

    let mut client = PersistentTlsClient::connect(addr, &ca_der, "appliance.ordinality.local");
    let combined = concat!(
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: keep-alive\r\n\r\n",
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n"
    );
    client
        .tls
        .write_all(combined.as_bytes())
        .and_then(|()| client.tls.flush())
        .expect("write combined");

    let (s1, h1, _) = client.read_one_response();
    let (s2, h2, _) = client.read_one_response();
    assert_eq!(s1, 200);
    assert!(h1.to_ascii_lowercase().contains("connection: keep-alive"));
    assert_eq!(s2, 200);
    assert!(h2.to_ascii_lowercase().contains("connection: close"));
    assert_eq!(handle.accepted_connections(), 1);
    assert_eq!(handle.tls_handshakes(), 1);

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn admin_client_reuses_pooled_tls13_stream_recovers_after_idle_close_and_isolates_credentials() {
    let (dir, _ca_der, ca_path, op_creds_path, _jwt) =
        setup_keepalive_appliance("pqvcs-ka-admin-pool");
    let pool_tok = "admin-pool-tok-keepalive-0123456789";
    let auth = AdminAuthConfig::default()
        .with_admin_token("ka-pool", pool_tok)
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_millis(150),
            max_requests: 256,
            max_lifetime: Duration::from_secs(60),
        });
    let handle = server.spawn().expect("spawn");
    let addr = handle.addr();

    let token_cfg = RemoteAdminClientConfig {
        admin_endpoint: format!("https://{addr}"),
        ca_cert_file: Some(ca_path.clone()),
        operator_credentials_file: None,
        admin_token: Some(pool_tok.to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };

    for _ in 0..10 {
        let jsonl = remote_export_audit(&token_cfg, None).expect("pooled admin export");
        assert!(!jsonl.is_empty());
    }
    assert_eq!(
        handle.accepted_connections(),
        1,
        "10 sequential admin_client calls must reuse one pooled TLS 1.3 connection"
    );
    assert_eq!(handle.tls_handshakes(), 1);

    // Let the server idle-close the parked connection, then verify transparent retry.
    thread::sleep(Duration::from_millis(280));
    let jsonl_after_idle =
        remote_export_audit(&token_cfg, None).expect("admin_client must recover from stale socket");
    assert!(!jsonl_after_idle.is_empty());
    assert_eq!(
        handle.accepted_connections(),
        2,
        "stale pooled socket must trigger exactly one fresh reconnect"
    );

    // Different mTLS credential identity must NOT reuse the bearer-only pool entry.
    let mtls_cfg = RemoteAdminClientConfig {
        admin_endpoint: format!("https://{addr}"),
        ca_cert_file: Some(ca_path),
        operator_credentials_file: Some(op_creds_path),
        admin_token: None,
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let jsonl_mtls = remote_export_audit(&mtls_cfg, None).expect("mTLS admin export");
    assert!(!jsonl_mtls.is_empty());
    assert_eq!(
        handle.accepted_connections(),
        3,
        "mTLS credentials must use an isolated connection pool key"
    );
    let _ = remote_export_audit(&mtls_cfg, None).expect("second mTLS admin export");
    assert_eq!(
        handle.accepted_connections(),
        3,
        "second mTLS call must reuse the mTLS pool entry"
    );

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn admin_client_burst_benchmark_reduces_handshakes_and_latency_vs_one_shot() {
    let bench_tok = "bench-tok-keepalive-test-0123456789";

    // Server A: keep-alive disabled (simulates prior Connection: close behavior).
    let (dir_close, ca_der_close, ca_path_close, _, _) =
        setup_keepalive_appliance("pqvcs-ka-bench-close");
    let auth_close = AdminAuthConfig::default()
        .with_admin_token("ka-bench", bench_tok)
        .expect("admin token");
    let srv_close =
        OidcExchangeServer::bind(dir_close.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("bind")
            .with_admin_auth(auth_close)
            .with_max_idle_connections(0);
    let handle_close = srv_close.spawn().expect("spawn");
    let addr_close = handle_close.addr();

    // Server B: reactor-backed keep-alive enabled.
    let (dir_ka, ca_der_ka, ca_path_ka, _, _) = setup_keepalive_appliance("pqvcs-ka-bench-ka");
    let auth_ka = AdminAuthConfig::default()
        .with_admin_token("ka-bench", bench_tok)
        .expect("admin token");
    let srv_ka = OidcExchangeServer::bind(dir_ka.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth_ka);
    let handle_ka = srv_ka.spawn().expect("spawn");
    let addr_ka = handle_ka.addr();

    // 1. 100-request /healthz burst: one-shot Connection: close vs persistent keep-alive.
    const HEALTHZ_BURST: usize = 100;
    let mut hz_close_lat = Vec::with_capacity(HEALTHZ_BURST);
    for _ in 0..HEALTHZ_BURST {
        let t0 = Instant::now();
        let mut c =
            PersistentTlsClient::connect(addr_close, &ca_der_close, "appliance.ordinality.local");
        let (status, _, _) = c.send_and_read(
            "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
        hz_close_lat.push(t0.elapsed());
    }
    let hz_close_hs = handle_close.tls_handshakes();
    assert_eq!(hz_close_hs, HEALTHZ_BURST);

    let mut hz_ka_lat = Vec::with_capacity(HEALTHZ_BURST);
    let mut persistent =
        PersistentTlsClient::connect(addr_ka, &ca_der_ka, "appliance.ordinality.local");
    for _ in 0..HEALTHZ_BURST {
        let t0 = Instant::now();
        let (status, _, _) = persistent.send_and_read(
            "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: keep-alive\r\n\r\n",
        );
        assert_eq!(status, 200);
        hz_ka_lat.push(t0.elapsed());
    }
    drop(persistent);
    let hz_ka_hs = handle_ka.tls_handshakes();
    assert_eq!(hz_ka_hs, 1);

    hz_close_lat.sort();
    hz_ka_lat.sort();
    let hz_p50_before = hz_close_lat[HEALTHZ_BURST / 2];
    let hz_p95_before = hz_close_lat[(HEALTHZ_BURST * 95) / 100];
    let hz_p50_after = hz_ka_lat[HEALTHZ_BURST / 2];
    let hz_p95_after = hz_ka_lat[(HEALTHZ_BURST * 95) / 100];
    eprintln!(
        "100-req /healthz burst: one-shot p50={hz_p50_before:?} p95={hz_p95_before:?} handshakes={hz_close_hs} | \
         keep-alive p50={hz_p50_after:?} p95={hz_p95_after:?} handshakes={hz_ka_hs}"
    );
    assert!(
        hz_p50_after < hz_p50_before && hz_p95_after < hz_p95_before,
        "expected keep-alive /healthz p50/p95 ({hz_p50_after:?}/{hz_p95_after:?}) < one-shot ({hz_p50_before:?}/{hz_p95_before:?})"
    );

    // 2. 50-request admin_client burst on identical fresh appliances.
    const ADMIN_BURST: usize = 50;
    let cfg_close = RemoteAdminClientConfig {
        admin_endpoint: format!("https://{addr_close}"),
        ca_cert_file: Some(ca_path_close),
        operator_credentials_file: None,
        admin_token: Some(bench_tok.to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let mut admin_close_lat = Vec::with_capacity(ADMIN_BURST);
    for _ in 0..ADMIN_BURST {
        let t0 = Instant::now();
        let _ = remote_export_audit(&cfg_close, None).expect("one-shot admin export");
        admin_close_lat.push(t0.elapsed());
    }
    let admin_close_hs = handle_close.tls_handshakes() - hz_close_hs;
    assert_eq!(admin_close_hs, ADMIN_BURST);

    let cfg_ka = RemoteAdminClientConfig {
        admin_endpoint: format!("https://{addr_ka}"),
        ca_cert_file: Some(ca_path_ka),
        operator_credentials_file: None,
        admin_token: Some(bench_tok.to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let mut admin_ka_lat = Vec::with_capacity(ADMIN_BURST);
    for _ in 0..ADMIN_BURST {
        let t0 = Instant::now();
        let _ = remote_export_audit(&cfg_ka, None).expect("pooled admin export");
        admin_ka_lat.push(t0.elapsed());
    }
    let admin_ka_hs = handle_ka.tls_handshakes() - hz_ka_hs;
    assert_eq!(
        admin_ka_hs, 1,
        "50-request admin_client burst must perform exactly 1 TLS handshake"
    );

    admin_close_lat.sort();
    admin_ka_lat.sort();
    let adm_p50_before = admin_close_lat[ADMIN_BURST / 2];
    let adm_p95_before = admin_close_lat[(ADMIN_BURST * 95) / 100];
    let adm_p50_after = admin_ka_lat[ADMIN_BURST / 2];
    let adm_p95_after = admin_ka_lat[(ADMIN_BURST * 95) / 100];
    eprintln!(
        "50-req admin_client burst: one-shot p50={adm_p50_before:?} p95={adm_p95_before:?} handshakes={admin_close_hs} | \
         pooled keep-alive p50={adm_p50_after:?} p95={adm_p95_after:?} handshakes={admin_ka_hs}"
    );
    assert!(
        adm_p50_after < adm_p50_before && adm_p95_after < adm_p95_before,
        "expected pooled admin_client p50/p95 ({adm_p50_after:?}/{adm_p95_after:?}) < one-shot ({adm_p50_before:?}/{adm_p95_before:?})"
    );

    handle_close.shutdown();
    handle_ka.shutdown();
    let _ = fs::remove_dir_all(&dir_close);
    let _ = fs::remove_dir_all(&dir_ka);
}
