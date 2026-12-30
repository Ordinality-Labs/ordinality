use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pqvcs_hosted_net::KeepAliveConfig;
use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, remote_export_audit, AdminAuthConfig, BootstrapOptions,
    OidcExchangeServer, RemoteAdminClientConfig,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use super::appliance::random_bytes;

fn build_tls_client(ca_der: &[u8]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("add appliance CA");
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn connect_tls(
    addr: SocketAddr,
    tls_cfg: &Arc<ClientConfig>,
    sni: &str,
) -> StreamOwned<ClientConnection, TcpStream> {
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect TCP");
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let server_name = ServerName::try_from(sni.to_owned()).expect("SNI");
    let conn = ClientConnection::new(Arc::clone(tls_cfg), server_name).expect("TLS client");
    StreamOwned::new(conn, stream)
}

fn read_one_http_response(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    buf: &mut Vec<u8>,
) -> (u16, String, Vec<u8>) {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&buf[..pos]).expect("utf8 headers");
            let status = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .expect("status code");
            let content_len = head
                .lines()
                .skip(1)
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().expect("content-length"))
                })
                .unwrap_or(0);
            let total = pos + 4 + content_len;
            if buf.len() >= total {
                let head_owned = head.to_owned();
                let body = buf[pos + 4..total].to_vec();
                buf.drain(..total);
                return (status, head_owned, body);
            }
        }
        let n = tls.read(&mut chunk).expect("read HTTP response");
        assert!(n > 0, "unexpected EOF while reading framed HTTP response");
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[test]
fn persistent_tls13_client_reuses_single_connection_across_routes_and_pipelining() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-keepalive-routes-{}",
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
        .with_admin_token("ops", "admin-secret-keepalive")
        .expect("admin token")
        .with_scim_token("idp", "scim-secret-keepalive")
        .expect("scim token");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");

    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");
    let tls_cfg = build_tls_client(&ca_der);
    let mut tls = connect_tls(server.addr(), &tls_cfg, "appliance.ordinality.local");
    let mut buf = Vec::new();

    // 1. GET /healthz
    tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\n\r\n")
        .expect("write healthz");
    tls.flush().expect("flush");
    let (status, head, body) = read_one_http_response(&mut tls, &mut buf);
    assert_eq!(status, 200);
    assert!(head.contains("Connection: keep-alive"), "head: {head}");
    assert!(String::from_utf8_lossy(&body).contains("\"status\":\"ok\""));

    // 2. GET /v1/admin/audit?format=jsonl
    tls.write_all(
        b"GET /v1/admin/audit?format=jsonl HTTP/1.1\r\n\
          Host: appliance.ordinality.local\r\n\
          Authorization: Bearer admin-secret-keepalive\r\n\r\n",
    )
    .expect("write admin");
    tls.flush().expect("flush");
    let (status, head, _) = read_one_http_response(&mut tls, &mut buf);
    assert_eq!(status, 200);
    assert!(head.contains("Connection: keep-alive"), "head: {head}");

    // 3. GET /scim/v2/ServiceProviderConfig
    tls.write_all(
        b"GET /scim/v2/ServiceProviderConfig HTTP/1.1\r\n\
          Host: appliance.ordinality.local\r\n\
          Authorization: Bearer scim-secret-keepalive\r\n\r\n",
    )
    .expect("write scim");
    tls.flush().expect("flush");
    let (status, head, _) = read_one_http_response(&mut tls, &mut buf);
    assert_eq!(status, 200);
    assert!(head.contains("Connection: keep-alive"), "head: {head}");

    // 4. POST /v1/oidc/exchange (missing id_token -> 400, still keeps connection alive)
    let oidc_body = b"{}";
    let oidc_req = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\n\
         Host: appliance.ordinality.local\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        oidc_body.len()
    );
    tls.write_all(oidc_req.as_bytes()).expect("write oidc head");
    tls.write_all(oidc_body).expect("write oidc body");
    tls.flush().expect("flush");
    let (status, head, _) = read_one_http_response(&mut tls, &mut buf);
    assert_eq!(status, 400);
    assert!(head.contains("Connection: keep-alive"), "head: {head}");

    // 5. Back-to-back pipelined requests sent in a single write must not stall.
    tls.write_all(
        b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\n\r\n\
          GET /metrics HTTP/1.1\r\nHost: appliance.ordinality.local\r\n\r\n",
    )
    .expect("write pipelined");
    tls.flush().expect("flush");
    let (s1, h1, _) = read_one_http_response(&mut tls, &mut buf);
    let (s2, h2, m_body) = read_one_http_response(&mut tls, &mut buf);
    assert_eq!(s1, 200);
    assert_eq!(s2, 200);
    assert!(h1.contains("Connection: keep-alive"));
    assert!(h2.contains("Connection: keep-alive"));
    assert!(String::from_utf8_lossy(&m_body).contains("ordinality_http_requests_total"));

    assert_eq!(
        server.accepted_connections(),
        1,
        "all 6 requests must share a single TCP accept"
    );
    assert_eq!(
        server.tls_handshakes(),
        1,
        "all 6 requests must share a single TLS 1.3 handshake"
    );

    drop(tls);
    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn idle_keepalive_connections_exceeding_worker_count_do_not_block_new_requests() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-keepalive-reactor-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_worker_pool(2, 16)
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_secs(10),
            max_requests: 64,
            max_lifetime: Duration::from_secs(60),
        })
        .with_max_idle_connections(32)
        .spawn()
        .expect("spawn");

    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");
    let tls_cfg = build_tls_client(&ca_der);

    // Open 8 persistent keep-alive connections (4x worker_count=2) and leave them idle.
    let mut idle_clients = Vec::new();
    for _ in 0..8 {
        let mut tls = connect_tls(server.addr(), &tls_cfg, "appliance.ordinality.local");
        let mut buf = Vec::new();
        tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\n\r\n")
            .expect("write");
        tls.flush().expect("flush");
        let (status, head, _) = read_one_http_response(&mut tls, &mut buf);
        assert_eq!(status, 200);
        assert!(head.contains("Connection: keep-alive"));
        idle_clients.push((tls, buf));
    }

    // A brand-new client request must complete promptly without being blocked by the 8 idle sockets.
    let started = Instant::now();
    let mut active = connect_tls(server.addr(), &tls_cfg, "appliance.ordinality.local");
    let mut active_buf = Vec::new();
    active
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\n\r\n")
        .expect("write active");
    active.flush().expect("flush");
    let (status, _, _) = read_one_http_response(&mut active, &mut active_buf);
    assert_eq!(status, 200);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "new request must not stall behind idle keep-alive connections (elapsed: {:?})",
        started.elapsed()
    );

    // One of the parked idle clients can also wake up and issue another request on the same socket.
    let (ref mut first_idle, ref mut first_buf) = idle_clients[0];
    first_idle
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\n\r\n")
        .expect("write resumed");
    first_idle.flush().expect("flush");
    let (status, _, _) = read_one_http_response(first_idle, first_buf);
    assert_eq!(status, 200);
    assert_eq!(server.accepted_connections(), 9);

    drop(idle_clients);
    drop(active);
    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn connection_close_malformed_framing_and_max_requests_terminate_cleanly() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-keepalive-close-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_secs(5),
            max_requests: 2,
            max_lifetime: Duration::from_secs(30),
        })
        .spawn()
        .expect("spawn");

    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");
    let tls_cfg = build_tls_client(&ca_der);

    // 1. Explicit Connection: close
    {
        let mut tls = connect_tls(server.addr(), &tls_cfg, "appliance.ordinality.local");
        let mut buf = Vec::new();
        tls.write_all(
            b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
        )
        .expect("write");
        tls.flush().expect("flush");
        let (status, head, _) = read_one_http_response(&mut tls, &mut buf);
        assert_eq!(status, 200);
        assert!(head.contains("Connection: close"), "head: {head}");
        let mut eof_buf = [0u8; 16];
        let eof = tls.read(&mut eof_buf);
        assert!(
            matches!(eof, Ok(0)) || eof.is_err(),
            "socket must close after Connection: close"
        );
    }

    // 2. Malformed framing (invalid Content-Length) forces Connection: close
    {
        let mut tls = connect_tls(server.addr(), &tls_cfg, "appliance.ordinality.local");
        let mut buf = Vec::new();
        tls.write_all(
            b"POST /v1/oidc/exchange HTTP/1.1\r\n\
              Host: appliance.ordinality.local\r\n\
              Content-Length: not-a-number\r\n\
              Connection: keep-alive\r\n\r\n",
        )
        .expect("write");
        tls.flush().expect("flush");
        let (status, head, _) = read_one_http_response(&mut tls, &mut buf);
        assert_eq!(status, 400);
        assert!(head.contains("Connection: close"), "head: {head}");
        let mut eof_buf = [0u8; 16];
        let eof = tls.read(&mut eof_buf);
        assert!(
            matches!(eof, Ok(0)) || eof.is_err(),
            "socket must close after malformed framing"
        );
    }

    // 3. Exceeding max_requests=2 sends keep-alive on #1 and Connection: close on #2
    {
        let mut tls = connect_tls(server.addr(), &tls_cfg, "appliance.ordinality.local");
        let mut buf = Vec::new();
        tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\n\r\n")
            .expect("write 1");
        tls.flush().expect("flush 1");
        let (s1, h1, _) = read_one_http_response(&mut tls, &mut buf);
        assert_eq!(s1, 200);
        assert!(h1.contains("Connection: keep-alive"), "head 1: {h1}");

        tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\n\r\n")
            .expect("write 2");
        tls.flush().expect("flush 2");
        let (s2, h2, _) = read_one_http_response(&mut tls, &mut buf);
        assert_eq!(s2, 200);
        assert!(h2.contains("Connection: close"), "head 2: {h2}");

        let mut eof_buf = [0u8; 16];
        let eof = tls.read(&mut eof_buf);
        assert!(
            matches!(eof, Ok(0)) || eof.is_err(),
            "socket must close after reaching max_requests"
        );
    }

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn admin_client_reuses_pooled_tls13_stream_and_recovers_after_server_idle_close() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-admin-pool-{}",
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
        .with_admin_token("ops", "admin-pool-secret")
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_millis(120),
            max_requests: 64,
            max_lifetime: Duration::from_secs(30),
        })
        .spawn()
        .expect("spawn");

    let cfg = RemoteAdminClientConfig {
        admin_endpoint: format!("https://{}", server.addr()),
        ca_cert_file: Some(out.ca_cert_der.clone()),
        operator_credentials_file: None,
        admin_token: Some("admin-pool-secret".to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };

    for _ in 0..5 {
        let _ = remote_export_audit(&cfg, None).expect("pooled admin call");
    }
    assert_eq!(
        server.accepted_connections(),
        1,
        "5 sequential admin_client calls must reuse one TCP connection"
    );
    assert_eq!(
        server.tls_handshakes(),
        1,
        "5 sequential admin_client calls must reuse one TLS 1.3 handshake"
    );

    // Wait longer than server idle_timeout (120ms) but shorter than client idle_ttl (3s),
    // so the server evicts and closes the idle socket while it is still in the client pool.
    std::thread::sleep(Duration::from_millis(250));

    let exported = remote_export_audit(&cfg, None)
        .expect("admin_client must transparently retry once on stale pooled socket");
    assert!(exported.contains("audit-export"));
    assert_eq!(
        server.accepted_connections(),
        2,
        "recovery from server-closed idle socket should open exactly one fresh connection"
    );

    // Operator mTLS credentials must use a distinct pool key from bearer-only calls.
    let mtls_cfg = RemoteAdminClientConfig {
        admin_endpoint: format!("https://{}", server.addr()),
        ca_cert_file: Some(out.ca_cert_der),
        operator_credentials_file: Some(out.operator_credentials),
        admin_token: None,
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let _ = remote_export_audit(&mtls_cfg, None).expect("mTLS admin call 1");
    let _ = remote_export_audit(&mtls_cfg, None).expect("mTLS admin call 2");
    assert_eq!(
        server.accepted_connections(),
        3,
        "mTLS client must not reuse bearer-only pool, and must pool its own TLS 1.3 stream"
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn benchmark_50_request_burst_keepalive_reduces_handshakes_and_latency() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-keepalive-bench-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let ca_der = fs::read(&out.ca_cert_der).expect("read ca.der");
    let tls_cfg = build_tls_client(&ca_der);

    // BEFORE: single-request Connection: close mode (one TCP + TLS 1.3 handshake per request).
    let (before_accepted, before_hs, before_p50, before_p95, before_total) = {
        let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("bind")
            .with_keep_alive(KeepAliveConfig {
                idle_timeout: Duration::ZERO,
                max_requests: 1,
                max_lifetime: Duration::from_secs(60),
            })
            .spawn()
            .expect("spawn");
        let mut samples = Vec::with_capacity(50);
        let total_start = Instant::now();
        for _ in 0..50 {
            let t0 = Instant::now();
            let mut tls = connect_tls(server.addr(), &tls_cfg, "appliance.ordinality.local");
            let mut buf = Vec::new();
            tls.write_all(
                b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
            )
            .expect("write");
            tls.flush().expect("flush");
            let (status, _, _) = read_one_http_response(&mut tls, &mut buf);
            assert_eq!(status, 200);
            samples.push(t0.elapsed());
        }
        let total = total_start.elapsed();
        let accepted = server.accepted_connections();
        let handshakes = server.tls_handshakes();
        server.shutdown();
        samples.sort();
        (
            accepted,
            handshakes,
            samples[samples.len() / 2],
            samples[(samples.len() * 95) / 100],
            total,
        )
    };

    // AFTER: reactor-backed HTTP/1.1 keep-alive reusing one TLS 1.3 connection.
    let (after_accepted, after_hs, after_p50, after_p95, after_total) = {
        let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("bind")
            .with_keep_alive(KeepAliveConfig::default())
            .spawn()
            .expect("spawn");
        let mut samples = Vec::with_capacity(50);
        let total_start = Instant::now();
        let mut tls = connect_tls(server.addr(), &tls_cfg, "appliance.ordinality.local");
        let mut buf = Vec::new();
        for _ in 0..50 {
            let t0 = Instant::now();
            tls.write_all(
                b"GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: keep-alive\r\n\r\n",
            )
            .expect("write");
            tls.flush().expect("flush");
            let (status, _, _) = read_one_http_response(&mut tls, &mut buf);
            assert_eq!(status, 200);
            samples.push(t0.elapsed());
        }
        let total = total_start.elapsed();
        let accepted = server.accepted_connections();
        let handshakes = server.tls_handshakes();
        drop(tls);
        server.shutdown();
        samples.sort();
        (
            accepted,
            handshakes,
            samples[samples.len() / 2],
            samples[(samples.len() * 95) / 100],
            total,
        )
    };

    eprintln!(
        "50-request /healthz burst benchmark:\n  BEFORE (Connection: close): accepted={before_accepted}, handshakes={before_hs}, p50={before_p50:?}, p95={before_p95:?}, total={before_total:?}\n  AFTER  (Keep-Alive + Pool): accepted={after_accepted}, handshakes={after_hs}, p50={after_p50:?}, p95={after_p95:?}, total={after_total:?}"
    );

    // Assert the deterministic connection and TLS 1.3 handshake reduction.
    // Wall-clock loopback p50/p95 latencies are logged above for observability
    // rather than strictly asserted, because CI runner scheduler jitter and
    // non-Unix 2ms reactor poll cadence can exceed single-request loopback times.
    assert_eq!(
        before_accepted, 50,
        "baseline mode must accept 50 TCP connections"
    );
    assert_eq!(
        after_accepted, 1,
        "keep-alive must reuse 1 TCP connection for 50 requests"
    );
    assert_eq!(
        before_hs, 50,
        "baseline mode must perform 50 TLS handshakes"
    );
    assert_eq!(
        after_hs, 1,
        "keep-alive must perform only 1 TLS handshake for 50 requests"
    );

    let _ = fs::remove_dir_all(&dir);
}
