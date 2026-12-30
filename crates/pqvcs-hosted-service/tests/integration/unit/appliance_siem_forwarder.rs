use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, BootstrapOptions, OidcExchangeServer, SiemPayloadFormat, SiemPushConfig,
    SiemPushForwarder,
};
use pqvcs_hosted_service::JsonlAuditExporter;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::Value;

use super::appliance::{random_bytes, tls13_http_request};

#[derive(Debug, Clone)]
struct ReceivedRequest {
    auth_header: Option<String>,
    connection_header: Option<String>,
    body: String,
}

type ResponderFn = Arc<dyn Fn(usize, &str) -> u16 + Send + Sync>;

struct MockSiemCollector {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    received: Arc<Mutex<Vec<ReceivedRequest>>>,
    attempts: Arc<AtomicUsize>,
    tls_connections: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockSiemCollector {
    fn spawn(cert_der: Vec<u8>, key_der: Vec<u8>, responder: ResponderFn) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert_der)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
                )
                .expect("server cert"),
        );
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        let addr = listener.local_addr().expect("addr");
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let received = Arc::new(Mutex::new(Vec::new()));
        let recv_clone = Arc::clone(&received);
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = Arc::clone(&attempts);
        let tls_connections = Arc::new(AtomicUsize::new(0));
        let tls_conns_clone = Arc::clone(&tls_connections);

        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_flag.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let Ok(conn) = ServerConnection::new(Arc::clone(&tls_cfg)) else {
                            continue;
                        };
                        let mut tls = StreamOwned::new(conn, stream);
                        let mut counted_conn = false;
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];

                        // Keep-alive loop: handle multiple HTTP/1.1 requests on one TLS 1.3 stream.
                        while !stop_flag.load(Ordering::SeqCst) {
                            let mut header_end;
                            let mut expected = None;
                            loop {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos);
                                    let head = std::str::from_utf8(&buf[..pos]).unwrap_or("");
                                    let cl = head
                                        .lines()
                                        .skip(1)
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.trim()
                                                .eq_ignore_ascii_case("content-length")
                                                .then(|| v.trim().parse::<usize>().ok())
                                                .flatten()
                                        })
                                        .unwrap_or(0);
                                    expected = Some(pos + 4 + cl);
                                    if buf.len() >= pos + 4 + cl {
                                        break;
                                    }
                                }
                                match tls.read(&mut chunk) {
                                    Ok(0) => {
                                        header_end = None;
                                        break;
                                    }
                                    Ok(n) => {
                                        if !counted_conn {
                                            tls_conns_clone.fetch_add(1, Ordering::SeqCst);
                                            counted_conn = true;
                                        }
                                        buf.extend_from_slice(&chunk[..n]);
                                    }
                                    Err(err)
                                        if matches!(
                                            err.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        if stop_flag.load(Ordering::SeqCst) {
                                            header_end = None;
                                            break;
                                        }
                                        continue;
                                    }
                                    Err(_) => {
                                        header_end = None;
                                        break;
                                    }
                                }
                            }

                            let (Some(pos), Some(exp)) = (header_end, expected) else {
                                break;
                            };
                            let head = std::str::from_utf8(&buf[..pos]).unwrap_or("").to_owned();
                            let body = String::from_utf8_lossy(&buf[pos + 4..exp]).into_owned();
                            buf.drain(..exp);

                            let auth = head.lines().skip(1).find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("authorization")
                                    .then(|| v.trim().to_owned())
                            });
                            let conn_hdr = head.lines().skip(1).find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("connection")
                                    .then(|| v.trim().to_owned())
                            });
                            let attempt = attempts_clone.fetch_add(1, Ordering::SeqCst);
                            let status = responder(attempt, &body);
                            let close = conn_hdr
                                .as_deref()
                                .is_some_and(|v| v.eq_ignore_ascii_case("close"));
                            let conn_resp = if close { "close" } else { "keep-alive" };

                            if (200..300).contains(&status) {
                                recv_clone.lock().expect("lock").push(ReceivedRequest {
                                    auth_header: auth,
                                    connection_header: conn_hdr,
                                    body,
                                });
                            }

                            let reason = match status {
                                200 => "OK",
                                400 => "Bad Request",
                                503 => "Service Unavailable",
                                _ => "Status",
                            };
                            let resp_body = if status == 200 {
                                "{\"text\":\"Success\",\"code\":0}"
                            } else {
                                "{\"text\":\"Error\"}"
                            };
                            let resp = format!(
                                "HTTP/1.1 {status} {reason}\r\n\
                                 Content-Type: application/json\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: {conn_resp}\r\n\r\n\
                                 {resp_body}",
                                resp_body.len()
                            );
                            if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                                break;
                            }
                            if close {
                                break;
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
            received,
            attempts,
            tls_connections,
            join: Some(join),
        }
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn tls13_http_request_with_headers(
    addr: SocketAddr,
    ca_der: &[u8],
    server_name: &str,
    request: &str,
) -> (u16, String, String) {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("add root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(
        Arc::new(tls_cfg),
        ServerName::try_from(server_name.to_owned()).expect("server name"),
    )
    .expect("client conn");
    let stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("write timeout");
    let mut tls = StreamOwned::new(conn, stream);
    tls.write_all(request.as_bytes()).expect("write");
    tls.flush().expect("flush");
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_owned(), body.to_owned())
}

#[test]
fn siem_splunk_hec_auto_format_keep_alive_retry_503_and_offset_resume() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-siem-push-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        service_identity: "127.0.0.1".to_owned(),
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let cert_der = fs::read(dir.join("tls").join("service.der")).expect("service.der");
    let key_der = fs::read(dir.join("tls").join("service.key.der")).expect("service.key.der");
    // Fail first 2 attempts with 503, then succeed.
    let collector = MockSiemCollector::spawn(
        cert_der,
        key_der,
        Arc::new(|attempt, _body| if attempt < 2 { 503 } else { 200 }),
    );

    let audit_path = dir.join("data/audit/siem-test-events.jsonl");
    let state_file = dir.join("data/audit/siem-offset.json");
    let exporter = JsonlAuditExporter::new(&audit_path);
    let scope = [0xABu8; 48];
    exporter
        .append_governance_event(
            1_750_000_001_000,
            "alice",
            &scope,
            "oidc-login",
            "host-accepted",
        )
        .expect("append 1");
    exporter
        .append_governance_event(
            1_750_000_002_000,
            "scim:okta:alice",
            &scope,
            "grant-revoke",
            "host-accepted",
        )
        .expect("append 2");

    // Path ends with /services/collector/event and payload_format is None -> auto-selects splunk_hec.
    let mut cfg = SiemPushConfig::new(
        audit_path.clone(),
        state_file.clone(),
        format!(
            "https://127.0.0.1:{}/services/collector/event",
            collector.addr.port()
        ),
    );
    cfg.auth_header = Some("Splunk test-hec-token".to_owned());
    cfg.ca_cert_file = Some(out.ca_cert_der.to_string_lossy().into_owned());
    cfg.poll_interval = Duration::from_millis(20);
    cfg.initial_backoff = Duration::from_millis(15);
    cfg.max_backoff = Duration::from_millis(60);

    let handle1 = SiemPushForwarder::spawn(cfg.clone()).expect("spawn forwarder 1");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !collector.received.lock().expect("lock").is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    // Append a 3rd record while forwarder #1 is still running to verify keep-alive TLS 1.3 reuse.
    exporter
        .append_governance_event(
            1_750_000_003_000,
            "mtls:operator",
            &scope,
            "repo-register",
            "host-accepted",
        )
        .expect("append 3");

    let deadline2 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline2 {
        let total_events: usize = collector
            .received
            .lock()
            .expect("lock")
            .iter()
            .map(|r| r.body.lines().count())
            .sum();
        if total_events >= 3 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let conns_during_run1 = collector.tls_connections.load(Ordering::SeqCst);
    handle1.shutdown();

    {
        let received = collector.received.lock().expect("lock");
        assert!(
            collector.attempts.load(Ordering::SeqCst) >= 4,
            "expected at least 2 failed 503 attempts + 2 successful deliveries"
        );
        assert_eq!(
            conns_during_run1, 1,
            "expected all requests in forwarder run 1 to reuse a single persistent TLS 1.3 connection"
        );
        assert!(
            received.len() >= 2,
            "expected at least 2 HTTP POST requests"
        );
        for req in received.iter() {
            assert_eq!(req.auth_header.as_deref(), Some("Splunk test-hec-token"));
            assert_eq!(
                req.connection_header.as_deref(),
                Some("keep-alive"),
                "expected Connection: keep-alive header"
            );
        }
        let all_envelopes: Vec<Value> = received
            .iter()
            .flat_map(|r| r.body.lines())
            .map(|l| serde_json::from_str::<Value>(l).expect("valid Splunk HEC JSON envelope"))
            .collect();
        assert_eq!(all_envelopes.len(), 3, "expected 3 Splunk HEC envelopes");
        for env in &all_envelopes {
            assert!(env.get("event").is_some(), "missing event field: {env}");
            assert!(
                env.get("time").and_then(Value::as_f64).is_some(),
                "missing time field"
            );
            assert!(
                env.get("host").and_then(Value::as_str).is_some(),
                "missing host field"
            );
            assert_eq!(env["source"].as_str(), Some("ordinality-appliance"));
            assert_eq!(env["sourcetype"].as_str(), Some("ordinality:audit"));
        }
        assert_eq!(all_envelopes[0]["event"]["revision"].as_u64(), Some(1));
        assert_eq!(
            all_envelopes[0]["event"]["action"].as_str(),
            Some("oidc-login")
        );
        assert_eq!(all_envelopes[1]["event"]["revision"].as_u64(), Some(2));
        assert_eq!(
            all_envelopes[1]["event"]["action"].as_str(),
            Some("grant-revoke")
        );
        assert_eq!(all_envelopes[2]["event"]["revision"].as_u64(), Some(3));
        assert_eq!(
            all_envelopes[2]["event"]["action"].as_str(),
            Some("repo-register")
        );
    }

    // Append a 4th record and restart forwarder #2 using the persisted offset state file.
    exporter
        .append_governance_event(
            1_750_000_004_000,
            "mtls:operator",
            &scope,
            "policy-publish",
            "host-accepted",
        )
        .expect("append 4");

    let handle2 = SiemPushForwarder::spawn(cfg).expect("spawn forwarder 2");
    let deadline3 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline3 {
        let total_events: usize = collector
            .received
            .lock()
            .expect("lock")
            .iter()
            .map(|r| r.body.lines().count())
            .sum();
        if total_events >= 4 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    handle2.shutdown();

    {
        let received = collector.received.lock().expect("lock");
        let all_envelopes: Vec<Value> = received
            .iter()
            .flat_map(|r| r.body.lines())
            .map(|l| serde_json::from_str::<Value>(l).expect("valid envelope"))
            .collect();
        assert_eq!(
            all_envelopes.len(),
            4,
            "restart must resume from saved offset without duplicating records 1..3"
        );
        assert_eq!(all_envelopes[3]["event"]["revision"].as_u64(), Some(4));
        assert_eq!(
            all_envelopes[3]["event"]["action"].as_str(),
            Some("policy-publish")
        );
    }

    collector.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn siem_http_400_routes_to_dead_letter_without_blocking_subsequent_records() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-siem-dlq-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        service_identity: "127.0.0.1".to_owned(),
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let cert_der = fs::read(dir.join("tls").join("service.der")).expect("service.der");
    let key_der = fs::read(dir.join("tls").join("service.key.der")).expect("service.key.der");
    let collector = MockSiemCollector::spawn(
        cert_der,
        key_der,
        Arc::new(|_attempt, body| {
            if body.contains("rejected-action") {
                400
            } else {
                200
            }
        }),
    );

    let audit_path = dir.join("data/audit/siem-dlq-events.jsonl");
    let state_file = dir.join("data/audit/siem-dlq-offset.json");
    let dlq_path = dir.join("data/audit/siem-dead-letter.jsonl");
    let exporter = JsonlAuditExporter::new(&audit_path);
    let scope = [0xCDu8; 48];
    exporter
        .append_governance_event(
            1_750_000_010_000,
            "alice",
            &scope,
            "rejected-action",
            "host-accepted",
        )
        .expect("append bad");
    exporter
        .append_governance_event(
            1_750_000_011_000,
            "bob",
            &scope,
            "accepted-action",
            "host-accepted",
        )
        .expect("append good");

    let mut cfg = SiemPushConfig::new(
        audit_path,
        state_file,
        format!(
            "https://127.0.0.1:{}/services/collector/event",
            collector.addr.port()
        ),
    );
    cfg.auth_header = Some("Splunk super-secret-token-never-log".to_owned());
    cfg.ca_cert_file = Some(out.ca_cert_der.to_string_lossy().into_owned());
    cfg.dead_letter_path = Some(dlq_path.clone());
    cfg.poll_interval = Duration::from_millis(20);
    cfg.initial_backoff = Duration::from_millis(10);

    let handle = SiemPushForwarder::spawn(cfg).expect("spawn forwarder");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !collector.received.lock().expect("lock").is_empty() && dlq_path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    handle.shutdown();

    {
        let received = collector.received.lock().expect("lock");
        assert_eq!(
            received.len(),
            1,
            "good record must be delivered despite prior 400"
        );
        let env: Value = serde_json::from_str(&received[0].body).expect("json");
        assert_eq!(env["event"]["action"].as_str(), Some("accepted-action"));
    }

    let dlq_text = fs::read_to_string(&dlq_path).expect("read dead-letter file");
    assert!(
        !dlq_text.contains("super-secret-token-never-log"),
        "dead-letter file must never contain Authorization credentials"
    );
    let dlq_lines: Vec<Value> = dlq_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("dlq json"))
        .collect();
    assert_eq!(dlq_lines.len(), 1, "expected 1 dead-letter entry");
    assert_eq!(dlq_lines[0]["http_status"].as_u64(), Some(400));
    assert!(
        dlq_lines[0]["record"]
            .as_str()
            .is_some_and(|r| r.contains("rejected-action")),
        "dead-letter entry must include rejected record"
    );

    collector.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn siem_invalid_config_fails_oidc_server_startup() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-siem-invalid-{}",
        hex::encode(random_bytes::<8>())
    ));
    let _out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    // 1. Invalid sink URL must fail OidcExchangeServer::spawn().
    let bad_url_cfg = SiemPushConfig::new(
        dir.join("data/audit/events.jsonl"),
        dir.join("data/audit/offset.json"),
        "http://insecure.example.com/events".to_owned(),
    );
    let err = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_siem_push(bad_url_cfg)
        .spawn()
        .err()
        .expect("invalid SIEM URL must fail server startup");
    assert!(
        err.contains("https://") || err.contains("SIEM"),
        "unexpected startup error: {err}"
    );

    // 2. Unreadable CA cert file must fail OidcExchangeServer::spawn().
    let mut bad_ca_cfg = SiemPushConfig::new(
        dir.join("data/audit/events.jsonl"),
        dir.join("data/audit/offset.json"),
        "https://127.0.0.1:9443/services/collector/event".to_owned(),
    );
    bad_ca_cfg.ca_cert_file = Some(
        dir.join("does-not-exist-ca.pem")
            .to_string_lossy()
            .into_owned(),
    );
    let ca_err = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_siem_push(bad_ca_cfg)
        .spawn()
        .err()
        .expect("unreadable SIEM CA cert must fail server startup");
    assert!(
        !ca_err.is_empty(),
        "expected non-empty error for unreadable CA cert"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_server_metrics_and_deep_readyz_reflect_dependencies() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-siem-obs-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        service_identity: "127.0.0.1".to_owned(),
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let cert_der = fs::read(dir.join("tls").join("service.der")).expect("service.der");
    let key_der = fs::read(dir.join("tls").join("service.key.der")).expect("service.key.der");
    let collector = MockSiemCollector::spawn(
        cert_der,
        key_der,
        Arc::new(|_attempt, body| {
            if body.contains("bad-metric") {
                400
            } else {
                200
            }
        }),
    );

    // Local TCP listener simulating a reachable PostgreSQL server.
    let mock_pg = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind mock pg");
    let pg_port = mock_pg.local_addr().expect("pg addr").port();

    let exporter = JsonlAuditExporter::new(&out.audit_jsonl_path);
    let scope = [0xEFu8; 48];
    exporter
        .append_governance_event(
            1_750_000_020_000,
            "alice",
            &scope,
            "ok-metric",
            "host-accepted",
        )
        .expect("append ok");
    exporter
        .append_governance_event(
            1_750_000_021_000,
            "bob",
            &scope,
            "bad-metric",
            "host-accepted",
        )
        .expect("append bad");

    let mut siem_cfg = SiemPushConfig::new(
        out.audit_jsonl_path.clone(),
        dir.join("data/audit/siem-offset.json"),
        format!("https://127.0.0.1:{}/events", collector.addr.port()),
    );
    siem_cfg.payload_format = Some(SiemPayloadFormat::Datadog);
    siem_cfg.ca_cert_file = Some(out.ca_cert_der.to_string_lossy().into_owned());
    siem_cfg.poll_interval = Duration::from_millis(20);
    siem_cfg.initial_backoff = Duration::from_millis(10);

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_siem_push(siem_cfg)
        .with_postgres_url(format!(
            "postgres://ord:topsecret@127.0.0.1:{pg_port}/ordinality"
        ))
        .with_readyz_cache_ttl(Duration::ZERO)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // Wait for SIEM forwarder to process both events (1 delivered, 1 dead-lettered)
    // and publish zero byte lag after advancing the durable offset.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !collector.received.lock().expect("lock").is_empty()
            && dir.join("data/audit/siem-dead-letter.jsonl").exists()
        {
            let (st, body) = tls13_http_request(
                server.addr(),
                &ca_der,
                "127.0.0.1",
                "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            );
            if st == 200
                && body.contains("ordinality_siem_delivered_records_total 1")
                && body.contains("ordinality_siem_dead_letter_records_total 1")
                && body.contains("ordinality_siem_byte_lag_bytes 0")
            {
                break;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }

    // Verify Datadog payload formatting.
    {
        let received = collector.received.lock().expect("lock");
        assert_eq!(received.len(), 1);
        let dd: Value = serde_json::from_str(&received[0].body).expect("datadog json");
        assert_eq!(dd["ddsource"].as_str(), Some("ordinality-appliance"));
        assert_eq!(dd["service"].as_str(), Some("pqvcs-audit"));
        assert_eq!(dd["message"]["action"].as_str(), Some("ok-metric"));
    }

    // 1. /readyz returns 200 when license, mock Postgres, and SIEM forwarder are healthy.
    let (rz_status, rz_body) = tls13_http_request(
        server.addr(),
        &ca_der,
        "127.0.0.1",
        "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(rz_status, 200, "expected healthy /readyz: {rz_body}");
    let rz_json: Value = serde_json::from_str(&rz_body).expect("readyz json");
    assert_eq!(rz_json["status"].as_str(), Some("ready"));
    assert_eq!(rz_json["checks"]["license"]["status"].as_str(), Some("ok"));
    assert_eq!(rz_json["checks"]["postgres"]["status"].as_str(), Some("ok"));
    assert_eq!(
        rz_json["checks"]["siem_forwarder"]["status"].as_str(),
        Some("ok")
    );

    // 2. /metrics returns text/plain; version=0.0.4 with Prometheus families.
    let (m_status, m_headers, m_body) = tls13_http_request_with_headers(
        server.addr(),
        &ca_der,
        "127.0.0.1",
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(m_status, 200);
    assert!(
        m_headers
            .to_ascii_lowercase()
            .contains("content-type: text/plain; version=0.0.4"),
        "missing Prometheus content-type header: {m_headers}"
    );
    assert!(m_body.contains("ordinality_siem_delivered_records_total 1"));
    assert!(m_body.contains("ordinality_siem_dead_letter_records_total 1"));
    assert!(m_body.contains("ordinality_siem_byte_lag_bytes 0"));
    assert!(m_body.contains("ordinality_siem_forwarder_up 1"));
    assert!(
        m_body.contains("ordinality_http_requests_total{route=\"readyz\",status_class=\"2xx\"} 1")
    );

    // 3. Stopping the SIEM forwarder thread causes /readyz -> 503 while /healthz remains 200.
    server.stop_siem_forwarder();
    let stop_deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_down = false;
    while Instant::now() < stop_deadline {
        let (st, body) = tls13_http_request(
            server.addr(),
            &ca_der,
            "127.0.0.1",
            "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        if st == 503 && body.contains("\"down\"") {
            saw_down = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(saw_down, "expected /readyz 503 when SIEM forwarder exited");

    let (hz_status, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "127.0.0.1",
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(
        hz_status, 200,
        "/healthz must remain 200 when SIEM forwarder exits"
    );

    // 4. Closing mock Postgres + removing license causes /readyz -> 503 with both diagnostics, no password leak.
    drop(mock_pg);
    fs::remove_file(&out.license_file).expect("remove license");
    let (fail_status, fail_body) = tls13_http_request(
        server.addr(),
        &ca_der,
        "127.0.0.1",
        "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(fail_status, 503);
    assert!(
        !fail_body.contains("topsecret"),
        "/readyz must never leak PostgreSQL credentials"
    );
    let fail_json: Value = serde_json::from_str(&fail_body).expect("fail readyz json");
    assert_eq!(fail_json["status"].as_str(), Some("not_ready"));
    assert_eq!(
        fail_json["checks"]["license"]["status"].as_str(),
        Some("error")
    );
    assert_eq!(
        fail_json["checks"]["postgres"]["status"].as_str(),
        Some("unreachable")
    );

    server.shutdown();
    collector.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn siem_collector_outage_does_not_block_https_requests() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-siem-outage-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    // Reserve a closed localhost port to simulate an unreachable SIEM collector.
    let closed_port = {
        let l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        l.local_addr().expect("addr").port()
    };
    let mut siem_cfg = SiemPushConfig::new(
        out.audit_jsonl_path.clone(),
        dir.join("data/audit/siem-offset.json"),
        format!("https://127.0.0.1:{closed_port}/events"),
    );
    siem_cfg.ca_cert_file = Some(out.ca_cert_der.to_string_lossy().into_owned());
    siem_cfg.poll_interval = Duration::from_millis(25);
    siem_cfg.initial_backoff = Duration::from_millis(25);
    siem_cfg.max_backoff = Duration::from_millis(100);
    siem_cfg.request_timeout = Duration::from_millis(200);

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_siem_push(siem_cfg)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // Health check must complete promptly even while the SIEM forwarder is retrying an unreachable sink.
    let start = Instant::now();
    let (status, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /healthz HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "SIEM outage must never block HTTPS request handling"
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
