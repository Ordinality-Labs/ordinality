use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, BootstrapOptions, OidcExchangeServer, SiemPushConfig, SiemPushForwarder,
};
use pqvcs_hosted_service::JsonlAuditExporter;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::Value;

use super::appliance::{random_bytes, tls13_http_request};

type ReceivedRecords = Arc<Mutex<Vec<(Option<String>, String)>>>;

struct MockSiemCollector {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    received: ReceivedRecords,
    attempts: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockSiemCollector {
    fn spawn(cert_der: Vec<u8>, key_der: Vec<u8>, fail_first_n: usize) -> Self {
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

        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let Ok(conn) = ServerConnection::new(Arc::clone(&tls_cfg)) else {
                            continue;
                        };
                        let mut tls = StreamOwned::new(conn, stream);
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let mut header_end = None;
                        let mut expected = None;
                        loop {
                            match tls.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&chunk[..n]);
                                    if header_end.is_none()
                                        && let Some(pos) =
                                            buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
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
                                    }
                                    if let Some(exp) = expected
                                        && buf.len() >= exp
                                    {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }

                        let attempt = attempts_clone.fetch_add(1, Ordering::SeqCst);
                        if attempt < fail_first_n {
                            let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.flush();
                            continue;
                        }

                        if let Some(pos) = header_end {
                            let head = std::str::from_utf8(&buf[..pos]).unwrap_or("");
                            let auth = head.lines().skip(1).find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("authorization")
                                    .then(|| v.trim().to_owned())
                            });
                            let body = String::from_utf8_lossy(&buf[pos + 4..]).into_owned();
                            recv_clone.lock().expect("lock").push((auth, body));
                        }
                        let resp =
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                        let _ = tls.write_all(resp.as_bytes());
                        let _ = tls.flush();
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

#[test]
fn siem_push_forwarder_delivers_retries_transient_5xx_and_resumes_from_saved_offset() {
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
    let collector = MockSiemCollector::spawn(cert_der, key_der, 2);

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

    // Start forwarder #1: must retry 2 transient 503s, then deliver both records.
    let handle1 = SiemPushForwarder::spawn(cfg.clone()).expect("spawn forwarder 1");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if collector.received.lock().expect("lock").len() >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    handle1.shutdown();

    {
        let received = collector.received.lock().expect("lock");
        assert_eq!(received.len(), 2, "expected 2 delivered records");
        assert!(
            collector.attempts.load(Ordering::SeqCst) >= 4,
            "expected at least 2 failed 503 attempts + 2 successful deliveries"
        );
        assert_eq!(received[0].0.as_deref(), Some("Splunk test-hec-token"));
        let r0: Value = serde_json::from_str(&received[0].1).expect("json 0");
        let r1: Value = serde_json::from_str(&received[1].1).expect("json 1");
        assert_eq!(r0["revision"].as_u64(), Some(1));
        assert_eq!(r0["action"].as_str(), Some("oidc-login"));
        assert_eq!(r1["revision"].as_u64(), Some(2));
        assert_eq!(r1["action"].as_str(), Some("grant-revoke"));
    }

    // Append a 3rd record and restart forwarder #2 using the persisted offset state file.
    exporter
        .append_governance_event(
            1_750_000_003_000,
            "mtls:operator",
            &scope,
            "repo-register",
            "host-accepted",
        )
        .expect("append 3");

    let handle2 = SiemPushForwarder::spawn(cfg).expect("spawn forwarder 2");
    let deadline2 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline2 {
        if collector.received.lock().expect("lock").len() >= 3 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    handle2.shutdown();

    {
        let received = collector.received.lock().expect("lock");
        assert_eq!(
            received.len(),
            3,
            "restart must resume from saved offset without duplicating records 1 and 2"
        );
        let r2: Value = serde_json::from_str(&received[2].1).expect("json 2");
        assert_eq!(r2["revision"].as_u64(), Some(3));
        assert_eq!(r2["action"].as_str(), Some("repo-register"));
    }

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
