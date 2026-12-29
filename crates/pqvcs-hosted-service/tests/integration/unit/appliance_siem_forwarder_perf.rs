use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, BootstrapOptions, SiemPayloadFormat, SiemPushConfig, SiemPushForwarder,
};
use pqvcs_hosted_service::JsonlAuditExporter;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::Value;

use super::appliance::random_bytes;

type ReceivedRecords = Arc<Mutex<Vec<(Option<String>, String)>>>;

#[derive(Clone, Copy)]
enum CollectorMode {
    KeepAliveContentLength,
    ResilienceSequence,
}

struct KeepAliveSiemCollector {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    received: ReceivedRecords,
    handshakes: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl KeepAliveSiemCollector {
    fn spawn(cert_der: Vec<u8>, key_der: Vec<u8>, mode: CollectorMode) -> Self {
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
        let handshakes = Arc::new(AtomicUsize::new(0));
        let handshakes_clone = Arc::clone(&handshakes);

        let join = thread::spawn(move || {
            let mut total_served: usize = 0;
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_flag.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let Ok(conn) = ServerConnection::new(Arc::clone(&tls_cfg)) else {
                            continue;
                        };
                        let mut reader = BufReader::new(StreamOwned::new(conn, stream));
                        let mut counted_handshake = false;

                        while !stop_flag.load(Ordering::SeqCst) {
                            match read_http_request(&mut reader, &stop_flag) {
                                RequestRead::Request { auth, body } => {
                                    if !counted_handshake {
                                        handshakes_clone.fetch_add(1, Ordering::SeqCst);
                                        counted_handshake = true;
                                    }
                                    total_served += 1;
                                    recv_clone.lock().expect("lock").push((auth, body));

                                    let (resp, close_socket) = match mode {
                                        CollectorMode::KeepAliveContentLength => (
                                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                                            false,
                                        ),
                                        CollectorMode::ResilienceSequence => match total_served {
                                            // Records 1..=5: chunked keep-alive on single connection.
                                            1..=5 => (
                                                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                                                false,
                                            ),
                                            // Record 6: reply keep-alive, then drop socket to simulate idle close.
                                            6 => (
                                                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                                                true,
                                            ),
                                            // Record 8: explicitly signal Connection: close.
                                            8 => (
                                                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                                true,
                                            ),
                                            _ => (
                                                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                                                false,
                                            ),
                                        },
                                    };

                                    let stream = reader.get_mut();
                                    if stream.write_all(resp.as_bytes()).is_err()
                                        || stream.flush().is_err()
                                    {
                                        break;
                                    }
                                    if close_socket {
                                        break;
                                    }
                                }
                                RequestRead::Closed => break,
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            received,
            handshakes,
            join: Some(join),
        }
    }

    fn handshakes(&self) -> usize {
        self.handshakes.load(Ordering::SeqCst)
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

enum RequestRead {
    Request { auth: Option<String>, body: String },
    Closed,
}

fn read_http_request<R: BufRead>(reader: &mut R, stop: &AtomicBool) -> RequestRead {
    let mut line = String::new();
    // Read request line, retrying on short read timeouts so shutdown stays prompt.
    loop {
        if stop.load(Ordering::SeqCst) {
            return RequestRead::Closed;
        }
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return RequestRead::Closed,
            Ok(_) => break,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return RequestRead::Closed,
        }
    }

    let mut content_length: usize = 0;
    let mut auth: Option<String> = None;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return RequestRead::Closed,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse::<usize>().unwrap_or(0);
                    } else if k.trim().eq_ignore_ascii_case("authorization") {
                        auth = Some(v.trim().to_owned());
                    }
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if stop.load(Ordering::SeqCst) {
                    return RequestRead::Closed;
                }
            }
            Err(_) => return RequestRead::Closed,
        }
    }

    let mut body = vec![0u8; content_length];
    let mut read_so_far = 0usize;
    while read_so_far < content_length {
        match reader.read(&mut body[read_so_far..]) {
            Ok(0) => return RequestRead::Closed,
            Ok(n) => read_so_far += n,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if stop.load(Ordering::SeqCst) {
                    return RequestRead::Closed;
                }
            }
            Err(_) => return RequestRead::Closed,
        }
    }

    RequestRead::Request {
        auth,
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

struct SyslogTlsCollector {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    received: Arc<Mutex<Vec<String>>>,
    handshakes: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl SyslogTlsCollector {
    fn spawn(cert_der: Vec<u8>, key_der: Vec<u8>) -> Self {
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
        let handshakes = Arc::new(AtomicUsize::new(0));
        let handshakes_clone = Arc::clone(&handshakes);

        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_flag.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                        let Ok(conn) = ServerConnection::new(Arc::clone(&tls_cfg)) else {
                            continue;
                        };
                        let mut reader = BufReader::new(StreamOwned::new(conn, stream));
                        let mut counted_handshake = false;

                        while !stop_flag.load(Ordering::SeqCst) {
                            let mut len_buf = Vec::new();
                            let read_len = loop {
                                if stop_flag.load(Ordering::SeqCst) {
                                    break false;
                                }
                                match reader.read_until(b' ', &mut len_buf) {
                                    Ok(0) => break false,
                                    Ok(_) => break true,
                                    Err(err)
                                        if matches!(
                                            err.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break false,
                                }
                            };
                            if !read_len || len_buf.last() != Some(&b' ') {
                                break;
                            }
                            if !counted_handshake {
                                handshakes_clone.fetch_add(1, Ordering::SeqCst);
                                counted_handshake = true;
                            }
                            len_buf.pop();
                            let Ok(len_str) = std::str::from_utf8(&len_buf) else {
                                break;
                            };
                            let Ok(frame_len) = len_str.parse::<usize>() else {
                                break;
                            };
                            let mut body = vec![0u8; frame_len];
                            let mut got = 0usize;
                            while got < frame_len {
                                match reader.read(&mut body[got..]) {
                                    Ok(0) => break,
                                    Ok(n) => got += n,
                                    Err(err)
                                        if matches!(
                                            err.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        if stop_flag.load(Ordering::SeqCst) {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            if got < frame_len {
                                break;
                            }
                            recv_clone
                                .lock()
                                .expect("lock")
                                .push(String::from_utf8_lossy(&body).into_owned());
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            received,
            handshakes,
            join: Some(join),
        }
    }

    fn handshakes(&self) -> usize {
        self.handshakes.load(Ordering::SeqCst)
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn bootstrap_test_appliance(prefix: &str) -> (std::path::PathBuf, Vec<u8>, Vec<u8>, String) {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(random_bytes::<8>())));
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
    let ca_file = out.ca_cert_der.to_string_lossy().into_owned();
    (dir, cert_der, key_der, ca_file)
}

fn read_state_json(state_file: &Path) -> Value {
    let bytes = fs::read(state_file).expect("read state file");
    serde_json::from_slice(&bytes).expect("parse state json")
}

fn wait_for_state_offset(state_file: &Path, expected: u64, timeout: Duration) -> Option<u64> {
    let deadline = Instant::now() + timeout;
    let mut last = None;
    while Instant::now() < deadline {
        if let Ok(bytes) = fs::read(state_file)
            && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
        {
            last = val["byte_offset"].as_u64();
            if last == Some(expected) {
                return last;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    last
}

fn wait_for_count<T>(items: &Arc<Mutex<Vec<T>>>, expected: usize, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if items.lock().expect("lock").len() >= expected {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn siem_https_keep_alive_1000_record_burst_reuses_single_tls_handshake_and_batches_checkpoints() {
    const TOTAL_RECORDS: usize = 1_000;
    let (dir, cert_der, key_der, ca_file) = bootstrap_test_appliance("pqvcs-siem-bench-https");
    let collector =
        KeepAliveSiemCollector::spawn(cert_der, key_der, CollectorMode::KeepAliveContentLength);

    let audit_path = dir.join("data/audit/bench-https-events.jsonl");
    let state_file = dir.join("data/audit/bench-https-offset.json");
    let exporter = JsonlAuditExporter::new(&audit_path);
    let scope = [0xCDu8; 48];
    for idx in 0..TOTAL_RECORDS {
        exporter
            .append_governance_event(
                1_750_000_000_000 + idx as u64,
                "alice",
                &scope,
                "oidc-login",
                "host-accepted",
            )
            .expect("append");
    }

    let mut cfg = SiemPushConfig::new(
        audit_path.clone(),
        state_file.clone(),
        format!(
            "https://127.0.0.1:{}/services/collector/event",
            collector.addr.port()
        ),
    );
    cfg.ca_cert_file = Some(ca_file);
    cfg.payload_format = Some(SiemPayloadFormat::Raw);
    cfg.poll_interval = Duration::from_millis(10);
    cfg.initial_backoff = Duration::from_millis(10);
    cfg.max_backoff = Duration::from_millis(50);

    let start = Instant::now();
    let handle = SiemPushForwarder::spawn(cfg).expect("spawn");

    // Observe checkpoint file replacements (inode changes on Unix) while delivering.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut observed_checkpoint_writes = 0usize;
    #[cfg(unix)]
    let mut last_ino: Option<u64> = None;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(&state_file) {
            let ino = meta.ino();
            if last_ino != Some(ino) {
                last_ino = Some(ino);
                observed_checkpoint_writes += 1;
            }
        }
        if collector.received.lock().expect("lock").len() >= TOTAL_RECORDS {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let elapsed = start.elapsed();
    handle.shutdown();

    let received = collector.received.lock().expect("lock");
    assert_eq!(
        received.len(),
        TOTAL_RECORDS,
        "expected 1,000 delivered records"
    );
    for (idx, (_, body)) in received.iter().enumerate() {
        let val: Value = serde_json::from_str(body).expect("valid json");
        assert_eq!(val["revision"].as_u64(), Some((idx + 1) as u64));
    }
    assert_eq!(
        collector.handshakes(),
        1,
        "1,000-record steady HTTPS burst must reuse a single TLS 1.3 handshake"
    );

    let state = read_state_json(&state_file);
    let expected_len = fs::metadata(&audit_path).expect("audit meta").len();
    assert_eq!(
        state["delivered_count"].as_u64(),
        Some(TOTAL_RECORDS as u64)
    );
    assert_eq!(state["last_revision"].as_u64(), Some(TOTAL_RECORDS as u64));
    assert_eq!(state["byte_offset"].as_u64(), Some(expected_len));
    assert!(
        observed_checkpoint_writes <= 64,
        "checkpoint writes must be batched (observed {observed_checkpoint_writes})"
    );

    eprintln!(
        "SIEM HTTPS TLS 1.3 keep-alive benchmark: {} records in {:?} ({:.0} rec/s), handshakes={}, observed_checkpoints={}",
        TOTAL_RECORDS,
        elapsed,
        TOTAL_RECORDS as f64 / elapsed.as_secs_f64().max(1e-6),
        collector.handshakes(),
        observed_checkpoint_writes
    );

    drop(received);
    collector.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn siem_syslog_tls_1000_record_burst_reuses_single_connection_in_order() {
    const TOTAL_RECORDS: usize = 1_000;
    let (dir, cert_der, key_der, ca_file) = bootstrap_test_appliance("pqvcs-siem-bench-syslog");
    let collector = SyslogTlsCollector::spawn(cert_der, key_der);

    let audit_path = dir.join("data/audit/bench-syslog-events.jsonl");
    let state_file = dir.join("data/audit/bench-syslog-offset.json");
    let exporter = JsonlAuditExporter::new(&audit_path);
    let scope = [0xEFu8; 48];
    for idx in 0..TOTAL_RECORDS {
        exporter
            .append_governance_event(
                1_750_000_000_000 + idx as u64,
                "bob",
                &scope,
                "grant-issue",
                "host-accepted",
            )
            .expect("append");
    }

    let mut cfg = SiemPushConfig::new(
        audit_path.clone(),
        state_file.clone(),
        format!("syslog+tls://127.0.0.1:{}", collector.addr.port()),
    );
    cfg.ca_cert_file = Some(ca_file);
    cfg.poll_interval = Duration::from_millis(10);
    cfg.initial_backoff = Duration::from_millis(10);

    let start = Instant::now();
    let handle = SiemPushForwarder::spawn(cfg).expect("spawn");
    wait_for_count(&collector.received, TOTAL_RECORDS, Duration::from_secs(15));
    let elapsed = start.elapsed();
    handle.shutdown();

    let received = collector.received.lock().expect("lock");
    assert_eq!(
        received.len(),
        TOTAL_RECORDS,
        "expected 1,000 syslog frames"
    );
    let prefix = "<134>1 - ordinality-appliance pqvcs-audit - - - ";
    for (idx, frame) in received.iter().enumerate() {
        let json_str = frame
            .strip_prefix(prefix)
            .expect("RFC 5424 prefix must match");
        let val: Value = serde_json::from_str(json_str).expect("valid syslog json payload");
        assert_eq!(
            val["revision"].as_u64(),
            Some((idx + 1) as u64),
            "syslog records must arrive in exact order"
        );
    }
    assert_eq!(
        collector.handshakes(),
        1,
        "1,000-record syslog+tls burst must reuse a single TLS 1.3 connection"
    );

    eprintln!(
        "SIEM syslog+tls benchmark: {} records in {:?} ({:.0} rec/s), handshakes={}",
        TOTAL_RECORDS,
        elapsed,
        TOTAL_RECORDS as f64 / elapsed.as_secs_f64().max(1e-6),
        collector.handshakes()
    );

    drop(received);
    collector.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn siem_buffered_reader_handles_large_lines_partial_lines_truncation_and_rotation() {
    let (dir, cert_der, key_der, ca_file) = bootstrap_test_appliance("pqvcs-siem-reader");
    let collector =
        KeepAliveSiemCollector::spawn(cert_der, key_der, CollectorMode::KeepAliveContentLength);

    let audit_path = dir.join("data/audit/reader-events.jsonl");
    let state_file = dir.join("data/audit/reader-offset.json");
    fs::create_dir_all(audit_path.parent().expect("parent")).expect("mkdir");

    // 1. Write a line spanning multiple 8 KiB BufReader buffer boundaries (~20 KiB).
    let large_pad = "x".repeat(20_000);
    let line1 = format!(r#"{{"revision":1,"action":"large","pad":"{large_pad}"}}"#);
    fs::write(&audit_path, format!("{line1}\n")).expect("write line1");

    let mut cfg = SiemPushConfig::new(
        audit_path.clone(),
        state_file.clone(),
        format!("https://127.0.0.1:{}/events", collector.addr.port()),
    );
    cfg.ca_cert_file = Some(ca_file);
    cfg.poll_interval = Duration::from_millis(15);
    cfg.initial_backoff = Duration::from_millis(15);

    let handle = SiemPushForwarder::spawn(cfg).expect("spawn");
    wait_for_count(&collector.received, 1, Duration::from_secs(5));

    {
        let received = collector.received.lock().expect("lock");
        assert_eq!(received.len(), 1);
        let r1: Value = serde_json::from_str(&received[0].1).expect("json 1");
        assert_eq!(r1["revision"].as_u64(), Some(1));
        assert_eq!(r1["pad"].as_str().map(str::len), Some(20_000));
    }
    let offset_after_1 = fs::metadata(&audit_path).expect("meta 1").len();
    assert_eq!(
        wait_for_state_offset(&state_file, offset_after_1, Duration::from_secs(5)),
        Some(offset_after_1)
    );

    // 2. Append an incomplete trailing line without '\n'; offset must NOT advance.
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&audit_path)
            .expect("open append");
        f.write_all(br#"{"revision":2,"action":"partial""#)
            .expect("write partial");
        f.flush().expect("flush");
    }
    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        collector.received.lock().expect("lock").len(),
        1,
        "incomplete line without newline must not be delivered"
    );
    assert_eq!(
        read_state_json(&state_file)["byte_offset"].as_u64(),
        Some(offset_after_1),
        "byte_offset must not advance past an incomplete trailing line"
    );

    // Complete the trailing line with '\n'.
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&audit_path)
            .expect("open append 2");
        f.write_all(b",\"complete\":true}\n")
            .expect("write completion");
        f.flush().expect("flush");
    }
    wait_for_count(&collector.received, 2, Duration::from_secs(5));
    {
        let received = collector.received.lock().expect("lock");
        let r2: Value = serde_json::from_str(&received[1].1).expect("json 2");
        assert_eq!(r2["revision"].as_u64(), Some(2));
        assert_eq!(r2["complete"].as_bool(), Some(true));
    }
    let offset_after_2 = fs::metadata(&audit_path).expect("meta 2").len();
    assert_eq!(
        wait_for_state_offset(&state_file, offset_after_2, Duration::from_secs(5)),
        Some(offset_after_2)
    );

    // 3. In-place truncation to a shorter file; offset must reset to 0 and deliver revision 3.
    let line3 = r#"{"revision":3,"action":"after-truncate"}"#;
    fs::write(&audit_path, format!("{line3}\n")).expect("truncate write");
    wait_for_count(&collector.received, 3, Duration::from_secs(5));
    {
        let received = collector.received.lock().expect("lock");
        let r3: Value = serde_json::from_str(&received[2].1).expect("json 3");
        assert_eq!(r3["revision"].as_u64(), Some(3));
        assert_eq!(r3["action"].as_str(), Some("after-truncate"));
    }
    let offset_after_3 = fs::metadata(&audit_path).expect("meta 3").len();
    assert_eq!(
        wait_for_state_offset(&state_file, offset_after_3, Duration::from_secs(5)),
        Some(offset_after_3)
    );

    // 4. Unix log rotation (rename + create new file larger than previous offset).
    #[cfg(unix)]
    {
        let rotated = dir.join("data/audit/reader-events.jsonl.1");
        pqvcs_kernel::atomic_rename::rename_with_retry(&audit_path, &rotated)
            .expect("rename for rotation");
        let rot_pad = "y".repeat(2_000);
        let line4 = format!(r#"{{"revision":4,"action":"after-rotate","pad":"{rot_pad}"}}"#);
        fs::write(&audit_path, format!("{line4}\n")).expect("write rotated file");
        wait_for_count(&collector.received, 4, Duration::from_secs(5));
        {
            let received = collector.received.lock().expect("lock");
            let r4: Value = serde_json::from_str(&received[3].1).expect("json 4");
            assert_eq!(r4["revision"].as_u64(), Some(4));
            assert_eq!(r4["action"].as_str(), Some("after-rotate"));
        }
        let offset_after_4 = fs::metadata(&audit_path).expect("meta 4").len();
        assert_eq!(
            wait_for_state_offset(&state_file, offset_after_4, Duration::from_secs(5)),
            Some(offset_after_4)
        );
    }

    handle.shutdown();
    collector.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn siem_https_keep_alive_reconnects_on_idle_close_connection_close_and_chunked() {
    let (dir, cert_der, key_der, ca_file) = bootstrap_test_appliance("pqvcs-siem-resilience");
    let collector =
        KeepAliveSiemCollector::spawn(cert_der, key_der, CollectorMode::ResilienceSequence);

    let audit_path = dir.join("data/audit/resilience-events.jsonl");
    let state_file = dir.join("data/audit/resilience-offset.json");
    let exporter = JsonlAuditExporter::new(&audit_path);
    let scope = [0x11u8; 48];

    // Append records 1..=6: 1..=5 use Transfer-Encoding: chunked keep-alive;
    // record 6 gets keep-alive 200 and then collector drops the socket.
    for idx in 1..=6u64 {
        exporter
            .append_governance_event(
                1_750_000_000_000 + idx,
                "alice",
                &scope,
                "chunked-keepalive",
                "host-accepted",
            )
            .expect("append");
    }

    let mut cfg = SiemPushConfig::new(
        audit_path.clone(),
        state_file,
        format!("https://127.0.0.1:{}/events", collector.addr.port()),
    );
    cfg.ca_cert_file = Some(ca_file);
    cfg.poll_interval = Duration::from_millis(15);
    cfg.initial_backoff = Duration::from_millis(15);

    let handle = SiemPushForwarder::spawn(cfg).expect("spawn");
    wait_for_count(&collector.received, 6, Duration::from_secs(5));
    assert_eq!(
        collector.handshakes(),
        1,
        "records 1..=6 (including chunked responses) must share 1 TLS handshake"
    );

    // Give collector thread a moment to drop the socket after record 6.
    thread::sleep(Duration::from_millis(40));

    // Append record 7 (must transparently reconnect on stale socket) and record 8 (collector sends Connection: close).
    for idx in 7..=8u64 {
        exporter
            .append_governance_event(
                1_750_000_000_000 + idx,
                "alice",
                &scope,
                "after-idle-close",
                "host-accepted",
            )
            .expect("append");
    }
    wait_for_count(&collector.received, 8, Duration::from_secs(5));
    assert_eq!(
        collector.handshakes(),
        2,
        "idle socket drop must trigger exactly one transparent reconnect"
    );

    // Append record 9 (must open a fresh connection because record 8 returned Connection: close).
    exporter
        .append_governance_event(
            1_750_000_000_009,
            "alice",
            &scope,
            "after-connection-close",
            "host-accepted",
        )
        .expect("append 9");
    wait_for_count(&collector.received, 9, Duration::from_secs(5));
    assert_eq!(
        collector.handshakes(),
        3,
        "Connection: close must drop cached connection and reconnect for next record"
    );

    handle.shutdown();

    let received = collector.received.lock().expect("lock");
    assert_eq!(
        received.len(),
        9,
        "must deliver all 9 records without drops or duplicates"
    );
    for (idx, (_, body)) in received.iter().enumerate() {
        let val: Value = serde_json::from_str(body).expect("json");
        assert_eq!(val["revision"].as_u64(), Some((idx + 1) as u64));
    }

    drop(received);
    collector.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn siem_https_steady_100_record_burst_regression_single_tls_handshake() {
    const BURST: usize = 100;
    let (dir, cert_der, key_der, ca_file) = bootstrap_test_appliance("pqvcs-siem-reg100");
    let collector =
        KeepAliveSiemCollector::spawn(cert_der, key_der, CollectorMode::KeepAliveContentLength);

    let audit_path = dir.join("data/audit/reg100-events.jsonl");
    let state_file = dir.join("data/audit/reg100-offset.json");
    let exporter = JsonlAuditExporter::new(&audit_path);
    let scope = [0x42u8; 48];
    for idx in 0..BURST {
        exporter
            .append_governance_event(
                1_750_000_000_000 + idx as u64,
                "carol",
                &scope,
                "scim-sync",
                "host-accepted",
            )
            .expect("append");
    }

    let mut cfg = SiemPushConfig::new(
        audit_path,
        state_file,
        format!("https://127.0.0.1:{}/events", collector.addr.port()),
    );
    cfg.ca_cert_file = Some(ca_file);
    cfg.poll_interval = Duration::from_millis(10);

    let handle = SiemPushForwarder::spawn(cfg).expect("spawn");
    wait_for_count(&collector.received, BURST, Duration::from_secs(10));
    handle.shutdown();

    assert_eq!(collector.received.lock().expect("lock").len(), BURST);
    assert_eq!(
        collector.handshakes(),
        1,
        "regression: steady 100-record burst must perform at most 1 TLS handshake"
    );

    collector.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
