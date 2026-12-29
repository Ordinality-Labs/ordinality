//! Background SIEM push forwarder that tails `events.jsonl`, tracks a
//! durable delivery offset, and pushes chained JSONL audit records to HTTPS
//! webhook (TLS 1.3) or syslog endpoints with exponential backoff.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::{json, Value};

use super::jwks_cache::{load_root_store, parse_host_port};
use super::write_file_atomic;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_COLLECTOR_RESPONSE_BYTES: usize = 64 * 1024;
const SIEM_STATE_SCHEMA: &str = "pqvcs/siem-forwarder-state/v1";

/// Configuration for the background SIEM audit push forwarder.
#[derive(Debug, Clone)]
pub struct SiemPushConfig {
    /// Path to the local `events.jsonl` audit log.
    pub audit_jsonl_path: PathBuf,
    /// Path to the durable offset state JSON file.
    pub state_file: PathBuf,
    /// Destination sink URL (`https://...`, `syslog+tls://host:port`, or `syslog://host:port`).
    pub sink_url: String,
    /// Optional `Authorization` header value (e.g. `Splunk <token>` or `Bearer <token>`).
    pub auth_header: Option<String>,
    /// Optional CA certificate file (PEM or DER) for verifying the collector TLS certificate.
    pub ca_cert_file: Option<String>,
    /// Interval between polling `events.jsonl` when caught up.
    pub poll_interval: Duration,
    /// Initial retry backoff duration after a transient delivery failure.
    pub initial_backoff: Duration,
    /// Maximum retry backoff duration.
    pub max_backoff: Duration,
    /// Per-request network timeout.
    pub request_timeout: Duration,
}

impl SiemPushConfig {
    /// Creates a new SIEM push configuration with production defaults.
    #[must_use]
    pub fn new(audit_jsonl_path: PathBuf, state_file: PathBuf, sink_url: String) -> Self {
        Self {
            audit_jsonl_path,
            state_file,
            sink_url,
            auth_header: None,
            ca_cert_file: None,
            poll_interval: DEFAULT_POLL_INTERVAL,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Validates the configured sink URL and header values.
    pub fn validate(&self) -> Result<(), String> {
        let _ = parse_sink_target(&self.sink_url)?;
        if let Some(auth) = &self.auth_header
            && auth.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
        {
            return Err("SIEM auth_header contains invalid control characters".to_owned());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SinkTarget {
    Https {
        host: String,
        port: u16,
        authority: String,
        path: String,
    },
    SyslogTls {
        host: String,
        port: u16,
    },
    SyslogTcp {
        host: String,
        port: u16,
    },
}

fn parse_sink_target(url: &str) -> Result<SinkTarget, String> {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty()
            || authority.contains('@')
            || authority.chars().any(char::is_whitespace)
            || path.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
        {
            return Err("SIEM https:// sink URL is malformed".to_owned());
        }
        let (host, port) = parse_host_port(authority)?;
        return Ok(SinkTarget::Https {
            host: host.to_owned(),
            port,
            authority: authority.to_owned(),
            path: path.to_owned(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("syslog+tls://") {
        let authority = rest.trim_end_matches('/');
        if authority.is_empty()
            || authority.contains('/')
            || authority.chars().any(char::is_whitespace)
        {
            return Err("SIEM syslog+tls:// sink URL is malformed".to_owned());
        }
        let (host, port) = parse_host_port(authority)?;
        return Ok(SinkTarget::SyslogTls {
            host: host.to_owned(),
            port: if authority.contains(':') { port } else { 6514 },
        });
    }
    if let Some(rest) = trimmed.strip_prefix("syslog://") {
        let authority = rest.trim_end_matches('/');
        if authority.is_empty()
            || authority.contains('/')
            || authority.chars().any(char::is_whitespace)
        {
            return Err("SIEM syslog:// sink URL is malformed".to_owned());
        }
        let (host, port) = parse_host_port(authority)?;
        return Ok(SinkTarget::SyslogTcp {
            host: host.to_owned(),
            port: if authority.contains(':') { port } else { 514 },
        });
    }
    Err("SIEM sink URL must use https://, syslog+tls://, or syslog://".to_owned())
}

#[derive(Debug, Clone, Default)]
struct ForwarderOffsetState {
    byte_offset: u64,
    last_revision: u64,
    delivered_count: u64,
}

impl ForwarderOffsetState {
    fn load(path: &Path) -> Self {
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
            return Self::default();
        };
        Self {
            byte_offset: val.get("byte_offset").and_then(Value::as_u64).unwrap_or(0),
            last_revision: val
                .get("last_revision")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            delivered_count: val
                .get("delivered_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        }
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        let payload = json!({
            "schema": SIEM_STATE_SCHEMA,
            "byte_offset": self.byte_offset,
            "last_revision": self.last_revision,
            "delivered_count": self.delivered_count,
        });
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|err| format!("serialize SIEM forwarder state: {err}"))?;
        write_file_atomic(path, &bytes, false)
    }
}

/// Handle to a running background [`SiemPushForwarder`].
pub struct SiemForwarderHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl SiemForwarderHandle {
    /// Signals the background forwarder to stop and joins its thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for SiemForwarderHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Background SIEM audit log forwarder decoupled from the HTTPS request path.
pub struct SiemPushForwarder;

impl SiemPushForwarder {
    /// Validates `config` and spawns the background forwarder thread.
    pub fn spawn(config: SiemPushConfig) -> Result<SiemForwarderHandle, String> {
        config.validate()?;
        let target = parse_sink_target(&config.sink_url)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("siem-push-forwarder".to_owned())
            .spawn(move || {
                forwarder_loop(&config, &target, &stop_flag);
            })
            .map_err(|err| format!("spawn SIEM forwarder thread: {err}"))?;
        Ok(SiemForwarderHandle {
            stop,
            join: Some(join),
        })
    }
}

fn forwarder_loop(config: &SiemPushConfig, target: &SinkTarget, stop: &AtomicBool) {
    let mut state = ForwarderOffsetState::load(&config.state_file);
    let mut backoff = config.initial_backoff.max(Duration::from_millis(10));

    while !stop.load(Ordering::SeqCst) {
        match read_next_complete_line(&config.audit_jsonl_path, &mut state) {
            Ok(Some((line, next_offset))) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    state.byte_offset = next_offset;
                    let _ = state.save(&config.state_file);
                    continue;
                }
                match deliver_record(config, target, trimmed) {
                    Ok(()) => {
                        state.byte_offset = next_offset;
                        state.delivered_count = state.delivered_count.saturating_add(1);
                        if let Ok(val) = serde_json::from_str::<Value>(trimmed)
                            && let Some(rev) = val.get("revision").and_then(Value::as_u64)
                        {
                            state.last_revision = rev;
                        }
                        let _ = state.save(&config.state_file);
                        backoff = config.initial_backoff.max(Duration::from_millis(10));
                    }
                    Err(_) => {
                        sleep_interruptible(backoff, stop);
                        backoff = backoff
                            .saturating_mul(2)
                            .min(config.max_backoff.max(backoff));
                    }
                }
            }
            Ok(None) => {
                sleep_interruptible(config.poll_interval, stop);
            }
            Err(_) => {
                sleep_interruptible(config.poll_interval, stop);
            }
        }
    }
}

fn read_next_complete_line(
    audit_path: &Path,
    state: &mut ForwarderOffsetState,
) -> Result<Option<(String, u64)>, String> {
    if !audit_path.exists() {
        return Ok(None);
    }
    let mut file = File::open(audit_path)
        .map_err(|err| format!("open audit log {}: {err}", audit_path.display()))?;
    let file_len = file
        .metadata()
        .map_err(|err| format!("stat audit log {}: {err}", audit_path.display()))?
        .len();
    if file_len < state.byte_offset {
        // Audit log was truncated or rotated; reset durable offset to 0.
        state.byte_offset = 0;
    }
    if file_len == state.byte_offset {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(state.byte_offset))
        .map_err(|err| format!("seek audit log: {err}"))?;

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    let mut consumed = 0u64;
    loop {
        match file.read(&mut byte) {
            Ok(0) => return Ok(None), // Incomplete trailing line; wait for newline.
            Ok(1) => {
                consumed = consumed.saturating_add(1);
                if byte[0] == b'\n' {
                    let line = String::from_utf8(buf)
                        .map_err(|_| "non-UTF-8 line in audit JSONL".to_owned())?;
                    return Ok(Some((line, state.byte_offset.saturating_add(consumed))));
                }
                buf.push(byte[0]);
            }
            Ok(_) => unreachable!(),
            Err(err) => return Err(format!("read audit log: {err}")),
        }
    }
}

fn deliver_record(
    config: &SiemPushConfig,
    target: &SinkTarget,
    json_line: &str,
) -> Result<(), String> {
    match target {
        SinkTarget::Https {
            host,
            port,
            authority,
            path,
        } => push_https_tls13(
            host,
            *port,
            authority,
            path,
            json_line,
            config.auth_header.as_deref(),
            config.ca_cert_file.as_deref(),
            config.request_timeout,
        ),
        SinkTarget::SyslogTls { host, port } => push_syslog_tls13(
            host,
            *port,
            json_line,
            config.ca_cert_file.as_deref(),
            config.request_timeout,
        ),
        SinkTarget::SyslogTcp { host, port } => {
            push_syslog_tcp(host, *port, json_line, config.request_timeout)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_https_tls13(
    host: &str,
    port: u16,
    authority: &str,
    path: &str,
    json_line: &str,
    auth_header: Option<&str>,
    ca_cert_file: Option<&str>,
    timeout: Duration,
) -> Result<(), String> {
    let stream = connect_tcp_with_timeout(host, port, timeout)?;
    let roots = load_root_store(ca_cert_file)?;
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("configure TLS 1.3 for SIEM webhook: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| format!("invalid SIEM TLS server name `{host}`"))?;
    let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
        .map_err(|err| format!("init TLS 1.3 SIEM client: {err}"))?;
    let mut tls = StreamOwned::new(conn, stream);

    let payload = json_line.as_bytes();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         User-Agent: ordinality-appliance-siem/1\r\n",
        payload.len()
    );
    if let Some(auth) = auth_header {
        req.push_str(&format!("Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");

    tls.write_all(req.as_bytes())
        .and_then(|()| tls.write_all(payload))
        .and_then(|()| tls.flush())
        .map_err(|err| format!("write SIEM webhook request: {err}"))?;

    let mut resp = Vec::new();
    let mut chunk = [0u8; 2048];
    let start = Instant::now();
    loop {
        if start.elapsed() >= timeout {
            return Err("SIEM webhook response timed out".to_owned());
        }
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if resp.len().saturating_add(n) > MAX_COLLECTOR_RESPONSE_BYTES {
                    break;
                }
                resp.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(format!("read SIEM webhook response: {err}")),
        }
    }

    let head = std::str::from_utf8(&resp).unwrap_or("");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid HTTP status line from SIEM collector".to_owned())?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("SIEM collector returned HTTP {status}"))
    }
}

fn push_syslog_tls13(
    host: &str,
    port: u16,
    json_line: &str,
    ca_cert_file: Option<&str>,
    timeout: Duration,
) -> Result<(), String> {
    let stream = connect_tcp_with_timeout(host, port, timeout)?;
    let roots = load_root_store(ca_cert_file)?;
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("configure TLS 1.3 for SIEM syslog: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| format!("invalid syslog TLS server name `{host}`"))?;
    let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
        .map_err(|err| format!("init TLS 1.3 syslog client: {err}"))?;
    let mut tls = StreamOwned::new(conn, stream);
    let msg = format_rfc5424_syslog(json_line);
    tls.write_all(msg.as_bytes())
        .and_then(|()| tls.flush())
        .map_err(|err| format!("write syslog+tls record: {err}"))
}

fn push_syslog_tcp(
    host: &str,
    port: u16,
    json_line: &str,
    timeout: Duration,
) -> Result<(), String> {
    let mut stream = connect_tcp_with_timeout(host, port, timeout)?;
    let msg = format_rfc5424_syslog(json_line);
    stream
        .write_all(msg.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|err| format!("write syslog record: {err}"))
}

fn format_rfc5424_syslog(json_line: &str) -> String {
    // PRI <134> = local0.info, version 1, structured audit payload.
    let body = format!("<134>1 - ordinality-appliance pqvcs-audit - - - {json_line}");
    format!("{} {body}", body.len())
}

fn connect_tcp_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<_> = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|err| format!("resolve SIEM sink {host}:{port}: {err}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no address resolved for SIEM sink {host}:{port}"));
    }
    let start = Instant::now();
    let mut last_err = None;
    for addr in &addrs {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err("SIEM sink connect timed out".to_owned());
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                return Ok(stream);
            }
            Err(err) => last_err = Some(format!("connect SIEM sink {addr}: {err}")),
        }
    }
    Err(last_err.unwrap_or_else(|| format!("connect SIEM sink {host}:{port} failed")))
}

fn sleep_interruptible(duration: Duration, stop: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}
