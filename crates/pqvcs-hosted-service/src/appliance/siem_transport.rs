//! Cached TLS 1.3 client configuration and persistent keep-alive transport
//! for [`super::siem_forwarder::SiemPushForwarder`].

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::jwks_cache::load_root_store;
use super::siem_forwarder::{SiemPushConfig, SinkTarget};

const MAX_COLLECTOR_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    modified: Option<SystemTime>,
    len: u64,
}

fn file_fingerprint(path: &str) -> Option<FileFingerprint> {
    let meta = fs::metadata(path).ok()?;
    Some(FileFingerprint {
        modified: meta.modified().ok(),
        len: meta.len(),
    })
}

struct TlsClientCache {
    ca_cert_file: Option<String>,
    server_name: Result<ServerName<'static>, String>,
    config: Option<Arc<ClientConfig>>,
    ca_fingerprint: Option<FileFingerprint>,
}

impl TlsClientCache {
    fn new(host: &str, ca_cert_file: Option<String>) -> Self {
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| format!("invalid SIEM TLS server name `{host}`"));
        let mut cache = Self {
            ca_cert_file,
            server_name,
            config: None,
            ca_fingerprint: None,
        };
        // Eagerly load CA store and build TLS 1.3 ClientConfig once at startup.
        // If loading fails (e.g. CA file not yet present), keep `config: None`
        // and retry lazily on delivery.
        let _ = cache.get_config();
        cache
    }

    fn server_name(&self) -> Result<ServerName<'static>, String> {
        self.server_name.clone()
    }

    fn get_config(&mut self) -> Result<Arc<ClientConfig>, String> {
        let current_fp = self.ca_cert_file.as_deref().and_then(file_fingerprint);
        let needs_reload = self.config.is_none()
            || (self.ca_cert_file.is_some() && current_fp != self.ca_fingerprint);
        if needs_reload {
            let roots = load_root_store(self.ca_cert_file.as_deref())?;
            let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|err| format!("configure TLS 1.3 for SIEM sink: {err}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let arc = Arc::new(tls_cfg);
            self.config = Some(Arc::clone(&arc));
            self.ca_fingerprint = current_fp;
            return Ok(arc);
        }
        self.config
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| "SIEM TLS client config unavailable".to_owned())
    }
}

enum DeliveryError {
    Transport(String),
    HttpStatus(u16),
}

impl From<DeliveryError> for String {
    fn from(err: DeliveryError) -> Self {
        match err {
            DeliveryError::Transport(msg) => msg,
            DeliveryError::HttpStatus(status) => format!("SIEM collector returned HTTP {status}"),
        }
    }
}

enum CachedConnection {
    Https(BufReader<StreamOwned<ClientConnection, TcpStream>>),
    SyslogTls(StreamOwned<ClientConnection, TcpStream>),
    SyslogTcp(TcpStream),
}

pub(super) struct SinkTransport {
    target: SinkTarget,
    auth_header: Option<String>,
    timeout: Duration,
    tls_cache: Option<TlsClientCache>,
    conn: Option<CachedConnection>,
}

impl SinkTransport {
    pub(super) fn new(target: SinkTarget, config: &SiemPushConfig) -> Self {
        let tls_cache = match &target {
            SinkTarget::Https { host, .. } | SinkTarget::SyslogTls { host, .. } => {
                Some(TlsClientCache::new(host, config.ca_cert_file.clone()))
            }
            SinkTarget::SyslogTcp { .. } => None,
        };
        Self {
            target,
            auth_header: config.auth_header.clone(),
            timeout: config.request_timeout,
            tls_cache,
            conn: None,
        }
    }

    pub(super) fn deliver(&mut self, json_line: &str) -> Result<(), String> {
        let was_reused = self.conn.is_some();
        match self.deliver_once(json_line) {
            Ok(()) => Ok(()),
            Err(DeliveryError::Transport(_)) if was_reused => {
                // Drop stale connection and perform one immediate reconnect
                // attempt before entering exponential backoff.
                self.conn = None;
                let retry = self.deliver_once(json_line);
                if retry.is_err() {
                    self.conn = None;
                }
                retry.map_err(String::from)
            }
            Err(err) => {
                self.conn = None;
                Err(String::from(err))
            }
        }
    }

    fn deliver_once(&mut self, json_line: &str) -> Result<(), DeliveryError> {
        match self.target.clone() {
            SinkTarget::Https {
                host,
                port,
                authority,
                path,
            } => self.deliver_https(&host, port, &authority, &path, json_line),
            SinkTarget::SyslogTls { host, port } => self.deliver_syslog_tls(&host, port, json_line),
            SinkTarget::SyslogTcp { host, port } => self.deliver_syslog_tcp(&host, port, json_line),
        }
    }

    fn connect_tls(
        &mut self,
        host: &str,
        port: u16,
    ) -> Result<StreamOwned<ClientConnection, TcpStream>, DeliveryError> {
        let stream =
            connect_tcp_with_timeout(host, port, self.timeout).map_err(DeliveryError::Transport)?;
        let cache = self
            .tls_cache
            .as_mut()
            .ok_or_else(|| DeliveryError::Transport("missing SIEM TLS cache".to_owned()))?;
        let tls_cfg = cache.get_config().map_err(DeliveryError::Transport)?;
        let server_name = cache.server_name().map_err(DeliveryError::Transport)?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|err| DeliveryError::Transport(format!("init TLS 1.3 SIEM client: {err}")))?;
        Ok(StreamOwned::new(conn, stream))
    }

    fn deliver_https(
        &mut self,
        host: &str,
        port: u16,
        authority: &str,
        path: &str,
        json_line: &str,
    ) -> Result<(), DeliveryError> {
        if !matches!(self.conn, Some(CachedConnection::Https(_))) {
            let tls = self.connect_tls(host, port)?;
            self.conn = Some(CachedConnection::Https(BufReader::new(tls)));
        }
        let Some(CachedConnection::Https(reader)) = self.conn.as_mut() else {
            return Err(DeliveryError::Transport(
                "missing HTTPS SIEM connection".to_owned(),
            ));
        };

        let payload = json_line.as_bytes();
        let mut req = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {authority}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: keep-alive\r\n\
             User-Agent: ordinality-appliance-siem/1\r\n",
            payload.len()
        );
        if let Some(auth) = self.auth_header.as_deref() {
            req.push_str(&format!("Authorization: {auth}\r\n"));
        }
        req.push_str("\r\n");

        {
            let stream = reader.get_mut();
            stream
                .write_all(req.as_bytes())
                .and_then(|()| stream.write_all(payload))
                .and_then(|()| stream.flush())
                .map_err(|err| {
                    DeliveryError::Transport(format!("write SIEM webhook request: {err}"))
                })?;
        }

        let keep_alive = read_http_response(reader, self.timeout)?;
        if !keep_alive {
            self.conn = None;
        }
        Ok(())
    }

    fn deliver_syslog_tls(
        &mut self,
        host: &str,
        port: u16,
        json_line: &str,
    ) -> Result<(), DeliveryError> {
        if !matches!(self.conn, Some(CachedConnection::SyslogTls(_))) {
            let tls = self.connect_tls(host, port)?;
            self.conn = Some(CachedConnection::SyslogTls(tls));
        }
        let Some(CachedConnection::SyslogTls(tls)) = self.conn.as_mut() else {
            return Err(DeliveryError::Transport(
                "missing syslog+tls SIEM connection".to_owned(),
            ));
        };
        let msg = format_rfc5424_syslog(json_line);
        tls.write_all(msg.as_bytes())
            .and_then(|()| tls.flush())
            .map_err(|err| DeliveryError::Transport(format!("write syslog+tls record: {err}")))
    }

    fn deliver_syslog_tcp(
        &mut self,
        host: &str,
        port: u16,
        json_line: &str,
    ) -> Result<(), DeliveryError> {
        if !matches!(self.conn, Some(CachedConnection::SyslogTcp(_))) {
            let stream = connect_tcp_with_timeout(host, port, self.timeout)
                .map_err(DeliveryError::Transport)?;
            self.conn = Some(CachedConnection::SyslogTcp(stream));
        }
        let Some(CachedConnection::SyslogTcp(stream)) = self.conn.as_mut() else {
            return Err(DeliveryError::Transport(
                "missing syslog TCP SIEM connection".to_owned(),
            ));
        };
        let msg = format_rfc5424_syslog(json_line);
        stream
            .write_all(msg.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|err| DeliveryError::Transport(format!("write syslog record: {err}")))
    }
}

/// Reads and frames a single HTTP/1.1 response from `reader`.
///
/// Returns `Ok(true)` if the connection may be kept alive, `Ok(false)` if the
/// server signaled `Connection: close` or used EOF framing, or `Err` on a
/// transport failure or non-2xx HTTP status.
fn read_http_response<R: BufRead>(
    reader: &mut R,
    timeout: Duration,
) -> Result<bool, DeliveryError> {
    let deadline = Instant::now() + timeout;
    let mut budget = MAX_COLLECTOR_RESPONSE_BYTES;
    let mut line_buf = Vec::new();

    let status_n = read_http_line(reader, &mut line_buf, deadline, &mut budget)?;
    if status_n == 0 {
        return Err(DeliveryError::Transport(
            "SIEM collector closed connection before HTTP status line".to_owned(),
        ));
    }
    let status_line = std::str::from_utf8(&line_buf)
        .map_err(|_| DeliveryError::Transport("non-UTF-8 HTTP status line".to_owned()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let is_http_10 = version.eq_ignore_ascii_case("HTTP/1.0");
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            DeliveryError::Transport("invalid HTTP status line from SIEM collector".to_owned())
        })?;

    let mut saw_close = false;
    let mut saw_keep_alive = false;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    loop {
        let n = read_http_line(reader, &mut line_buf, deadline, &mut budget)?;
        if n == 0 {
            return Err(DeliveryError::Transport(
                "SIEM collector closed connection mid-headers".to_owned(),
            ));
        }
        let trimmed = trim_crlf(&line_buf);
        if trimmed.is_empty() {
            break;
        }
        if let Ok(header) = std::str::from_utf8(trimmed)
            && let Some((name, value)) = header.split_once(':')
        {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("connection") {
                for token in value.split(',').map(str::trim) {
                    if token.eq_ignore_ascii_case("close") {
                        saw_close = true;
                    } else if token.eq_ignore_ascii_case("keep-alive") {
                        saw_keep_alive = true;
                    }
                }
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                for token in value.split(',').map(str::trim) {
                    if token.eq_ignore_ascii_case("chunked") {
                        is_chunked = true;
                    }
                }
            } else if name.eq_ignore_ascii_case("content-length") {
                let parsed = value.parse::<usize>().map_err(|_| {
                    DeliveryError::Transport(
                        "invalid Content-Length from SIEM collector".to_owned(),
                    )
                })?;
                content_length = Some(parsed);
            }
        }
    }

    let mut connection_close = saw_close || (is_http_10 && !saw_keep_alive);

    if (100..200).contains(&status) || status == 204 || status == 304 {
        // Response has no body per HTTP/1.1 framing rules.
    } else if is_chunked {
        drain_chunked_body(reader, &mut line_buf, deadline, &mut budget)?;
    } else if let Some(len) = content_length {
        drain_exact_bytes(reader, len, deadline, &mut budget)?;
    } else {
        // No Content-Length or chunked framing: read until EOF and close.
        connection_close = true;
        drain_until_eof(reader, deadline, &mut budget)?;
    }

    if (200..300).contains(&status) {
        Ok(!connection_close)
    } else {
        Err(DeliveryError::HttpStatus(status))
    }
}

fn trim_crlf(bytes: &[u8]) -> &[u8] {
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    bytes.strip_suffix(b"\r").unwrap_or(bytes)
}

fn read_http_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    deadline: Instant,
    budget: &mut usize,
) -> Result<usize, DeliveryError> {
    buf.clear();
    loop {
        if Instant::now() >= deadline {
            return Err(DeliveryError::Transport(
                "SIEM webhook response timed out".to_owned(),
            ));
        }
        match reader.read_until(b'\n', buf) {
            Ok(0) => return Ok(0),
            Ok(n) => {
                if n > *budget {
                    return Err(DeliveryError::Transport(
                        "SIEM webhook response exceeded size limit".to_owned(),
                    ));
                }
                *budget = budget.saturating_sub(n);
                return Ok(n);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(DeliveryError::Transport(format!(
                    "read SIEM webhook response: {err}"
                )));
            }
        }
    }
}

fn drain_exact_bytes<R: Read>(
    reader: &mut R,
    mut remaining: usize,
    deadline: Instant,
    budget: &mut usize,
) -> Result<(), DeliveryError> {
    if remaining > *budget {
        return Err(DeliveryError::Transport(
            "SIEM webhook response exceeded size limit".to_owned(),
        ));
    }
    *budget = budget.saturating_sub(remaining);
    let mut scratch = [0u8; 2048];
    while remaining > 0 {
        if Instant::now() >= deadline {
            return Err(DeliveryError::Transport(
                "SIEM webhook response timed out".to_owned(),
            ));
        }
        let to_read = remaining.min(scratch.len());
        match reader.read(&mut scratch[..to_read]) {
            Ok(0) => {
                return Err(DeliveryError::Transport(
                    "SIEM collector closed connection mid-body".to_owned(),
                ));
            }
            Ok(n) => remaining = remaining.saturating_sub(n),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(DeliveryError::Transport(format!(
                    "read SIEM webhook response body: {err}"
                )));
            }
        }
    }
    Ok(())
}

fn drain_chunked_body<R: BufRead>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
    deadline: Instant,
    budget: &mut usize,
) -> Result<(), DeliveryError> {
    loop {
        let n = read_http_line(reader, line_buf, deadline, budget)?;
        if n == 0 {
            return Err(DeliveryError::Transport(
                "SIEM collector closed connection mid-chunked body".to_owned(),
            ));
        }
        let size_line = std::str::from_utf8(trim_crlf(line_buf))
            .map_err(|_| DeliveryError::Transport("non-UTF-8 chunk size line".to_owned()))?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_size, 16)
            .map_err(|_| DeliveryError::Transport("invalid HTTP chunk size".to_owned()))?;
        if chunk_size == 0 {
            // Drain optional trailer headers until empty line.
            loop {
                let tn = read_http_line(reader, line_buf, deadline, budget)?;
                if tn == 0 || trim_crlf(line_buf).is_empty() {
                    return Ok(());
                }
            }
        }
        drain_exact_bytes(reader, chunk_size, deadline, budget)?;
        // Drain trailing CRLF after chunk payload.
        let crlf_n = read_http_line(reader, line_buf, deadline, budget)?;
        if crlf_n == 0 || !trim_crlf(line_buf).is_empty() {
            return Err(DeliveryError::Transport(
                "malformed HTTP chunk terminator".to_owned(),
            ));
        }
    }
}

fn drain_until_eof<R: Read>(
    reader: &mut R,
    deadline: Instant,
    budget: &mut usize,
) -> Result<(), DeliveryError> {
    let mut scratch = [0u8; 2048];
    loop {
        if Instant::now() >= deadline {
            return Err(DeliveryError::Transport(
                "SIEM webhook response timed out".to_owned(),
            ));
        }
        match reader.read(&mut scratch) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if n > *budget {
                    return Ok(());
                }
                *budget = budget.saturating_sub(n);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => {
                return Err(DeliveryError::Transport(format!(
                    "read SIEM webhook response: {err}"
                )));
            }
        }
    }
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
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = Some(format!("connect SIEM sink {addr}: {err}")),
        }
    }
    Err(last_err.unwrap_or_else(|| format!("connect SIEM sink {host}:{port} failed")))
}
