//! Persistent TLS 1.3 HTTP/1.1 keep-alive and syslog transport for the native
//! SIEM push forwarder.

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::jwks_cache::{load_cached_tls13_client_config, parse_host_port};

const MAX_COLLECTOR_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_HEADER_LINES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SinkTarget {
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

#[derive(Debug, Clone)]
pub(super) enum DeliveryError {
    Retryable {
        status: Option<u16>,
        message: String,
    },
    NonRetryable {
        status: Option<u16>,
        message: String,
    },
}

pub(super) fn parse_sink_target(url: &str) -> Result<SinkTarget, String> {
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

struct TlsClientState {
    ca_cert_file: Option<String>,
    server_name: ServerName<'static>,
    config: Arc<ClientConfig>,
    ca_fingerprint: Option<FileFingerprint>,
}

impl TlsClientState {
    fn new(host: &str, ca_cert_file: Option<&str>) -> Result<Self, String> {
        let config = load_cached_tls13_client_config(ca_cert_file)?;
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| format!("invalid SIEM TLS server name `{host}`"))?;
        let ca_fingerprint = ca_cert_file.and_then(file_fingerprint);
        Ok(Self {
            ca_cert_file: ca_cert_file.map(str::to_owned),
            server_name,
            config,
            ca_fingerprint,
        })
    }

    fn get_config(&mut self) -> Result<Arc<ClientConfig>, String> {
        if let Some(path) = self.ca_cert_file.as_deref() {
            let current_fp = file_fingerprint(path);
            if current_fp != self.ca_fingerprint {
                let reloaded = load_cached_tls13_client_config(Some(path))?;
                self.config = reloaded;
                self.ca_fingerprint = current_fp;
            }
        }
        Ok(Arc::clone(&self.config))
    }
}

/// Persistent transport initialized once at forwarder startup with a pre-built
/// TLS 1.3 `ClientConfig` and reusable keep-alive connection.
pub(super) struct SiemTransport {
    target: SinkTarget,
    auth_header: Option<String>,
    timeout: Duration,
    tls: Option<TlsClientState>,
    https_stream: Option<BufReader<StreamOwned<ClientConnection, TcpStream>>>,
    syslog_tls_stream: Option<StreamOwned<ClientConnection, TcpStream>>,
    syslog_tcp_stream: Option<TcpStream>,
}

impl SiemTransport {
    pub(super) fn new(
        target: SinkTarget,
        auth_header: Option<String>,
        ca_cert_file: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let tls = match &target {
            SinkTarget::Https { host, .. } | SinkTarget::SyslogTls { host, .. } => {
                Some(TlsClientState::new(host, ca_cert_file)?)
            }
            SinkTarget::SyslogTcp { .. } => None,
        };

        Ok(Self {
            target,
            auth_header,
            timeout,
            tls,
            https_stream: None,
            syslog_tls_stream: None,
            syslog_tcp_stream: None,
        })
    }

    pub(super) fn send(&mut self, payload: &[u8]) -> Result<(), DeliveryError> {
        match self.target.clone() {
            SinkTarget::Https {
                host,
                port,
                authority,
                path,
            } => self.send_https(&host, port, &authority, &path, payload),
            SinkTarget::SyslogTls { host, port } => self.send_syslog_tls(&host, port, payload),
            SinkTarget::SyslogTcp { host, port } => self.send_syslog_tcp(&host, port, payload),
        }
    }

    fn connect_tls(
        &mut self,
        host: &str,
        port: u16,
    ) -> Result<StreamOwned<ClientConnection, TcpStream>, DeliveryError> {
        let stream = connect_tcp_with_timeout(host, port, self.timeout).map_err(|message| {
            DeliveryError::Retryable {
                status: None,
                message,
            }
        })?;
        let tls_state = self.tls.as_mut().ok_or_else(|| DeliveryError::Retryable {
            status: None,
            message: "TLS config missing for SIEM sink".to_owned(),
        })?;
        let tls_cfg = tls_state
            .get_config()
            .map_err(|message| DeliveryError::Retryable {
                status: None,
                message,
            })?;
        let conn =
            ClientConnection::new(tls_cfg, tls_state.server_name.clone()).map_err(|err| {
                DeliveryError::Retryable {
                    status: None,
                    message: format!("init TLS 1.3 SIEM client: {err}"),
                }
            })?;
        Ok(StreamOwned::new(conn, stream))
    }

    fn send_https(
        &mut self,
        host: &str,
        port: u16,
        authority: &str,
        path: &str,
        payload: &[u8],
    ) -> Result<(), DeliveryError> {
        let mut req_head = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {authority}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: keep-alive\r\n\
             User-Agent: ordinality-appliance-siem/1\r\n",
            payload.len()
        );
        if let Some(auth) = &self.auth_header {
            req_head.push_str(&format!("Authorization: {auth}\r\n"));
        }
        req_head.push_str("\r\n");

        for attempt in 0..2 {
            let was_reused = self.https_stream.is_some();
            if self.https_stream.is_none() {
                let tls = self.connect_tls(host, port)?;
                self.https_stream = Some(BufReader::new(tls));
            }
            let Some(reader) = self.https_stream.as_mut() else {
                unreachable!();
            };

            let write_res = reader
                .get_mut()
                .write_all(req_head.as_bytes())
                .and_then(|()| reader.get_mut().write_all(payload))
                .and_then(|()| reader.get_mut().flush());
            if let Err(err) = write_res {
                self.https_stream = None;
                if was_reused && attempt == 0 {
                    continue;
                }
                return Err(DeliveryError::Retryable {
                    status: None,
                    message: format!("write SIEM webhook request: {err}"),
                });
            }

            match read_http_response(reader, self.timeout) {
                Ok((status, close_conn)) => {
                    if close_conn {
                        self.https_stream = None;
                    }
                    return classify_http_status(status);
                }
                Err(HttpReadError::StaleConnection(msg)) => {
                    self.https_stream = None;
                    if was_reused && attempt == 0 {
                        continue;
                    }
                    return Err(DeliveryError::Retryable {
                        status: None,
                        message: msg,
                    });
                }
                Err(HttpReadError::Io(msg)) => {
                    self.https_stream = None;
                    return Err(DeliveryError::Retryable {
                        status: None,
                        message: msg,
                    });
                }
            }
        }

        Err(DeliveryError::Retryable {
            status: None,
            message: "SIEM webhook delivery failed after reconnect".to_owned(),
        })
    }

    fn send_syslog_tls(
        &mut self,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> Result<(), DeliveryError> {
        let msg = format_rfc5424_syslog(payload);
        for attempt in 0..2 {
            let was_reused = self.syslog_tls_stream.is_some();
            if self.syslog_tls_stream.is_none() {
                self.syslog_tls_stream = Some(self.connect_tls(host, port)?);
            }
            let Some(tls) = self.syslog_tls_stream.as_mut() else {
                unreachable!();
            };
            match tls.write_all(msg.as_bytes()).and_then(|()| tls.flush()) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    self.syslog_tls_stream = None;
                    if was_reused && attempt == 0 {
                        continue;
                    }
                    return Err(DeliveryError::Retryable {
                        status: None,
                        message: format!("write syslog+tls record: {err}"),
                    });
                }
            }
        }
        Err(DeliveryError::Retryable {
            status: None,
            message: "write syslog+tls record failed".to_owned(),
        })
    }

    fn send_syslog_tcp(
        &mut self,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> Result<(), DeliveryError> {
        let msg = format_rfc5424_syslog(payload);
        for attempt in 0..2 {
            let was_reused = self.syslog_tcp_stream.is_some();
            if self.syslog_tcp_stream.is_none() {
                let stream =
                    connect_tcp_with_timeout(host, port, self.timeout).map_err(|message| {
                        DeliveryError::Retryable {
                            status: None,
                            message,
                        }
                    })?;
                self.syslog_tcp_stream = Some(stream);
            }
            let Some(stream) = self.syslog_tcp_stream.as_mut() else {
                unreachable!();
            };
            match stream
                .write_all(msg.as_bytes())
                .and_then(|()| stream.flush())
            {
                Ok(()) => return Ok(()),
                Err(err) => {
                    self.syslog_tcp_stream = None;
                    if was_reused && attempt == 0 {
                        continue;
                    }
                    return Err(DeliveryError::Retryable {
                        status: None,
                        message: format!("write syslog record: {err}"),
                    });
                }
            }
        }
        Err(DeliveryError::Retryable {
            status: None,
            message: "write syslog record failed".to_owned(),
        })
    }
}

enum HttpReadError {
    StaleConnection(String),
    Io(String),
}

fn read_http_response<R: Read>(
    reader: &mut BufReader<R>,
    timeout: Duration,
) -> Result<(u16, bool), HttpReadError> {
    let start = Instant::now();
    let mut status_line = String::new();
    match reader.read_line(&mut status_line) {
        Ok(0) => {
            return Err(HttpReadError::StaleConnection(
                "SIEM collector closed connection before status line".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionAborted
            ) =>
        {
            return Err(HttpReadError::StaleConnection(format!(
                "read SIEM response status line: {err}"
            )));
        }
        Err(err) => {
            return Err(HttpReadError::Io(format!(
                "read SIEM response status line: {err}"
            )));
        }
    }

    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            HttpReadError::Io("invalid HTTP status line from SIEM collector".to_owned())
        })?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut connection_close = status_line.starts_with("HTTP/1.0");
    let mut header_bytes = status_line.len();
    let mut header_lines = 0usize;

    loop {
        if start.elapsed() >= timeout {
            return Err(HttpReadError::Io(
                "SIEM webhook response headers timed out".to_owned(),
            ));
        }
        header_lines += 1;
        if header_lines > MAX_RESPONSE_HEADER_LINES {
            return Err(HttpReadError::Io(
                "SIEM webhook response exceeded max header lines".to_owned(),
            ));
        }
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|err| HttpReadError::Io(format!("read SIEM response headers: {err}")))?;
        if n == 0 {
            connection_close = true;
            break;
        }
        header_bytes = header_bytes.saturating_add(n);
        if header_bytes > MAX_COLLECTOR_RESPONSE_BYTES {
            return Err(HttpReadError::Io(
                "SIEM webhook response headers too large".to_owned(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val.parse::<usize>() {
                    content_length = Some(len);
                }
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                if val.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            } else if key.eq_ignore_ascii_case("connection")
                && val.to_ascii_lowercase().contains("close")
            {
                connection_close = true;
            }
        }
    }

    if (100..200).contains(&status) || status == 204 || status == 304 {
        return Ok((status, connection_close));
    }

    if chunked {
        drain_chunked_body(reader, start, timeout)?;
    } else if let Some(len) = content_length {
        if len > MAX_COLLECTOR_RESPONSE_BYTES {
            return Ok((status, true));
        }
        if len > 0 {
            drain_exact_bytes(reader, len, start, timeout)?;
        }
    } else if connection_close {
        drain_until_eof(reader, start, timeout);
    } else {
        // Neither Content-Length nor chunked framing; close to avoid stream desync.
        connection_close = true;
    }

    Ok((status, connection_close))
}

fn drain_exact_bytes<R: Read>(
    reader: &mut BufReader<R>,
    mut remaining: usize,
    start: Instant,
    timeout: Duration,
) -> Result<(), HttpReadError> {
    let mut sink = [0u8; 2048];
    while remaining > 0 {
        if start.elapsed() >= timeout {
            return Err(HttpReadError::Io(
                "SIEM webhook response body timed out".to_owned(),
            ));
        }
        let to_read = remaining.min(sink.len());
        match reader.read(&mut sink[..to_read]) {
            Ok(0) => {
                return Err(HttpReadError::Io(
                    "SIEM collector closed connection mid-body".to_owned(),
                ));
            }
            Ok(n) => remaining -= n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(HttpReadError::Io(format!(
                    "read SIEM webhook response body: {err}"
                )));
            }
        }
    }
    Ok(())
}

fn drain_chunked_body<R: Read>(
    reader: &mut BufReader<R>,
    start: Instant,
    timeout: Duration,
) -> Result<(), HttpReadError> {
    let mut total_read = 0usize;
    loop {
        if start.elapsed() >= timeout {
            return Err(HttpReadError::Io(
                "SIEM webhook chunked response timed out".to_owned(),
            ));
        }
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|err| HttpReadError::Io(format!("read chunk size: {err}")))?;
        if n == 0 {
            return Err(HttpReadError::Io(
                "unexpected EOF reading chunked SIEM response".to_owned(),
            ));
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| HttpReadError::Io("invalid chunk size in SIEM response".to_owned()))?;
        if chunk_len == 0 {
            // Drain trailing headers until empty line.
            let mut trailer = String::new();
            loop {
                trailer.clear();
                let tn = reader
                    .read_line(&mut trailer)
                    .map_err(|err| HttpReadError::Io(format!("read chunk trailer: {err}")))?;
                if tn == 0 || trailer.trim().is_empty() {
                    break;
                }
            }
            return Ok(());
        }
        total_read = total_read.saturating_add(chunk_len);
        if total_read > MAX_COLLECTOR_RESPONSE_BYTES {
            return Err(HttpReadError::Io(
                "SIEM chunked response exceeded max size".to_owned(),
            ));
        }
        // Drain chunk payload + trailing CRLF.
        drain_exact_bytes(reader, chunk_len.saturating_add(2), start, timeout)?;
    }
}

fn drain_until_eof<R: Read>(reader: &mut BufReader<R>, start: Instant, timeout: Duration) {
    let mut sink = [0u8; 2048];
    let mut total = 0usize;
    while total < MAX_COLLECTOR_RESPONSE_BYTES && start.elapsed() < timeout {
        match reader.read(&mut sink) {
            Ok(0) => break,
            Ok(n) => total = total.saturating_add(n),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn classify_http_status(status: u16) -> Result<(), DeliveryError> {
    if (200..300).contains(&status) {
        Ok(())
    } else if status == 408 || status == 429 || (500..600).contains(&status) {
        Err(DeliveryError::Retryable {
            status: Some(status),
            message: format!("SIEM collector returned retryable HTTP {status}"),
        })
    } else if (400..500).contains(&status) {
        Err(DeliveryError::NonRetryable {
            status: Some(status),
            message: format!("SIEM collector rejected payload with HTTP {status}"),
        })
    } else {
        Err(DeliveryError::Retryable {
            status: Some(status),
            message: format!("SIEM collector returned HTTP {status}"),
        })
    }
}

fn format_rfc5424_syslog(payload: &[u8]) -> String {
    let text = String::from_utf8_lossy(payload);
    // PRI <134> = local0.info, version 1, structured audit payload.
    let body = format!("<134>1 - ordinality-appliance pqvcs-audit - - - {text}");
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
