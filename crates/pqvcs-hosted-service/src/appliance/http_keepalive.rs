//! Parked TLS 1.3 HTTP/1.1 keep-alive session state and connection-header
//! negotiation for [`super::oidc_server::OidcExchangeServer`].

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pqvcs_hosted_net::{CancellationToken, KeepAliveConfig, ParkedSession, WorkerOutcome};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};

use super::admin_api::HttpResponse;
use super::http_safety::{
    format_validated_http_head, write_response_bytes, INVALID_RESPONSE_HEADER_BODY,
};
use super::oidc_server::{parse_content_length, RequestFramingError};

/// State of already-buffered plaintext or leftover bytes on a persistent HTTP
/// TLS 1.3 session before parking it in the idle reactor.
pub(super) enum BufferedHttpState {
    Ready,
    PeerClosed,
    Error,
    Empty,
}

/// Established TLS 1.3 HTTP/1.1 session preserved across idle waits in the reactor.
pub(super) struct ParkedHttpSession {
    pub(super) stream: StreamOwned<ServerConnection, TcpStream>,
    pub(super) leftover: Vec<u8>,
    pub(super) peer_leaf_der: Option<Vec<u8>>,
    created_at: Instant,
    requests_served: usize,
    keep_alive: KeepAliveConfig,
}

impl ParkedHttpSession {
    pub(super) fn new(
        stream: StreamOwned<ServerConnection, TcpStream>,
        keep_alive: KeepAliveConfig,
    ) -> Self {
        let peer_leaf_der = stream
            .conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| c.as_ref().to_vec());
        Self {
            stream,
            leftover: Vec::new(),
            peer_leaf_der,
            created_at: Instant::now(),
            requests_served: 0,
            keep_alive,
        }
    }

    /// Returns `true` if another request may be served on this connection after
    /// completing the current request.
    pub(super) fn can_keep_alive_after_current(
        &self,
        now: Instant,
        max_idle_connections: usize,
        cancel: &CancellationToken,
    ) -> bool {
        if cancel.is_cancelled() || max_idle_connections == 0 {
            return false;
        }
        if self.keep_alive.idle_timeout.is_zero() {
            return false;
        }
        if self.requests_served.saturating_add(1) >= self.keep_alive.max_requests {
            return false;
        }
        now < self.created_at + self.keep_alive.max_lifetime
    }

    /// Records completion of one request and returns the next idle/lifetime
    /// deadline if the session remains eligible for parking.
    pub(super) fn record_request_and_next_deadline(
        &mut self,
        now: Instant,
        max_idle_connections: usize,
        cancel: &CancellationToken,
    ) -> Option<Instant> {
        self.requests_served = self.requests_served.saturating_add(1);
        if cancel.is_cancelled() || max_idle_connections == 0 {
            return None;
        }
        if self.keep_alive.idle_timeout.is_zero()
            || self.requests_served >= self.keep_alive.max_requests
        {
            return None;
        }
        let max_deadline = self.created_at + self.keep_alive.max_lifetime;
        if now >= max_deadline {
            return None;
        }
        let idle_deadline = now + self.keep_alive.idle_timeout;
        Some(idle_deadline.min(max_deadline))
    }

    /// Checks for leftover request bytes or already-decrypted TLS plaintext
    /// before parking the socket in the reactor.
    pub(super) fn check_buffered_state(&mut self) -> BufferedHttpState {
        if !self.leftover.is_empty() {
            return BufferedHttpState::Ready;
        }
        match self.stream.conn.process_new_packets() {
            Ok(io_state) => {
                if io_state.plaintext_bytes_to_read() > 0 {
                    BufferedHttpState::Ready
                } else if io_state.peer_has_closed() {
                    BufferedHttpState::PeerClosed
                } else {
                    BufferedHttpState::Empty
                }
            }
            Err(_) => BufferedHttpState::Error,
        }
    }
}

impl ParkedSession for ParkedHttpSession {
    fn tcp_stream(&self) -> &TcpStream {
        self.stream.get_ref()
    }

    fn close_clean(mut self) {
        self.stream.conn.send_close_notify();
        let _ = self.stream.conn.complete_io(&mut self.stream.sock);
        let _ = self.stream.get_ref().shutdown(Shutdown::Both);
        drop(self);
    }
}

/// Configures blocking mode, `TCP_NODELAY`, and bounded read/write timeouts on
/// an HTTP TLS socket.
pub(super) fn configure_http_socket(
    stream: &TcpStream,
    read_timeout: Duration,
    write_timeout: Duration,
) -> Result<(), std::io::Error> {
    stream.set_nonblocking(false)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(read_timeout))?;
    stream.set_write_timeout(Some(write_timeout))?;
    Ok(())
}

/// Performs the TLS 1.3 server handshake bounded by `timeout` and `cancel`.
pub(super) fn establish_http_tls_session(
    mut stream: TcpStream,
    tls_config: &Arc<ServerConfig>,
    keep_alive: KeepAliveConfig,
    read_poll_interval: Duration,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Option<ParkedHttpSession> {
    if configure_http_socket(&stream, read_poll_interval, io_timeout).is_err() {
        let _ = stream.shutdown(Shutdown::Both);
        return None;
    }
    let Ok(mut conn) = ServerConnection::new(Arc::clone(tls_config)) else {
        let _ = stream.shutdown(Shutdown::Both);
        return None;
    };
    let deadline = Instant::now() + io_timeout;
    while conn.is_handshaking() {
        if cancel.is_cancelled() || Instant::now() >= deadline {
            let _ = stream.shutdown(Shutdown::Both);
            return None;
        }
        match conn.complete_io(&mut stream) {
            Ok((0, 0)) => {
                let _ = stream.shutdown(Shutdown::Both);
                return None;
            }
            Ok(_) => {}
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if cancel.is_cancelled() || Instant::now() >= deadline {
                    let _ = stream.shutdown(Shutdown::Both);
                    return None;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = stream.shutdown(Shutdown::Both);
                return None;
            }
        }
    }
    Some(ParkedHttpSession::new(
        StreamOwned::new(conn, stream),
        keep_alive,
    ))
}

/// Determines whether an incoming HTTP request requests persistent keep-alive
/// per RFC 9112 Section 9.3.
pub(super) fn request_wants_keep_alive(http_version: &str, head: &str) -> bool {
    let mut has_close = false;
    let mut has_keep_alive = false;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("connection") {
            continue;
        }
        for token in value.split(',') {
            let trimmed = token.trim();
            if trimmed.eq_ignore_ascii_case("close") {
                has_close = true;
            } else if trimmed.eq_ignore_ascii_case("keep-alive") {
                has_keep_alive = true;
            }
        }
    }
    if has_close {
        return false;
    }
    if http_version.eq_ignore_ascii_case("HTTP/1.1") {
        true
    } else if http_version.eq_ignore_ascii_case("HTTP/1.0") {
        has_keep_alive
    } else {
        false
    }
}

pub(super) enum HttpStepOutcome {
    KeepAlive,
    WouldBlock,
    Close,
}

pub(super) struct ParsedHttpRequest {
    pub(super) head: String,
    pub(super) body: Vec<u8>,
}

pub(super) enum ReadHttpRequestResult {
    Request(ParsedHttpRequest),
    WouldBlock,
    Close,
}

/// Drives one or more keep-alive HTTP requests on `session` until the session
/// either closes or has no immediately buffered plaintext and is parked back in
/// the reactor.
pub(super) fn drive_http_session_with<F>(
    mut session: ParkedHttpSession,
    mut current_deadline: Option<Instant>,
    max_idle_connections: usize,
    cancel: &CancellationToken,
    mut handle_step: F,
) -> WorkerOutcome<ParkedHttpSession>
where
    F: FnMut(&mut ParkedHttpSession, Option<Instant>) -> HttpStepOutcome,
{
    loop {
        match handle_step(&mut session, current_deadline) {
            HttpStepOutcome::KeepAlive => {
                let now = Instant::now();
                let Some(next_deadline) =
                    session.record_request_and_next_deadline(now, max_idle_connections, cancel)
                else {
                    session.close_clean();
                    return WorkerOutcome::Done;
                };
                match session.check_buffered_state() {
                    BufferedHttpState::Ready => {
                        current_deadline = Some(next_deadline);
                        continue;
                    }
                    BufferedHttpState::PeerClosed | BufferedHttpState::Error => {
                        session.close_clean();
                        return WorkerOutcome::Done;
                    }
                    BufferedHttpState::Empty => {
                        return WorkerOutcome::Park {
                            session,
                            deadline: next_deadline,
                        };
                    }
                }
            }
            HttpStepOutcome::WouldBlock => {
                if !cancel.is_cancelled()
                    && let Some(deadline) = current_deadline
                    && Instant::now() < deadline
                {
                    return WorkerOutcome::Park { session, deadline };
                }
                session.close_clean();
                return WorkerOutcome::Done;
            }
            HttpStepOutcome::Close => {
                session.close_clean();
                return WorkerOutcome::Done;
            }
        }
    }
}

/// Reads and validates one framed HTTP request from `session`, preserving any
/// trailing pipelined bytes in `session.leftover`.
pub(super) fn read_http_request(
    session: &mut ParkedHttpSession,
    current_deadline: Option<Instant>,
    default_max_bytes: usize,
    saml_scim_max_bytes: usize,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> ReadHttpRequestResult {
    let mut buf = std::mem::take(&mut session.leftover);
    let mut chunk = [0u8; 4096];
    let mut framing: Option<(usize, usize, usize)> = None;
    let mut max_request_bytes = default_max_bytes;
    let read_deadline = Instant::now() + io_timeout;
    let stream = &mut session.stream;

    loop {
        if !buf.is_empty() {
            if buf.len() > max_request_bytes {
                let _ = write_http_json(
                    stream,
                    413,
                    "Payload Too Large",
                    &json!({"error": "request too large"}),
                    false,
                );
                return ReadHttpRequestResult::Close;
            }
            if framing.is_none()
                && let Some(pos) = find_header_end(&buf)
            {
                let Ok(head_str) = buf
                    .get(..pos)
                    .ok_or(())
                    .and_then(|b| std::str::from_utf8(b).map_err(|_| ()))
                else {
                    let _ = write_http_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": "malformed HTTP headers"}),
                        false,
                    );
                    return ReadHttpRequestResult::Close;
                };
                let req_path = head_str
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .map(|t| t.split_once('?').map_or(t, |(p, _)| p))
                    .unwrap_or("");
                if req_path == "/v1/saml/acs" || req_path.starts_with("/scim/v2/") {
                    max_request_bytes = saml_scim_max_bytes;
                }
                let content_length = match parse_content_length(head_str) {
                    Ok(len) => len,
                    Err(RequestFramingError::InvalidContentLength) => {
                        let _ = write_http_json(
                            stream,
                            400,
                            "Bad Request",
                            &json!({"error": "invalid Content-Length header"}),
                            false,
                        );
                        return ReadHttpRequestResult::Close;
                    }
                    Err(RequestFramingError::ConflictingTransferEncoding) => {
                        let _ = write_http_json(
                            stream,
                            400,
                            "Bad Request",
                            &json!({"error": "conflicting Transfer-Encoding and Content-Length headers"}),
                            false,
                        );
                        return ReadHttpRequestResult::Close;
                    }
                    Err(RequestFramingError::UnsupportedTransferEncoding) => {
                        let _ = write_http_json(
                            stream,
                            501,
                            "Not Implemented",
                            &json!({"error": "Transfer-Encoding is not supported"}),
                            false,
                        );
                        return ReadHttpRequestResult::Close;
                    }
                    Err(RequestFramingError::ContentLengthTooLarge) => {
                        let _ = write_http_json(
                            stream,
                            413,
                            "Payload Too Large",
                            &json!({"error": "request too large"}),
                            false,
                        );
                        return ReadHttpRequestResult::Close;
                    }
                };
                let body_start = pos.checked_add(4);
                let expected_len = body_start.and_then(|s| s.checked_add(content_length));
                let (Some(body_start), Some(expected_len)) = (body_start, expected_len) else {
                    let _ = write_http_json(
                        stream,
                        413,
                        "Payload Too Large",
                        &json!({"error": "request too large"}),
                        false,
                    );
                    return ReadHttpRequestResult::Close;
                };
                if expected_len > max_request_bytes {
                    let _ = write_http_json(
                        stream,
                        413,
                        "Payload Too Large",
                        &json!({"error": "request too large"}),
                        false,
                    );
                    return ReadHttpRequestResult::Close;
                }
                framing = Some((pos, body_start, expected_len));
            }
            if let Some((_, _, expected_len)) = framing
                && buf.len() >= expected_len
            {
                break;
            }
        }

        if cancel.is_cancelled() {
            return ReadHttpRequestResult::Close;
        }
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if cancel.is_cancelled() {
                    return ReadHttpRequestResult::Close;
                }
                if buf.is_empty() && current_deadline.is_some() {
                    return ReadHttpRequestResult::WouldBlock;
                }
                if Instant::now() >= read_deadline {
                    return ReadHttpRequestResult::Close;
                }
                continue;
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return ReadHttpRequestResult::Close,
        };
        if n == 0 {
            if buf.is_empty() {
                return ReadHttpRequestResult::Close;
            }
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let Some((pos, body_start, expected_len)) = framing else {
        if !buf.is_empty() {
            let _ = write_http_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": "malformed HTTP request"}),
                false,
            );
        }
        return ReadHttpRequestResult::Close;
    };
    if buf.len() < expected_len {
        let _ = write_http_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "malformed HTTP request"}),
            false,
        );
        return ReadHttpRequestResult::Close;
    }
    if buf.len() > expected_len {
        session.leftover = buf.split_off(expected_len);
    }

    let head = buf
        .get(..pos)
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("")
        .to_owned();
    let body = buf.get(body_start..expected_len).unwrap_or(&[]).to_vec();
    ReadHttpRequestResult::Request(ParsedHttpRequest { head, body })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(super) fn write_http_response_with_keep_alive<S: Write>(
    stream: &mut S,
    resp: &HttpResponse,
    keep_alive: bool,
) -> Result<(), String> {
    let head = match format_validated_http_head(resp, keep_alive) {
        Ok(head) => head,
        Err(err) => {
            let _ = write_http_text(
                stream,
                500,
                "Internal Server Error",
                "application/json",
                INVALID_RESPONSE_HEADER_BODY,
                false,
            );
            return Err(err);
        }
    };
    write_response_bytes(stream, head.as_bytes(), &resp.body)
}

pub(super) fn write_http_text<S: Write>(
    stream: &mut S,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
    keep_alive: bool,
) -> Result<(), String> {
    let payload = body.as_bytes();
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: {connection}\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(resp.as_bytes())
        .and_then(|()| stream.write_all(payload))
        .and_then(|()| stream.flush())
        .map_err(|err| format!("write HTTP text response: {err}"))
}

pub(super) fn write_http_json<S: Write>(
    stream: &mut S,
    status: u16,
    reason: &str,
    body: &Value,
    keep_alive: bool,
) -> Result<(), String> {
    let payload = serde_json::to_string(body).map_err(|err| format!("encode JSON: {err}"))?;
    write_http_text(
        stream,
        status,
        reason,
        "application/json",
        &payload,
        keep_alive,
    )
}
