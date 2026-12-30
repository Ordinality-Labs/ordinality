//! Reactor-backed HTTP/1.1 keep-alive session state and framing loop for
//! [`super::oidc_server::OidcExchangeServer`].

use std::io::{ErrorKind, Read};
use std::net::{Shutdown, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pqvcs_hosted_net::{CancellationToken, KeepAliveConfig, ParkedSession, WorkerOutcome};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;

use super::admin_api::AdminAuthConfig;
use super::observability::{HttpMetrics, ReadinessChecker, SiemMetrics};
use super::oidc_server::{
    dispatch_http_request, find_header_end, parse_content_length, write_http_json,
    RequestFramingError, CONNECTION_IO_TIMEOUT, MAX_HTTP_REQUEST_BYTES,
    MAX_SAML_OR_SCIM_HTTP_REQUEST_BYTES, READ_POLL_INTERVAL,
};

const CLOSE_NOTIFY_WRITE_TIMEOUT: Duration = Duration::from_millis(50);

/// Established TLS 1.3 HTTP/1.1 session preserved across idle waits in the reactor.
pub(super) struct HttpTlsSession {
    pub(super) stream: StreamOwned<ServerConnection, TcpStream>,
    pub(super) buf: Vec<u8>,
    connected_at: Instant,
    requests_served: usize,
    keep_alive: KeepAliveConfig,
}

enum BufferedTlsState {
    Ready,
    PeerClosed,
    Empty,
    Error,
}

impl HttpTlsSession {
    fn check_buffered_state(&mut self) -> BufferedTlsState {
        if !self.buf.is_empty() {
            return BufferedTlsState::Ready;
        }
        match self.stream.conn.process_new_packets() {
            Ok(io_state) => {
                if io_state.plaintext_bytes_to_read() > 0 {
                    BufferedTlsState::Ready
                } else if io_state.peer_has_closed() {
                    BufferedTlsState::PeerClosed
                } else {
                    BufferedTlsState::Empty
                }
            }
            Err(_) => BufferedTlsState::Error,
        }
    }

    fn next_idle_deadline(&self, now: Instant) -> Option<Instant> {
        if self.keep_alive.idle_timeout.is_zero()
            || self.requests_served >= self.keep_alive.max_requests
        {
            return None;
        }
        let lifetime_deadline = self
            .connected_at
            .checked_add(self.keep_alive.max_lifetime)?;
        if now >= lifetime_deadline {
            return None;
        }
        let idle_deadline = now
            .checked_add(self.keep_alive.idle_timeout)
            .unwrap_or(lifetime_deadline);
        Some(idle_deadline.min(lifetime_deadline))
    }

    fn can_keep_alive_after_current(&self, now: Instant) -> bool {
        let next_served = self.requests_served.saturating_add(1);
        !self.keep_alive.idle_timeout.is_zero()
            && next_served < self.keep_alive.max_requests
            && now.saturating_duration_since(self.connected_at) < self.keep_alive.max_lifetime
    }
}

impl ParkedSession for HttpTlsSession {
    fn tcp_stream(&self) -> &TcpStream {
        self.stream.get_ref()
    }

    fn close_clean(mut self) {
        let _ = self
            .stream
            .get_ref()
            .set_write_timeout(Some(CLOSE_NOTIFY_WRITE_TIMEOUT));
        self.stream.conn.send_close_notify();
        let _ = self.stream.conn.write_tls(&mut self.stream.sock);
        let _ = self.stream.get_ref().shutdown(Shutdown::Both);
        drop(self);
    }
}

/// Configures blocking mode, `TCP_NODELAY`, and bounded read/write timeouts on
/// an accepted or resumed HTTP TLS socket.
pub(super) fn configure_http_socket(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(false).is_err() {
        return false;
    }
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(READ_POLL_INTERVAL));
    let _ = stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT));
    true
}

/// Determines whether an incoming HTTP request allows keeping the connection
/// open based on the HTTP version and `Connection` header tokens (RFC 9112).
pub(super) fn should_keep_alive(head_str: &str) -> bool {
    let request_line = head_str.lines().next().unwrap_or("");
    let version = request_line.split_whitespace().nth(2).unwrap_or("");

    let mut saw_keep_alive = false;
    for line in head_str.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("connection") {
            continue;
        }
        for token in value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if token.eq_ignore_ascii_case("close") {
                return false;
            }
            if token.eq_ignore_ascii_case("keep-alive") {
                saw_keep_alive = true;
            }
        }
    }

    if version.eq_ignore_ascii_case("HTTP/1.1") {
        true
    } else if version.eq_ignore_ascii_case("HTTP/1.0") {
        saw_keep_alive
    } else {
        false
    }
}

/// Completes the TLS 1.3 server handshake for a newly accepted TCP connection
/// within `CONNECTION_IO_TIMEOUT` and returns a live [`HttpTlsSession`].
pub(super) fn establish_http_tls_session(
    mut stream: TcpStream,
    tls_config: &Arc<ServerConfig>,
    keep_alive: KeepAliveConfig,
    cancel: &CancellationToken,
    tls_handshakes: &AtomicUsize,
) -> Option<HttpTlsSession> {
    if !configure_http_socket(&stream) {
        let _ = stream.shutdown(Shutdown::Both);
        return None;
    }
    let Ok(mut conn) = ServerConnection::new(Arc::clone(tls_config)) else {
        let _ = stream.shutdown(Shutdown::Both);
        return None;
    };
    let handshake_deadline = Instant::now() + CONNECTION_IO_TIMEOUT;
    while conn.is_handshaking() {
        if cancel.is_cancelled() || Instant::now() >= handshake_deadline {
            let _ = stream.shutdown(Shutdown::Both);
            return None;
        }
        match conn.complete_io(&mut stream) {
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => {
                let _ = stream.shutdown(Shutdown::Both);
                return None;
            }
        }
    }
    tls_handshakes.fetch_add(1, Ordering::SeqCst);
    Some(HttpTlsSession {
        stream: StreamOwned::new(conn, stream),
        buf: Vec::new(),
        connected_at: Instant::now(),
        requests_served: 0,
        keep_alive,
    })
}

enum ReadRequestOutcome {
    Ready {
        pos: usize,
        body_start: usize,
        expected_len: usize,
    },
    WouldBlock,
    IdleClosed,
    Closed,
}

fn inspect_request_framing(
    session: &mut HttpTlsSession,
    framing: &mut Option<(usize, usize, usize)>,
    max_request_bytes: &mut usize,
) -> Result<bool, ()> {
    if session.buf.len() > *max_request_bytes {
        let _ = write_http_json(
            &mut session.stream,
            413,
            "Payload Too Large",
            &json!({"error": "request too large"}),
            false,
        );
        return Err(());
    }
    if framing.is_none()
        && let Some(pos) = find_header_end(&session.buf)
    {
        let Ok(head_str) = session
            .buf
            .get(..pos)
            .ok_or(())
            .and_then(|b| std::str::from_utf8(b).map_err(|_| ()))
        else {
            let _ = write_http_json(
                &mut session.stream,
                400,
                "Bad Request",
                &json!({"error": "malformed HTTP headers"}),
                false,
            );
            return Err(());
        };
        let req_path = head_str
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .map(|t| t.split_once('?').map_or(t, |(p, _)| p))
            .unwrap_or("");
        if req_path == "/v1/saml/acs" || req_path.starts_with("/scim/v2/") {
            *max_request_bytes = MAX_SAML_OR_SCIM_HTTP_REQUEST_BYTES;
        }
        let content_length = match parse_content_length(head_str) {
            Ok(len) => len,
            Err(RequestFramingError::InvalidContentLength) => {
                let _ = write_http_json(
                    &mut session.stream,
                    400,
                    "Bad Request",
                    &json!({"error": "invalid Content-Length header"}),
                    false,
                );
                return Err(());
            }
            Err(RequestFramingError::ConflictingTransferEncoding) => {
                let _ = write_http_json(
                    &mut session.stream,
                    400,
                    "Bad Request",
                    &json!({"error": "conflicting Transfer-Encoding and Content-Length headers"}),
                    false,
                );
                return Err(());
            }
            Err(RequestFramingError::UnsupportedTransferEncoding) => {
                let _ = write_http_json(
                    &mut session.stream,
                    501,
                    "Not Implemented",
                    &json!({"error": "Transfer-Encoding is not supported"}),
                    false,
                );
                return Err(());
            }
            Err(RequestFramingError::ContentLengthTooLarge) => {
                let _ = write_http_json(
                    &mut session.stream,
                    413,
                    "Payload Too Large",
                    &json!({"error": "request too large"}),
                    false,
                );
                return Err(());
            }
        };
        let body_start = pos.checked_add(4);
        let expected_len = body_start.and_then(|s| s.checked_add(content_length));
        let (Some(body_start), Some(expected_len)) = (body_start, expected_len) else {
            let _ = write_http_json(
                &mut session.stream,
                413,
                "Payload Too Large",
                &json!({"error": "request too large"}),
                false,
            );
            return Err(());
        };
        if expected_len > *max_request_bytes {
            let _ = write_http_json(
                &mut session.stream,
                413,
                "Payload Too Large",
                &json!({"error": "request too large"}),
                false,
            );
            return Err(());
        }
        *framing = Some((pos, body_start, expected_len));
    }
    if let Some((_, _, expected_len)) = *framing
        && session.buf.len() >= expected_len
    {
        return Ok(true);
    }
    Ok(false)
}

fn read_next_http_request(
    session: &mut HttpTlsSession,
    parked_deadline: Option<Instant>,
    cancel: &CancellationToken,
) -> ReadRequestOutcome {
    let mut chunk = [0u8; 4096];
    let mut framing: Option<(usize, usize, usize)> = None;
    let mut max_request_bytes = MAX_HTTP_REQUEST_BYTES;
    let read_deadline = Instant::now() + CONNECTION_IO_TIMEOUT;

    if !session.buf.is_empty() {
        match inspect_request_framing(session, &mut framing, &mut max_request_bytes) {
            Ok(true) => {
                if let Some((pos, body_start, expected_len)) = framing {
                    return ReadRequestOutcome::Ready {
                        pos,
                        body_start,
                        expected_len,
                    };
                }
            }
            Ok(false) => {}
            Err(()) => return ReadRequestOutcome::Closed,
        }
    }

    loop {
        if cancel.is_cancelled() {
            return ReadRequestOutcome::Closed;
        }
        let n = match session.stream.read(&mut chunk) {
            Ok(n) => n,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if cancel.is_cancelled() {
                    return ReadRequestOutcome::Closed;
                }
                if session.buf.is_empty()
                    && (parked_deadline.is_some() || !session.keep_alive.idle_timeout.is_zero())
                {
                    return ReadRequestOutcome::WouldBlock;
                }
                if Instant::now() >= read_deadline {
                    return ReadRequestOutcome::Closed;
                }
                continue;
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::UnexpectedEof && session.buf.is_empty() => {
                return ReadRequestOutcome::IdleClosed;
            }
            Err(_) => return ReadRequestOutcome::Closed,
        };
        if n == 0 {
            if session.buf.is_empty() {
                return ReadRequestOutcome::IdleClosed;
            }
            break;
        }
        session.buf.extend_from_slice(&chunk[..n]);
        match inspect_request_framing(session, &mut framing, &mut max_request_bytes) {
            Ok(true) => {
                if let Some((pos, body_start, expected_len)) = framing {
                    return ReadRequestOutcome::Ready {
                        pos,
                        body_start,
                        expected_len,
                    };
                }
            }
            Ok(false) => {}
            Err(()) => return ReadRequestOutcome::Closed,
        }
    }

    if let Some((pos, body_start, expected_len)) = framing
        && session.buf.len() >= expected_len
    {
        return ReadRequestOutcome::Ready {
            pos,
            body_start,
            expected_len,
        };
    }

    let _ = write_http_json(
        &mut session.stream,
        400,
        "Bad Request",
        &json!({"error": "malformed HTTP request"}),
        false,
    );
    ReadRequestOutcome::Closed
}

/// Drives an [`HttpTlsSession`] through one or more back-to-back HTTP/1.1
/// requests until the connection closes or becomes idle and ready to park.
#[allow(clippy::too_many_arguments)]
pub(super) fn drive_http_session(
    mut session: HttpTlsSession,
    mut current_deadline: Option<Instant>,
    auth_config: &AdminAuthConfig,
    appliance_dir: &Path,
    http_metrics: &HttpMetrics,
    siem_metrics: Option<&SiemMetrics>,
    readiness: &ReadinessChecker,
    cancel: &CancellationToken,
) -> WorkerOutcome<HttpTlsSession> {
    loop {
        match read_next_http_request(&mut session, current_deadline, cancel) {
            ReadRequestOutcome::Ready {
                pos,
                body_start,
                expected_len,
            } => {
                let head_str = session
                    .buf
                    .get(..pos)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .unwrap_or("");
                let client_wants_keep_alive = should_keep_alive(head_str);
                let now = Instant::now();
                let keep_alive = client_wants_keep_alive
                    && !cancel.is_cancelled()
                    && session.can_keep_alive_after_current(now);

                let head_owned = head_str.to_owned();
                let body_owned = session
                    .buf
                    .get(body_start..expected_len)
                    .unwrap_or(&[])
                    .to_vec();
                session.buf.drain(..expected_len);

                let write_res = dispatch_http_request(
                    &mut session.stream,
                    &head_owned,
                    &body_owned,
                    keep_alive,
                    auth_config,
                    appliance_dir,
                    http_metrics,
                    siem_metrics,
                    readiness,
                );
                session.requests_served = session.requests_served.saturating_add(1);

                if write_res.is_err() || !keep_alive || cancel.is_cancelled() {
                    session.close_clean();
                    return WorkerOutcome::Done;
                }

                let Some(next_deadline) = session.next_idle_deadline(Instant::now()) else {
                    session.close_clean();
                    return WorkerOutcome::Done;
                };

                match session.check_buffered_state() {
                    BufferedTlsState::Ready => {
                        current_deadline = Some(next_deadline);
                        continue;
                    }
                    BufferedTlsState::Empty => {
                        return WorkerOutcome::Park {
                            session,
                            deadline: next_deadline,
                        };
                    }
                    BufferedTlsState::PeerClosed | BufferedTlsState::Error => {
                        session.close_clean();
                        return WorkerOutcome::Done;
                    }
                }
            }
            ReadRequestOutcome::WouldBlock => {
                if !cancel.is_cancelled() {
                    let deadline =
                        current_deadline.or_else(|| session.next_idle_deadline(Instant::now()));
                    if let Some(deadline) = deadline
                        && Instant::now() < deadline
                    {
                        return WorkerOutcome::Park { session, deadline };
                    }
                }
                session.close_clean();
                return WorkerOutcome::Done;
            }
            ReadRequestOutcome::IdleClosed | ReadRequestOutcome::Closed => {
                session.close_clean();
                return WorkerOutcome::Done;
            }
        }
    }
}
