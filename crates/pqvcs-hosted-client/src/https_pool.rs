//! Bounded TLS 1.3 `ClientConfig` cache, connection pool, and HTTP/1.1
//! keep-alive response framing for [`crate::hosted_transport`].

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::{ClientPoolConfig, ConnectionPool, PooledEntry, TransportError};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const MAX_HTTPS_TLS_CACHE_ENTRIES: usize = 64;
const MAX_HTTPS_POOLS: usize = 64;
const HEADER_BUDGET: usize = 8_192;

type HttpsStream = StreamOwned<ClientConnection, TcpStream>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct HttpsPoolKey {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) sni_host: String,
    pub(crate) ca_digest: [u8; 48],
}

static TLS_CONFIG_CACHE: OnceLock<Mutex<HashMap<[u8; 48], Arc<ClientConfig>>>> = OnceLock::new();
static HTTPS_CONN_POOLS: OnceLock<Mutex<HashMap<HttpsPoolKey, ConnectionPool<HttpsStream>>>> =
    OnceLock::new();

pub(crate) fn load_cached_https_client_config(
    ca_cert_der: &[u8],
) -> Result<([u8; 48], Arc<ClientConfig>), TransportError> {
    let digest_val = digest(&SHA384, ca_cert_der);
    let mut ca_digest = [0u8; 48];
    ca_digest.copy_from_slice(digest_val.as_ref());

    let cache = TLS_CONFIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cfg) = guard.get(&ca_digest)
    {
        return Ok((ca_digest, Arc::clone(cfg)));
    }

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_cert_der.to_vec()))
        .map_err(|_| TransportError::AuthenticationFailed)?;
    let config = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TransportError::AuthenticationFailed)?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_HTTPS_TLS_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(ca_digest, Arc::clone(&config));
    }
    Ok((ca_digest, config))
}

fn checkout_pooled(key: &HttpsPoolKey) -> Option<PooledEntry<HttpsStream>> {
    let pools = HTTPS_CONN_POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = pools.lock().ok()?;
    guard.get_mut(key)?.checkout(Instant::now())
}

fn checkin_pooled(key: HttpsPoolKey, entry: PooledEntry<HttpsStream>) {
    let pools = HTTPS_CONN_POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = pools.lock() {
        if !guard.contains_key(&key) && guard.len() >= MAX_HTTPS_POOLS {
            guard.clear();
        }
        let pool = guard
            .entry(key)
            .or_insert_with(|| ConnectionPool::new(ClientPoolConfig::default()));
        pool.checkin(entry, Instant::now());
    }
}

fn is_stale_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
    )
}

enum ExchangeError {
    RetryableStale(TransportError),
    Fatal(TransportError),
}

pub(crate) struct HttpsResponse {
    pub(crate) status_code: u16,
    pub(crate) body: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_pooled_https(
    pool_key: HttpsPoolKey,
    addr: SocketAddr,
    tls_config: &Arc<ClientConfig>,
    server_name: &ServerName<'static>,
    req_head: &[u8],
    req_body: &[u8],
    method: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<HttpsResponse, TransportError> {
    let start = Instant::now();

    if let Some(mut pooled) = checkout_pooled(&pool_key) {
        let remaining = timeout.saturating_sub(start.elapsed());
        if !remaining.is_zero() {
            let _ = pooled.conn.get_ref().set_read_timeout(Some(remaining));
            let _ = pooled.conn.get_ref().set_write_timeout(Some(remaining));
            match exchange_once(
                &mut pooled.conn,
                req_head,
                req_body,
                method,
                start,
                timeout,
                max_bytes,
                true,
            ) {
                Ok((resp, reusable)) => {
                    if reusable && resp.status_code == 200 && start.elapsed() < timeout {
                        checkin_pooled(pool_key, pooled);
                    }
                    return Ok(resp);
                }
                Err(ExchangeError::RetryableStale(_)) => {
                    drop(pooled);
                }
                Err(ExchangeError::Fatal(err)) => {
                    drop(pooled);
                    return Err(err);
                }
            }
        }
    }

    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(TransportError::DeadlineExceeded);
    }
    let stream = TcpStream::connect_timeout(&addr, remaining)
        .map_err(|err| TransportError::Io(err.to_string()))?;
    let _ = stream.set_nodelay(true);
    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(TransportError::DeadlineExceeded);
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|err| TransportError::Io(err.to_string()))?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|err| TransportError::Io(err.to_string()))?;

    let conn = ClientConnection::new(Arc::clone(tls_config), server_name.clone())
        .map_err(|_| TransportError::AuthenticationFailed)?;
    let mut fresh = PooledEntry::new(StreamOwned::new(conn, stream), Instant::now());

    match exchange_once(
        &mut fresh.conn,
        req_head,
        req_body,
        method,
        start,
        timeout,
        max_bytes,
        false,
    ) {
        Ok((resp, reusable)) => {
            if reusable && resp.status_code == 200 && start.elapsed() < timeout {
                checkin_pooled(pool_key, fresh);
            }
            Ok(resp)
        }
        Err(ExchangeError::RetryableStale(err) | ExchangeError::Fatal(err)) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn exchange_once(
    tls: &mut HttpsStream,
    req_head: &[u8],
    req_body: &[u8],
    method: &str,
    start: Instant,
    timeout: Duration,
    max_bytes: usize,
    is_pooled: bool,
) -> Result<(HttpsResponse, bool), ExchangeError> {
    let write_res = tls
        .write_all(req_head)
        .and_then(|()| {
            if !req_body.is_empty() {
                tls.write_all(req_body)
            } else {
                Ok(())
            }
        })
        .and_then(|()| tls.flush());
    if let Err(err) = write_res {
        let te = TransportError::Io(err.to_string());
        return if is_pooled && is_stale_io_error(&err) {
            Err(ExchangeError::RetryableStale(te))
        } else {
            Err(ExchangeError::Fatal(te))
        };
    }

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let split = loop {
        if start.elapsed() >= timeout {
            return Err(ExchangeError::Fatal(TransportError::DeadlineExceeded));
        }
        match tls.read(&mut buf) {
            Ok(0) => {
                if raw.is_empty() && is_pooled {
                    return Err(ExchangeError::RetryableStale(TransportError::Io(
                        "pooled HTTPS connection closed before response".to_owned(),
                    )));
                }
                return Err(ExchangeError::Fatal(TransportError::MalformedFrame(
                    "missing HTTP header terminator",
                )));
            }
            Ok(n) => {
                let slice = buf
                    .get(..n)
                    .ok_or(ExchangeError::Fatal(TransportError::FrameTooLarge))?;
                raw.extend_from_slice(slice);
                if let Some(pos) = find_header_end(&raw) {
                    break pos;
                }
                if raw.len() > HEADER_BUDGET {
                    return Err(ExchangeError::Fatal(TransportError::FrameTooLarge));
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if raw.is_empty() && is_pooled && is_stale_io_error(&err) => {
                return Err(ExchangeError::RetryableStale(TransportError::Io(
                    err.to_string(),
                )));
            }
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(ExchangeError::Fatal(TransportError::DeadlineExceeded));
            }
            Err(err) => {
                return Err(ExchangeError::Fatal(TransportError::Io(err.to_string())));
            }
        }
    };

    let header_bytes =
        raw.get(..split)
            .ok_or(ExchangeError::Fatal(TransportError::MalformedFrame(
                "http headers",
            )))?;
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| ExchangeError::Fatal(TransportError::MalformedFrame("http headers utf8")))?;
    let status_line =
        header_text
            .lines()
            .next()
            .ok_or(ExchangeError::Fatal(TransportError::MalformedFrame(
                "missing HTTP status line",
            )))?;
    let mut parts = status_line.split_whitespace();
    let http_version = parts.next().unwrap_or("");
    let status_code =
        parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(ExchangeError::Fatal(TransportError::MalformedFrame(
                "invalid HTTP status code",
            )))?;

    let framing =
        parse_response_framing(http_version, header_text).map_err(ExchangeError::Fatal)?;
    let body_start =
        split
            .checked_add(4)
            .ok_or(ExchangeError::Fatal(TransportError::MalformedFrame(
                "http body offset",
            )))?;
    let initial_body = raw.split_off(body_start);

    if method.eq_ignore_ascii_case("HEAD") || status_code == 204 || status_code == 304 {
        let reusable = !framing.server_wants_close && initial_body.is_empty();
        return Ok((
            HttpsResponse {
                status_code,
                body: Vec::new(),
            },
            reusable,
        ));
    }

    if framing.is_chunked {
        let (body, clean_end) = read_chunked_body(tls, initial_body, start, timeout, max_bytes)
            .map_err(ExchangeError::Fatal)?;
        let reusable = !framing.server_wants_close && clean_end;
        return Ok((HttpsResponse { status_code, body }, reusable));
    }

    if let Some(content_length) = framing.content_length {
        if content_length > max_bytes {
            return Err(ExchangeError::Fatal(TransportError::FrameTooLarge));
        }
        let mut body = initial_body;
        if body.len() > content_length {
            body.truncate(content_length);
            return Ok((HttpsResponse { status_code, body }, false));
        }
        while body.len() < content_length {
            if start.elapsed() >= timeout {
                return Err(ExchangeError::Fatal(TransportError::DeadlineExceeded));
            }
            let remaining = content_length.saturating_sub(body.len());
            let cap = remaining.min(buf.len());
            let dst = buf
                .get_mut(..cap)
                .ok_or(ExchangeError::Fatal(TransportError::FrameTooLarge))?;
            match tls.read(dst) {
                Ok(0) => {
                    return Err(ExchangeError::Fatal(TransportError::MalformedFrame(
                        "truncated http body",
                    )));
                }
                Ok(n) => {
                    let slice = dst
                        .get(..n)
                        .ok_or(ExchangeError::Fatal(TransportError::FrameTooLarge))?;
                    body.extend_from_slice(slice);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    return Err(ExchangeError::Fatal(TransportError::DeadlineExceeded));
                }
                Err(err) => {
                    return Err(ExchangeError::Fatal(TransportError::Io(err.to_string())));
                }
            }
        }
        let reusable = !framing.server_wants_close;
        return Ok((HttpsResponse { status_code, body }, reusable));
    }

    // EOF-delimited fallback (non-reusable).
    let mut body = initial_body;
    if body.len() > max_bytes {
        return Err(ExchangeError::Fatal(TransportError::FrameTooLarge));
    }
    loop {
        if start.elapsed() >= timeout {
            return Err(ExchangeError::Fatal(TransportError::DeadlineExceeded));
        }
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice = buf
                    .get(..n)
                    .ok_or(ExchangeError::Fatal(TransportError::FrameTooLarge))?;
                if body.len().saturating_add(slice.len()) > max_bytes {
                    return Err(ExchangeError::Fatal(TransportError::FrameTooLarge));
                }
                body.extend_from_slice(slice);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(ExchangeError::Fatal(TransportError::DeadlineExceeded));
            }
            Err(err) => {
                return Err(ExchangeError::Fatal(TransportError::Io(err.to_string())));
            }
        }
    }
    Ok((HttpsResponse { status_code, body }, false))
}

struct ResponseFraming {
    is_chunked: bool,
    content_length: Option<usize>,
    server_wants_close: bool,
}

fn parse_response_framing(
    http_version: &str,
    head: &str,
) -> Result<ResponseFraming, TransportError> {
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut has_close = false;
    let mut has_keep_alive = false;

    for line in head.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let name = k.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if v.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let len = v
                .trim()
                .parse::<usize>()
                .map_err(|_| TransportError::MalformedFrame("invalid Content-Length"))?;
            if content_length.is_some_and(|prev| prev != len) {
                return Err(TransportError::MalformedFrame("conflicting Content-Length"));
            }
            content_length = Some(len);
        } else if name.eq_ignore_ascii_case("connection") {
            for token in v.split(',') {
                let t = token.trim();
                if t.eq_ignore_ascii_case("close") {
                    has_close = true;
                } else if t.eq_ignore_ascii_case("keep-alive") {
                    has_keep_alive = true;
                }
            }
        }
    }
    let server_wants_close = if has_close {
        true
    } else if http_version.eq_ignore_ascii_case("HTTP/1.1") {
        false
    } else if http_version.eq_ignore_ascii_case("HTTP/1.0") {
        !has_keep_alive
    } else {
        true
    };
    Ok(ResponseFraming {
        is_chunked,
        content_length,
        server_wants_close,
    })
}

fn read_chunked_body<R: Read>(
    stream: &mut R,
    mut buf: Vec<u8>,
    start: Instant,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), TransportError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut tmp = [0u8; 4096];

    let read_more = |stream: &mut R,
                     buf: &mut Vec<u8>,
                     tmp: &mut [u8; 4096]|
     -> Result<(), TransportError> {
        loop {
            if start.elapsed() >= timeout {
                return Err(TransportError::DeadlineExceeded);
            }
            match stream.read(tmp) {
                Ok(0) => {
                    return Err(TransportError::MalformedFrame("truncated chunked body"));
                }
                Ok(n) => {
                    let slice = tmp.get(..n).ok_or(TransportError::FrameTooLarge)?;
                    buf.extend_from_slice(slice);
                    return Ok(());
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    return Err(TransportError::DeadlineExceeded);
                }
                Err(err) => return Err(TransportError::Io(err.to_string())),
            }
        }
    };

    loop {
        let crlf_rel = loop {
            let tail = buf
                .get(pos..)
                .ok_or(TransportError::MalformedFrame("chunked offset"))?;
            if let Some(rel) = tail.windows(2).position(|w| w == b"\r\n") {
                break rel;
            }
            if tail.len() > HEADER_BUDGET {
                return Err(TransportError::FrameTooLarge);
            }
            read_more(stream, &mut buf, &mut tmp)?;
        };
        let line_end = pos
            .checked_add(crlf_rel)
            .ok_or(TransportError::MalformedFrame("chunked line end"))?;
        let size_bytes = buf
            .get(pos..line_end)
            .ok_or(TransportError::MalformedFrame("chunked size"))?;
        let size_line = std::str::from_utf8(size_bytes)
            .map_err(|_| TransportError::MalformedFrame("chunked size utf8"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| TransportError::MalformedFrame("chunked hex length"))?;
        pos = line_end
            .checked_add(2)
            .ok_or(TransportError::MalformedFrame("chunked advance"))?;

        if chunk_len == 0 {
            loop {
                let tail = buf
                    .get(pos..)
                    .ok_or(TransportError::MalformedFrame("chunked trailer offset"))?;
                if tail.starts_with(b"\r\n") {
                    pos = pos
                        .checked_add(2)
                        .ok_or(TransportError::MalformedFrame("chunked trailer end"))?;
                    break;
                }
                if let Some(end_rel) = tail.windows(4).position(|w| w == b"\r\n\r\n") {
                    pos = pos
                        .checked_add(end_rel)
                        .and_then(|v| v.checked_add(4))
                        .ok_or(TransportError::MalformedFrame("chunked trailer end"))?;
                    break;
                }
                if tail.len() > HEADER_BUDGET {
                    return Err(TransportError::FrameTooLarge);
                }
                read_more(stream, &mut buf, &mut tmp)?;
            }
            let clean_end = pos == buf.len();
            return Ok((out, clean_end));
        }

        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(TransportError::FrameTooLarge);
        }
        let data_end = pos
            .checked_add(chunk_len)
            .ok_or(TransportError::FrameTooLarge)?;
        let needed = data_end
            .checked_add(2)
            .ok_or(TransportError::FrameTooLarge)?;
        while buf.len() < needed {
            read_more(stream, &mut buf, &mut tmp)?;
        }
        let crlf = buf
            .get(data_end..needed)
            .ok_or(TransportError::MalformedFrame("chunked terminator"))?;
        if crlf != b"\r\n" {
            return Err(TransportError::MalformedFrame("chunked framing"));
        }
        let data = buf
            .get(pos..data_end)
            .ok_or(TransportError::MalformedFrame("chunked data"))?;
        out.extend_from_slice(data);
        pos = needed;
        if pos > 8_192 {
            buf.drain(..pos);
            pos = 0;
        }
    }
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}
