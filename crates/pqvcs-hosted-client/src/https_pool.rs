//! Bounded TLS 1.3 connection pooling, `ClientConfig` caching, and HTTP/1.1
//! response framing (`Content-Length` / incremental chunked) for the hosted
//! HTTPS client (`fetch_https_bundle`, `post_https_json`, `post_https_form`).

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::chunked::{ChunkedDecoder, ChunkedError, ChunkedStep};
use pqvcs_hosted_net::{ClientPoolConfig, ConnectionPool, PooledEntry, TransportError};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const MAX_HTTPS_TLS_CACHE_ENTRIES: usize = 64;
const MAX_HTTPS_POOL_KEYS: usize = 64;
const MAX_HTTPS_HEADER_BYTES: usize = 8_192;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct HttpsPoolKey {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) sni_host: String,
    pub(crate) ca_digest: [u8; 48],
}

pub(crate) type PooledHttpsStream = StreamOwned<ClientConnection, TcpStream>;

static HTTPS_TLS_CONFIG_CACHE: OnceLock<Mutex<HashMap<[u8; 48], Arc<ClientConfig>>>> =
    OnceLock::new();
static HTTPS_CONN_POOLS: OnceLock<Mutex<HashMap<HttpsPoolKey, ConnectionPool<PooledHttpsStream>>>> =
    OnceLock::new();

fn sha384_bytes(data: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out.copy_from_slice(digest(&SHA384, data).as_ref());
    out
}

pub(crate) fn load_cached_https_client_config(
    ca_der: &[u8],
) -> Result<(Arc<ClientConfig>, [u8; 48]), TransportError> {
    let ca_digest = sha384_bytes(ca_der);
    let cache = HTTPS_TLS_CONFIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(existing) = guard.get(&ca_digest)
    {
        return Ok((Arc::clone(existing), ca_digest));
    }

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|_| TransportError::AuthenticationFailed)?;
    let built = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TransportError::AuthenticationFailed)?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    if let Ok(mut guard) = cache.lock() {
        if !guard.contains_key(&ca_digest) && guard.len() >= MAX_HTTPS_TLS_CACHE_ENTRIES {
            guard.clear();
        }
        let cached = guard.entry(ca_digest).or_insert_with(|| Arc::clone(&built));
        return Ok((Arc::clone(cached), ca_digest));
    }
    Ok((built, ca_digest))
}

pub(crate) fn checkout_https_stream(key: &HttpsPoolKey) -> Option<PooledEntry<PooledHttpsStream>> {
    let pools = HTTPS_CONN_POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = pools.lock().ok()?;
    let pool = guard.get_mut(key)?;
    pool.checkout(Instant::now())
}

pub(crate) fn checkin_https_stream(key: HttpsPoolKey, entry: PooledEntry<PooledHttpsStream>) {
    let pools = HTTPS_CONN_POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = pools.lock() {
        if !guard.contains_key(&key) && guard.len() >= MAX_HTTPS_POOL_KEYS {
            guard.clear();
        }
        let pool = guard
            .entry(key)
            .or_insert_with(|| ConnectionPool::new(ClientPoolConfig::default()));
        pool.checkin(entry, Instant::now());
    }
}

pub(crate) fn is_stale_io_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
    )
}

pub(crate) enum HttpsExchangeError {
    StalePooled(TransportError),
    Fatal(TransportError),
}

enum HttpsBodyFraming {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

enum ActiveHttpsFraming {
    ContentLength(usize),
    Chunked(ChunkedDecoder),
    UntilEof,
}

fn map_chunked_error(err: ChunkedError) -> TransportError {
    match err {
        ChunkedError::BodyTooLarge | ChunkedError::WireBudgetExceeded => {
            TransportError::FrameTooLarge
        }
        ChunkedError::InvalidSizeHeader => {
            TransportError::MalformedFrame("invalid chunked size header")
        }
        ChunkedError::EmptyChunkSize => TransportError::MalformedFrame("empty chunked hex length"),
        ChunkedError::InvalidHexLength => {
            TransportError::MalformedFrame("invalid chunked hex length")
        }
        ChunkedError::MalformedFraming => {
            TransportError::MalformedFrame("malformed chunked framing")
        }
        ChunkedError::Truncated => TransportError::MalformedFrame("truncated chunked HTTP body"),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_https_response_head(
    header_text: &str,
    method: &str,
) -> Result<(u16, HttpsBodyFraming, bool), TransportError> {
    let status_line = header_text
        .lines()
        .next()
        .ok_or(TransportError::MalformedFrame("missing HTTP status line"))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(TransportError::MalformedFrame("invalid HTTP status code"))?;

    let mut content_length: Option<usize> = None;
    let mut has_chunked = false;
    let mut has_other_te = false;
    let mut saw_close = false;
    let mut saw_keep_alive = false;

    for line in header_text.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let name = k.trim();
        let val = v.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if val.to_ascii_lowercase().contains("chunked") {
                has_chunked = true;
            } else {
                has_other_te = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(TransportError::MalformedFrame("invalid Content-Length"));
            }
            let len = val
                .parse::<usize>()
                .map_err(|_| TransportError::FrameTooLarge)?;
            if content_length.is_some_and(|prev| prev != len) {
                return Err(TransportError::MalformedFrame("conflicting Content-Length"));
            }
            content_length = Some(len);
        } else if name.eq_ignore_ascii_case("connection") {
            for token in val.split(',').map(str::trim) {
                if token.eq_ignore_ascii_case("close") {
                    saw_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }

    if has_other_te {
        return Err(TransportError::MalformedFrame(
            "unsupported Transfer-Encoding",
        ));
    }
    if has_chunked && content_length.is_some() {
        return Err(TransportError::MalformedFrame(
            "conflicting Transfer-Encoding and Content-Length",
        ));
    }

    let framing = if has_chunked {
        HttpsBodyFraming::Chunked
    } else if let Some(len) = content_length {
        HttpsBodyFraming::ContentLength(len)
    } else if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status_code)
        || status_code == 204
        || status_code == 304
    {
        HttpsBodyFraming::ContentLength(0)
    } else {
        HttpsBodyFraming::UntilEof
    };

    let version_allows_ka = if version.eq_ignore_ascii_case("HTTP/1.1") {
        !saw_close
    } else if version.eq_ignore_ascii_case("HTTP/1.0") {
        saw_keep_alive && !saw_close
    } else {
        false
    };
    let can_keep_alive = version_allows_ka && !matches!(framing, HttpsBodyFraming::UntilEof);
    Ok((status_code, framing, can_keep_alive))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_https_on_stream(
    tls: &mut PooledHttpsStream,
    method: &str,
    req_head: &[u8],
    req_body: &[u8],
    start: Instant,
    timeout: Duration,
    max_bytes: usize,
    is_pooled: bool,
) -> Result<(u16, Vec<u8>, bool), HttpsExchangeError> {
    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(HttpsExchangeError::Fatal(TransportError::DeadlineExceeded));
    }
    tls.get_ref()
        .set_read_timeout(Some(remaining))
        .map_err(|err| HttpsExchangeError::Fatal(TransportError::Io(err.to_string())))?;
    tls.get_ref()
        .set_write_timeout(Some(remaining))
        .map_err(|err| HttpsExchangeError::Fatal(TransportError::Io(err.to_string())))?;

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
        if is_pooled && is_stale_io_error(err.kind()) {
            return Err(HttpsExchangeError::StalePooled(te));
        }
        return Err(HttpsExchangeError::Fatal(te));
    }

    let total_budget = max_bytes.saturating_add(MAX_HTTPS_HEADER_BYTES);
    let mut total_read = 0usize;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut parsed_head: Option<(usize, u16, ActiveHttpsFraming, bool)> = None;

    loop {
        if let Some((
            body_start,
            status_code,
            ActiveHttpsFraming::ContentLength(len),
            can_keep_alive,
        )) = parsed_head
        {
            let expected_end = body_start.saturating_add(len);
            if raw.len() >= expected_end {
                let reusable = can_keep_alive && raw.len() == expected_end;
                let body = raw
                    .get(body_start..expected_end)
                    .ok_or(HttpsExchangeError::Fatal(TransportError::MalformedFrame(
                        "http body",
                    )))?
                    .to_vec();
                return Ok((status_code, body, reusable));
            }
        }

        if start.elapsed() >= timeout {
            return Err(HttpsExchangeError::Fatal(TransportError::DeadlineExceeded));
        }
        match tls.read(&mut buf) {
            Ok(0) => {
                if total_read == 0 && is_pooled {
                    return Err(HttpsExchangeError::StalePooled(TransportError::Io(
                        "pooled HTTPS connection closed before response".to_owned(),
                    )));
                }
                break;
            }
            Ok(n) => {
                let slice = buf
                    .get(..n)
                    .ok_or(HttpsExchangeError::Fatal(TransportError::FrameTooLarge))?;
                let next_total = total_read
                    .checked_add(slice.len())
                    .ok_or(HttpsExchangeError::Fatal(TransportError::FrameTooLarge))?;
                if next_total > total_budget {
                    return Err(HttpsExchangeError::Fatal(TransportError::FrameTooLarge));
                }
                total_read = next_total;

                if let Some((
                    _,
                    status_code,
                    ActiveHttpsFraming::Chunked(decoder),
                    can_keep_alive,
                )) = parsed_head.as_mut()
                {
                    match decoder.push(slice) {
                        Ok(ChunkedStep::NeedMore) => {}
                        Ok(ChunkedStep::Complete { trailing_bytes, .. }) => {
                            let reusable = *can_keep_alive && trailing_bytes == 0;
                            let status = *status_code;
                            let Some((_, _, ActiveHttpsFraming::Chunked(decoder), _)) =
                                parsed_head.take()
                            else {
                                return Err(HttpsExchangeError::Fatal(
                                    TransportError::MalformedFrame("http body"),
                                ));
                            };
                            let body = decoder
                                .finish()
                                .map_err(|err| HttpsExchangeError::Fatal(map_chunked_error(err)))?;
                            return Ok((status, body, reusable));
                        }
                        Err(err) => {
                            return Err(HttpsExchangeError::Fatal(map_chunked_error(err)));
                        }
                    }
                    continue;
                }

                raw.extend_from_slice(slice);
                if parsed_head.is_none() {
                    if let Some(split) = find_header_end(&raw) {
                        let header_bytes = raw.get(..split).ok_or(HttpsExchangeError::Fatal(
                            TransportError::MalformedFrame("http headers"),
                        ))?;
                        let header_text = std::str::from_utf8(header_bytes).map_err(|_| {
                            HttpsExchangeError::Fatal(TransportError::MalformedFrame(
                                "http headers utf8",
                            ))
                        })?;
                        let (status_code, framing, can_keep_alive) =
                            parse_https_response_head(header_text, method)
                                .map_err(HttpsExchangeError::Fatal)?;
                        let body_start = split.checked_add(4).ok_or(HttpsExchangeError::Fatal(
                            TransportError::MalformedFrame("http body offset"),
                        ))?;
                        match framing {
                            HttpsBodyFraming::ContentLength(len) => {
                                if len > max_bytes {
                                    return Err(HttpsExchangeError::Fatal(
                                        TransportError::FrameTooLarge,
                                    ));
                                }
                                parsed_head = Some((
                                    body_start,
                                    status_code,
                                    ActiveHttpsFraming::ContentLength(len),
                                    can_keep_alive,
                                ));
                            }
                            HttpsBodyFraming::UntilEof => {
                                parsed_head = Some((
                                    body_start,
                                    status_code,
                                    ActiveHttpsFraming::UntilEof,
                                    can_keep_alive,
                                ));
                            }
                            HttpsBodyFraming::Chunked => {
                                let initial_body =
                                    raw.get(body_start..).ok_or(HttpsExchangeError::Fatal(
                                        TransportError::MalformedFrame("http body"),
                                    ))?;
                                let mut decoder = ChunkedDecoder::new(
                                    max_bytes,
                                    total_budget.saturating_sub(body_start),
                                );
                                let step = decoder.push(initial_body).map_err(|err| {
                                    HttpsExchangeError::Fatal(map_chunked_error(err))
                                })?;
                                raw = Vec::new();
                                match step {
                                    ChunkedStep::Complete { trailing_bytes, .. } => {
                                        let reusable = can_keep_alive && trailing_bytes == 0;
                                        let body = decoder.finish().map_err(|err| {
                                            HttpsExchangeError::Fatal(map_chunked_error(err))
                                        })?;
                                        return Ok((status_code, body, reusable));
                                    }
                                    ChunkedStep::NeedMore => {
                                        parsed_head = Some((
                                            body_start,
                                            status_code,
                                            ActiveHttpsFraming::Chunked(decoder),
                                            can_keep_alive,
                                        ));
                                    }
                                }
                            }
                        }
                    } else if raw.len() > MAX_HTTPS_HEADER_BYTES {
                        return Err(HttpsExchangeError::Fatal(TransportError::FrameTooLarge));
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if total_read == 0 && is_pooled && is_stale_io_error(err.kind()) => {
                return Err(HttpsExchangeError::StalePooled(TransportError::Io(
                    err.to_string(),
                )));
            }
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(HttpsExchangeError::Fatal(TransportError::DeadlineExceeded));
            }
            Err(err) => {
                return Err(HttpsExchangeError::Fatal(TransportError::Io(
                    err.to_string(),
                )));
            }
        }
    }

    let Some((body_start, status_code, framing, _)) = parsed_head else {
        return Err(HttpsExchangeError::Fatal(TransportError::MalformedFrame(
            "missing HTTP header terminator",
        )));
    };
    match framing {
        ActiveHttpsFraming::UntilEof => {
            let body = raw.get(body_start..).ok_or(HttpsExchangeError::Fatal(
                TransportError::MalformedFrame("http body"),
            ))?;
            if body.len() > max_bytes {
                return Err(HttpsExchangeError::Fatal(TransportError::FrameTooLarge));
            }
            Ok((status_code, body.to_vec(), false))
        }
        ActiveHttpsFraming::ContentLength(len) => {
            let expected_end = body_start.saturating_add(len);
            if raw.len() >= expected_end {
                let body = raw
                    .get(body_start..expected_end)
                    .ok_or(HttpsExchangeError::Fatal(TransportError::MalformedFrame(
                        "http body",
                    )))?
                    .to_vec();
                Ok((status_code, body, false))
            } else {
                Err(HttpsExchangeError::Fatal(TransportError::MalformedFrame(
                    "truncated HTTP body",
                )))
            }
        }
        ActiveHttpsFraming::Chunked(decoder) => match decoder.finish() {
            Ok(body) => Ok((status_code, body, false)),
            Err(err) => Err(HttpsExchangeError::Fatal(map_chunked_error(err))),
        },
    }
}

pub(crate) fn finalize_https_response(
    method: &str,
    status_code: u16,
    body: Vec<u8>,
) -> Result<Vec<u8>, TransportError> {
    if (300..400).contains(&status_code) {
        return Err(TransportError::RedirectDenied);
    }
    if status_code != 200 {
        let detail = std::str::from_utf8(&body).unwrap_or("").trim();
        if detail.is_empty() {
            return Err(TransportError::Rejected(format!(
                "HTTPS {method} returned HTTP {status_code}"
            )));
        }
        return Err(TransportError::Rejected(format!(
            "HTTPS {method} returned HTTP {status_code}: {detail}"
        )));
    }
    Ok(body)
}
