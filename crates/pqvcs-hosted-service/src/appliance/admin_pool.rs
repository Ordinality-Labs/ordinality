//! Bounded TLS 1.3 connection pooling, mTLS `ClientConfig` caching, and
//! HTTP/1.1 response framing (`Content-Length` / incremental chunked) for the
//! remote appliance admin client.

use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use pqvcs_hosted_net::chunked::{ChunkedDecoder, ChunkedError, ChunkedStep};
use pqvcs_hosted_net::{ClientPoolConfig, ConnectionPool, PooledEntry};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::admin_client::load_client_cert_and_key;
use super::jwks_cache::load_cached_root_store;

pub(super) const ADMIN_CLIENT_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const MAX_ADMIN_HEADER_BYTES: usize = 16 * 1024;
pub(super) const MAX_ADMIN_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ADMIN_TLS_CACHE_ENTRIES: usize = 64;
const MAX_ADMIN_POOL_KEYS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct FileIdentity {
    canonical_path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

pub(super) fn file_identity(path: &Path) -> Result<FileIdentity, std::io::Error> {
    let canonical_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let meta = fs::metadata(&canonical_path)?;
    Ok(FileIdentity {
        canonical_path,
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AdminMtlsConfigKey {
    ca_identity: Option<FileIdentity>,
    mtls_identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct AdminPoolKey {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) sni_host: String,
    pub(super) ca_identity: Option<FileIdentity>,
    pub(super) mtls_identity: Option<FileIdentity>,
}

pub(super) type PooledAdminStream = StreamOwned<ClientConnection, TcpStream>;

static ADMIN_MTLS_CONFIG_CACHE: OnceLock<Mutex<HashMap<AdminMtlsConfigKey, Arc<ClientConfig>>>> =
    OnceLock::new();
static ADMIN_CONN_POOLS: OnceLock<Mutex<HashMap<AdminPoolKey, ConnectionPool<PooledAdminStream>>>> =
    OnceLock::new();

pub(super) fn load_cached_admin_mtls_config(
    ca_str: Option<&str>,
    ca_identity: Option<FileIdentity>,
    cred_path: &Path,
    mtls_identity: FileIdentity,
) -> Result<Arc<ClientConfig>, String> {
    let key = AdminMtlsConfigKey {
        ca_identity,
        mtls_identity,
    };
    let cache = ADMIN_MTLS_CONFIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(existing) = guard.get(&key)
    {
        return Ok(Arc::clone(existing));
    }

    let roots = load_cached_root_store(ca_str)?;
    let (cert_der, key_der) = load_client_cert_and_key(cred_path)?;
    let built = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| format!("configure TLS 1.3 for admin client: {err}"))?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
            )
            .map_err(|err| format!("configure operator mTLS client cert: {err}"))?,
    );

    if let Ok(mut guard) = cache.lock() {
        if !guard.contains_key(&key) && guard.len() >= MAX_ADMIN_TLS_CACHE_ENTRIES {
            guard.clear();
        }
        let cached = guard.entry(key).or_insert_with(|| Arc::clone(&built));
        return Ok(Arc::clone(cached));
    }
    Ok(built)
}

pub(super) fn checkout_admin_stream(key: &AdminPoolKey) -> Option<PooledEntry<PooledAdminStream>> {
    let pools = ADMIN_CONN_POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = pools.lock().ok()?;
    let pool = guard.get_mut(key)?;
    pool.checkout(Instant::now())
}

pub(super) fn checkin_admin_stream(key: AdminPoolKey, entry: PooledEntry<PooledAdminStream>) {
    let pools = ADMIN_CONN_POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = pools.lock() {
        if !guard.contains_key(&key) && guard.len() >= MAX_ADMIN_POOL_KEYS {
            guard.clear();
        }
        let pool = guard
            .entry(key)
            .or_insert_with(|| ConnectionPool::new(ClientPoolConfig::default()));
        pool.checkin(entry, Instant::now());
    }
}

pub(super) fn is_stale_io_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
    )
}

#[derive(Debug)]
pub(super) enum AdminExchangeError {
    StalePooled(String),
    Fatal(String),
}

enum ResponseBodyFraming {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

enum ActiveAdminFraming {
    ContentLength(usize),
    Chunked(ChunkedDecoder),
    UntilEof,
}

fn map_admin_chunked_error(err: ChunkedError) -> AdminExchangeError {
    let msg = match err {
        ChunkedError::BodyTooLarge => "chunked response exceeded maximum allowed size",
        ChunkedError::WireBudgetExceeded => "remote admin response exceeded maximum allowed size",
        ChunkedError::InvalidSizeHeader => "invalid chunked size header",
        ChunkedError::EmptyChunkSize | ChunkedError::InvalidHexLength => {
            "invalid chunked hex length"
        }
        ChunkedError::MalformedFraming => "malformed chunked response framing",
        ChunkedError::Truncated => "truncated chunked HTTP response from admin endpoint",
    };
    AdminExchangeError::Fatal(msg.to_owned())
}

fn parse_admin_response_head(
    head: &str,
    method: &str,
) -> Result<(u16, ResponseBodyFraming, bool), String> {
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| "invalid HTTP status line from admin endpoint".to_owned())?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid HTTP status line from admin endpoint".to_owned())?;

    let mut content_length: Option<usize> = None;
    let mut has_chunked = false;
    let mut has_other_te = false;
    let mut saw_close = false;
    let mut saw_keep_alive = false;

    for line in head.lines().skip(1) {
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
                return Err("invalid Content-Length in admin HTTP response".to_owned());
            }
            let len = val
                .parse::<usize>()
                .map_err(|_| "Content-Length overflow in admin HTTP response".to_owned())?;
            if content_length.is_some_and(|prev| prev != len) {
                return Err("conflicting Content-Length headers in admin HTTP response".to_owned());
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
        return Err("unsupported Transfer-Encoding in admin HTTP response".to_owned());
    }
    if has_chunked && content_length.is_some() {
        return Err(
            "conflicting Transfer-Encoding and Content-Length in admin HTTP response".to_owned(),
        );
    }

    let framing = if has_chunked {
        ResponseBodyFraming::Chunked
    } else if let Some(len) = content_length {
        ResponseBodyFraming::ContentLength(len)
    } else if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        ResponseBodyFraming::ContentLength(0)
    } else {
        ResponseBodyFraming::UntilEof
    };

    let version_allows_ka = if version.eq_ignore_ascii_case("HTTP/1.1") {
        !saw_close
    } else if version.eq_ignore_ascii_case("HTTP/1.0") {
        saw_keep_alive && !saw_close
    } else {
        false
    };
    let can_keep_alive = version_allows_ka && !matches!(framing, ResponseBodyFraming::UntilEof);
    Ok((status, framing, can_keep_alive))
}

pub(super) fn read_framed_admin_response<R: Read>(
    stream: &mut R,
    method: &str,
    start: Instant,
    timeout: Duration,
    max_body_bytes: usize,
) -> Result<(u16, Vec<u8>, bool), AdminExchangeError> {
    let mut total_read = 0usize;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut parsed_head: Option<(usize, u16, ActiveAdminFraming, bool)> = None;
    let total_budget = max_body_bytes.saturating_add(MAX_ADMIN_HEADER_BYTES);

    loop {
        if let Some((body_start, status, ActiveAdminFraming::ContentLength(len), can_keep_alive)) =
            parsed_head
        {
            let expected_end = body_start.saturating_add(len);
            if raw.len() >= expected_end {
                let reusable = can_keep_alive && raw.len() == expected_end;
                return Ok((status, raw[body_start..expected_end].to_vec(), reusable));
            }
        }

        if start.elapsed() >= timeout {
            return Err(AdminExchangeError::Fatal(
                "remote admin request timed out".to_owned(),
            ));
        }

        match stream.read(&mut chunk) {
            Ok(0) => {
                if total_read == 0 {
                    return Err(AdminExchangeError::StalePooled(
                        "remote admin connection closed before response".to_owned(),
                    ));
                }
                break;
            }
            Ok(n) => {
                let Some(next_total) = total_read.checked_add(n) else {
                    return Err(AdminExchangeError::Fatal(
                        "remote admin response exceeded maximum allowed size".to_owned(),
                    ));
                };
                if next_total > total_budget {
                    return Err(AdminExchangeError::Fatal(
                        "remote admin response exceeded maximum allowed size".to_owned(),
                    ));
                }
                total_read = next_total;

                if let Some((_, status, ActiveAdminFraming::Chunked(decoder), can_keep_alive)) =
                    parsed_head.as_mut()
                {
                    match decoder.push(&chunk[..n]) {
                        Ok(ChunkedStep::NeedMore) => {}
                        Ok(ChunkedStep::Complete { trailing_bytes, .. }) => {
                            let reusable = *can_keep_alive && trailing_bytes == 0;
                            let status = *status;
                            let Some((_, _, ActiveAdminFraming::Chunked(decoder), _)) =
                                parsed_head.take()
                            else {
                                return Err(AdminExchangeError::Fatal(
                                    "malformed HTTP response from admin endpoint".to_owned(),
                                ));
                            };
                            let body = decoder.finish().map_err(map_admin_chunked_error)?;
                            return Ok((status, body, reusable));
                        }
                        Err(err) => return Err(map_admin_chunked_error(err)),
                    }
                    continue;
                }

                raw.extend_from_slice(&chunk[..n]);
                if parsed_head.is_none() {
                    if let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| {
                            AdminExchangeError::Fatal(
                                "non-UTF-8 HTTP headers from admin endpoint".to_owned(),
                            )
                        })?;
                        let (status, framing, can_keep_alive) =
                            parse_admin_response_head(head, method)
                                .map_err(AdminExchangeError::Fatal)?;
                        let body_start = header_end + 4;
                        match framing {
                            ResponseBodyFraming::ContentLength(len) => {
                                if len > max_body_bytes {
                                    return Err(AdminExchangeError::Fatal(
                                        "remote admin response exceeded maximum allowed size"
                                            .to_owned(),
                                    ));
                                }
                                parsed_head = Some((
                                    body_start,
                                    status,
                                    ActiveAdminFraming::ContentLength(len),
                                    can_keep_alive,
                                ));
                            }
                            ResponseBodyFraming::UntilEof => {
                                parsed_head = Some((
                                    body_start,
                                    status,
                                    ActiveAdminFraming::UntilEof,
                                    can_keep_alive,
                                ));
                            }
                            ResponseBodyFraming::Chunked => {
                                let mut decoder = ChunkedDecoder::new(
                                    max_body_bytes,
                                    total_budget.saturating_sub(body_start),
                                );
                                let step = decoder
                                    .push(&raw[body_start..])
                                    .map_err(map_admin_chunked_error)?;
                                raw = Vec::new();
                                match step {
                                    ChunkedStep::Complete { trailing_bytes, .. } => {
                                        let reusable = can_keep_alive && trailing_bytes == 0;
                                        let body =
                                            decoder.finish().map_err(map_admin_chunked_error)?;
                                        return Ok((status, body, reusable));
                                    }
                                    ChunkedStep::NeedMore => {
                                        parsed_head = Some((
                                            body_start,
                                            status,
                                            ActiveAdminFraming::Chunked(decoder),
                                            can_keep_alive,
                                        ));
                                    }
                                }
                            }
                        }
                    } else if raw.len() > MAX_ADMIN_HEADER_BYTES {
                        return Err(AdminExchangeError::Fatal(
                            "remote admin response headers exceeded maximum allowed size"
                                .to_owned(),
                        ));
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if total_read == 0 && is_stale_io_error(err.kind()) => {
                return Err(AdminExchangeError::StalePooled(format!(
                    "read remote admin HTTP response: {err}"
                )));
            }
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
            Err(err) => {
                return Err(AdminExchangeError::Fatal(format!(
                    "read remote admin HTTP response: {err}"
                )));
            }
        }
    }

    let Some((body_start, status, framing, _)) = parsed_head else {
        return Err(AdminExchangeError::Fatal(
            "malformed HTTP response from admin endpoint".to_owned(),
        ));
    };
    match framing {
        ActiveAdminFraming::UntilEof => {
            let body = &raw[body_start..];
            if body.len() > max_body_bytes {
                return Err(AdminExchangeError::Fatal(
                    "remote admin response exceeded maximum allowed size".to_owned(),
                ));
            }
            Ok((status, body.to_vec(), false))
        }
        ActiveAdminFraming::ContentLength(len) => {
            let expected_end = body_start.saturating_add(len);
            if raw.len() >= expected_end {
                Ok((status, raw[body_start..expected_end].to_vec(), false))
            } else {
                Err(AdminExchangeError::Fatal(
                    "truncated HTTP response body from admin endpoint".to_owned(),
                ))
            }
        }
        ActiveAdminFraming::Chunked(decoder) => match decoder.finish() {
            Ok(body) => Ok((status, body, false)),
            Err(err) => Err(map_admin_chunked_error(err)),
        },
    }
}

pub(super) fn execute_admin_request_on_stream(
    tls: &mut PooledAdminStream,
    method: &str,
    req_head: &[u8],
    payload: &[u8],
    start: Instant,
    is_pooled: bool,
) -> Result<(u16, Vec<u8>, bool), AdminExchangeError> {
    let remaining = ADMIN_CLIENT_TIMEOUT.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(AdminExchangeError::Fatal(
            "remote admin request timed out".to_owned(),
        ));
    }
    let _ = tls.get_ref().set_read_timeout(Some(remaining));
    let _ = tls.get_ref().set_write_timeout(Some(remaining));

    let write_res = tls
        .write_all(req_head)
        .and_then(|()| {
            if !payload.is_empty() {
                tls.write_all(payload)
            } else {
                Ok(())
            }
        })
        .and_then(|()| tls.flush());
    if let Err(err) = write_res {
        let msg = format!("write remote admin HTTP request: {err}");
        if is_pooled && is_stale_io_error(err.kind()) {
            return Err(AdminExchangeError::StalePooled(msg));
        }
        return Err(AdminExchangeError::Fatal(msg));
    }

    match read_framed_admin_response(
        tls,
        method,
        start,
        ADMIN_CLIENT_TIMEOUT,
        MAX_ADMIN_RESPONSE_BYTES,
    ) {
        Ok(res) => Ok(res),
        Err(AdminExchangeError::StalePooled(msg)) if is_pooled => {
            Err(AdminExchangeError::StalePooled(msg))
        }
        Err(AdminExchangeError::StalePooled(msg) | AdminExchangeError::Fatal(msg)) => {
            Err(AdminExchangeError::Fatal(msg))
        }
    }
}
