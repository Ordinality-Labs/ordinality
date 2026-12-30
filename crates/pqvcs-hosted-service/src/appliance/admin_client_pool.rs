//! Bounded TLS 1.3 `ClientConfig` cache, connection pool, and HTTP/1.1
//! keep-alive response framing for [`super::admin_client`].

use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::{ClientPoolConfig, ConnectionPool, PooledEntry};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::jwks_cache::{load_cached_root_store, load_cached_tls13_client_config};

const MAX_ADMIN_TLS_CACHE_ENTRIES: usize = 64;
const MAX_ADMIN_POOLS: usize = 64;
const MAX_ADMIN_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FileIdentity {
    canonical_path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

type AdminTlsCacheKey = (Option<FileIdentity>, Option<FileIdentity>);

#[derive(Clone)]
pub(super) struct CachedAdminTlsConfig {
    pub(super) config: Arc<ClientConfig>,
    pub(super) ca_fingerprint: Option<[u8; 48]>,
    pub(super) client_cert_fingerprint: Option<[u8; 48]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct AdminPoolKey {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) sni_host: String,
    pub(super) ca_fingerprint: Option<[u8; 48]>,
    pub(super) client_cert_fingerprint: Option<[u8; 48]>,
}

type AdminStream = StreamOwned<ClientConnection, TcpStream>;

static ADMIN_TLS_CACHE: OnceLock<Mutex<HashMap<AdminTlsCacheKey, CachedAdminTlsConfig>>> =
    OnceLock::new();
static ADMIN_CONN_POOLS: OnceLock<Mutex<HashMap<AdminPoolKey, ConnectionPool<AdminStream>>>> =
    OnceLock::new();

fn file_identity(path: &Path) -> Result<FileIdentity, std::io::Error> {
    let canonical_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let meta = fs::metadata(&canonical_path)?;
    Ok(FileIdentity {
        canonical_path,
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

fn sha384_bytes(bytes: &[u8]) -> [u8; 48] {
    let d = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

pub(super) type ClientCertKeyLoader = fn(&Path) -> Result<(Vec<u8>, Vec<u8>), String>;

pub(super) fn load_cached_admin_tls_config(
    ca_cert_file: Option<&Path>,
    operator_credentials_file: Option<&Path>,
    load_client_cert_and_key: ClientCertKeyLoader,
) -> Result<CachedAdminTlsConfig, String> {
    let ca_id = match ca_cert_file {
        Some(path) => Some(
            file_identity(path)
                .map_err(|err| format!("stat admin CA cert {}: {err}", path.display()))?,
        ),
        None => None,
    };
    let cred_id = match operator_credentials_file {
        Some(path) => Some(
            file_identity(path)
                .map_err(|err| format!("stat operator credentials {}: {err}", path.display()))?,
        ),
        None => None,
    };
    let cache_key = (ca_id, cred_id);
    let cache = ADMIN_TLS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(&cache_key)
    {
        return Ok(cached.clone());
    }

    let ca_str = ca_cert_file.map(|p| p.to_string_lossy().into_owned());
    let ca_fingerprint = match ca_cert_file {
        Some(path) => {
            let bytes = fs::read(path)
                .map_err(|err| format!("read admin CA cert {}: {err}", path.display()))?;
            Some(sha384_bytes(&bytes))
        }
        None => None,
    };

    let (config, client_cert_fingerprint) = if let Some(cred_path) = operator_credentials_file {
        let roots = load_cached_root_store(ca_str.as_deref())?;
        let (cert_der, key_der) = load_client_cert_and_key(cred_path)?;
        let cert_fp = sha384_bytes(&cert_der);
        let cfg = Arc::new(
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
        (cfg, Some(cert_fp))
    } else {
        (load_cached_tls13_client_config(ca_str.as_deref())?, None)
    };

    let entry = CachedAdminTlsConfig {
        config,
        ca_fingerprint,
        client_cert_fingerprint,
    };
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_ADMIN_TLS_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(cache_key, entry.clone());
    }
    Ok(entry)
}

fn checkout_pooled(key: &AdminPoolKey) -> Option<PooledEntry<AdminStream>> {
    let pools = ADMIN_CONN_POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = pools.lock().ok()?;
    guard.get_mut(key)?.checkout(Instant::now())
}

fn checkin_pooled(key: AdminPoolKey, entry: PooledEntry<AdminStream>) {
    let pools = ADMIN_CONN_POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = pools.lock() {
        if !guard.contains_key(&key) && guard.len() >= MAX_ADMIN_POOLS {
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
    RetryableStale(String),
    Fatal(String),
}

pub(super) struct AdminHttpResponse {
    pub(super) status: u16,
    pub(super) body: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_pooled_admin_http(
    pool_key: AdminPoolKey,
    host: &str,
    port: u16,
    tls_cfg: &Arc<ClientConfig>,
    server_name: &ServerName<'static>,
    req_head: &[u8],
    payload: &[u8],
    method: &str,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<AdminHttpResponse, String> {
    let start = Instant::now();

    if let Some(mut pooled) = checkout_pooled(&pool_key) {
        let remaining = timeout.saturating_sub(start.elapsed());
        if !remaining.is_zero() {
            let _ = pooled.conn.get_ref().set_read_timeout(Some(remaining));
            let _ = pooled.conn.get_ref().set_write_timeout(Some(remaining));
            match exchange_once(
                &mut pooled.conn,
                req_head,
                payload,
                method,
                start,
                timeout,
                max_response_bytes,
                true,
            ) {
                Ok((resp, reusable)) => {
                    if reusable && start.elapsed() < timeout {
                        checkin_pooled(pool_key, pooled);
                    }
                    return Ok(resp);
                }
                Err(ExchangeError::RetryableStale(_)) => {
                    drop(pooled);
                }
                Err(ExchangeError::Fatal(msg)) => {
                    drop(pooled);
                    return Err(msg);
                }
            }
        }
    }

    let mut fresh = connect_admin_tls(host, port, tls_cfg, server_name, start, timeout)?;
    match exchange_once(
        &mut fresh.conn,
        req_head,
        payload,
        method,
        start,
        timeout,
        max_response_bytes,
        false,
    ) {
        Ok((resp, reusable)) => {
            if reusable && start.elapsed() < timeout {
                checkin_pooled(pool_key, fresh);
            }
            Ok(resp)
        }
        Err(ExchangeError::RetryableStale(msg) | ExchangeError::Fatal(msg)) => Err(msg),
    }
}

fn connect_admin_tls(
    host: &str,
    port: u16,
    tls_cfg: &Arc<ClientConfig>,
    server_name: &ServerName<'static>,
    start: Instant,
    timeout: Duration,
) -> Result<PooledEntry<AdminStream>, String> {
    let addrs: Vec<_> = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|err| format!("resolve admin endpoint {host}:{port}: {err}"))?
        .collect();
    let mut connected = None;
    let mut last_err = None;
    for addr in &addrs {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err("connect admin endpoint timed out".to_owned());
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(err) => last_err = Some(format!("connect {addr}: {err}")),
        }
    }
    let stream = connected.ok_or_else(|| {
        last_err.unwrap_or_else(|| format!("connect admin endpoint {host}:{port} failed"))
    })?;
    let _ = stream.set_nodelay(true);
    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err("connect admin endpoint timed out".to_owned());
    }
    let _ = stream.set_read_timeout(Some(remaining));
    let _ = stream.set_write_timeout(Some(remaining));

    let conn = ClientConnection::new(Arc::clone(tls_cfg), server_name.clone())
        .map_err(|err| format!("init TLS 1.3 admin client: {err}"))?;
    Ok(PooledEntry::new(
        StreamOwned::new(conn, stream),
        Instant::now(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn exchange_once(
    tls: &mut AdminStream,
    req_head: &[u8],
    payload: &[u8],
    method: &str,
    start: Instant,
    timeout: Duration,
    max_response_bytes: usize,
    is_pooled: bool,
) -> Result<(AdminHttpResponse, bool), ExchangeError> {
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
        let msg = format!("send remote admin HTTP request: {err}");
        return if is_pooled && is_stale_io_error(&err) {
            Err(ExchangeError::RetryableStale(msg))
        } else {
            Err(ExchangeError::Fatal(msg))
        };
    }

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if start.elapsed() >= timeout {
            return Err(ExchangeError::Fatal(
                "remote admin request timed out".to_owned(),
            ));
        }
        match tls.read(&mut chunk) {
            Ok(0) => {
                if raw.is_empty() && is_pooled {
                    return Err(ExchangeError::RetryableStale(
                        "pooled remote admin connection closed before response".to_owned(),
                    ));
                }
                return Err(ExchangeError::Fatal(
                    "malformed HTTP response from admin endpoint".to_owned(),
                ));
            }
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if raw.len() > MAX_ADMIN_HEADER_BYTES {
                    return Err(ExchangeError::Fatal(
                        "remote admin response headers exceeded maximum allowed size".to_owned(),
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if raw.is_empty() && is_pooled && is_stale_io_error(&err) => {
                return Err(ExchangeError::RetryableStale(format!(
                    "read remote admin HTTP response: {err}"
                )));
            }
            Err(err) => {
                return Err(ExchangeError::Fatal(format!(
                    "read remote admin HTTP response: {err}"
                )));
            }
        }
    };

    let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| {
        ExchangeError::Fatal("non-UTF-8 HTTP headers from admin endpoint".to_owned())
    })?;
    let status_line = head.lines().next().unwrap_or("");
    let mut status_parts = status_line.split_whitespace();
    let http_version = status_parts.next().unwrap_or("");
    let status = status_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            ExchangeError::Fatal("invalid HTTP status line from admin endpoint".to_owned())
        })?;

    let framing = parse_response_framing(http_version, head).map_err(ExchangeError::Fatal)?;
    let body_start = header_end + 4;
    let initial_body = raw.split_off(body_start);

    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        let reusable = !framing.server_wants_close && initial_body.is_empty();
        return Ok((
            AdminHttpResponse {
                status,
                body: Vec::new(),
            },
            reusable,
        ));
    }

    if framing.is_chunked {
        let (body, clean_end) =
            read_chunked_body_stream(tls, initial_body, start, timeout, max_response_bytes)
                .map_err(ExchangeError::Fatal)?;
        let reusable = !framing.server_wants_close && clean_end;
        return Ok((AdminHttpResponse { status, body }, reusable));
    }

    if let Some(content_length) = framing.content_length {
        if content_length > max_response_bytes {
            return Err(ExchangeError::Fatal(
                "remote admin response exceeded maximum allowed size".to_owned(),
            ));
        }
        let mut body = initial_body;
        if body.len() > content_length {
            body.truncate(content_length);
            return Ok((AdminHttpResponse { status, body }, false));
        }
        while body.len() < content_length {
            if start.elapsed() >= timeout {
                return Err(ExchangeError::Fatal(
                    "remote admin request timed out".to_owned(),
                ));
            }
            let to_read = (content_length - body.len()).min(chunk.len());
            match tls.read(&mut chunk[..to_read]) {
                Ok(0) => {
                    return Err(ExchangeError::Fatal(
                        "truncated HTTP response body from admin endpoint".to_owned(),
                    ));
                }
                Ok(n) => body.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(ExchangeError::Fatal(format!(
                        "read remote admin HTTP response: {err}"
                    )));
                }
            }
        }
        let reusable = !framing.server_wants_close;
        return Ok((AdminHttpResponse { status, body }, reusable));
    }

    // EOF-delimited fallback (non-reusable).
    let mut body = initial_body;
    if body.len() > max_response_bytes {
        return Err(ExchangeError::Fatal(
            "remote admin response exceeded maximum allowed size".to_owned(),
        ));
    }
    loop {
        if start.elapsed() >= timeout {
            return Err(ExchangeError::Fatal(
                "remote admin request timed out".to_owned(),
            ));
        }
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if body.len().saturating_add(n) > max_response_bytes {
                    return Err(ExchangeError::Fatal(
                        "remote admin response exceeded maximum allowed size".to_owned(),
                    ));
                }
                body.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
            Err(err) => {
                return Err(ExchangeError::Fatal(format!(
                    "read remote admin HTTP response: {err}"
                )));
            }
        }
    }
    Ok((AdminHttpResponse { status, body }, false))
}

struct ResponseFraming {
    is_chunked: bool,
    content_length: Option<usize>,
    server_wants_close: bool,
}

fn parse_response_framing(http_version: &str, head: &str) -> Result<ResponseFraming, String> {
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
                .map_err(|_| "invalid Content-Length in admin response".to_owned())?;
            if content_length.is_some_and(|prev| prev != len) {
                return Err("conflicting Content-Length headers in admin response".to_owned());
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

fn read_chunked_body_stream<R: Read>(
    stream: &mut R,
    mut buf: Vec<u8>,
    start: Instant,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut tmp = [0u8; 4096];

    let read_more =
        |stream: &mut R, buf: &mut Vec<u8>, tmp: &mut [u8; 4096]| -> Result<(), String> {
            loop {
                if start.elapsed() >= timeout {
                    return Err("remote admin request timed out".to_owned());
                }
                match stream.read(tmp) {
                    Ok(0) => return Err("truncated chunked admin response".to_owned()),
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        return Ok(());
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => return Err(format!("read remote admin HTTP response: {err}")),
                }
            }
        };

    loop {
        let crlf_rel = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break rel;
            }
            if buf.len().saturating_sub(pos) > MAX_ADMIN_HEADER_BYTES {
                return Err("chunked size line exceeded maximum length".to_owned());
            }
            read_more(stream, &mut buf, &mut tmp)?;
        };
        let size_line = std::str::from_utf8(&buf[pos..pos + crlf_rel])
            .map_err(|_| "invalid chunked size header".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "invalid chunked hex length".to_owned())?;
        pos += crlf_rel + 2;

        if chunk_len == 0 {
            // Consume optional trailers terminated by CRLF.
            loop {
                if buf[pos..].starts_with(b"\r\n") {
                    pos += 2;
                    break;
                }
                if let Some(end_rel) = buf[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                    pos += end_rel + 4;
                    break;
                }
                if buf.len().saturating_sub(pos) > MAX_ADMIN_HEADER_BYTES {
                    return Err("chunked trailers exceeded maximum length".to_owned());
                }
                read_more(stream, &mut buf, &mut tmp)?;
            }
            let clean_end = pos == buf.len();
            return Ok((out, clean_end));
        }

        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err("remote admin response exceeded maximum allowed size".to_owned());
        }
        let needed = pos.saturating_add(chunk_len).saturating_add(2);
        while buf.len() < needed {
            read_more(stream, &mut buf, &mut tmp)?;
        }
        if &buf[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err("malformed chunked admin framing".to_owned());
        }
        out.extend_from_slice(&buf[pos..pos + chunk_len]);
        pos += chunk_len + 2;
        if pos > 8192 {
            buf.drain(..pos);
            pos = 0;
        }
    }
}
