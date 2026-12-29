//! Cached TLS 1.3 HTTPS JWKS discovery with TTL and rate-limited `kid`-miss
//! refresh for enterprise OIDC providers (Okta, Entra ID, Auth0, Keycloak).

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;

use super::oidc::{base64url_decode, JwkKey};

/// Default cache TTL for dynamically fetched JWKS documents (5 minutes).
pub const DEFAULT_JWKS_REFRESH_SECS: u64 = 300;
/// Maximum allowed JWKS cache TTL (24 hours).
pub(super) const MAX_JWKS_REFRESH_SECS: u64 = 86_400;
/// Minimum cooldown between `kid`-miss JWKS fetches to prevent IdP request floods.
pub const MIN_KID_MISS_COOLDOWN_SECS: u64 = 30;
/// Maximum accepted JWKS HTTP response body size (256 KiB).
const MAX_JWKS_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
struct JwksCacheEntry {
    keys: Vec<JwkKey>,
    fetched_at_secs: u64,
    last_attempt_secs: u64,
}

#[derive(Debug, Default)]
struct JwksCacheStore {
    entries: HashMap<(String, Option<String>), JwksCacheEntry>,
}

fn global_cache() -> &'static Mutex<JwksCacheStore> {
    static CACHE: OnceLock<Mutex<JwksCacheStore>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(JwksCacheStore::default()))
}

/// Validates a configured `jwks_uri` (requires `https://`, no credentials or control chars).
pub(super) fn validate_jwks_uri(uri: &str) -> Result<(), String> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "OIDC jwks_uri must use https://".to_owned())?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.chars().any(char::is_whitespace)
        || path.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
    {
        return Err("OIDC jwks_uri is malformed".to_owned());
    }
    let _ = parse_host_port(authority)?;
    Ok(())
}

/// Returns the cached keys for `jwks_uri`, fetching if empty or expired beyond `ttl_secs`.
/// Also returns whether a fresh network fetch already occurred on this call.
pub(super) fn get_or_fetch_jwks(
    jwks_uri: &str,
    ca_cert_file: Option<&str>,
    ttl_secs: u64,
    now_secs: u64,
) -> Result<(Vec<JwkKey>, bool), String> {
    let cache_key = (jwks_uri.to_owned(), ca_cert_file.map(ToOwned::to_owned));
    let cached = {
        let guard = global_cache()
            .lock()
            .map_err(|_| "JWKS cache lock poisoned".to_owned())?;
        guard.entries.get(&cache_key).cloned()
    };

    if let Some(entry) = &cached {
        let expires_at = entry.fetched_at_secs.saturating_add(ttl_secs.max(1));
        if now_secs < expires_at {
            return Ok((entry.keys.clone(), false));
        }
        let cooldown_until = entry
            .last_attempt_secs
            .saturating_add(MIN_KID_MISS_COOLDOWN_SECS);
        if now_secs < cooldown_until {
            return Ok((entry.keys.clone(), false));
        }
    }

    match fetch_jwks_tls13(jwks_uri, ca_cert_file) {
        Ok(keys) => {
            let mut guard = global_cache()
                .lock()
                .map_err(|_| "JWKS cache lock poisoned".to_owned())?;
            guard.entries.insert(
                cache_key,
                JwksCacheEntry {
                    keys: keys.clone(),
                    fetched_at_secs: now_secs,
                    last_attempt_secs: now_secs,
                },
            );
            Ok((keys, true))
        }
        Err(err) => {
            if let Some(mut entry) = cached {
                entry.last_attempt_secs = now_secs;
                let keys = entry.keys.clone();
                if let Ok(mut guard) = global_cache().lock() {
                    guard.entries.insert(cache_key, entry);
                }
                Ok((keys, true))
            } else {
                Err(err)
            }
        }
    }
}

/// Attempts a rate-limited `kid`-miss refresh for `jwks_uri`.
/// Returns `Ok(Some(keys))` if a refresh succeeded, `Ok(None)` if suppressed by cooldown.
pub(super) fn refresh_jwks_on_kid_miss(
    jwks_uri: &str,
    ca_cert_file: Option<&str>,
    now_secs: u64,
) -> Result<Option<Vec<JwkKey>>, String> {
    let cache_key = (jwks_uri.to_owned(), ca_cert_file.map(ToOwned::to_owned));
    {
        let mut guard = global_cache()
            .lock()
            .map_err(|_| "JWKS cache lock poisoned".to_owned())?;
        if let Some(entry) = guard.entries.get_mut(&cache_key) {
            let cooldown_until = entry
                .last_attempt_secs
                .saturating_add(MIN_KID_MISS_COOLDOWN_SECS);
            if now_secs < cooldown_until {
                return Ok(None);
            }
            entry.last_attempt_secs = now_secs;
        }
    }

    let keys = fetch_jwks_tls13(jwks_uri, ca_cert_file)?;
    let mut guard = global_cache()
        .lock()
        .map_err(|_| "JWKS cache lock poisoned".to_owned())?;
    guard.entries.insert(
        cache_key,
        JwksCacheEntry {
            keys: keys.clone(),
            fetched_at_secs: now_secs,
            last_attempt_secs: now_secs,
        },
    );
    Ok(Some(keys))
}

fn fetch_jwks_tls13(jwks_uri: &str, ca_cert_file: Option<&str>) -> Result<Vec<JwkKey>, String> {
    validate_jwks_uri(jwks_uri)?;
    let rest = jwks_uri
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| "OIDC jwks_uri must use https://".to_owned())?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_host_port(authority)?;
    let addrs: Vec<_> = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|err| format!("resolve JWKS host {host}:{port}: {err}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no address resolved for JWKS host {host}:{port}"));
    }

    let roots = load_root_store(ca_cert_file)?;
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("configure TLS 1.3 for JWKS fetch: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| format!("invalid TLS server name `{host}`"))?;

    let start = Instant::now();
    let mut connected = None;
    let mut last_err = None;
    for addr in &addrs {
        let remaining = JWKS_FETCH_TIMEOUT.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err("JWKS fetch timed out during connect".to_owned());
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(err) => {
                last_err = Some(format!("connect JWKS endpoint {addr}: {err}"));
            }
        }
    }
    let stream = connected.ok_or_else(|| {
        last_err.unwrap_or_else(|| format!("connect JWKS host {host}:{port}: no reachable address"))
    })?;
    let remaining = JWKS_FETCH_TIMEOUT.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err("JWKS fetch timed out during connect".to_owned());
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|err| format!("set JWKS read timeout: {err}"))?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|err| format!("set JWKS write timeout: {err}"))?;

    let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
        .map_err(|err| format!("init TLS 1.3 JWKS client: {err}"))?;
    let mut tls = StreamOwned::new(conn, stream);

    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n\
         User-Agent: ordinality-appliance-oidc/1\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .and_then(|()| tls.flush())
        .map_err(|err| format!("send JWKS HTTP request: {err}"))?;

    let total_budget = MAX_JWKS_RESPONSE_BYTES.saturating_add(MAX_HTTP_HEADER_BYTES);
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if start.elapsed() >= JWKS_FETCH_TIMEOUT {
            return Err("JWKS fetch timed out while reading response".to_owned());
        }
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > total_budget {
                    return Err("JWKS response exceeds maximum allowed size".to_owned());
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(format!("read JWKS HTTP response: {err}")),
        }
    }

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from JWKS endpoint".to_owned())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "non-UTF-8 HTTP headers from JWKS endpoint".to_owned())?;
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid HTTP status line from JWKS endpoint".to_owned())?;
    if status_code != 200 {
        return Err(format!(
            "JWKS endpoint returned HTTP {status_code} (redirects and errors are refused)"
        ));
    }

    let is_chunked = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let raw_body = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body, MAX_JWKS_RESPONSE_BYTES)?
    } else {
        if raw_body.len() > MAX_JWKS_RESPONSE_BYTES {
            return Err("JWKS response body exceeds maximum allowed size".to_owned());
        }
        raw_body.to_vec()
    };

    let parsed: Value =
        serde_json::from_slice(&body).map_err(|err| format!("parse JWKS JSON: {err}"))?;
    let keys_arr = parsed
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| "JWKS response JSON missing `keys` array".to_owned())?;
    let keys: Vec<JwkKey> = keys_arr
        .iter()
        .map(JwkKey::from_json)
        .collect::<Result<Vec<_>, _>>()?;
    if keys.is_empty() {
        return Err("JWKS response contained zero keys".to_owned());
    }
    Ok(keys)
}

pub(super) fn decode_chunked_body(mut input: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked JWKS response".to_owned());
        };
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "invalid chunked size header".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "invalid chunked hex length".to_owned())?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err("JWKS chunked body exceeds maximum allowed size".to_owned());
        }
        if input.len() < chunk_len + 2 || &input[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err("malformed chunked JWKS framing".to_owned());
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}

pub(super) fn parse_host_port(authority: &str) -> Result<(&str, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "unterminated IPv6 host in jwks_uri".to_owned())?;
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            443
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "invalid port in jwks_uri".to_owned())?
        } else {
            return Err("invalid IPv6 authority in jwks_uri".to_owned());
        };
        Ok((host, port))
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| "invalid port in jwks_uri".to_owned())?;
        if host.is_empty() {
            return Err("empty host in jwks_uri".to_owned());
        }
        Ok((host, port))
    } else {
        Ok((authority, 443))
    }
}

pub(super) fn load_root_store(ca_cert_file: Option<&str>) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    if let Some(path) = ca_cert_file {
        let bytes =
            fs::read(Path::new(path)).map_err(|err| format!("read JWKS CA cert {path}: {err}"))?;
        let added = add_certs_from_bytes(&mut store, &bytes)?;
        if added == 0 {
            return Err(format!("no valid certificates found in {path}"));
        }
        return Ok(store);
    }

    let mut candidates: Vec<String> = Vec::new();
    if let Ok(env_path) = std::env::var("SSL_CERT_FILE")
        && !env_path.trim().is_empty()
    {
        candidates.push(env_path);
    }
    candidates.extend(
        [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/ssl/cert.pem",
        ]
        .into_iter()
        .map(ToOwned::to_owned),
    );

    let mut total_added = 0usize;
    for path in candidates {
        if let Ok(bytes) = fs::read(&path)
            && let Ok(added) = add_certs_from_bytes(&mut store, &bytes)
        {
            total_added += added;
            if total_added > 0 {
                break;
            }
        }
    }
    if total_added == 0 {
        return Err(
            "no TLS root CA certificates available for JWKS discovery (configure jwks_ca_cert_file or SSL_CERT_FILE)"
                .to_owned(),
        );
    }
    Ok(store)
}

fn add_certs_from_bytes(store: &mut RootCertStore, bytes: &[u8]) -> Result<usize, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains(BEGIN)
    {
        let mut added = 0usize;
        let mut rest = text;
        while let Some(start) = rest.find(BEGIN) {
            let after_begin = &rest[start + BEGIN.len()..];
            let Some(end) = after_begin.find(END) else {
                break;
            };
            let b64: String = after_begin[..end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if let Ok(der) = base64url_decode(&b64)
                && store.add(CertificateDer::from(der)).is_ok()
            {
                added += 1;
            }
            rest = &after_begin[end + END.len()..];
        }
        return Ok(added);
    }
    store
        .add(CertificateDer::from(bytes.to_vec()))
        .map_err(|_| "invalid DER CA certificate".to_owned())?;
    Ok(1)
}
