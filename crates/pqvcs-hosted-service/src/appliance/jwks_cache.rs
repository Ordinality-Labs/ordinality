//! Cached TLS 1.3 HTTPS JWKS discovery with TTL and rate-limited `kid`-miss
//! refresh for enterprise OIDC providers (Okta, Entra ID, Auth0, Keycloak).

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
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

/// Environment variable listing comma-separated private JWKS hosts explicitly
/// allowlisted by the appliance host operator for internal enterprise IdPs.
const ALLOWED_PRIVATE_JWKS_HOSTS_ENV: &str = "PQVCS_JWKS_ALLOWED_PRIVATE_HOSTS";

thread_local! {
    static SCOPED_ALLOWED_PRIVATE_JWKS_HOSTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Runs `f` with an explicit host-side allowlist of private JWKS hosts on the
/// current thread (used by `OidcExchangeServer` worker threads for operator
/// `--jwks-allow-private-host` flags and isolated local tests).
pub fn with_allowed_private_jwks_hosts<S, R>(hosts: &[S], f: impl FnOnce() -> R) -> R
where
    S: AsRef<str>,
{
    let normalized: Vec<String> = hosts
        .iter()
        .filter_map(|h| normalize_host_token(h.as_ref()))
        .collect();
    struct ResetGuard(Vec<String>);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            SCOPED_ALLOWED_PRIVATE_JWKS_HOSTS.with(|cell| {
                *cell.borrow_mut() = std::mem::take(&mut self.0);
            });
        }
    }
    let previous = SCOPED_ALLOWED_PRIVATE_JWKS_HOSTS
        .with(|cell| std::mem::replace(&mut *cell.borrow_mut(), normalized));
    let _guard = ResetGuard(previous);
    f()
}

fn normalize_host_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let no_trailing_dots = unbracketed.trim_end_matches('.');
    if no_trailing_dots.is_empty() {
        return None;
    }
    Some(no_trailing_dots.to_ascii_lowercase())
}

fn is_private_jwks_host_allowed(host: &str) -> bool {
    let Some(normalized) = normalize_host_token(host) else {
        return false;
    };
    let in_scoped = SCOPED_ALLOWED_PRIVATE_JWKS_HOSTS
        .with(|cell| cell.borrow().iter().any(|allowed| allowed == &normalized));
    if in_scoped {
        return true;
    }
    if let Ok(env_val) = std::env::var(ALLOWED_PRIVATE_JWKS_HOSTS_ENV) {
        return env_val
            .split(',')
            .filter_map(normalize_host_token)
            .any(|allowed| allowed == normalized);
    }
    false
}

/// Returns `true` if `ip` is a non-public IPv4 address (loopback, private,
/// link-local, unspecified, broadcast, multicast, CGNAT, documentation,
/// benchmarking, protocol-assignment, or reserved).
fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) // IETF protocol assignments
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18) // Benchmarking 198.18.0.0/15
        || octets[0] >= 240 // Reserved 240.0.0.0/4
}

/// Returns `true` if `ip` is a non-public IPv6 address (loopback, unspecified,
/// multicast, unique-local `fc00::/7`, link-local `fe80::/10`, deprecated
/// site-local `fec0::/10`, documentation `2001:db8::/32`, IPv4-compatible
/// `::a.b.c.d`, or IPv4-mapped / NAT64 wrapping a blocked IPv4 address).
fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(v4);
    }
    let segs = ip.segments();
    if segs[0..6] == [0; 6] {
        // Covers ::, ::1, and deprecated IPv4-compatible ::a.b.c.d
        return true;
    }
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0; 4] {
        // NAT64 well-known prefix 64:ff9b::/96
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_non_public_ipv4(v4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // Unique-local fc00::/7
        || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfec0 // Deprecated site-local fec0::/10
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // Documentation 2001:db8::/32
}

/// Shared IP classification helper returning `true` for any non-public IP address.
pub(super) fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

/// Validates all resolved socket addresses for `host`, failing closed if any
/// address is non-public (unless `host` is explicitly host-side allowlisted).
pub(super) fn validate_resolved_jwks_addrs(host: &str, addrs: &[SocketAddr]) -> Result<(), String> {
    if addrs.is_empty() {
        return Err(format!("no address resolved for JWKS host {host}"));
    }
    if is_private_jwks_host_allowed(host) {
        return Ok(());
    }
    for addr in addrs {
        if is_non_public_ip(addr.ip()) {
            return Err(format!(
                "OIDC jwks_uri host `{host}` resolved to a non-public IP address"
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
struct JwksCacheStore {
    entries: HashMap<(String, Option<String>, Option<PathBuf>), JwksCacheEntry>,
}

fn global_cache() -> &'static Mutex<JwksCacheStore> {
    static CACHE: OnceLock<Mutex<JwksCacheStore>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(JwksCacheStore::default()))
}

/// Validates a configured `jwks_uri` (requires `https://`, no credentials or
/// control chars, and blocks `localhost`, `*.localhost`, `*.local`, and
/// non-public literal IP addresses unless explicitly host-side allowlisted).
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
    let (host, _port) = parse_host_port(authority)?;
    if host.contains('%') {
        return Err("OIDC jwks_uri host must not contain IPv6 zone identifiers".to_owned());
    }
    let normalized =
        normalize_host_token(host).ok_or_else(|| "OIDC jwks_uri host is empty".to_owned())?;
    if is_private_jwks_host_allowed(&normalized) {
        return Ok(());
    }
    if normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
    {
        return Err(format!(
            "OIDC jwks_uri host `{host}` is a blocked local hostname"
        ));
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err(format!(
                "OIDC jwks_uri host `{host}` is a blocked non-public IP address"
            ));
        }
        return Ok(());
    }
    if !normalized.contains('.') {
        return Err(format!(
            "OIDC jwks_uri host `{host}` must be a public DNS name or public IP address"
        ));
    }
    Ok(())
}

/// Returns the cached keys for `jwks_uri`, fetching if empty or expired beyond `ttl_secs`.
/// Also returns whether a fresh network fetch already occurred on this call.
pub(super) fn get_or_fetch_jwks(
    jwks_uri: &str,
    ca_cert_file: Option<&str>,
    trusted_ca_root: Option<&Path>,
    ttl_secs: u64,
    now_secs: u64,
) -> Result<(Vec<JwkKey>, bool), String> {
    let cache_key = (
        jwks_uri.to_owned(),
        ca_cert_file.map(ToOwned::to_owned),
        trusted_ca_root.map(Path::to_path_buf),
    );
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

    match fetch_jwks_tls13(jwks_uri, ca_cert_file, trusted_ca_root) {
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
    trusted_ca_root: Option<&Path>,
    now_secs: u64,
) -> Result<Option<Vec<JwkKey>>, String> {
    let cache_key = (
        jwks_uri.to_owned(),
        ca_cert_file.map(ToOwned::to_owned),
        trusted_ca_root.map(Path::to_path_buf),
    );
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

    let keys = fetch_jwks_tls13(jwks_uri, ca_cert_file, trusted_ca_root)?;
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

fn fetch_jwks_tls13(
    jwks_uri: &str,
    ca_cert_file: Option<&str>,
    trusted_ca_root: Option<&Path>,
) -> Result<Vec<JwkKey>, String> {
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
    let addrs: Vec<SocketAddr> = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|err| format!("resolve JWKS host {host}:{port}: {err}"))?
        .collect();
    validate_resolved_jwks_addrs(host, &addrs)?;

    let roots = load_confined_root_store(ca_cert_file, trusted_ca_root)?;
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

/// Confined wrapper around [`load_root_store`] for JWKS fetches that
/// canonicalizes `trusted_root` and the candidate `ca_cert_file` path and
/// verifies `starts_with` before reading from disk.
pub(super) fn load_confined_root_store(
    ca_cert_file: Option<&str>,
    trusted_root: Option<&Path>,
) -> Result<RootCertStore, String> {
    match (ca_cert_file, trusted_root) {
        (Some(raw_path), Some(root_dir)) => {
            if raw_path.contains('\0') {
                return Err("JWKS CA certificate path contains NUL byte".to_owned());
            }
            let canonical_root = fs::canonicalize(root_dir)
                .map_err(|err| format!("canonicalize trusted appliance dir: {err}"))?;
            let path = Path::new(raw_path);
            let candidate = if path.is_absolute() {
                path.to_path_buf()
            } else {
                canonical_root.join(path)
            };
            let canonical_candidate = fs::canonicalize(&candidate)
                .map_err(|err| format!("canonicalize JWKS CA cert path: {err}"))?;
            if !canonical_candidate.starts_with(&canonical_root) {
                return Err(
                    "JWKS CA certificate path is outside the trusted appliance directory"
                        .to_owned(),
                );
            }
            if !canonical_candidate.is_file() {
                return Err("JWKS CA certificate path is not a regular file".to_owned());
            }
            let canonical_str = canonical_candidate
                .to_str()
                .ok_or_else(|| "JWKS CA certificate path is not valid UTF-8".to_owned())?;
            load_root_store(Some(canonical_str))
        }
        (ca_file, _) => load_root_store(ca_file),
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
