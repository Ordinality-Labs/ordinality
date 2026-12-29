//! Cached TLS 1.3 HTTPS JWKS discovery with TTL and rate-limited `kid`-miss
//! refresh for enterprise OIDC providers (Okta, Entra ID, Auth0, Keycloak).

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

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
const MAX_TLS_CACHE_ENTRIES: usize = 64;

type JwksCacheKey = (String, Option<String>, Option<PathBuf>);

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

#[derive(Debug)]
struct InFlightFetch {
    result: Mutex<Option<Result<Vec<JwkKey>, String>>>,
    condvar: Condvar,
}

impl InFlightFetch {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            condvar: Condvar::new(),
        }
    }

    fn finish(&self, outcome: Result<Vec<JwkKey>, String>) {
        let mut guard = self.result.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(outcome);
        self.condvar.notify_all();
    }

    fn wait(&self) -> Result<Vec<JwkKey>, String> {
        let mut guard = self
            .result
            .lock()
            .map_err(|_| "JWKS in-flight lock poisoned".to_owned())?;
        while guard.is_none() {
            guard = self
                .condvar
                .wait(guard)
                .map_err(|_| "JWKS in-flight condvar poisoned".to_owned())?;
        }
        guard
            .clone()
            .unwrap_or_else(|| Err("JWKS in-flight result missing".to_owned()))
    }
}

struct InFlightGuard {
    key: JwksCacheKey,
    flight: Arc<InFlightFetch>,
    completed: bool,
}

impl InFlightGuard {
    fn new(key: JwksCacheKey, flight: Arc<InFlightFetch>) -> Self {
        Self {
            key,
            flight,
            completed: false,
        }
    }

    fn complete_after_removal(mut self, outcome: Result<Vec<JwkKey>, String>) {
        self.completed = true;
        self.flight.finish(outcome);
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            let mut guard = global_cache().lock().unwrap_or_else(|e| e.into_inner());
            if guard
                .in_flight
                .get(&self.key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.flight))
            {
                guard.in_flight.remove(&self.key);
            }
            drop(guard);
            self.flight
                .finish(Err("JWKS fetch leader aborted unexpectedly".to_owned()));
        }
    }
}

#[derive(Debug, Default)]
struct JwksCacheStore {
    entries: HashMap<JwksCacheKey, JwksCacheEntry>,
    last_attempts: HashMap<JwksCacheKey, u64>,
    in_flight: HashMap<JwksCacheKey, Arc<InFlightFetch>>,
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

enum GetOrFetchPlan {
    Hit(Vec<JwkKey>),
    Wait {
        flight: Arc<InFlightFetch>,
        stale: Option<JwksCacheEntry>,
    },
    Lead {
        flight: Arc<InFlightFetch>,
        stale: Option<JwksCacheEntry>,
    },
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
    let cache_key: JwksCacheKey = (
        jwks_uri.to_owned(),
        ca_cert_file.map(ToOwned::to_owned),
        trusted_ca_root.map(Path::to_path_buf),
    );
    let plan = {
        let mut guard = global_cache()
            .lock()
            .map_err(|_| "JWKS cache lock poisoned".to_owned())?;
        let cached = guard.entries.get(&cache_key).cloned();
        if let Some(entry) = &cached {
            let expires_at = entry.fetched_at_secs.saturating_add(ttl_secs.max(1));
            if now_secs < expires_at {
                GetOrFetchPlan::Hit(entry.keys.clone())
            } else if let Some(flight) = guard.in_flight.get(&cache_key) {
                GetOrFetchPlan::Wait {
                    flight: Arc::clone(flight),
                    stale: cached,
                }
            } else {
                let cooldown_until = entry
                    .last_attempt_secs
                    .saturating_add(MIN_KID_MISS_COOLDOWN_SECS);
                if now_secs < cooldown_until {
                    GetOrFetchPlan::Hit(entry.keys.clone())
                } else {
                    let flight = Arc::new(InFlightFetch::new());
                    guard
                        .in_flight
                        .insert(cache_key.clone(), Arc::clone(&flight));
                    GetOrFetchPlan::Lead {
                        flight,
                        stale: cached,
                    }
                }
            }
        } else if let Some(flight) = guard.in_flight.get(&cache_key) {
            GetOrFetchPlan::Wait {
                flight: Arc::clone(flight),
                stale: None,
            }
        } else {
            let flight = Arc::new(InFlightFetch::new());
            guard
                .in_flight
                .insert(cache_key.clone(), Arc::clone(&flight));
            GetOrFetchPlan::Lead {
                flight,
                stale: None,
            }
        }
    };

    match plan {
        GetOrFetchPlan::Hit(keys) => Ok((keys, false)),
        GetOrFetchPlan::Wait { flight, stale } => match flight.wait() {
            Ok(keys) => Ok((keys, true)),
            Err(err) => {
                if let Some(entry) = stale {
                    Ok((entry.keys, true))
                } else {
                    Err(err)
                }
            }
        },
        GetOrFetchPlan::Lead { flight, stale } => {
            let in_flight_guard = InFlightGuard::new(cache_key.clone(), Arc::clone(&flight));
            let fetch_res = fetch_jwks_tls13(jwks_uri, ca_cert_file, trusted_ca_root);
            {
                let mut guard = global_cache().lock().unwrap_or_else(|e| e.into_inner());
                match &fetch_res {
                    Ok(keys) => {
                        guard.entries.insert(
                            cache_key.clone(),
                            JwksCacheEntry {
                                keys: keys.clone(),
                                fetched_at_secs: now_secs,
                                last_attempt_secs: now_secs,
                            },
                        );
                        guard.last_attempts.insert(cache_key.clone(), now_secs);
                    }
                    Err(_) => {
                        guard.last_attempts.insert(cache_key.clone(), now_secs);
                        if let Some(mut entry) = stale.clone() {
                            entry.last_attempt_secs = now_secs;
                            guard.entries.insert(cache_key.clone(), entry);
                        }
                    }
                }
                if guard
                    .in_flight
                    .get(&cache_key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &flight))
                {
                    guard.in_flight.remove(&cache_key);
                }
            }
            in_flight_guard.complete_after_removal(fetch_res.clone());
            match fetch_res {
                Ok(keys) => Ok((keys, true)),
                Err(err) => {
                    if let Some(entry) = stale {
                        Ok((entry.keys, true))
                    } else {
                        Err(err)
                    }
                }
            }
        }
    }
}

enum RefreshPlan {
    CooldownSuppressed,
    Wait(Arc<InFlightFetch>),
    Lead(Arc<InFlightFetch>),
}

/// Attempts a rate-limited `kid`-miss refresh for `jwks_uri`.
/// Returns `Ok(Some(keys))` if a refresh succeeded, `Ok(None)` if suppressed by cooldown.
pub(super) fn refresh_jwks_on_kid_miss(
    jwks_uri: &str,
    ca_cert_file: Option<&str>,
    trusted_ca_root: Option<&Path>,
    now_secs: u64,
) -> Result<Option<Vec<JwkKey>>, String> {
    let cache_key: JwksCacheKey = (
        jwks_uri.to_owned(),
        ca_cert_file.map(ToOwned::to_owned),
        trusted_ca_root.map(Path::to_path_buf),
    );
    let plan = {
        let mut guard = global_cache()
            .lock()
            .map_err(|_| "JWKS cache lock poisoned".to_owned())?;
        if let Some(flight) = guard.in_flight.get(&cache_key) {
            RefreshPlan::Wait(Arc::clone(flight))
        } else {
            let last_attempt = guard
                .entries
                .get(&cache_key)
                .map(|entry| entry.last_attempt_secs)
                .into_iter()
                .chain(guard.last_attempts.get(&cache_key).copied())
                .max();
            if let Some(last) = last_attempt
                && now_secs < last.saturating_add(MIN_KID_MISS_COOLDOWN_SECS)
            {
                RefreshPlan::CooldownSuppressed
            } else {
                guard.last_attempts.insert(cache_key.clone(), now_secs);
                if let Some(entry) = guard.entries.get_mut(&cache_key) {
                    entry.last_attempt_secs = now_secs;
                }
                let flight = Arc::new(InFlightFetch::new());
                guard
                    .in_flight
                    .insert(cache_key.clone(), Arc::clone(&flight));
                RefreshPlan::Lead(flight)
            }
        }
    };

    match plan {
        RefreshPlan::CooldownSuppressed => Ok(None),
        RefreshPlan::Wait(flight) => flight.wait().map(Some),
        RefreshPlan::Lead(flight) => {
            let in_flight_guard = InFlightGuard::new(cache_key.clone(), Arc::clone(&flight));
            let fetch_res = fetch_jwks_tls13(jwks_uri, ca_cert_file, trusted_ca_root);
            {
                let mut guard = global_cache().lock().unwrap_or_else(|e| e.into_inner());
                if let Ok(keys) = &fetch_res {
                    guard.entries.insert(
                        cache_key.clone(),
                        JwksCacheEntry {
                            keys: keys.clone(),
                            fetched_at_secs: now_secs,
                            last_attempt_secs: now_secs,
                        },
                    );
                }
                guard.last_attempts.insert(cache_key.clone(), now_secs);
                if guard
                    .in_flight
                    .get(&cache_key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &flight))
                {
                    guard.in_flight.remove(&cache_key);
                }
            }
            in_flight_guard.complete_after_removal(fetch_res.clone());
            fetch_res.map(Some)
        }
    }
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

    let tls_cfg = load_confined_tls13_client_config(ca_cert_file, trusted_ca_root)?;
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

    let conn = ClientConnection::new(tls_cfg, server_name)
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

/// Confined wrapper around [`load_cached_tls13_client_config`] for JWKS fetches
/// that canonicalizes `trusted_root` and the candidate `ca_cert_file` path and
/// verifies `starts_with` and regular-file status before reading from disk.
fn load_confined_tls13_client_config(
    ca_cert_file: Option<&str>,
    trusted_root: Option<&Path>,
) -> Result<Arc<ClientConfig>, String> {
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
            load_cached_tls13_client_config(Some(canonical_str))
        }
        (ca_file, _) => load_cached_tls13_client_config(ca_file),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CaFileIdentity {
    canonical_path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

#[derive(Clone)]
struct CachedTlsMaterial {
    roots: Arc<RootCertStore>,
    no_client_auth_config: Arc<ClientConfig>,
}

static TLS_ROOT_CACHE: OnceLock<Mutex<HashMap<CaFileIdentity, CachedTlsMaterial>>> =
    OnceLock::new();
static LOAD_ROOT_STORE_CALLS: AtomicUsize = AtomicUsize::new(0);
static LOAD_ROOT_STORE_CALLS_BY_PATH: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();

/// Returns the cumulative count of CA root store disk reads/parses.
#[doc(hidden)]
pub fn tls_root_store_load_count() -> usize {
    LOAD_ROOT_STORE_CALLS.load(Ordering::Relaxed)
}

/// Returns the cumulative count of CA root store disk reads/parses for a specific CA file path.
#[doc(hidden)]
pub fn tls_root_store_load_count_for_path(path: &Path) -> usize {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    LOAD_ROOT_STORE_CALLS_BY_PATH
        .get()
        .and_then(|map| map.lock().ok())
        .and_then(|guard| guard.get(&canonical).copied())
        .unwrap_or(0)
}

fn ca_file_identity(path: &Path) -> Result<CaFileIdentity, std::io::Error> {
    let canonical_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let meta = fs::metadata(&canonical_path)?;
    Ok(CaFileIdentity {
        canonical_path,
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

fn build_tls_material_from_file(
    path: &Path,
    canonical_path: &Path,
) -> Result<CachedTlsMaterial, String> {
    LOAD_ROOT_STORE_CALLS.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut guard) = LOAD_ROOT_STORE_CALLS_BY_PATH
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        *guard.entry(canonical_path.to_path_buf()).or_insert(0) += 1;
    }
    let bytes =
        fs::read(path).map_err(|err| format!("read JWKS CA cert {}: {err}", path.display()))?;
    let mut store = RootCertStore::empty();
    let added = add_certs_from_bytes(&mut store, &bytes)?;
    if added == 0 {
        return Err(format!("no valid certificates found in {}", path.display()));
    }
    let roots = Arc::new(store);
    let no_client_auth_config = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| format!("configure TLS 1.3 client: {err}"))?
            .with_root_certificates(Arc::clone(&roots))
            .with_no_client_auth(),
    );
    Ok(CachedTlsMaterial {
        roots,
        no_client_auth_config,
    })
}

fn get_or_load_tls_material_for_path(
    path: &Path,
    identity: CaFileIdentity,
) -> Result<CachedTlsMaterial, String> {
    let cache = TLS_ROOT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(existing) = guard.get(&identity)
    {
        return Ok(existing.clone());
    }

    let material = build_tls_material_from_file(path, &identity.canonical_path)?;
    if let Ok(mut guard) = cache.lock() {
        if !guard.contains_key(&identity) && guard.len() >= MAX_TLS_CACHE_ENTRIES {
            guard.clear();
        }
        let cached = guard.entry(identity).or_insert_with(|| material.clone());
        return Ok(cached.clone());
    }
    Ok(material)
}

fn load_cached_tls_material(ca_cert_file: Option<&str>) -> Result<CachedTlsMaterial, String> {
    if let Some(path_str) = ca_cert_file {
        let path = Path::new(path_str);
        let identity =
            ca_file_identity(path).map_err(|err| format!("read JWKS CA cert {path_str}: {err}"))?;
        return get_or_load_tls_material_for_path(path, identity);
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

    for candidate in candidates {
        let path = Path::new(&candidate);
        if let Ok(identity) = ca_file_identity(path)
            && let Ok(material) = get_or_load_tls_material_for_path(path, identity)
        {
            return Ok(material);
        }
    }
    Err(
        "no TLS root CA certificates available for JWKS discovery (configure jwks_ca_cert_file or SSL_CERT_FILE)"
            .to_owned(),
    )
}

/// Returns a cached TLS 1.3 `RootCertStore` keyed by CA bundle file metadata.
pub(super) fn load_cached_root_store(
    ca_cert_file: Option<&str>,
) -> Result<Arc<RootCertStore>, String> {
    Ok(load_cached_tls_material(ca_cert_file)?.roots)
}

/// Returns a cached TLS 1.3 no-client-auth `ClientConfig` keyed by CA bundle file metadata.
pub(super) fn load_cached_tls13_client_config(
    ca_cert_file: Option<&str>,
) -> Result<Arc<ClientConfig>, String> {
    Ok(load_cached_tls_material(ca_cert_file)?.no_client_auth_config)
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
