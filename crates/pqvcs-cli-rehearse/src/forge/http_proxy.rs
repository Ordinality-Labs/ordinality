//! HTTP/HTTPS proxy resolution (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, Git `http.proxy`)
//! and synchronous HTTP `CONNECT` tunnel negotiation.
//!
//! Security guardrails:
//! - Never formats or leaks `Proxy-Authorization` credentials in `Debug` or error messages.
//! - Reads `CONNECT` response headers byte-by-byte so no tunneled TLS bytes are over-read.

use std::fmt;
#[cfg(any(feature = "forge-https", test))]
use std::io::{ErrorKind, Read, Write};
#[cfg(any(feature = "forge-https", test))]
use std::net::TcpStream;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};

use crate::display::escape;
use crate::error::CliError;
use crate::forge::http_util::base64_encode;

#[cfg(any(feature = "forge-https", test))]
const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;
const DISABLE_GIT_PROXY_ENV: &str = "ORD_DISABLE_GIT_PROXY";

/// Redacted proxy Basic credentials.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProxyAuth {
    username: String,
    password: String,
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl ProxyAuth {
    pub(crate) fn header_value(&self) -> String {
        let raw = format!("{}:{}", self.username, self.password);
        format!("Basic {}", base64_encode(raw.as_bytes()))
    }
}

/// Resolved HTTP proxy endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyConfig {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) auth: Option<ProxyAuth>,
}

/// Resolves the proxy for a target `(is_https, host, port)` honoring `NO_PROXY`/`no_proxy`,
/// `HTTPS_PROXY`/`https_proxy`, `HTTP_PROXY`/`http_proxy`, `ALL_PROXY`/`all_proxy`,
/// and fallback `git config --get http.proxy`.
pub(crate) fn resolve_proxy_for(
    is_https: bool,
    target_host: &str,
    target_port: u16,
) -> Result<Option<ProxyConfig>, CliError> {
    if let Some(no_proxy) = env_var_pair("NO_PROXY", "no_proxy")
        && matches_no_proxy(&no_proxy, target_host, target_port)
    {
        return Ok(None);
    }

    let raw_proxy = if is_https {
        env_var_pair("HTTPS_PROXY", "https_proxy")
            .or_else(|| env_var_pair("ALL_PROXY", "all_proxy"))
    } else {
        env_var_pair("HTTP_PROXY", "http_proxy").or_else(|| env_var_pair("ALL_PROXY", "all_proxy"))
    };

    let raw_proxy = match raw_proxy {
        Some(val) => Some(val),
        None => resolve_git_http_proxy(),
    };

    match raw_proxy {
        Some(raw) => parse_proxy_url(&raw).map(Some),
        None => Ok(None),
    }
}

fn env_var_pair(upper: &str, lower: &str) -> Option<String> {
    for key in [upper, lower] {
        if let Ok(val) = crate::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn resolve_git_http_proxy() -> Option<String> {
    if let Ok(val) = crate::env::var(DISABLE_GIT_PROXY_ENV)
        && matches!(val.trim(), "1" | "true" | "TRUE" | "yes")
    {
        return None;
    }
    let git_exe = crate::env::var_os("ORD_GIT").unwrap_or_else(|| "git".into());
    let mut cmd = Command::new(git_exe);
    cmd.args(["config", "--get", "http.proxy"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::env::apply_to_command(&mut cmd);

    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

/// Parses an HTTP proxy specification (`http://[user[:pass]@]host[:port]` or `host[:port]`).
pub(crate) fn parse_proxy_url(raw: &str) -> Result<ProxyConfig, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge("empty HTTP proxy URL".to_owned()));
    }
    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (80u16, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (443u16, r)
    } else if let Some((scheme, _)) = trimmed.split_once("://") {
        return Err(CliError::Forge(format!(
            "unsupported proxy scheme '{}'; only HTTP proxies are supported",
            escape(scheme.as_bytes())
        )));
    } else {
        (8080u16, trimmed)
    };

    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(CliError::Forge("invalid HTTP proxy authority".to_owned()));
    }

    let (auth, host_port) = match authority.rsplit_once('@') {
        Some((userinfo, hp)) => {
            let (raw_user, raw_pass) = match userinfo.split_once(':') {
                Some((u, p)) => (u, p),
                None => (userinfo, ""),
            };
            let username = percent_decode(raw_user);
            let password = percent_decode(raw_pass);
            if username.bytes().any(|b| b == b'\r' || b == b'\n')
                || password.bytes().any(|b| b == b'\r' || b == b'\n')
            {
                return Err(CliError::Forge(
                    "HTTP proxy credentials contain invalid control characters".to_owned(),
                ));
            }
            (Some(ProxyAuth { username, password }), hp)
        }
        None => (None, authority),
    };

    let (host, port) = split_proxy_host_port(host_port, default_port)?;
    if host.is_empty() || host.bytes().any(|b| b == b'\r' || b == b'\n' || b == b' ') {
        return Err(CliError::Forge("invalid HTTP proxy host".to_owned()));
    }
    Ok(ProxyConfig { host, port, auth })
}

fn split_proxy_host_port(authority: &str, default_port: u16) -> Result<(String, u16), CliError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| CliError::Forge("unclosed IPv6 host in proxy URL".to_owned()))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| CliError::Forge("invalid port in proxy URL".to_owned()))?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(CliError::Forge(
                "invalid IPv6 authority in proxy URL".to_owned(),
            ));
        };
        return Ok((host.to_owned(), port));
    }
    if let Some((host, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| CliError::Forge("invalid port in proxy URL".to_owned()))?;
        return Ok((host.to_owned(), port));
    }
    Ok((authority.to_owned(), default_port))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&h1), Some(&h2)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            )
            && let (Some(n1), Some(n2)) = (hex_nibble(h1), hex_nibble(h2))
        {
            out.push((n1 << 4) | n2);
            i = i.saturating_add(3);
            continue;
        }
        out.push(b);
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Evaluates whether `(target_host, target_port)` is excluded by a `NO_PROXY` list.
pub(crate) fn matches_no_proxy(no_proxy: &str, target_host: &str, target_port: u16) -> bool {
    let target_lower = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let target_ip = target_lower.parse::<IpAddr>().ok();

    for raw_entry in no_proxy.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        if let Some(ip) = target_ip
            && let Some((net_str, prefix_str)) = entry.split_once('/')
            && matches_cidr(ip, net_str.trim(), prefix_str.trim())
        {
            return true;
        }
        let (pattern_host, pattern_port) = split_no_proxy_entry(entry);
        if let Some(p) = pattern_port
            && p != target_port
        {
            continue;
        }
        let pat = pattern_host.trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some(bare) = pat.strip_prefix('.') {
            if target_lower == bare || target_lower.ends_with(&pat) {
                return true;
            }
        } else if target_lower == pat || target_lower.ends_with(&format!(".{pat}")) {
            return true;
        }
    }
    false
}

fn split_no_proxy_entry(entry: &str) -> (&str, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
        return (entry, None);
    }
    // Only treat `:port` as a port if there is a single colon (avoid splitting bare IPv6 like `::1`).
    if entry.bytes().filter(|&b| b == b':').count() == 1
        && let Some((host, port_str)) = entry.split_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host, Some(port));
    }
    (entry, None)
}

fn matches_cidr(ip: IpAddr, net_str: &str, prefix_str: &str) -> bool {
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    match (ip, net_str.parse::<IpAddr>()) {
        (IpAddr::V4(addr), Ok(IpAddr::V4(net))) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX
                    .checked_shl(32u32.saturating_sub(prefix))
                    .unwrap_or(0)
            };
            (u32::from(addr) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(addr), Ok(IpAddr::V6(net))) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX
                    .checked_shl(128u32.saturating_sub(prefix))
                    .unwrap_or(0)
            };
            (u128::from(Ipv6Addr::from(addr.octets())) & mask)
                == (u128::from(Ipv6Addr::from(net.octets())) & mask)
        }
        _ => {
            let _ = Ipv4Addr::UNSPECIFIED;
            false
        }
    }
}

/// Establishes an HTTP `CONNECT` tunnel through `proxy` to `target_host:target_port`.
#[cfg(any(feature = "forge-https", test))]
pub(crate) fn establish_connect_tunnel(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    proxy: &ProxyConfig,
) -> Result<(), CliError> {
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: ordinality-ord/0.1\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth) = &proxy.auth {
        req.push_str("Proxy-Authorization: ");
        req.push_str(&auth.header_value());
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| CliError::Forge(format!("HTTP proxy CONNECT write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| CliError::Forge(format!("HTTP proxy CONNECT flush failed: {e}")))?;

    // Read byte-by-byte until `\r\n\r\n` so we never consume any subsequent TLS handshake bytes.
    let mut header_buf = Vec::with_capacity(256);
    let mut single = [0u8; 1];
    loop {
        if header_buf.len() > MAX_CONNECT_HEADER_BYTES {
            return Err(CliError::Forge(
                "HTTP proxy CONNECT response headers exceeded 16 KiB".to_owned(),
            ));
        }
        match stream.read(&mut single) {
            Ok(0) => {
                return Err(CliError::Forge(
                    "HTTP proxy closed connection during CONNECT handshake".to_owned(),
                ));
            }
            Ok(_) => {
                header_buf.push(single[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(CliError::Forge(format!(
                    "HTTP proxy CONNECT read failed: {e}"
                )));
            }
        }
    }

    let header_text = std::str::from_utf8(&header_buf).map_err(|_| {
        CliError::Forge("HTTP proxy CONNECT response was not valid UTF-8".to_owned())
    })?;
    let status_line = header_text
        .split("\r\n")
        .next()
        .ok_or_else(|| CliError::Forge("empty HTTP proxy CONNECT response".to_owned()))?;
    let status = parse_connect_status(status_line)?;
    if !(200..300).contains(&status) {
        return Err(CliError::Forge(format!(
            "HTTP proxy CONNECT to {}:{} failed (HTTP {status})",
            escape(target_host.as_bytes()),
            target_port
        )));
    }
    Ok(())
}

#[cfg(any(feature = "forge-https", test))]
fn parse_connect_status(status_line: &str) -> Result<u16, CliError> {
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| CliError::Forge("missing HTTP version in proxy response".to_owned()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(CliError::Forge(format!(
            "unsupported HTTP proxy response version '{}'",
            escape(version.as_bytes())
        )));
    }
    let code = parts
        .next()
        .ok_or_else(|| CliError::Forge("missing status code in proxy response".to_owned()))?;
    code.parse::<u16>()
        .map_err(|_| CliError::Forge("invalid status code in proxy response".to_owned()))
}
