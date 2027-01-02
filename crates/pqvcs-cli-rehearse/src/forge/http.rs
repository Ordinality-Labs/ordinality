//! Shared synchronous HTTP/1.1 + `rustls` (`aws-lc-rs`) transport for native forge adapters.
//!
//! Guardrails:
//! - Uses workspace `rustls` with `aws-lc-rs` only (no OpenSSL, no `tokio`).
//! - Verifies TLS certificates for all non-loopback `https://` endpoints.
//! - Permits plain `http://` strictly for loopback hosts (`127.0.0.1`, `localhost`, `::1`).
//! - Never includes authorization headers or tokens in error messages.

use std::fmt::Write as _;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use pqvcs_kernel::json::JsonValue;
#[cfg(feature = "forge-https")]
use rustls::pki_types::ServerName;
#[cfg(feature = "forge-https")]
use rustls::{ClientConnection, StreamOwned};

use crate::display::escape;
use crate::error::CliError;
use crate::forge::auth::ForgeAuth;
use crate::forge::http_paginate::resolve_relative_url;
#[cfg(feature = "forge-https")]
use crate::forge::http_proxy::establish_connect_tunnel;
use crate::forge::http_proxy::{resolve_proxy_for, ProxyConfig};
use crate::forge::http_retry::retry_delay_for;
#[cfg(feature = "forge-https")]
use crate::forge::http_tls::cached_tls_config;
use crate::forge::http_wire::{read_response, summarize_error_body, write_request};
use crate::forge::parse_forge_json;

pub(crate) use super::http_paginate::{
    fetch_paginated_dc_values, fetch_paginated_json_next_values, fetch_paginated_link_array,
    fetch_paginated_link_field, parse_link_next, parse_next_page_header, set_query_param,
    MAX_LIST_LIMIT, MAX_PAGINATION_PAGES,
};
pub(crate) use super::http_util::{git_checkout_head_branch, json_escape, url_encode, JsonExt};

/// Optional environment variable overriding the forge API base URL (e.g. for mock servers).
pub(crate) const FORGE_API_BASE_ENV: &str = "ORD_FORGE_API_BASE";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
}

impl HttpResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub(crate) fn ensure_success(&self, forge_label: &str) -> Result<(), CliError> {
        if self.is_success() {
            return Ok(());
        }
        let snippet = summarize_error_body(&self.body);
        if snippet.is_empty() {
            Err(CliError::Forge(format!(
                "{forge_label} API request failed (HTTP {})",
                self.status
            )))
        } else {
            Err(CliError::Forge(format!(
                "{forge_label} API request failed (HTTP {}): {snippet}",
                self.status
            )))
        }
    }

    pub(crate) fn json(&self, forge_label: &str) -> Result<JsonValue, CliError> {
        self.ensure_success(forge_label)?;
        if self.body.trim().is_empty() {
            return Ok(JsonValue::Object(std::collections::BTreeMap::new()));
        }
        parse_forge_json(&self.body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    is_https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<Self, CliError> {
        let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = raw.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(CliError::Forge(format!(
                "unsupported forge API URL scheme in '{}'",
                escape(raw.as_bytes())
            )));
        };

        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(CliError::Forge(
                "invalid forge API URL authority".to_owned(),
            ));
        }

        let (host, port) = split_host_port(authority, if is_https { 443 } else { 80 })?;
        if !is_https && !is_loopback_host(&host) {
            return Err(CliError::Forge(format!(
                "refusing plaintext HTTP to non-loopback host '{}'; use HTTPS",
                escape(host.as_bytes())
            )));
        }

        let default_port = if is_https { 443 } else { 80 };
        let host_header = if port == default_port {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        Ok(Self {
            is_https,
            host,
            port,
            host_header,
            path_and_query: path_and_query.to_owned(),
        })
    }
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), CliError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| CliError::Forge("unclosed IPv6 host in API URL".to_owned()))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| CliError::Forge("invalid port in API URL".to_owned()))?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(CliError::Forge(
                "invalid IPv6 authority in API URL".to_owned(),
            ));
        };
        return Ok((host.to_owned(), port));
    }
    if let Some((host, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| CliError::Forge("invalid port in API URL".to_owned()))?;
        return Ok((host.to_owned(), port));
    }
    Ok((authority.to_owned(), default_port))
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost" || lower == "127.0.0.1" || lower == "::1"
}

/// Returns `ORD_FORGE_API_BASE` if set and non-empty (trailing `/` stripped).
pub(crate) fn api_base_override() -> Option<String> {
    crate::env::var(FORGE_API_BASE_ENV)
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
}

/// Returns `true` when native HTTP/HTTPS forge transport is usable in this build.
///
/// With the `forge-https` feature enabled, native `rustls` HTTPS is always available.
/// Without `forge-https`, native transport is only available for loopback plaintext
/// `http://` overrides via `ORD_FORGE_API_BASE`; CLI-backed forge adapters otherwise
/// fall back to external forge CLIs (`gh`, `glab`, `tea`, `az`).
pub(crate) fn native_transport_available() -> bool {
    #[cfg(feature = "forge-https")]
    {
        true
    }
    #[cfg(not(feature = "forge-https"))]
    {
        api_base_override().is_some_and(|base| base.starts_with("http://"))
    }
}

/// Shared synchronous HTTP/HTTPS client for forge REST and GraphQL requests.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ForgeHttpClient;

impl ForgeHttpClient {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn request(
        &self,
        method: &str,
        url: &str,
        auth: Option<&ForgeAuth>,
        body: Option<&str>,
        content_type: Option<&str>,
        accept: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> Result<HttpResponse, CliError> {
        let mut current_url = url.to_owned();
        let mut current_method = method;
        let mut current_body = body;
        let mut current_content_type = content_type;
        let mut current_auth = auth;
        let mut strip_sensitive = false;
        let mut hops = 0usize;

        loop {
            let parsed = ParsedUrl::parse(&current_url)?;
            let resp = send_with_retry(
                current_method,
                &parsed,
                current_auth,
                current_body,
                current_content_type,
                accept,
                extra_headers,
                strip_sensitive,
            )?;

            if !is_redirect_status(resp.status) {
                return Ok(resp);
            }
            if hops >= MAX_REDIRECTS {
                return Err(CliError::Forge(format!(
                    "HTTP redirect limit exceeded (max {MAX_REDIRECTS} hops)"
                )));
            }
            let location = resp.header("location").ok_or_else(|| {
                CliError::Forge(format!(
                    "HTTP {} redirect missing Location header",
                    resp.status
                ))
            })?;
            let (next_url, same_origin) = resolve_and_validate_redirect(&current_url, location)?;
            if !same_origin {
                current_auth = None;
                strip_sensitive = true;
            }
            if resp.status == 303
                && !current_method.eq_ignore_ascii_case("GET")
                && !current_method.eq_ignore_ascii_case("HEAD")
            {
                current_method = "GET";
                current_body = None;
                current_content_type = None;
            }
            current_url = next_url;
            hops = hops.saturating_add(1);
        }
    }

    pub(crate) fn get_json(
        &self,
        url: &str,
        auth: Option<&ForgeAuth>,
        extra_headers: &[(&str, &str)],
        forge_label: &str,
    ) -> Result<JsonValue, CliError> {
        let resp = self.request(
            "GET",
            url,
            auth,
            None,
            None,
            Some("application/json"),
            extra_headers,
        )?;
        resp.json(forge_label)
    }

    pub(crate) fn get_text(
        &self,
        url: &str,
        auth: Option<&ForgeAuth>,
        accept: &str,
        extra_headers: &[(&str, &str)],
        forge_label: &str,
    ) -> Result<String, CliError> {
        let resp = self.request("GET", url, auth, None, None, Some(accept), extra_headers)?;
        resp.ensure_success(forge_label)?;
        Ok(resp.body)
    }

    pub(crate) fn post_json(
        &self,
        url: &str,
        auth: Option<&ForgeAuth>,
        json_body: &str,
        extra_headers: &[(&str, &str)],
        forge_label: &str,
    ) -> Result<JsonValue, CliError> {
        let resp = self.request(
            "POST",
            url,
            auth,
            Some(json_body),
            Some("application/json"),
            Some("application/json"),
            extra_headers,
        )?;
        resp.json(forge_label)
    }

    pub(crate) fn patch_json(
        &self,
        url: &str,
        auth: Option<&ForgeAuth>,
        json_body: &str,
        extra_headers: &[(&str, &str)],
        forge_label: &str,
    ) -> Result<JsonValue, CliError> {
        let resp = self.request(
            "PATCH",
            url,
            auth,
            Some(json_body),
            Some("application/json"),
            Some("application/json"),
            extra_headers,
        )?;
        resp.json(forge_label)
    }

    pub(crate) fn put_json(
        &self,
        url: &str,
        auth: Option<&ForgeAuth>,
        json_body: &str,
        extra_headers: &[(&str, &str)],
        forge_label: &str,
    ) -> Result<JsonValue, CliError> {
        let resp = self.request(
            "PUT",
            url,
            auth,
            Some(json_body),
            Some("application/json"),
            Some("application/json"),
            extra_headers,
        )?;
        resp.json(forge_label)
    }

    pub(crate) fn delete(
        &self,
        url: &str,
        auth: Option<&ForgeAuth>,
        extra_headers: &[(&str, &str)],
        forge_label: &str,
    ) -> Result<HttpResponse, CliError> {
        let resp = self.request(
            "DELETE",
            url,
            auth,
            None,
            None,
            Some("application/json"),
            extra_headers,
        )?;
        resp.ensure_success(forge_label)?;
        Ok(resp)
    }

    pub(crate) fn post_graphql(
        &self,
        url: &str,
        auth: Option<&ForgeAuth>,
        query: &str,
        variables_json: &str,
        extra_headers: &[(&str, &str)],
        forge_label: &str,
    ) -> Result<JsonValue, CliError> {
        let payload = format!(
            r#"{{"query":{},"variables":{variables_json}}}"#,
            json_escape(query)
        );
        let value = self.post_json(url, auth, &payload, extra_headers, forge_label)?;
        if let Some(errors) = value.get("errors").and_then(JsonValue::as_array)
            && !errors.is_empty()
        {
            let first = errors
                .first()
                .and_then(|e| e.get("message"))
                .and_then(JsonValue::as_str)
                .unwrap_or("GraphQL error");
            return Err(CliError::Forge(format!(
                "{forge_label} GraphQL error: {}",
                escape(first.as_bytes())
            )));
        }
        Ok(value)
    }
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Resolves `location` against `current_url`, refuses HTTPS -> HTTP downgrades,
/// and returns `(resolved_url, is_same_origin)`.
pub(crate) fn resolve_and_validate_redirect(
    current_url: &str,
    location: &str,
) -> Result<(String, bool), CliError> {
    let current = ParsedUrl::parse(current_url)?;
    let next_url = resolve_relative_url(current_url, location)?;
    let next = ParsedUrl::parse(&next_url)?;
    if current.is_https && !next.is_https {
        return Err(CliError::Forge(
            "refusing HTTPS to HTTP redirect downgrade".to_owned(),
        ));
    }
    Ok((next_url, is_same_origin(&current, &next)))
}

fn is_same_origin(a: &ParsedUrl, b: &ParsedUrl) -> bool {
    a.is_https == b.is_https && a.host.eq_ignore_ascii_case(&b.host) && a.port == b.port
}

fn is_sensitive_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("private-token")
}

#[allow(clippy::too_many_arguments)]
fn send_with_retry(
    method: &str,
    parsed: &ParsedUrl,
    auth: Option<&ForgeAuth>,
    body: Option<&str>,
    content_type: Option<&str>,
    accept: Option<&str>,
    extra_headers: &[(&str, &str)],
    strip_sensitive: bool,
) -> Result<HttpResponse, CliError> {
    let mut attempt = 0usize;
    loop {
        let resp = send_once(
            method,
            parsed,
            auth,
            body,
            content_type,
            accept,
            extra_headers,
            strip_sensitive,
        )?;
        if let Some(delay) = retry_delay_for(method, &resp, attempt) {
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            attempt = attempt.saturating_add(1);
            continue;
        }
        return Ok(resp);
    }
}

#[allow(clippy::too_many_arguments)]
fn send_once(
    method: &str,
    parsed: &ParsedUrl,
    auth: Option<&ForgeAuth>,
    body: Option<&str>,
    content_type: Option<&str>,
    accept: Option<&str>,
    extra_headers: &[(&str, &str)],
    strip_sensitive: bool,
) -> Result<HttpResponse, CliError> {
    #[cfg(not(feature = "forge-https"))]
    if parsed.is_https {
        return Err(CliError::Forge(
            "native HTTPS forge transport is unavailable in this build (compiled without the `forge-https` feature); rebuild with `--features forge-https` or use an external forge CLI (`gh`, `glab`, `tea`, `az`)"
                .to_owned(),
        ));
    }

    let proxy = resolve_proxy_for(parsed.is_https, &parsed.host, parsed.port)?;
    let use_http_proxy_form = !parsed.is_https && proxy.is_some();
    let req = format_http_request(
        method,
        parsed,
        auth,
        body,
        content_type,
        accept,
        extra_headers,
        strip_sensitive,
        if use_http_proxy_form {
            proxy.as_ref()
        } else {
            None
        },
    )?;

    let mut tcp = match &proxy {
        Some(p) => {
            #[cfg(feature = "forge-https")]
            let mut stream = connect_tcp(&p.host, p.port)?;
            #[cfg(not(feature = "forge-https"))]
            let stream = connect_tcp(&p.host, p.port)?;
            #[cfg(feature = "forge-https")]
            if parsed.is_https {
                establish_connect_tunnel(&mut stream, &parsed.host, parsed.port, p)?;
            }
            stream
        }
        None => connect_tcp(&parsed.host, parsed.port)?,
    };

    let no_body = method.eq_ignore_ascii_case("HEAD");
    #[cfg(feature = "forge-https")]
    if parsed.is_https {
        let tls_config = cached_tls_config()?;
        let server_name = ServerName::try_from(parsed.host.clone()).map_err(|_| {
            CliError::Forge(format!(
                "invalid TLS server name '{}'",
                escape(parsed.host.as_bytes())
            ))
        })?;
        let conn = ClientConnection::new(tls_config, server_name)
            .map_err(|e| CliError::Forge(format!("TLS handshake init failed: {e}")))?;
        let mut stream = StreamOwned::new(conn, tcp);
        write_request(&mut stream, req.as_bytes(), body.map(str::as_bytes))?;
        return read_response(&mut stream, &parsed.host, no_body);
    }

    write_request(&mut tcp, req.as_bytes(), body.map(str::as_bytes))?;
    read_response(&mut tcp, &parsed.host, no_body)
}

#[allow(clippy::too_many_arguments)]
fn format_http_request(
    method: &str,
    parsed: &ParsedUrl,
    auth: Option<&ForgeAuth>,
    body: Option<&str>,
    content_type: Option<&str>,
    accept: Option<&str>,
    extra_headers: &[(&str, &str)],
    strip_sensitive: bool,
    http_proxy: Option<&ProxyConfig>,
) -> Result<String, CliError> {
    let accept_val = accept.unwrap_or("application/json");
    let target = if http_proxy.is_some() {
        format!("http://{}{}", parsed.host_header, parsed.path_and_query)
    } else {
        parsed.path_and_query.clone()
    };
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ordinality-ord/0.1\r\nAccept: {accept_val}\r\nConnection: close\r\n",
        parsed.host_header
    );

    if let Some(proxy_auth) = http_proxy.and_then(|p| p.auth.as_ref()) {
        req.push_str("Proxy-Authorization: ");
        req.push_str(&proxy_auth.header_value());
        req.push_str("\r\n");
    }

    if let Some(auth) = auth {
        let (hdr_name, hdr_val) = auth.header();
        if hdr_val.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(CliError::Forge(
                "forge authentication credential contains invalid control characters".to_owned(),
            ));
        }
        req.push_str(hdr_name);
        req.push_str(": ");
        req.push_str(&hdr_val);
        req.push_str("\r\n");
    }

    for (name, val) in extra_headers {
        if strip_sensitive && is_sensitive_header(name) {
            continue;
        }
        if name.bytes().any(|b| b == b'\r' || b == b'\n' || b == b':')
            || val.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            return Err(CliError::Forge(
                "HTTP header contains invalid control characters".to_owned(),
            ));
        }
        req.push_str(name);
        req.push_str(": ");
        req.push_str(val);
        req.push_str("\r\n");
    }

    if let Some(payload) = body {
        let ct = content_type.unwrap_or("application/json");
        let _ = write!(
            req,
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
            payload.len()
        );
    } else if matches!(method, "POST" | "PUT" | "PATCH") {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("\r\n");
    Ok(req)
}

fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, CliError> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| {
            CliError::Forge(format!(
                "DNS resolution failed for '{}': {e}",
                escape(host.as_bytes())
            ))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(CliError::Forge(format!(
            "no addresses resolved for '{}'",
            escape(host.as_bytes())
        )));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
                let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
                return Ok(tcp);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(CliError::Forge(format!(
        "TCP connect to {}:{} failed: {}",
        escape(host.as_bytes()),
        port,
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_owned())
    )))
}
