//! Shared synchronous HTTP/1.1 + `rustls` (`aws-lc-rs`) transport for native forge adapters.
//!
//! Guardrails:
//! - Uses workspace `rustls` with `aws-lc-rs` only (no OpenSSL, no `tokio`).
//! - Verifies TLS certificates for all non-loopback `https://` endpoints.
//! - Permits plain `http://` strictly for loopback hosts (`127.0.0.1`, `localhost`, `::1`).
//! - Never includes authorization headers or tokens in error messages.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::Duration;

use pqvcs_kernel::json::JsonValue;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

use crate::display::escape;
use crate::error::CliError;
use crate::forge::auth::ForgeAuth;
use crate::forge::parse_forge_json;

/// Optional environment variable overriding the forge API base URL (e.g. for mock servers).
pub(crate) const FORGE_API_BASE_ENV: &str = "ORD_FORGE_API_BASE";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
}

impl HttpResponse {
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
        let parsed = ParsedUrl::parse(url)?;
        let accept_val = accept.unwrap_or("application/json");
        let mut req = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ordinality-ord/0.1\r\nAccept: {accept_val}\r\nConnection: close\r\n",
            parsed.path_and_query, parsed.host_header
        );

        if let Some(auth) = auth {
            let (hdr_name, hdr_val) = auth.header();
            if hdr_val.bytes().any(|b| b == b'\r' || b == b'\n') {
                return Err(CliError::Forge(
                    "forge authentication credential contains invalid control characters"
                        .to_owned(),
                ));
            }
            req.push_str(hdr_name);
            req.push_str(": ");
            req.push_str(&hdr_val);
            req.push_str("\r\n");
        }

        for (name, val) in extra_headers {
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

        let mut tcp = connect_tcp(&parsed.host, parsed.port)?;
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
            read_response(&mut stream, &parsed.host)
        } else {
            write_request(&mut tcp, req.as_bytes(), body.map(str::as_bytes))?;
            read_response(&mut tcp, &parsed.host)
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

fn write_request<W: Write>(
    writer: &mut W,
    header_bytes: &[u8],
    body: Option<&[u8]>,
) -> Result<(), CliError> {
    writer
        .write_all(header_bytes)
        .map_err(|e| CliError::Forge(format!("HTTP write failed: {e}")))?;
    if let Some(payload) = body {
        writer
            .write_all(payload)
            .map_err(|e| CliError::Forge(format!("HTTP body write failed: {e}")))?;
    }
    writer
        .flush()
        .map_err(|e| CliError::Forge(format!("HTTP flush failed: {e}")))?;
    Ok(())
}

fn read_response<R: Read>(reader: &mut R, host: &str) -> Result<HttpResponse, CliError> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES + 4 {
            return Err(CliError::Forge(
                "HTTP response headers exceeded 32 KiB".to_owned(),
            ));
        }
        match reader.read(&mut buf) {
            Ok(0) => {
                return Err(CliError::Forge(
                    "malformed HTTP response: missing header terminator".to_owned(),
                ));
            }
            Ok(n) => {
                if let Some(slice) = buf.get(..n) {
                    raw.extend_from_slice(slice);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
        }
    };

    let header_bytes = raw
        .get(..header_end)
        .ok_or_else(|| CliError::Forge("malformed HTTP headers".to_owned()))?;
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| CliError::Forge("HTTP headers are not valid UTF-8".to_owned()))?;
    let leftover = raw.get(header_end.saturating_add(4)..).unwrap_or(&[]);

    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| CliError::Forge("empty HTTP response".to_owned()))?;
    let status = parse_status_code(status_line)?;

    let mut headers = Vec::new();
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = val.trim().to_owned();
            if key == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if key == "content-length" {
                content_length = value.parse::<usize>().ok();
            }
            headers.push((key, value));
        }
    }

    let body_bytes = if status == 204 || status == 304 {
        Vec::new()
    } else if is_chunked {
        read_chunked(reader, leftover)?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(CliError::Forge(format!(
                "HTTP response from '{}' exceeded {MAX_BODY_BYTES} bytes",
                escape(host.as_bytes())
            )));
        }
        let mut body = Vec::with_capacity(len);
        if let Some(slice) = leftover.get(..leftover.len().min(len)) {
            body.extend_from_slice(slice);
        }
        while body.len() < len {
            let want = len.saturating_sub(body.len()).min(buf.len());
            let Some(dest) = buf.get_mut(..want) else {
                break;
            };
            match reader.read(dest) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(slice) = buf.get(..n) {
                        body.extend_from_slice(slice);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
            }
        }
        body
    } else {
        let mut body = leftover.to_vec();
        let cap = (MAX_BODY_BYTES.saturating_sub(body.len())).saturating_add(1) as u64;
        match Read::take(reader, cap).read_to_end(&mut body) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof && !body.is_empty() => {}
            Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(CliError::Forge(format!(
                "HTTP response from '{}' exceeded {MAX_BODY_BYTES} bytes",
                escape(host.as_bytes())
            )));
        }
        body
    };

    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn parse_status_code(status_line: &str) -> Result<u16, CliError> {
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| CliError::Forge("missing HTTP version".to_owned()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(CliError::Forge(format!(
            "unsupported HTTP version '{}'",
            escape(version.as_bytes())
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| CliError::Forge("missing HTTP status code".to_owned()))?;
    code_str
        .parse::<u16>()
        .map_err(|_| CliError::Forge("invalid HTTP status code".to_owned()))
}

fn read_chunked<R: Read>(reader: &mut R, initial: &[u8]) -> Result<Vec<u8>, CliError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    let read_byte = |reader: &mut R, pos: &mut usize| -> Result<Option<u8>, CliError> {
        if let Some(&b) = initial.get(*pos) {
            *pos = pos.saturating_add(1);
            return Ok(Some(b));
        }
        let mut single = [0u8; 1];
        loop {
            match reader.read(&mut single) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(single[0])),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
            }
        }
    };

    loop {
        let mut line = Vec::new();
        loop {
            let Some(b) = read_byte(reader, &mut pos)? else {
                return Err(CliError::Forge(
                    "truncated chunked HTTP response".to_owned(),
                ));
            };
            line.push(b);
            if line.ends_with(b"\r\n") {
                line.truncate(line.len().saturating_sub(2));
                break;
            }
            if line.len() > MAX_CHUNK_LINE_BYTES {
                return Err(CliError::Forge("malformed chunked HTTP body".to_owned()));
            }
        }
        let size_str = std::str::from_utf8(&line)
            .map_err(|_| CliError::Forge("invalid HTTP chunk size".to_owned()))?;
        let hex = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| CliError::Forge("invalid HTTP chunk size".to_owned()))?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err(CliError::Forge(
                "chunked HTTP response exceeded size limit".to_owned(),
            ));
        }
        let mut remaining = chunk_len;
        while remaining > 0 {
            if pos < initial.len() {
                let take = initial.len().saturating_sub(pos).min(remaining);
                let end = pos.saturating_add(take);
                if let Some(slice) = initial.get(pos..end) {
                    out.extend_from_slice(slice);
                }
                pos = end;
                remaining = remaining.saturating_sub(take);
            } else {
                let mut buf = [0u8; 8192];
                let want = remaining.min(buf.len());
                let Some(dest) = buf.get_mut(..want) else {
                    break;
                };
                match reader.read(dest) {
                    Ok(0) => return Err(CliError::Forge("truncated HTTP chunk".to_owned())),
                    Ok(n) => {
                        if let Some(slice) = buf.get(..n) {
                            out.extend_from_slice(slice);
                        }
                        remaining = remaining.saturating_sub(n);
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
                }
            }
        }
        let _ = read_byte(reader, &mut pos)?;
        let _ = read_byte(reader, &mut pos)?;
    }
    Ok(out)
}

use crate::forge::http_tls::cached_tls_config;

fn summarize_error_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(val) = parse_forge_json(trimmed) {
        for key in ["message", "error", "detail"] {
            if let Some(msg) = val.get(key).and_then(JsonValue::as_str) {
                return escape(msg.as_bytes());
            }
            if let Some(msg) = val
                .get(key)
                .and_then(|v| v.get("message"))
                .and_then(JsonValue::as_str)
            {
                return escape(msg.as_bytes());
            }
        }
        if let Some(first) = val
            .get("errors")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
        {
            return escape(first.as_bytes());
        }
    }
    let truncated: String = trimmed.chars().take(240).collect();
    escape(truncated.as_bytes())
}

/// Convenience lookup on [`JsonValue::Object`] matching `serde_json::Value::get`.
pub(crate) trait JsonExt {
    fn get(&self, key: &str) -> Option<&JsonValue>;
}

impl JsonExt for JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }
}

/// JSON-escapes a string including surrounding double quotes.
pub(crate) fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Percent-encodes a URL path segment or query value.
pub(crate) fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Checks out a pull/merge request head branch locally using `git fetch` + `git checkout`.
pub(crate) fn git_checkout_head_branch(head_ref: &str) -> Result<(), CliError> {
    if head_ref.is_empty() || head_ref.starts_with('-') {
        return Err(CliError::Forge(
            "cannot check out pull request: source branch name is missing or invalid".to_owned(),
        ));
    }
    let mut fetch = Command::new("git");
    fetch
        .args(["fetch", "origin", head_ref])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::env::apply_to_command(&mut fetch);
    let fetch_out = fetch.output().map_err(|e| {
        CliError::Forge(format!(
            "git fetch failed to start: {}",
            escape(e.to_string().as_bytes())
        ))
    })?;
    if !fetch_out.status.success() {
        return Err(CliError::Forge(format!(
            "git fetch origin {head_ref} failed: {}",
            escape(&fetch_out.stderr)
        )));
    }

    let mut checkout = Command::new("git");
    checkout
        .args(["checkout", "-B", head_ref, "FETCH_HEAD"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::env::apply_to_command(&mut checkout);
    let co_out = checkout.output().map_err(|e| {
        CliError::Forge(format!(
            "git checkout failed to start: {}",
            escape(e.to_string().as_bytes())
        ))
    })?;
    if !co_out.status.success() {
        return Err(CliError::Forge(format!(
            "git checkout {head_ref} failed: {}",
            escape(&co_out.stderr)
        )));
    }
    Ok(())
}
