//! Input validation for SAML URLs/entity IDs and RFC 9110 HTTP response header
//! serialization safety (CWE-113 CRLF injection defense in depth).

use std::io::Write;

use serde_json::Value;

/// HTTP response tuple `(status_code, reason_phrase, content_type, extra_headers, body_bytes)`.
pub(super) struct HttpResponse {
    pub(super) status: u16,
    pub(super) reason: &'static str,
    pub(super) content_type: &'static str,
    pub(super) extra_headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
}

impl HttpResponse {
    pub(super) fn json(status: u16, reason: &'static str, payload: &Value) -> Self {
        let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason,
            content_type: "application/json",
            extra_headers: Vec::new(),
            body,
        }
    }

    pub(super) fn scim_json(status: u16, reason: &'static str, payload: &Value) -> Self {
        let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason,
            content_type: "application/scim+json",
            extra_headers: Vec::new(),
            body,
        }
    }

    pub(super) fn xml(content_type: &'static str, xml: String) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            extra_headers: Vec::new(),
            body: xml.into_bytes(),
        }
    }

    pub(super) fn redirect(location: String, extra_headers: Vec<(String, String)>) -> Self {
        let mut headers = vec![("Location".to_owned(), location)];
        headers.extend(extra_headers);
        Self {
            status: 302,
            reason: "Found",
            content_type: "text/plain; charset=utf-8",
            extra_headers: headers,
            body: Vec::new(),
        }
    }

    pub(super) fn no_content() -> Self {
        Self {
            status: 204,
            reason: "No Content",
            content_type: "application/scim+json",
            extra_headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

pub(super) const INVALID_RESPONSE_HEADER_BODY: &str =
    "{\"error\":\"invalid HTTP response header\"}";

/// Validates a SAML EntityID (`sp_entity_id` or `idp_entity_id`) fail-closed:
/// must be non-empty and must not contain ASCII or Unicode control characters.
pub(super) fn validate_saml_entity_id(field: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("SAML {field} must not be empty"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("SAML {field} must not contain control characters"));
    }
    Ok(())
}

/// Validates a SAML `http://` or `https://` URL (`acs_url` or `idp_sso_url`)
/// fail-closed: rejects control characters (`\r`, `\n`, `\0`, `c.is_control()`)
/// and whitespace, and requires a non-empty host after the scheme prefix.
pub(super) fn validate_saml_http_url(field: &str, url: &str) -> Result<(), String> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "SAML {field} must not contain control characters or whitespace"
        ));
    }
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return Err(format!("SAML {field} must be an http(s):// URL"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split_once(']').map(|(h, _)| h).unwrap_or("")
    } else {
        host_port.split_once(':').map_or(host_port, |(h, _)| h)
    };
    if host.is_empty() {
        return Err(format!("SAML {field} must include a non-empty host"));
    }
    Ok(())
}

/// Returns `true` iff `b` is an RFC 9110 Section 5.6.2 `tchar`.
fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Returns `true` iff `name` is a valid non-empty RFC 9110 HTTP field-name token.
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_rfc9110_tchar)
}

/// Returns `true` iff `value` contains no CR, LF, NUL, DEL, or ASCII control
/// characters (except horizontal tab).
fn is_valid_header_value(value: &str) -> bool {
    !value
        .bytes()
        .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | 0x7f) || (b < 0x20 && b != b'\t'))
}

/// Validates all response header fields and formats the HTTP/1.1 response head.
pub(super) fn format_validated_http_head(
    resp: &HttpResponse,
    keep_alive: bool,
) -> Result<String, String> {
    if !is_valid_header_value(resp.reason) {
        return Err("invalid HTTP response reason phrase".to_owned());
    }
    if !is_valid_header_value(resp.content_type) {
        return Err("invalid HTTP response Content-Type header value".to_owned());
    }
    for (name, value) in &resp.extra_headers {
        if !is_valid_header_name(name) {
            return Err("invalid HTTP response header name".to_owned());
        }
        if !is_valid_header_value(value) {
            return Err(format!("invalid HTTP response header value for `{name}`"));
        }
    }
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    let connection = if keep_alive { "keep-alive" } else { "close" };
    head.push_str(&format!("Connection: {connection}\r\n\r\n"));
    Ok(head)
}

/// Writes a formatted HTTP response head and optional body, flushing the stream.
pub(super) fn write_response_bytes<S: Write>(
    stream: &mut S,
    head: &[u8],
    body: &[u8],
) -> Result<(), String> {
    stream
        .write_all(head)
        .and_then(|()| {
            if body.is_empty() {
                Ok(())
            } else {
                stream.write_all(body)
            }
        })
        .and_then(|()| stream.flush())
        .map_err(|err| format!("write HTTP response: {err}"))
}
