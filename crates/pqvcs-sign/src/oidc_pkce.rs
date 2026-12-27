//! Interactive localhost OIDC PKCE (RFC 7636, S256) login flow for developer
//! keyless attestation (`pqvcs-sign key attest-oidc --interactive`).
//!
//! All IdP discovery and token exchange calls run over `https.rs` (`rustls` +
//! `aws-lc-rs`, HTTPS-only). Only the ephemeral loopback redirect listener binds
//! to `127.0.0.1` for the local browser callback per RFC 8252 Section 7.3.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::time::{Duration, Instant};

use pqvcs_kernel::crypto::jws::{random_bytes, sha256_digest};
use zeroize::Zeroizing;

use crate::base64::encode_url;
use crate::error::ToolError;
use crate::https::{https_get_utf8, https_request_with_headers, HttpsUrl};
use crate::json_parse::{parse_json, JsonValue};

/// Maximum OIDC discovery or token response size (128 KiB).
const MAX_OIDC_HTTP_BYTES: usize = 128 * 1024;
/// Maximum HTTP callback request bytes read from localhost browser redirect.
const MAX_CALLBACK_REQ_BYTES: usize = 8 * 1024;
/// Default timeout waiting for interactive browser login callback.
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);

/// Generated PKCE S256 verifier and challenge pair.
#[derive(Debug)]
pub(crate) struct PkcePair {
    pub verifier: Zeroizing<String>,
    pub challenge: String,
}

impl PkcePair {
    /// Generates a fresh 256-bit random PKCE verifier and S256 challenge.
    pub(crate) fn generate() -> Result<Self, ToolError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        random_bytes(raw.as_mut()).map_err(|_| {
            ToolError::OidcVerification("CSPRNG failure generating PKCE".to_owned())
        })?;
        let verifier = Zeroizing::new(encode_url(raw.as_ref()));
        let challenge = encode_url(&sha256_digest(verifier.as_bytes()));
        Ok(Self {
            verifier,
            challenge,
        })
    }
}

/// Discovered OIDC provider endpoints from `/.well-known/openid-configuration`.
#[derive(Debug, Clone)]
pub(crate) struct OidcEndpoints {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
}

/// Fetches `<issuer>/.well-known/openid-configuration` over HTTPS and extracts
/// `authorization_endpoint` and `token_endpoint`.
pub(crate) fn discover_oidc_endpoints(
    issuer: &str,
    ca_bundle: Option<&Path>,
) -> Result<OidcEndpoints, ToolError> {
    let base = issuer.trim_end_matches('/');
    HttpsUrl::parse(base).map_err(ToolError::OidcVerification)?;
    let discovery_url = format!("{base}/.well-known/openid-configuration");
    let body = https_get_utf8(&discovery_url, MAX_OIDC_HTTP_BYTES, ca_bundle, None)
        .map_err(|e| ToolError::OidcVerification(format!("OIDC discovery failed: {e}")))?;
    let root = parse_json(&body)
        .map_err(|e| ToolError::OidcVerification(format!("invalid OIDC discovery JSON: {e}")))?;
    let obj = root.as_object().ok_or_else(|| {
        ToolError::OidcVerification("OIDC discovery document must be a JSON object".to_owned())
    })?;
    let auth_ep = obj
        .get("authorization_endpoint")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("OIDC discovery missing authorization_endpoint".to_owned())
        })?;
    let token_ep = obj
        .get("token_endpoint")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("OIDC discovery missing token_endpoint".to_owned())
        })?;
    HttpsUrl::parse(auth_ep).map_err(ToolError::OidcVerification)?;
    HttpsUrl::parse(token_ep).map_err(ToolError::OidcVerification)?;
    Ok(OidcEndpoints {
        authorization_endpoint: auth_ep.to_owned(),
        token_endpoint: token_ep.to_owned(),
    })
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%')
            && let (Some(&hi), Some(&lo)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            )
            && let (Some(h), Some(l)) = (hex_val(hi), hex_val(lo))
        {
            out.push((h << 4) | l);
            i = i.saturating_add(3);
            continue;
        }
        if bytes.get(i) == Some(&b'+') {
            out.push(b' ');
        } else if let Some(&b) = bytes.get(i) {
            out.push(b);
        }
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Constructs the OAuth2 / OIDC PKCE authorization URL.
pub(crate) fn build_authorize_url(
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> String {
    let sep = if authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    format!(
        "{authorization_endpoint}{sep}response_type=code&client_id={}&redirect_uri={}&scope=openid%20email&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        percent_encode(client_id),
        percent_encode(redirect_uri),
        percent_encode(state),
        percent_encode(nonce),
        percent_encode(code_challenge),
    )
}

/// Parses `code` and `state` from an HTTP request line such as
/// `GET /callback?code=abc&state=xyz HTTP/1.1`.
pub(crate) fn parse_callback_request(req_line: &str) -> Result<(String, String), String> {
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "GET" {
        return Err(format!("unexpected callback HTTP method '{method}'"));
    }
    let Some((_, query)) = target.split_once('?') else {
        return Err("OIDC callback missing query parameters".to_owned());
    };
    let mut code = None;
    let mut state = None;
    let mut error = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "code" => code = Some(percent_decode(v)),
                "state" => state = Some(percent_decode(v)),
                "error" => error = Some(percent_decode(v)),
                _ => {}
            }
        }
    }
    if let Some(err) = error {
        return Err(format!("OIDC provider returned error '{err}'"));
    }
    let code = code
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "OIDC callback missing authorization code".to_owned())?;
    let state = state
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "OIDC callback missing state parameter".to_owned())?;
    Ok((code, state))
}

/// Exchanges an authorization `code` and PKCE `code_verifier` at
/// `token_endpoint` over HTTPS and returns the `id_token`.
pub(crate) fn exchange_pkce_code(
    token_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
    ca_bundle: Option<&Path>,
) -> Result<Zeroizing<String>, ToolError> {
    let form_body = format!(
        "grant_type=authorization_code&client_id={}&redirect_uri={}&code={}&code_verifier={}",
        percent_encode(client_id),
        percent_encode(redirect_uri),
        percent_encode(code),
        percent_encode(code_verifier),
    );
    let resp = https_request_with_headers(
        "POST",
        token_endpoint,
        Some(form_body.as_bytes()),
        Some("application/x-www-form-urlencoded"),
        Some("application/json"),
        &[],
        MAX_OIDC_HTTP_BYTES,
        ca_bundle,
        None,
    )
    .map_err(|e| ToolError::OidcVerification(format!("OIDC token exchange failed: {e}")))?;
    let resp_str = String::from_utf8(resp)
        .map_err(|_| ToolError::OidcVerification("OIDC token response is not UTF-8".to_owned()))?;
    let root = parse_json(&resp_str)
        .map_err(|e| ToolError::OidcVerification(format!("invalid OIDC token JSON: {e}")))?;
    let id_token = root
        .as_object()
        .and_then(|o| o.get("id_token"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("OIDC token response missing id_token".to_owned())
        })?;
    Ok(Zeroizing::new(id_token.to_owned()))
}

/// Runs the interactive localhost PKCE login flow and returns the resulting OIDC `id_token`.
pub(crate) fn run_interactive_pkce_login(
    issuer: &str,
    client_id: &str,
    nonce: &str,
    redirect_port: u16,
    no_browser: bool,
    ca_bundle: Option<&Path>,
) -> Result<Zeroizing<String>, ToolError> {
    let endpoints = discover_oidc_endpoints(issuer, ca_bundle)?;
    let pkce = PkcePair::generate()?;
    let mut state_raw = [0u8; 16];
    random_bytes(&mut state_raw)
        .map_err(|_| ToolError::OidcVerification("CSPRNG failure generating state".to_owned()))?;
    let expected_state = encode_url(&state_raw);

    let bind_addr = SocketAddr::from(([127, 0, 0, 1], redirect_port));
    let listener = TcpListener::bind(bind_addr).map_err(|e| {
        ToolError::OidcVerification(format!("failed to bind localhost callback listener: {e}"))
    })?;
    let local_port = listener
        .local_addr()
        .map_err(|e| ToolError::OidcVerification(format!("failed to read listener address: {e}")))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{local_port}/callback");
    let auth_url = build_authorize_url(
        &endpoints.authorization_endpoint,
        client_id,
        &redirect_uri,
        &expected_state,
        nonce,
        &pkce.challenge,
    );

    crate::errln!("Open this URL in your browser to authenticate:\n  {auth_url}");
    if !no_browser {
        try_open_browser(&auth_url);
    }

    let (code, got_state) = wait_for_localhost_callback(&listener, CALLBACK_TIMEOUT)?;
    if got_state != expected_state {
        return Err(ToolError::OidcVerification(
            "OIDC callback state mismatch (possible CSRF)".to_owned(),
        ));
    }

    exchange_pkce_code(
        &endpoints.token_endpoint,
        client_id,
        &redirect_uri,
        &code,
        &pkce.verifier,
        ca_bundle,
    )
}

fn wait_for_localhost_callback(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<(String, String), ToolError> {
    listener
        .set_nonblocking(true)
        .map_err(|e| ToolError::OidcVerification(format!("listener nonblocking error: {e}")))?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| ToolError::OidcVerification("callback timeout overflow".to_owned()))?;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Some(slice) = tmp.get(..n) {
                                buf.extend_from_slice(slice);
                            }
                            if buf.windows(4).any(|w| w == b"\r\n\r\n")
                                || buf.len() >= MAX_CALLBACK_REQ_BYTES
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let first_line = text.lines().next().unwrap_or("");
                let parsed = parse_callback_request(first_line);
                let resp = match &parsed {
                    Ok(_) => "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n<html><body><h1>pqvcs-sign authentication complete</h1><p>You may close this window.</p></body></html>",
                    Err(_) => "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nAuthentication failed.",
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                return parsed.map_err(ToolError::OidcVerification);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(ToolError::OidcVerification(
                        "timed out waiting for interactive OIDC browser callback".to_owned(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                return Err(ToolError::OidcVerification(format!(
                    "localhost OIDC callback accept failed: {e}"
                )));
            }
        }
    }
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_pair_generates_s256_challenge() {
        let pkce = PkcePair::generate().unwrap();
        assert!(pkce.verifier.len() >= 43);
        let recomputed = encode_url(&sha256_digest(pkce.verifier.as_bytes()));
        assert_eq!(pkce.challenge, recomputed);
    }

    #[test]
    fn parse_callback_request_extracts_code_and_state() {
        let (code, state) =
            parse_callback_request("GET /callback?code=abc123&state=xyz%2D9 HTTP/1.1").unwrap();
        assert_eq!(code, "abc123");
        assert_eq!(state, "xyz-9");
        assert!(parse_callback_request("GET /callback?error=access_denied HTTP/1.1").is_err());
    }
}
