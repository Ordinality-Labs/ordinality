//! TLS 1.3 HTTPS client for remote `pqvcs-appliance` admin operations
//! (`repo-add`, `oidc-configure`, `user-revoke`, `audit-export`, `repo-list`).

use std::collections::BTreeMap;
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Instant;

use pqvcs_hosted_net::PooledEntry;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde_json::{json, Value};

#[cfg(test)]
pub(super) use super::admin_pool::read_framed_admin_response;
pub(super) use super::admin_pool::AdminExchangeError;
use super::admin_pool::{
    checkin_admin_stream, checkout_admin_stream, execute_admin_request_on_stream, file_identity,
    load_cached_admin_mtls_config, AdminPoolKey, ADMIN_CLIENT_TIMEOUT,
};
use super::iam_types::{RegisterRepoOptions, RegisteredRepository, RevokeUserResult};
use super::jwks_cache::{load_cached_tls13_client_config, parse_host_port};
use super::oidc::OidcConfig;
use super::saml::SamlConfig;
use super::write_file;

/// Connection and authentication parameters for remote `pqvcs-appliance` admin calls.
#[derive(Debug, Clone)]
pub struct RemoteAdminClientConfig {
    /// Base HTTPS URL of the appliance admin server (e.g. `https://appliance.example.com:8448`).
    pub admin_endpoint: String,
    /// Optional CA certificate file (PEM or DER) for verifying the appliance HTTPS certificate.
    pub ca_cert_file: Option<PathBuf>,
    /// Optional path to `operator-credentials.conf` for operator mTLS client authentication.
    pub operator_credentials_file: Option<PathBuf>,
    /// Optional scoped admin bearer token.
    pub admin_token: Option<String>,
    /// Optional TLS SNI override (useful when connecting via loopback IP).
    pub server_name: Option<String>,
}

/// Registers a repository remotely via `POST /v1/admin/repos`.
pub fn remote_register_repository(
    cfg: &RemoteAdminClientConfig,
    opts: &RegisterRepoOptions,
) -> Result<RegisteredRepository, String> {
    let mut body = serde_json::Map::new();
    if let Some(id) = opts.repository_id {
        body.insert("repository_id".to_owned(), Value::String(hex::encode(id)));
    }
    if let Some(id) = opts.authority_journal_id {
        body.insert(
            "authority_journal_id".to_owned(),
            Value::String(hex::encode(id)),
        );
    }
    if let Some(id) = opts.target_log_id {
        body.insert("target_log_id".to_owned(), Value::String(hex::encode(id)));
    }
    body.insert("target".to_owned(), Value::String(opts.target.clone()));
    body.insert(
        "repository_format".to_owned(),
        Value::Number(opts.repository_format.into()),
    );
    body.insert(
        "repository_hash_algorithm".to_owned(),
        Value::String(opts.repository_hash_algorithm.clone()),
    );
    body.insert(
        "repository_signature_profile".to_owned(),
        Value::String(opts.repository_signature_profile.clone()),
    );

    let (status, resp) =
        send_admin_json(cfg, "POST", "/v1/admin/repos", Some(&Value::Object(body)))?;
    if status != 200 && status != 201 {
        return Err(format_remote_error(status, &resp));
    }
    RegisteredRepository::from_json(&resp)
}

/// Configures OIDC verification and RBAC bindings remotely via `PUT /v1/admin/oidc`.
pub fn remote_configure_oidc(
    cfg: &RemoteAdminClientConfig,
    oidc: &OidcConfig,
) -> Result<(), String> {
    oidc.validate()?;
    let (status, resp) = send_admin_json(cfg, "PUT", "/v1/admin/oidc", Some(&oidc.to_json()))?;
    if status != 200 {
        return Err(format_remote_error(status, &resp));
    }
    Ok(())
}

/// Configures SAML 2.0 SP verification and RBAC bindings remotely via `PUT /v1/admin/saml`.
pub fn remote_configure_saml(
    cfg: &RemoteAdminClientConfig,
    saml: &SamlConfig,
) -> Result<(), String> {
    saml.validate()?;
    let (status, resp) = send_admin_json(cfg, "PUT", "/v1/admin/saml", Some(&saml.to_json()))?;
    if status != 200 {
        return Err(format_remote_error(status, &resp));
    }
    Ok(())
}

/// Revokes a user's mTLS credentials remotely via `POST /v1/admin/users/revoke`.
pub fn remote_revoke_user(
    cfg: &RemoteAdminClientConfig,
    subject: &str,
) -> Result<RevokeUserResult, String> {
    let payload = json!({ "subject": subject });
    let (status, resp) = send_admin_json(cfg, "POST", "/v1/admin/users/revoke", Some(&payload))?;
    if status != 200 {
        return Err(format_remote_error(status, &resp));
    }
    let target = resp
        .get("target")
        .and_then(Value::as_str)
        .unwrap_or(subject)
        .to_owned();
    let str_list = |k: &str| -> Vec<String> {
        resp.get(k)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(RevokeUserResult {
        target,
        revoked_identities: str_list("revoked_identities"),
        revoked_leaf_digests_hex: str_list("revoked_leaf_digests_hex"),
    })
}

/// Exports SIEM JSONL audit logs remotely via `GET /v1/admin/audit?format=jsonl`.
pub fn remote_export_audit(
    cfg: &RemoteAdminClientConfig,
    output_path: Option<&Path>,
) -> Result<String, String> {
    let (status, resp) = send_admin_json(cfg, "GET", "/v1/admin/audit?format=jsonl", None)?;
    if status != 200 {
        return Err(format_remote_error(status, &resp));
    }
    let content = resp
        .get("jsonl")
        .and_then(Value::as_str)
        .ok_or_else(|| "remote audit response missing `jsonl` field".to_owned())?
        .to_owned();
    if let Some(out) = output_path {
        write_file(out, content.as_bytes(), false)?;
    }
    Ok(content)
}

/// Installs and hot-reloads an offline ML-DSA-87 license remotely via `PUT /v1/admin/license`.
pub fn remote_install_license(
    cfg: &RemoteAdminClientConfig,
    license_text: &str,
    promote_production: bool,
) -> Result<Value, String> {
    let payload = json!({
        "license_text": license_text,
        "promote_production": promote_production,
    });
    let (status, resp) = send_admin_json(cfg, "PUT", "/v1/admin/license", Some(&payload))?;
    if status != 200 {
        return Err(format_remote_error(status, &resp));
    }
    Ok(resp)
}

fn format_remote_error(status: u16, resp: &Value) -> String {
    if let Some(msg) = resp.get("error").and_then(Value::as_str) {
        format!("remote admin API returned HTTP {status}: {msg}")
    } else {
        format!("remote admin API returned HTTP {status}")
    }
}

#[derive(Debug)]
pub(super) struct ValidatedAdminRequest<'a> {
    pub(super) host: &'a str,
    pub(super) port: u16,
    pub(super) authority: &'a str,
    pub(super) full_path: String,
    pub(super) bearer_token: Option<&'a str>,
}

fn has_control_or_whitespace(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub(super) fn validate_admin_request<'a>(
    cfg: &'a RemoteAdminClientConfig,
    method: &str,
    route: &str,
) -> Result<ValidatedAdminRequest<'a>, String> {
    if method.is_empty() || has_control_or_whitespace(method) {
        return Err(
            "admin HTTP method contains invalid whitespace or control characters".to_owned(),
        );
    }
    if route.is_empty()
        || !route.starts_with('/')
        || has_control_or_whitespace(route)
        || route.contains('#')
    {
        return Err("admin HTTP route is malformed".to_owned());
    }

    let trimmed = cfg.admin_endpoint.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "--admin-endpoint must use https://".to_owned())?;
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("--admin-endpoint authority must not be empty".to_owned());
    }
    if authority.contains('@') {
        return Err("--admin-endpoint must not contain userinfo (`@`)".to_owned());
    }
    if has_control_or_whitespace(authority) {
        return Err(
            "--admin-endpoint authority contains invalid whitespace or control characters"
                .to_owned(),
        );
    }
    if authority.contains('?') || authority.contains('#') {
        return Err("--admin-endpoint must not contain query or fragment delimiters".to_owned());
    }
    let (host, port) = parse_host_port(authority)?;
    if host.is_empty() {
        return Err("--admin-endpoint host must not be empty".to_owned());
    }
    if has_control_or_whitespace(base_path) {
        return Err(
            "--admin-endpoint path contains invalid whitespace or control characters".to_owned(),
        );
    }
    if base_path.contains('?') || base_path.contains('#') {
        return Err("--admin-endpoint must not contain query or fragment delimiters".to_owned());
    }

    let bearer_token = match cfg.admin_token.as_deref().map(str::trim) {
        Some(tok) if !tok.is_empty() => {
            if has_control_or_whitespace(tok) {
                return Err(
                    "admin token contains invalid whitespace or control characters".to_owned(),
                );
            }
            Some(tok)
        }
        _ => None,
    };

    Ok(ValidatedAdminRequest {
        host,
        port,
        authority,
        full_path: format!("{base_path}{route}"),
        bearer_token,
    })
}

pub(super) fn send_admin_json(
    cfg: &RemoteAdminClientConfig,
    method: &str,
    route: &str,
    body: Option<&Value>,
) -> Result<(u16, Value), String> {
    let validated = validate_admin_request(cfg, method, route)?;
    let host = validated.host;
    let port = validated.port;
    let authority = validated.authority;
    let full_path = validated.full_path;

    let ca_str = cfg
        .ca_cert_file
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let ca_identity = match &cfg.ca_cert_file {
        Some(path) => Some(
            file_identity(path).map_err(|err| format!("read CA cert {}: {err}", path.display()))?,
        ),
        None => None,
    };
    let (tls_cfg, mtls_identity) = if let Some(cred_path) = &cfg.operator_credentials_file {
        let cred_id = file_identity(cred_path)
            .map_err(|err| format!("read credentials {}: {err}", cred_path.display()))?;
        let tls_cfg = load_cached_admin_mtls_config(
            ca_str.as_deref(),
            ca_identity.clone(),
            cred_path,
            cred_id.clone(),
        )?;
        (tls_cfg, Some(cred_id))
    } else {
        (load_cached_tls13_client_config(ca_str.as_deref())?, None)
    };

    let sni_host = cfg
        .server_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(host);
    let server_name = ServerName::try_from(sni_host.to_owned())
        .map_err(|_| format!("invalid TLS server name `{sni_host}`"))?;

    let payload = match body {
        Some(v) => serde_json::to_vec(v).map_err(|err| format!("encode JSON body: {err}"))?,
        None => Vec::new(),
    };
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Accept: application/json\r\n\
         Connection: keep-alive\r\n\
         User-Agent: pqvcs-appliance-admin/1\r\n"
    );
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    if let Some(trimmed_tok) = validated.bearer_token {
        req.push_str(&format!("Authorization: Bearer {trimmed_tok}\r\n"));
    }
    req.push_str("\r\n");

    let pool_key = AdminPoolKey {
        host: host.to_owned(),
        port,
        sni_host: sni_host.to_owned(),
        ca_identity,
        mtls_identity,
    };
    let start = Instant::now();

    if let Some(mut pooled) = checkout_admin_stream(&pool_key) {
        match execute_admin_request_on_stream(
            &mut pooled.conn,
            method,
            req.as_bytes(),
            &payload,
            start,
            true,
        ) {
            Ok((status, body_bytes, can_reuse)) => {
                if can_reuse && start.elapsed() < ADMIN_CLIENT_TIMEOUT {
                    checkin_admin_stream(pool_key, pooled);
                }
                let parsed: Value = if body_bytes.is_empty() {
                    json!({})
                } else {
                    serde_json::from_slice(&body_bytes).map_err(|err| {
                        format!("parse admin response JSON (HTTP {status}): {err}")
                    })?
                };
                return Ok((status, parsed));
            }
            Err(AdminExchangeError::StalePooled(_)) => {
                drop(pooled);
            }
            Err(AdminExchangeError::Fatal(err)) => {
                drop(pooled);
                return Err(err);
            }
        }
    }

    let addrs: Vec<_> = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|err| format!("resolve admin endpoint {host}:{port}: {err}"))?
        .collect();
    let mut connected = None;
    let mut last_err = None;
    for addr in &addrs {
        let remaining = ADMIN_CLIENT_TIMEOUT.saturating_sub(start.elapsed());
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
    let remaining = ADMIN_CLIENT_TIMEOUT.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err("connect admin endpoint timed out".to_owned());
    }
    let _ = stream.set_read_timeout(Some(remaining));
    let _ = stream.set_write_timeout(Some(remaining));

    let conn = ClientConnection::new(tls_cfg, server_name)
        .map_err(|err| format!("init TLS 1.3 admin client: {err}"))?;
    let mut fresh = PooledEntry::new(StreamOwned::new(conn, stream), Instant::now());

    let (status, body_bytes, can_reuse) = match execute_admin_request_on_stream(
        &mut fresh.conn,
        method,
        req.as_bytes(),
        &payload,
        start,
        false,
    ) {
        Ok(res) => res,
        Err(AdminExchangeError::StalePooled(err) | AdminExchangeError::Fatal(err)) => {
            return Err(err);
        }
    };
    if can_reuse && start.elapsed() < ADMIN_CLIENT_TIMEOUT {
        checkin_admin_stream(pool_key, fresh);
    }

    let parsed: Value = if body_bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body_bytes)
            .map_err(|err| format!("parse admin response JSON (HTTP {status}): {err}"))?
    };
    Ok((status, parsed))
}

pub(super) fn load_client_cert_and_key(path: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("read credentials {}: {err}", path.display()))?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err("malformed credentials line".to_owned());
        };
        map.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    let get = |k: &str| -> Result<&str, String> {
        map.get(k)
            .map(String::as_str)
            .ok_or_else(|| format!("missing credentials field {k}"))
    };
    if get("schema")? != "pqvcs/hosted-client-credentials/v1" {
        return Err("unsupported credentials schema".to_owned());
    }
    let cert_der = hex::decode(get("cert_chain_der_hex")?)
        .map_err(|_| "invalid cert_chain_der_hex".to_owned())?;
    let key_der = hex::decode(get("private_key_pkcs8_der_hex")?)
        .map_err(|_| "invalid private_key_pkcs8_der_hex".to_owned())?;
    Ok((cert_der, key_der))
}
