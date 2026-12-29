//! Authenticated HTTPS admin endpoints (`/v1/admin/*`) and operator/token
//! authentication for the self-hosted Ordinality appliance.

use std::borrow::Cow;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use pqvcs_hosted_net::tls::cert_digest;
use pqvcs_server_proofs_change::change_proof::sha384;
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Map, Value};

use super::iam::{
    configure_oidc_with_actor, configure_saml_with_actor, load_iam_state, load_service_config_json,
    primary_scope_digest, register_repository_with_actor, resolve_audit_log_path,
    revoke_user_credential_with_actor, shared_audit_exporter, RegisterRepoOptions,
};
use super::oidc::OidcConfig;
use super::saml::SamlConfig;

/// Required authorization scope for an appliance HTTPS management route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthScope {
    Admin,
    Scim,
}

/// Configured scoped bearer token entry (stores only the SHA-384 digest).
#[derive(Debug, Clone)]
struct ScopedBearerToken {
    label: String,
    digest: [u8; 48],
    allow_admin: bool,
    allow_scim: bool,
}

/// Authentication configuration for `/v1/admin/*` and `/scim/v2/*` routes on
/// [`super::OidcExchangeServer`].
///
/// Operator mTLS client certificates signed by the appliance CA and listed with
/// `role == "operator"` in `service-config.json` are always accepted for both
/// admin and SCIM scopes (unless revoked). Scoped bearer tokens may additionally
/// be configured for automation and enterprise IdP SCIM connectors.
#[derive(Debug, Clone, Default)]
pub struct AdminAuthConfig {
    tokens: Vec<ScopedBearerToken>,
}

impl AdminAuthConfig {
    /// Registers a scoped bearer token authorized for `/v1/admin/*` and `/scim/v2/*`.
    pub fn with_admin_token(
        mut self,
        label: impl Into<String>,
        token: &str,
    ) -> Result<Self, String> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err("admin bearer token must not be empty".to_owned());
        }
        self.tokens.push(ScopedBearerToken {
            label: sanitize_label(label.into(), "admin-token"),
            digest: sha384(trimmed.as_bytes()),
            allow_admin: true,
            allow_scim: true,
        });
        Ok(self)
    }

    /// Registers a SCIM-only bearer token authorized strictly for `/scim/v2/*`.
    pub fn with_scim_token(
        mut self,
        label: impl Into<String>,
        token: &str,
    ) -> Result<Self, String> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err("SCIM bearer token must not be empty".to_owned());
        }
        self.tokens.push(ScopedBearerToken {
            label: sanitize_label(label.into(), "scim-token"),
            digest: sha384(trimmed.as_bytes()),
            allow_admin: false,
            allow_scim: true,
        });
        Ok(self)
    }
}

fn sanitize_label(raw: String, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Authenticated caller identity extracted from operator mTLS or bearer token.
#[derive(Debug, Clone)]
pub(super) struct AuthenticatedCaller {
    pub(super) identity: String,
}

/// Result of authenticating an incoming admin or SCIM HTTP request.
#[derive(Debug)]
pub(super) enum AuthOutcome {
    Allowed(AuthenticatedCaller),
    Unauthorized(&'static str),
    Forbidden(&'static str),
}

/// Authenticates a request against operator mTLS client certificates or scoped
/// bearer tokens. Fails closed on missing, invalid, revoked, or wrong-scope
/// credentials.
pub(super) fn authenticate_request(
    appliance_dir: &Path,
    auth_config: &AdminAuthConfig,
    peer_leaf_der: Option<&[u8]>,
    authorization_header: Option<&str>,
    required_scope: AuthScope,
) -> AuthOutcome {
    // 1. Check client mTLS certificate if presented during TLS 1.3 handshake.
    if let Some(leaf_der) = peer_leaf_der {
        match verify_operator_mtls(appliance_dir, leaf_der) {
            Ok(Some(identity)) => {
                return AuthOutcome::Allowed(AuthenticatedCaller {
                    identity: format!("mtls:{identity}"),
                });
            }
            Ok(None) => {
                // Presented a CA-signed cert, but it is not an active operator cert
                // (e.g. a developer client cert or revoked operator cert).
                return AuthOutcome::Forbidden("client certificate does not have operator role");
            }
            Err(_) => {
                return AuthOutcome::Forbidden("failed to verify operator certificate state");
            }
        }
    }

    // 2. Check Authorization: Bearer <token> header.
    let Some(header_val) = authorization_header else {
        return AuthOutcome::Unauthorized("missing operator mTLS certificate or bearer token");
    };
    let Some(token) = header_val
        .strip_prefix("Bearer ")
        .or_else(|| header_val.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return AuthOutcome::Unauthorized("invalid Authorization header; expected Bearer token");
    };

    let candidate = sha384(token.as_bytes());
    let mut matched: Option<&ScopedBearerToken> = None;
    for configured in &auth_config.tokens {
        if verify_slices_are_equal(&configured.digest, &candidate).is_ok() {
            matched = Some(configured);
        }
    }

    let Some(entry) = matched else {
        return AuthOutcome::Unauthorized("invalid bearer token");
    };

    let scope_ok = match required_scope {
        AuthScope::Admin => entry.allow_admin,
        AuthScope::Scim => entry.allow_scim,
    };
    if !scope_ok {
        return AuthOutcome::Forbidden("bearer token lacks required scope for this endpoint");
    }

    let prefix = match required_scope {
        AuthScope::Admin => "token",
        AuthScope::Scim => "scim",
    };
    AuthOutcome::Allowed(AuthenticatedCaller {
        identity: format!("{prefix}:{}", entry.label),
    })
}

fn verify_operator_mtls(appliance_dir: &Path, leaf_der: &[u8]) -> Result<Option<String>, String> {
    let digest_hex = hex::encode(cert_digest(leaf_der));
    let svc_cfg = load_service_config_json(appliance_dir)?;
    let Some(tls) = svc_cfg.get("tls") else {
        return Ok(None);
    };

    let is_revoked = tls
        .get("revokedLeafDigestsHex")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|d| d.eq_ignore_ascii_case(&digest_hex))
        });
    if is_revoked {
        return Ok(None);
    }

    let Some(peers) = tls.get("peers").and_then(Value::as_array) else {
        return Ok(None);
    };
    for peer in peers {
        let role = peer.get("role").and_then(Value::as_str).unwrap_or("");
        if role != "operator" {
            continue;
        }
        let matches_digest = peer
            .get("leafDigestsHex")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .any(|d| d.eq_ignore_ascii_case(&digest_hex))
            });
        if matches_digest {
            let identity = peer
                .get("identity")
                .and_then(Value::as_str)
                .unwrap_or("appliance-operator")
                .to_owned();
            return Ok(Some(identity));
        }
    }
    Ok(None)
}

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

pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(super) fn append_appliance_governance_event(
    appliance_dir: &Path,
    now_ms: u64,
    principal_identity: &str,
    action: &str,
    outcome: &str,
) -> Result<(), String> {
    let state = load_iam_state(appliance_dir)?;
    let scope_digest = primary_scope_digest(&state)?;
    let exporter = shared_audit_exporter(appliance_dir, &state.audit_jsonl_file)?;
    exporter.append_governance_event(now_ms, principal_identity, &scope_digest, action, outcome)?;
    Ok(())
}

/// Parsed incoming HTTPS request context passed to admin and SCIM handlers.
pub(super) struct HttpRequestContext<'a> {
    pub(super) appliance_dir: &'a Path,
    pub(super) auth_config: &'a AdminAuthConfig,
    pub(super) peer_leaf_der: Option<&'a [u8]>,
    pub(super) authorization_header: Option<&'a str>,
    pub(super) method: &'a str,
    pub(super) path: &'a str,
    pub(super) query: Option<&'a str>,
    pub(super) body: &'a [u8],
}

/// Dispatches authenticated `/v1/admin/*` routes.
pub(super) fn handle_admin_request(req: &HttpRequestContext<'_>) -> HttpResponse {
    let caller = match authenticate_request(
        req.appliance_dir,
        req.auth_config,
        req.peer_leaf_der,
        req.authorization_header,
        AuthScope::Admin,
    ) {
        AuthOutcome::Allowed(c) => c,
        AuthOutcome::Unauthorized(msg) => {
            return HttpResponse::json(401, "Unauthorized", &json!({"error": msg}));
        }
        AuthOutcome::Forbidden(msg) => {
            return HttpResponse::json(403, "Forbidden", &json!({"error": msg}));
        }
    };

    match (req.method, req.path) {
        ("GET", "/v1/admin/repos") => handle_list_repos(req.appliance_dir, &caller),
        ("POST", "/v1/admin/repos") => handle_register_repo(req.appliance_dir, &caller, req.body),
        ("PUT", "/v1/admin/oidc") => handle_configure_oidc(req.appliance_dir, &caller, req.body),
        ("PUT", "/v1/admin/saml") => handle_configure_saml(req.appliance_dir, &caller, req.body),
        ("POST", "/v1/admin/users/revoke") => {
            handle_revoke_user(req.appliance_dir, &caller, req.body)
        }
        ("GET", "/v1/admin/audit") => handle_query_audit(req.appliance_dir, &caller, req.query),
        _ => HttpResponse::json(404, "Not Found", &json!({"error": "admin route not found"})),
    }
}

fn handle_list_repos(appliance_dir: &Path, caller: &AuthenticatedCaller) -> HttpResponse {
    let state = match load_iam_state(appliance_dir) {
        Ok(s) => s,
        Err(err) => {
            return HttpResponse::json(500, "Internal Server Error", &json!({"error": err}));
        }
    };
    let repos: Vec<Value> = state.repositories.iter().map(|r| r.to_json()).collect();
    let _ = append_appliance_governance_event(
        appliance_dir,
        now_unix_ms(),
        &caller.identity,
        "repo-list",
        "host-accepted",
    );
    HttpResponse::json(
        200,
        "OK",
        &json!({
            "schema": "pqvcs/admin-repos-list/v1",
            "count": repos.len(),
            "repositories": repos,
        }),
    )
}

fn handle_register_repo(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    body: &[u8],
) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": format!("invalid JSON body: {err}")}),
            );
        }
    };
    let Some(obj) = parsed.as_object() else {
        return HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": "request body must be a JSON object"}),
        );
    };

    const ALLOWED_KEYS: &[&str] = &[
        "repository_id",
        "authority_journal_id",
        "target_log_id",
        "target",
        "repository_format",
        "repository_hash_algorithm",
        "repository_signature_profile",
    ];
    for key in obj.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": format!("unknown field `{key}`")}),
            );
        }
    }

    let mut opts = RegisterRepoOptions {
        now_ms: now_unix_ms(),
        ..RegisterRepoOptions::default()
    };

    if let Some(val) = obj.get("repository_id") {
        let Some(hex_str) = val.as_str() else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "repository_id must be a 32-char hex string"}),
            );
        };
        match parse_hex_16(hex_str, "repository_id") {
            Ok(id) => opts.repository_id = Some(id),
            Err(err) => return HttpResponse::json(400, "Bad Request", &json!({"error": err})),
        }
    }
    if let Some(val) = obj.get("authority_journal_id") {
        let Some(hex_str) = val.as_str() else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "authority_journal_id must be a 32-char hex string"}),
            );
        };
        match parse_hex_16(hex_str, "authority_journal_id") {
            Ok(id) => opts.authority_journal_id = Some(id),
            Err(err) => return HttpResponse::json(400, "Bad Request", &json!({"error": err})),
        }
    }
    if let Some(val) = obj.get("target_log_id") {
        let Some(hex_str) = val.as_str() else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "target_log_id must be a 32-char hex string"}),
            );
        };
        match parse_hex_16(hex_str, "target_log_id") {
            Ok(id) => opts.target_log_id = Some(id),
            Err(err) => return HttpResponse::json(400, "Bad Request", &json!({"error": err})),
        }
    }
    if let Some(val) = obj.get("target") {
        let Some(s) = val.as_str().filter(|s| !s.trim().is_empty()) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "target must be a non-empty string"}),
            );
        };
        opts.target = s.to_owned();
    }
    if let Some(val) = obj.get("repository_format") {
        let Some(n) = val.as_u64() else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "repository_format must be an unsigned integer"}),
            );
        };
        opts.repository_format = n;
    }
    if let Some(val) = obj.get("repository_hash_algorithm") {
        let Some(s) = val.as_str().filter(|s| !s.trim().is_empty()) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "repository_hash_algorithm must be a non-empty string"}),
            );
        };
        opts.repository_hash_algorithm = s.to_owned();
    }
    if let Some(val) = obj.get("repository_signature_profile") {
        let Some(s) = val.as_str().filter(|s| !s.trim().is_empty()) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "repository_signature_profile must be a non-empty string"}),
            );
        };
        opts.repository_signature_profile = s.to_owned();
    }

    match register_repository_with_actor(appliance_dir, &opts, &caller.identity) {
        Ok(record) => HttpResponse::json(201, "Created", &record.to_json()),
        Err(err) => {
            let (status, reason) = if err.contains("already registered") {
                (409, "Conflict")
            } else if err.contains("ERR_LICENSE_") {
                (403, "Forbidden")
            } else {
                (400, "Bad Request")
            };
            HttpResponse::json(status, reason, &json!({"error": err}))
        }
    }
}

fn handle_configure_oidc(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    body: &[u8],
) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": format!("invalid JSON body: {err}")}),
            );
        }
    };
    if let Some(raw_ca_val) = parsed.get("jwks_ca_cert_file")
        && !raw_ca_val.is_null()
        && raw_ca_val.as_str().is_none_or(|s| !s.trim().is_empty())
    {
        return HttpResponse::json(
            400,
            "Bad Request",
            &json!({
                "error": "jwks_ca_cert_file cannot be configured via the remote admin API; configure custom CA bundles locally on the appliance host"
            }),
        );
    }
    let config = match OidcConfig::from_json(&parsed) {
        Ok(cfg) => cfg,
        Err(err) => return HttpResponse::json(400, "Bad Request", &json!({"error": err})),
    };
    if config.jwks_ca_cert_file.is_some() {
        return HttpResponse::json(
            400,
            "Bad Request",
            &json!({
                "error": "jwks_ca_cert_file cannot be configured via the remote admin API; configure custom CA bundles locally on the appliance host"
            }),
        );
    }
    let issuer = config.issuer.clone();
    let audience = config.audience.clone();
    match configure_oidc_with_actor(appliance_dir, config, now_unix_ms(), &caller.identity) {
        Ok(()) => HttpResponse::json(
            200,
            "OK",
            &json!({
                "schema": "pqvcs/admin-oidc-configured/v1",
                "status": "configured",
                "issuer": issuer,
                "audience": audience,
            }),
        ),
        Err(err) => HttpResponse::json(400, "Bad Request", &json!({"error": err})),
    }
}

fn handle_configure_saml(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    body: &[u8],
) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": format!("invalid JSON body: {err}")}),
            );
        }
    };
    let config = match SamlConfig::from_json(&parsed) {
        Ok(cfg) => cfg,
        Err(err) => return HttpResponse::json(400, "Bad Request", &json!({"error": err})),
    };
    let sp_entity_id = config.sp_entity_id.clone();
    let idp_entity_id = config.idp_entity_id.clone();
    match configure_saml_with_actor(appliance_dir, config, now_unix_ms(), &caller.identity) {
        Ok(()) => HttpResponse::json(
            200,
            "OK",
            &json!({
                "schema": "pqvcs/admin-saml-configured/v1",
                "status": "configured",
                "sp_entity_id": sp_entity_id,
                "idp_entity_id": idp_entity_id,
            }),
        ),
        Err(err) => HttpResponse::json(400, "Bad Request", &json!({"error": err})),
    }
}

fn handle_revoke_user(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    body: &[u8],
) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": format!("invalid JSON body: {err}")}),
            );
        }
    };
    let Some(obj) = parsed.as_object() else {
        return HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": "request body must be a JSON object"}),
        );
    };
    for key in obj.keys() {
        if key != "subject" {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": format!("unknown field `{key}`")}),
            );
        }
    }
    let Some(subject) = obj
        .get("subject")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": "missing non-empty `subject` field"}),
        );
    };

    match revoke_user_credential_with_actor(
        appliance_dir,
        subject,
        now_unix_ms(),
        Some(&caller.identity),
    ) {
        Ok(res) => HttpResponse::json(
            200,
            "OK",
            &json!({
                "schema": "pqvcs/admin-user-revoked/v1",
                "target": res.target,
                "revoked_identities": res.revoked_identities,
                "revoked_leaf_digests_hex": res.revoked_leaf_digests_hex,
            }),
        ),
        Err(err) => {
            let (status, reason) = if err.contains("no active credential found") {
                (404, "Not Found")
            } else if err.contains("ambiguous email") {
                (409, "Conflict")
            } else {
                (400, "Bad Request")
            };
            HttpResponse::json(status, reason, &json!({"error": err}))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditExportFormat {
    Both,
    Jsonl,
    Events,
}

impl AuditExportFormat {
    fn include_jsonl(self) -> bool {
        matches!(self, Self::Both | Self::Jsonl)
    }

    fn include_events(self) -> bool {
        matches!(self, Self::Both | Self::Events)
    }
}

struct RevisionProbe {
    revision: u64,
}

impl<'de> Deserialize<'de> for RevisionProbe {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RevisionVisitor;

        impl<'de> Visitor<'de> for RevisionVisitor {
            type Value = RevisionProbe;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON audit event object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut revision = 0u64;
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    if key == "revision" {
                        let val: Value = map.next_value()?;
                        if let Some(n) = val.as_u64() {
                            revision = n;
                        }
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(RevisionProbe { revision })
            }
        }

        deserializer.deserialize_map(RevisionVisitor)
    }
}

fn handle_query_audit(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    query: Option<&str>,
) -> HttpResponse {
    let mut since_revision: Option<u64> = None;
    let mut limit: Option<usize> = None;
    let mut format = AuditExportFormat::Both;

    if let Some(q) = query {
        for pair in q.split('&').filter(|p| !p.is_empty()) {
            let Some((k, v)) = pair.split_once('=') else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": format!("malformed query parameter `{pair}`")}),
                );
            };
            match k {
                "since_revision" => match v.parse::<u64>() {
                    Ok(n) => since_revision = Some(n),
                    Err(_) => {
                        return HttpResponse::json(
                            400,
                            "Bad Request",
                            &json!({"error": "invalid since_revision parameter"}),
                        );
                    }
                },
                "limit" => match v.parse::<usize>() {
                    Ok(n) if n > 0 => limit = Some(n),
                    _ => {
                        return HttpResponse::json(
                            400,
                            "Bad Request",
                            &json!({"error": "invalid limit parameter"}),
                        );
                    }
                },
                "format" => match v {
                    "jsonl" => format = AuditExportFormat::Jsonl,
                    "events" => format = AuditExportFormat::Events,
                    "both" => format = AuditExportFormat::Both,
                    _ => {
                        return HttpResponse::json(
                            400,
                            "Bad Request",
                            &json!({"error": "invalid format parameter; expected `jsonl`, `events`, or `both`"}),
                        );
                    }
                },
                other => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("unknown query parameter `{other}`")}),
                    );
                }
            }
        }
    }

    let audit_path = match resolve_audit_log_path(appliance_dir) {
        Ok(path) => path,
        Err(err) => {
            return HttpResponse::json(500, "Internal Server Error", &json!({"error": err}));
        }
    };

    let mut jsonl = String::new();
    let mut events = Vec::new();
    let mut count: usize = 0;

    match fs::File::open(&audit_path) {
        Ok(file) => {
            let mut reader = BufReader::new(file);
            let mut line_buf = String::new();
            loop {
                line_buf.clear();
                match reader.read_line(&mut line_buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(err) => {
                        return HttpResponse::json(
                            500,
                            "Internal Server Error",
                            &json!({"error": format!("read audit log {}: {err}", audit_path.display())}),
                        );
                    }
                }
                let trimmed = line_buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if format.include_events() {
                    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    if let Some(min_rev) = since_revision {
                        let rev = val.get("revision").and_then(Value::as_u64).unwrap_or(0);
                        if rev <= min_rev {
                            continue;
                        }
                    }
                    events.push(val);
                    if format.include_jsonl() {
                        jsonl.push_str(trimmed);
                        jsonl.push('\n');
                    }
                } else {
                    let Ok(probe) = serde_json::from_str::<RevisionProbe>(trimmed) else {
                        continue;
                    };
                    if let Some(min_rev) = since_revision
                        && probe.revision <= min_rev
                    {
                        continue;
                    }
                    jsonl.push_str(trimmed);
                    jsonl.push('\n');
                }
                count += 1;
                if let Some(max) = limit
                    && count >= max
                {
                    break;
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"error": format!("read audit log {}: {err}", audit_path.display())}),
            );
        }
    }

    let _ = append_appliance_governance_event(
        appliance_dir,
        now_unix_ms(),
        &caller.identity,
        "audit-export",
        "host-accepted",
    );

    let mut resp = Map::new();
    resp.insert(
        "schema".to_owned(),
        Value::String("pqvcs/admin-audit-export/v1".to_owned()),
    );
    resp.insert("count".to_owned(), json!(count));
    if format.include_events() {
        resp.insert("events".to_owned(), Value::Array(events));
    }
    if format.include_jsonl() {
        resp.insert("jsonl".to_owned(), Value::String(jsonl));
    }

    HttpResponse::json(200, "OK", &Value::Object(resp))
}

fn parse_hex_16(raw: &str, field: &str) -> Result<[u8; 16], String> {
    let bytes = hex::decode(raw).map_err(|_| format!("{field} must be valid hex"))?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{field} must be 16 bytes (got {len})"))
}
