//! Authenticated `GET /v1/admin/license-status` and `PUT /v1/admin/license`
//! HTTPS endpoints for the self-hosted Ordinality appliance.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time;
use serde_json::{json, Value};

use super::admin_api::{
    authenticate_request, AuthOutcome, AuthScope, HttpRequestContext, HttpResponse,
};
use super::iam::load_service_config_json;
use super::iam_license::resolve_appliance_license_config;
use super::license_install::install_appliance_license;
use crate::license::inspect_license_file_with_usage;

/// Dispatches `/v1/admin/*` and `/scim/v2/*` requests, routing
/// `/v1/admin/license-status` and `/v1/admin/license` to the offline license handlers.
pub(super) fn dispatch_admin_or_scim(req: &HttpRequestContext<'_>) -> HttpResponse {
    if req.path == "/v1/admin/license-status" {
        handle_license_status_request(req)
    } else if req.path == "/v1/admin/license" {
        handle_license_install_request(req)
    } else if req.path.starts_with("/v1/admin/") {
        super::admin_api::handle_admin_request(req)
    } else {
        super::scim_api::handle_scim_request(req)
    }
}

fn authorize_license_operator(req: &HttpRequestContext<'_>) -> Result<(), HttpResponse> {
    if verify_operator_bearer_auth(req.appliance_dir, req.authorization_header) {
        return Ok(());
    }
    match authenticate_request(
        req.appliance_dir,
        req.auth_config,
        req.peer_leaf_der,
        req.authorization_header,
        AuthScope::Admin,
    ) {
        AuthOutcome::Allowed(_) => Ok(()),
        AuthOutcome::Forbidden(msg) => {
            Err(HttpResponse::json(403, "Forbidden", &json!({"error": msg})))
        }
        AuthOutcome::Unauthorized(_) => {
            let mut resp = HttpResponse::json(
                401,
                "Unauthorized",
                &json!({"error": "operator authentication required"}),
            );
            resp.extra_headers
                .push(("WWW-Authenticate".to_owned(), "Bearer".to_owned()));
            Err(resp)
        }
    }
}

/// Handles requests to `/v1/admin/license-status`.
///
/// Requires operator bearer secret authentication or `AdminAuthConfig`
/// mTLS/scoped admin token authentication, and returns the exact
/// `LicenseInspectionReport::to_json()` schema as `pqvcs-appliance license-status --json`.
pub(super) fn handle_license_status_request(req: &HttpRequestContext<'_>) -> HttpResponse {
    if req.method != "GET" {
        let mut resp = HttpResponse::json(
            405,
            "Method Not Allowed",
            &json!({"error": "method not allowed"}),
        );
        resp.extra_headers
            .push(("Allow".to_owned(), "GET".to_owned()));
        return resp;
    }

    if let Err(resp) = authorize_license_operator(req) {
        return resp;
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let (_, license_path, issuer_path) = match resolve_appliance_license_config(req.appliance_dir) {
        Ok(resolved) => resolved,
        Err(err) => {
            return HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"error": err.to_string(), "code": err.code()}),
            );
        }
    };
    let report = inspect_license_file_with_usage(
        &license_path,
        &issuer_path,
        Some(req.appliance_dir),
        now_ms,
    );
    HttpResponse::json(200, "OK", &report.to_json())
}

/// Handles `PUT /v1/admin/license` for zero-downtime offline license activation,
/// renewal, seat expansion, or promotion from local evaluation to production.
pub(super) fn handle_license_install_request(req: &HttpRequestContext<'_>) -> HttpResponse {
    if req.method != "PUT" {
        let mut resp = HttpResponse::json(
            405,
            "Method Not Allowed",
            &json!({"error": "method not allowed"}),
        );
        resp.extra_headers
            .push(("Allow".to_owned(), "PUT".to_owned()));
        return resp;
    }

    if let Err(resp) = authorize_license_operator(req) {
        return resp;
    }

    let (license_text, promote_production) =
        match parse_license_install_payload(req.body, req.query) {
            Ok(parsed) => parsed,
            Err(msg) => {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": msg, "code": "ERR_LICENSE_MALFORMED"}),
                );
            }
        };

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    match install_appliance_license(req.appliance_dir, &license_text, promote_production, now_ms) {
        Ok(installed) => {
            let mut body = installed.report.to_json();
            if let Some(obj) = body.as_object_mut() {
                obj.insert("installed".to_owned(), Value::Bool(true));
                obj.insert(
                    "promotedToProduction".to_owned(),
                    Value::Bool(installed.promoted_to_production),
                );
            }
            HttpResponse::json(200, "OK", &body)
        }
        Err(err) => HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": err.to_string(), "code": err.code()}),
        ),
    }
}

fn parse_license_install_payload(
    body: &[u8],
    query: Option<&str>,
) -> Result<(String, bool), String> {
    let query_promote = query.is_some_and(|q| {
        q.split('&')
            .any(|pair| matches!(pair, "promote_production=true" | "promote_production=1"))
    });
    let raw = std::str::from_utf8(body)
        .map_err(|_| "request body must be valid UTF-8".to_owned())?
        .trim();
    if raw.is_empty() {
        return Err("request body must not be empty".to_owned());
    }
    if raw.starts_with('{') {
        let val: Value =
            serde_json::from_str(raw).map_err(|err| format!("invalid JSON payload: {err}"))?;
        let text = val
            .get("license_text")
            .or_else(|| val.get("license"))
            .and_then(Value::as_str)
            .ok_or_else(|| "JSON payload must include string field `license_text`".to_owned())?;
        let promote = val
            .get("promote_production")
            .or_else(|| val.get("promoteProduction"))
            .and_then(Value::as_bool)
            .unwrap_or(query_promote);
        Ok((text.to_owned(), promote))
    } else {
        Ok((raw.to_owned(), query_promote))
    }
}

fn load_operator_secret_paths(appliance_dir: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(cfg) = load_service_config_json(appliance_dir)
        && let Some(peers) = cfg
            .get("tls")
            .and_then(|t| t.get("peers"))
            .and_then(Value::as_array)
    {
        for peer in peers {
            if peer.get("role").and_then(Value::as_str) == Some("operator")
                && let Some(rel) = peer.get("secretFile").and_then(Value::as_str)
                && !rel.is_empty()
                && !rel.contains('\0')
            {
                let p = PathBuf::from(rel);
                paths.push(if p.is_absolute() {
                    p
                } else {
                    appliance_dir.join(p)
                });
            }
        }
    }
    if paths.is_empty() {
        paths.push(appliance_dir.join("secrets").join("operator.secret"));
    }
    paths
}

fn verify_operator_bearer_auth(appliance_dir: &Path, authorization: Option<&str>) -> bool {
    let Some(presented) = authorization
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return false;
    };
    let presented_bytes = presented.as_bytes();
    for secret_path in load_operator_secret_paths(appliance_dir) {
        let Ok(secret_bytes) = std::fs::read(&secret_path) else {
            continue;
        };
        if secret_bytes.len() < 32 {
            continue;
        }
        let expected_hex = hex::encode(&secret_bytes);
        if constant_time::verify_slices_are_equal(presented_bytes, expected_hex.as_bytes()).is_ok()
        {
            return true;
        }
        if let Ok(secret_utf8) = std::str::from_utf8(&secret_bytes) {
            let trimmed = secret_utf8.trim();
            if !trimmed.is_empty()
                && constant_time::verify_slices_are_equal(presented_bytes, trimmed.as_bytes())
                    .is_ok()
            {
                return true;
            }
        }
    }
    false
}
