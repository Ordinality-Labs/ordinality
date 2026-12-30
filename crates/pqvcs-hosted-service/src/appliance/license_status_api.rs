//! Authenticated read-only `GET /v1/admin/license-status` HTTPS endpoint for
//! the self-hosted Ordinality appliance.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time;
use serde_json::{json, Value};

use super::admin_api::{
    authenticate_request, AuthOutcome, AuthScope, HttpRequestContext, HttpResponse,
};
use super::iam::load_service_config_json;
use super::iam_license::resolve_appliance_license_config;
use crate::license::inspect_license_file_with_usage;

/// Dispatches `/v1/admin/*` and `/scim/v2/*` requests, routing
/// `/v1/admin/license-status` to the offline license-status handler.
pub(super) fn dispatch_admin_or_scim(req: &HttpRequestContext<'_>) -> HttpResponse {
    if req.path == "/v1/admin/license-status" {
        handle_license_status_request(req)
    } else if req.path.starts_with("/v1/admin/") {
        super::admin_api::handle_admin_request(req)
    } else {
        super::scim_api::handle_scim_request(req)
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

    if !verify_operator_bearer_auth(req.appliance_dir, req.authorization_header) {
        match authenticate_request(
            req.appliance_dir,
            req.auth_config,
            req.peer_leaf_der,
            req.authorization_header,
            AuthScope::Admin,
        ) {
            AuthOutcome::Allowed(_) => {}
            AuthOutcome::Forbidden(msg) => {
                return HttpResponse::json(403, "Forbidden", &json!({"error": msg}));
            }
            AuthOutcome::Unauthorized(_) => {
                let mut resp = HttpResponse::json(
                    401,
                    "Unauthorized",
                    &json!({"error": "operator authentication required"}),
                );
                resp.extra_headers
                    .push(("WWW-Authenticate".to_owned(), "Bearer".to_owned()));
                return resp;
            }
        }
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
