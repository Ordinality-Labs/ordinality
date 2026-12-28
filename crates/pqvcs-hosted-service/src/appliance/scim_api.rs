//! SCIM 2.0 user provisioning/deprovisioning endpoints (`/scim/v2/Users` and
//! `/scim/v2/Users/{id}`) for automated enterprise IdP offboarding (Okta,
//! Microsoft Entra ID, etc.).

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{json, Value};

use super::admin_api::{
    append_appliance_governance_event, authenticate_request, now_unix_ms, AuthOutcome, AuthScope,
    AuthenticatedCaller, HttpRequestContext, HttpResponse,
};
use super::iam::{load_iam_state, revoke_user_credential_with_actor};

const SCIM_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCIM_LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const SCIM_PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const SCIM_ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

#[derive(Debug, Clone)]
struct ScimUserView {
    id: String,
    user_name: String,
    email: Option<String>,
    active: bool,
    active_credential_count: usize,
}

impl ScimUserView {
    fn to_json(&self) -> Value {
        let emails = match &self.email {
            Some(email) => json!([{"value": email, "primary": true}]),
            None => json!([]),
        };
        json!({
            "schemas": [SCIM_USER_SCHEMA],
            "id": self.id,
            "externalId": self.id,
            "userName": self.user_name,
            "active": self.active,
            "emails": emails,
            "meta": {
                "resourceType": "User",
                "location": format!("/scim/v2/Users/{}", percent_encode(&self.id)),
            }
        })
    }
}

fn scim_error(status: u16, reason: &'static str, detail: &str) -> HttpResponse {
    HttpResponse::scim_json(
        status,
        reason,
        &json!({
            "schemas": [SCIM_ERROR_SCHEMA],
            "status": status.to_string(),
            "detail": detail,
        }),
    )
}

/// Dispatches authenticated `/scim/v2/*` routes.
pub(super) fn handle_scim_request(req: &HttpRequestContext<'_>) -> HttpResponse {
    let caller = match authenticate_request(
        req.appliance_dir,
        req.auth_config,
        req.peer_leaf_der,
        req.authorization_header,
        AuthScope::Scim,
    ) {
        AuthOutcome::Allowed(c) => c,
        AuthOutcome::Unauthorized(msg) => return scim_error(401, "Unauthorized", msg),
        AuthOutcome::Forbidden(msg) => return scim_error(403, "Forbidden", msg),
    };

    let normalized = req.path.trim_end_matches('/');
    if normalized == "/scim/v2/Users" {
        return match req.method {
            "GET" => handle_list_users(req.appliance_dir, &caller, req.query),
            _ => scim_error(
                405,
                "Method Not Allowed",
                "method not supported on /scim/v2/Users",
            ),
        };
    }

    if let Some(raw_id) = normalized.strip_prefix("/scim/v2/Users/")
        && !raw_id.is_empty()
        && !raw_id.contains('/')
    {
        let Ok(user_id) = percent_decode(raw_id) else {
            return scim_error(400, "Bad Request", "invalid percent-encoding in user id");
        };
        return match req.method {
            "GET" => handle_get_user(req.appliance_dir, &caller, &user_id),
            "PATCH" => handle_patch_user(req.appliance_dir, &caller, &user_id, req.body),
            "DELETE" => handle_delete_user(req.appliance_dir, &caller, &user_id),
            _ => scim_error(
                405,
                "Method Not Allowed",
                "method not supported on /scim/v2/Users/{id}",
            ),
        };
    }

    scim_error(404, "Not Found", "SCIM resource not found")
}

fn collect_scim_users(appliance_dir: &Path, now_ms: u64) -> Result<Vec<ScimUserView>, String> {
    let state = load_iam_state(appliance_dir)?;
    let mut by_subject: BTreeMap<String, ScimUserView> = BTreeMap::new();
    for cred in &state.issued_credentials {
        let is_active = !cred.revoked && cred.expires_at_ms > now_ms;
        let entry = by_subject
            .entry(cred.subject.clone())
            .or_insert_with(|| ScimUserView {
                id: cred.subject.clone(),
                user_name: cred.email.clone().unwrap_or_else(|| cred.subject.clone()),
                email: cred.email.clone(),
                active: false,
                active_credential_count: 0,
            });
        if entry.email.is_none() && cred.email.is_some() {
            entry.email = cred.email.clone();
            if let Some(em) = &cred.email {
                entry.user_name = em.clone();
            }
        }
        if is_active {
            entry.active = true;
            entry.active_credential_count += 1;
        }
    }
    Ok(by_subject.into_values().collect())
}

fn find_user<'a>(users: &'a [ScimUserView], id_or_email: &str) -> Option<&'a ScimUserView> {
    users.iter().find(|u| {
        u.id == id_or_email
            || u.user_name.eq_ignore_ascii_case(id_or_email)
            || u.email
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(id_or_email))
    })
}

fn handle_list_users(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    query: Option<&str>,
) -> HttpResponse {
    let filter_spec = match parse_scim_filter_from_query(query) {
        Ok(f) => f,
        Err(err) => return scim_error(400, "Bad Request", &err),
    };

    let now_ms = now_unix_ms();
    let users = match collect_scim_users(appliance_dir, now_ms) {
        Ok(u) => u,
        Err(err) => return scim_error(500, "Internal Server Error", &err),
    };

    let filtered: Vec<Value> = users
        .into_iter()
        .filter(|u| match &filter_spec {
            None => true,
            Some((attr, val)) => match attr.as_str() {
                "username" => u.user_name.eq_ignore_ascii_case(val) || u.id == *val,
                "id" | "externalid" => u.id == *val,
                "emails.value" => u
                    .email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(val)),
                _ => false,
            },
        })
        .map(|u| u.to_json())
        .collect();

    let _ = append_appliance_governance_event(
        appliance_dir,
        now_ms,
        &caller.identity,
        "scim-user-list",
        "host-accepted",
    );

    HttpResponse::scim_json(
        200,
        "OK",
        &json!({
            "schemas": [SCIM_LIST_SCHEMA],
            "totalResults": filtered.len(),
            "startIndex": 1,
            "itemsPerPage": filtered.len(),
            "Resources": filtered,
        }),
    )
}

fn handle_get_user(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    user_id: &str,
) -> HttpResponse {
    let now_ms = now_unix_ms();
    let users = match collect_scim_users(appliance_dir, now_ms) {
        Ok(u) => u,
        Err(err) => return scim_error(500, "Internal Server Error", &err),
    };
    let Some(user) = find_user(&users, user_id) else {
        return scim_error(404, "Not Found", "user not found");
    };
    let _ = append_appliance_governance_event(
        appliance_dir,
        now_ms,
        &caller.identity,
        "scim-user-get",
        "host-accepted",
    );
    HttpResponse::scim_json(200, "OK", &user.to_json())
}

fn handle_patch_user(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    user_id: &str,
    body: &[u8],
) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return scim_error(400, "Bad Request", &format!("invalid JSON body: {err}")),
    };
    let Some(obj) = parsed.as_object() else {
        return scim_error(
            400,
            "Bad Request",
            "SCIM PatchOp body must be a JSON object",
        );
    };
    let has_patch_schema = obj
        .get("schemas")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|s| s == SCIM_PATCH_SCHEMA)
        });
    if !has_patch_schema {
        return scim_error(
            400,
            "Bad Request",
            "SCIM PATCH requires urn:ietf:params:scim:api:messages:2.0:PatchOp schema",
        );
    }
    let Some(ops) = obj.get("Operations").and_then(Value::as_array) else {
        return scim_error(400, "Bad Request", "SCIM PatchOp missing Operations array");
    };
    if ops.is_empty() {
        return scim_error(
            400,
            "Bad Request",
            "SCIM PatchOp Operations must not be empty",
        );
    }

    let mut requested_active: Option<bool> = None;
    for op in ops {
        let Some(op_obj) = op.as_object() else {
            return scim_error(400, "Bad Request", "SCIM operation must be a JSON object");
        };
        let op_name = op_obj.get("op").and_then(Value::as_str).unwrap_or("");
        if !op_name.eq_ignore_ascii_case("replace") {
            return scim_error(
                400,
                "Bad Request",
                &format!("unsupported SCIM PatchOp `{op_name}`; only `replace` is supported"),
            );
        }
        let path_val = op_obj.get("path").and_then(Value::as_str);
        match (path_val, op_obj.get("value")) {
            (Some(p), Some(Value::Bool(b))) if p.eq_ignore_ascii_case("active") => {
                requested_active = Some(*b);
            }
            (None, Some(Value::Object(val_obj))) => {
                if let Some(Value::Bool(b)) = val_obj.get("active") {
                    requested_active = Some(*b);
                } else {
                    return scim_error(
                        400,
                        "Bad Request",
                        "SCIM PatchOp replace value must contain boolean `active`",
                    );
                }
            }
            _ => {
                return scim_error(
                    400,
                    "Bad Request",
                    "SCIM PatchOp only supports replacing boolean `active` attribute",
                );
            }
        }
    }

    let Some(active) = requested_active else {
        return scim_error(
            400,
            "Bad Request",
            "no supported SCIM PatchOp attribute found",
        );
    };

    let now_ms = now_unix_ms();
    let users = match collect_scim_users(appliance_dir, now_ms) {
        Ok(u) => u,
        Err(err) => return scim_error(500, "Internal Server Error", &err),
    };
    let Some(mut user) = find_user(&users, user_id).cloned() else {
        return scim_error(404, "Not Found", "user not found");
    };

    if !active {
        if user.active_credential_count > 0 {
            if let Err(err) = revoke_user_credential_with_actor(
                appliance_dir,
                &user.id,
                now_ms,
                Some(&caller.identity),
            ) {
                return scim_error(500, "Internal Server Error", &err);
            }
        } else {
            let principal = format!("{}:{}", caller.identity, user.id);
            if let Err(err) = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                "grant-revoke",
                "host-accepted",
            ) {
                return scim_error(500, "Internal Server Error", &err);
            }
        }
        user.active = false;
        user.active_credential_count = 0;
    } else {
        let principal = format!("{}:{}", caller.identity, user.id);
        let _ = append_appliance_governance_event(
            appliance_dir,
            now_ms,
            &principal,
            "scim-user-patch",
            "host-accepted",
        );
    }

    HttpResponse::scim_json(200, "OK", &user.to_json())
}

fn handle_delete_user(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    user_id: &str,
) -> HttpResponse {
    let now_ms = now_unix_ms();
    let users = match collect_scim_users(appliance_dir, now_ms) {
        Ok(u) => u,
        Err(err) => return scim_error(500, "Internal Server Error", &err),
    };
    let Some(user) = find_user(&users, user_id) else {
        return scim_error(404, "Not Found", "user not found");
    };

    if user.active_credential_count > 0 {
        if let Err(err) = revoke_user_credential_with_actor(
            appliance_dir,
            &user.id,
            now_ms,
            Some(&caller.identity),
        ) {
            return scim_error(500, "Internal Server Error", &err);
        }
    } else {
        let principal = format!("{}:{}", caller.identity, user.id);
        if let Err(err) = append_appliance_governance_event(
            appliance_dir,
            now_ms,
            &principal,
            "grant-revoke",
            "host-accepted",
        ) {
            return scim_error(500, "Internal Server Error", &err);
        }
    }

    HttpResponse::no_content()
}

fn parse_scim_filter_from_query(query: Option<&str>) -> Result<Option<(String, String)>, String> {
    let Some(q) = query else {
        return Ok(None);
    };
    let mut filter_raw: Option<String> = None;
    for pair in q.split('&').filter(|p| !p.is_empty()) {
        if let Some((k, v)) = pair.split_once('=')
            && k == "filter"
        {
            filter_raw = Some(percent_decode(v)?);
        }
    }
    let Some(raw) = filter_raw else {
        return Ok(None);
    };
    // Parse simple equality filters: `<attr> eq "<value>"`
    let mut parts = raw.trim().splitn(3, ' ');
    let attr = parts
        .next()
        .ok_or_else(|| "malformed SCIM filter".to_owned())?
        .to_ascii_lowercase();
    let op = parts
        .next()
        .ok_or_else(|| "malformed SCIM filter: missing operator".to_owned())?;
    if !op.eq_ignore_ascii_case("eq") {
        return Err(format!(
            "unsupported SCIM filter operator `{op}`; only `eq` is supported"
        ));
    }
    let val_raw = parts
        .next()
        .ok_or_else(|| "malformed SCIM filter: missing value".to_owned())?
        .trim();
    let value = val_raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| "SCIM filter value must be double-quoted".to_owned())?;
    Ok(Some((attr, value.to_owned())))
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("truncated percent-escape".to_owned());
                }
                let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| "invalid percent-escape".to_owned())?;
                let decoded = u8::from_str_radix(hex_str, 16)
                    .map_err(|_| "invalid hex in percent-escape".to_owned())?;
                out.push(decoded);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "decoded string is not valid UTF-8".to_owned())
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
