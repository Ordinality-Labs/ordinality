//! Native RFC 7643/7644 SCIM 2.0 directory endpoints (`/scim/v2/ServiceProviderConfig`,
//! `/scim/v2/ResourceTypes`, `/scim/v2/Schemas`, `/scim/v2/Users`, and
//! `/scim/v2/Groups`) for automated enterprise IdP lifecycle management
//! (Okta, Microsoft Entra ID, etc.).

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{json, Value};

use super::admin_api::{
    append_appliance_governance_event, authenticate_request, now_unix_ms, AuthOutcome, AuthScope,
    AuthenticatedCaller, HttpRequestContext, HttpResponse,
};
use super::iam::{
    load_iam_state, load_service_config_json, save_iam_state, save_service_config_json,
    with_iam_state_lock,
};
use super::iam_helpers::{
    decode_fixed_hex, delete_expired_secret_files, revoke_matching_credentials_in_state,
};
use super::iam_license::{active_oidc_subjects, load_and_authorize_appliance_license};
use super::iam_types::{ApplianceIamState, ScimUserRecord};
use super::random_bytes;
use super::scim_discovery::{
    apply_user_patch_op, extract_primary_email, group_resource_type_json, group_schema_json,
    parse_scim_bool, resource_types_list_json, schemas_list_json, service_provider_config_json,
    user_resource_type_json, user_schema_json, SCIM_ERROR_SCHEMA, SCIM_GROUP_SCHEMA,
    SCIM_LIST_SCHEMA, SCIM_PATCH_SCHEMA, SCIM_USER_SCHEMA,
};
pub(super) use super::scim_discovery::{
    paginate_resources, parse_scim_query, percent_decode, percent_encode,
};
use super::scim_groups::{
    handle_create_group, handle_delete_group, handle_get_group, handle_list_groups,
    handle_patch_group, handle_replace_group,
};
use crate::license::LicenseError;

#[derive(Debug, Clone)]
struct ScimUserView {
    id: String,
    external_id: Option<String>,
    user_name: String,
    display_name: Option<String>,
    email: Option<String>,
    active: bool,
}

impl ScimUserView {
    fn from_record(rec: &ScimUserRecord) -> Self {
        Self {
            id: rec.id.clone(),
            external_id: rec.external_id.clone(),
            user_name: rec.user_name.clone(),
            display_name: rec.display_name.clone(),
            email: rec.email.clone(),
            active: rec.active,
        }
    }

    fn to_json(&self) -> Value {
        let emails = match &self.email {
            Some(email) => json!([{"value": email, "type": "work", "primary": true}]),
            None => json!([]),
        };
        let mut obj = serde_json::Map::new();
        obj.insert("schemas".to_owned(), json!([SCIM_USER_SCHEMA]));
        obj.insert("id".to_owned(), Value::String(self.id.clone()));
        obj.insert(
            "externalId".to_owned(),
            Value::String(self.external_id.clone().unwrap_or_else(|| self.id.clone())),
        );
        obj.insert("userName".to_owned(), Value::String(self.user_name.clone()));
        if let Some(dn) = &self.display_name {
            obj.insert("displayName".to_owned(), Value::String(dn.clone()));
        }
        obj.insert("active".to_owned(), Value::Bool(self.active));
        obj.insert("emails".to_owned(), emails);
        obj.insert(
            "meta".to_owned(),
            json!({
                "resourceType": "User",
                "location": format!("/scim/v2/Users/{}", percent_encode(&self.id)),
            }),
        );
        Value::Object(obj)
    }
}

pub(super) fn scim_error(status: u16, reason: &'static str, detail: &str) -> HttpResponse {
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

pub(super) fn scim_conflict(detail: &str) -> HttpResponse {
    HttpResponse::scim_json(
        409,
        "Conflict",
        &json!({
            "schemas": [SCIM_ERROR_SCHEMA],
            "status": "409",
            "scimType": "uniqueness",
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

    // RFC 7644 Section 4 discovery endpoints.
    match normalized {
        "/scim/v2/ServiceProviderConfig" => {
            return match req.method {
                "GET" => HttpResponse::scim_json(200, "OK", &service_provider_config_json()),
                _ => scim_error(
                    405,
                    "Method Not Allowed",
                    "only GET is supported on /scim/v2/ServiceProviderConfig",
                ),
            };
        }
        "/scim/v2/ResourceTypes" => {
            return match req.method {
                "GET" => HttpResponse::scim_json(200, "OK", &resource_types_list_json()),
                _ => scim_error(
                    405,
                    "Method Not Allowed",
                    "only GET is supported on /scim/v2/ResourceTypes",
                ),
            };
        }
        "/scim/v2/ResourceTypes/User" => {
            return match req.method {
                "GET" => HttpResponse::scim_json(200, "OK", &user_resource_type_json()),
                _ => scim_error(405, "Method Not Allowed", "method not allowed"),
            };
        }
        "/scim/v2/ResourceTypes/Group" => {
            return match req.method {
                "GET" => HttpResponse::scim_json(200, "OK", &group_resource_type_json()),
                _ => scim_error(405, "Method Not Allowed", "method not allowed"),
            };
        }
        "/scim/v2/Schemas" => {
            return match req.method {
                "GET" => HttpResponse::scim_json(200, "OK", &schemas_list_json()),
                _ => scim_error(
                    405,
                    "Method Not Allowed",
                    "only GET is supported on /scim/v2/Schemas",
                ),
            };
        }
        _ => {}
    }

    if let Some(raw_schema_id) = normalized.strip_prefix("/scim/v2/Schemas/")
        && !raw_schema_id.is_empty()
        && !raw_schema_id.contains('/')
    {
        if req.method != "GET" {
            return scim_error(405, "Method Not Allowed", "only GET is supported");
        }
        let Ok(schema_id) = percent_decode(raw_schema_id) else {
            return scim_error(400, "Bad Request", "invalid percent-encoding in schema id");
        };
        return match schema_id.as_str() {
            SCIM_USER_SCHEMA => HttpResponse::scim_json(200, "OK", &user_schema_json()),
            SCIM_GROUP_SCHEMA => HttpResponse::scim_json(200, "OK", &group_schema_json()),
            _ => scim_error(404, "Not Found", "SCIM schema not found"),
        };
    }

    if normalized == "/scim/v2/Users" {
        return match req.method {
            "GET" => handle_list_users(req.appliance_dir, &caller, req.query),
            "POST" => handle_create_user(req.appliance_dir, &caller, req.body),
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
            "PUT" => handle_replace_user(req.appliance_dir, &caller, &user_id, req.body),
            "PATCH" => handle_patch_user(req.appliance_dir, &caller, &user_id, req.body),
            "DELETE" => handle_delete_user(req.appliance_dir, &caller, &user_id),
            _ => scim_error(
                405,
                "Method Not Allowed",
                "method not supported on /scim/v2/Users/{id}",
            ),
        };
    }

    if normalized == "/scim/v2/Groups" {
        return match req.method {
            "GET" => handle_list_groups(req.appliance_dir, &caller, req.query),
            "POST" => handle_create_group(req.appliance_dir, &caller, req.body),
            _ => scim_error(
                405,
                "Method Not Allowed",
                "method not supported on /scim/v2/Groups",
            ),
        };
    }

    if let Some(raw_id) = normalized.strip_prefix("/scim/v2/Groups/")
        && !raw_id.is_empty()
        && !raw_id.contains('/')
    {
        let Ok(group_id) = percent_decode(raw_id) else {
            return scim_error(400, "Bad Request", "invalid percent-encoding in group id");
        };
        return match req.method {
            "GET" => handle_get_group(req.appliance_dir, &caller, &group_id),
            "PUT" => handle_replace_group(req.appliance_dir, &caller, &group_id, req.body),
            "PATCH" => handle_patch_group(req.appliance_dir, &caller, &group_id, req.body),
            "DELETE" => handle_delete_group(req.appliance_dir, &caller, &group_id),
            _ => scim_error(
                405,
                "Method Not Allowed",
                "method not supported on /scim/v2/Groups/{id}",
            ),
        };
    }

    scim_error(404, "Not Found", "SCIM resource not found")
}

fn collect_scim_users_from_state(state: &ApplianceIamState, now_ms: u64) -> Vec<ScimUserView> {
    let mut by_key: BTreeMap<String, ScimUserView> = BTreeMap::new();
    for rec in &state.scim_users {
        by_key.insert(rec.id.clone(), ScimUserView::from_record(rec));
    }
    for cred in &state.issued_credentials {
        if state
            .scim_users
            .iter()
            .any(|u| u.matches_identity(&cred.subject, cred.email.as_deref()))
        {
            continue;
        }
        let is_active = !cred.revoked && cred.expires_at_ms > now_ms;
        let entry = by_key
            .entry(cred.subject.clone())
            .or_insert_with(|| ScimUserView {
                id: cred.subject.clone(),
                external_id: None,
                user_name: cred.email.clone().unwrap_or_else(|| cred.subject.clone()),
                display_name: None,
                email: cred.email.clone(),
                active: false,
            });
        if entry.email.is_none() && cred.email.is_some() {
            entry.email = cred.email.clone();
            if let Some(em) = &cred.email {
                entry.user_name = em.clone();
            }
        }
        if is_active {
            entry.active = true;
        }
    }
    by_key.into_values().collect()
}

enum ScimUserLookup<T> {
    Found(T),
    NotFound,
    Ambiguous,
}

const AMBIGUOUS_USER_DETAIL: &str =
    "multiple users match this identifier; specify an exact user id";

fn find_user_view<'a>(
    users: &'a [ScimUserView],
    id_or_email: &str,
) -> ScimUserLookup<&'a ScimUserView> {
    if let Some(exact) = users.iter().find(|u| u.id == id_or_email) {
        return ScimUserLookup::Found(exact);
    }
    let mut matches = users.iter().filter(|u| {
        u.user_name.eq_ignore_ascii_case(id_or_email)
            || u.external_id.as_deref().is_some_and(|e| e == id_or_email)
            || u.email
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(id_or_email))
    });
    let Some(first) = matches.next() else {
        return ScimUserLookup::NotFound;
    };
    if matches.next().is_some() {
        ScimUserLookup::Ambiguous
    } else {
        ScimUserLookup::Found(first)
    }
}

fn check_seat_quota_for_activation(
    appliance_dir: &Path,
    state: &ApplianceIamState,
    candidate_id: &str,
    now_ms: u64,
) -> Result<(), String> {
    let team_id = decode_fixed_hex::<16>(&state.team_id_hex, "team_id_hex")?;
    let verified_license = load_and_authorize_appliance_license(appliance_dir, team_id, now_ms)
        .map_err(|err| err.to_string())?;
    let active_subjects = active_oidc_subjects(state, now_ms);
    let max_seats = verified_license.payload().max_seats;
    if !active_subjects.contains(candidate_id) && (active_subjects.len() as u64) >= max_seats {
        return Err(LicenseError::QuotaExceeded {
            resource: "seats",
            active: active_subjects.len() as u64,
            limit: max_seats,
        }
        .to_string());
    }
    Ok(())
}

fn handle_list_users(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    query: Option<&str>,
) -> HttpResponse {
    let parsed_q = match parse_scim_query(query) {
        Ok(q) => q,
        Err(err) => return scim_error(400, "Bad Request", &err),
    };
    let now_ms = now_unix_ms();
    let state = match load_iam_state(appliance_dir) {
        Ok(s) => s,
        Err(err) => return scim_error(500, "Internal Server Error", &err),
    };
    let users = collect_scim_users_from_state(&state, now_ms);

    let filtered: Vec<Value> = users
        .into_iter()
        .filter(|u| match &parsed_q.filter {
            None => true,
            Some((attr, val)) => match attr.as_str() {
                "username" => u.user_name.eq_ignore_ascii_case(val) || u.id == *val,
                "id" => u.id == *val,
                "externalid" => {
                    u.external_id.as_deref().is_some_and(|ext| ext == val) || u.id == *val
                }
                "emails.value" => u
                    .email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(val)),
                "displayname" => u
                    .display_name
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case(val)),
                "active" => {
                    (val.eq_ignore_ascii_case("true") && u.active)
                        || (val.eq_ignore_ascii_case("false") && !u.active)
                }
                _ => false,
            },
        })
        .map(|u| u.to_json())
        .collect();

    let (total_results, start_index, page) =
        paginate_resources(filtered, parsed_q.start_index, parsed_q.count);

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
            "totalResults": total_results,
            "startIndex": start_index,
            "itemsPerPage": page.len(),
            "Resources": page,
        }),
    )
}

fn handle_get_user(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    user_id: &str,
) -> HttpResponse {
    let now_ms = now_unix_ms();
    let state = match load_iam_state(appliance_dir) {
        Ok(s) => s,
        Err(err) => return scim_error(500, "Internal Server Error", &err),
    };
    let users = collect_scim_users_from_state(&state, now_ms);
    let user = match find_user_view(&users, user_id) {
        ScimUserLookup::Found(u) => u,
        ScimUserLookup::NotFound => return scim_error(404, "Not Found", "user not found"),
        ScimUserLookup::Ambiguous => return scim_conflict(AMBIGUOUS_USER_DETAIL),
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

fn handle_create_user(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    body: &[u8],
) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return scim_error(400, "Bad Request", &format!("invalid JSON body: {err}")),
    };
    let Some(obj) = parsed.as_object() else {
        return scim_error(400, "Bad Request", "SCIM User body must be a JSON object");
    };
    let Some(user_name) = obj
        .get("userName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return scim_error(400, "Bad Request", "SCIM User missing non-empty `userName`");
    };
    let external_id = obj
        .get("externalId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let display_name = obj
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let email = extract_primary_email(obj.get("emails")).or_else(|| {
        if user_name.contains('@') {
            Some(user_name.to_owned())
        } else {
            None
        }
    });
    let active = obj.get("active").and_then(parse_scim_bool).unwrap_or(true);
    let id = match obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => explicit.to_owned(),
        None => match random_bytes::<16>() {
            Ok(bytes) => format!("usr-{}", hex::encode(bytes)),
            Err(err) => return scim_error(500, "Internal Server Error", &err),
        },
    };
    let now_ms = now_unix_ms();
    let record = ScimUserRecord {
        id: id.clone(),
        external_id,
        user_name: user_name.to_owned(),
        display_name,
        email,
        active,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };

    enum CreateOutcome {
        Created(ScimUserRecord),
        Conflict,
        QuotaDenied(String),
    }

    let result = with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let duplicate = state.scim_users.iter().any(|u| {
            u.id == record.id
                || u.user_name.eq_ignore_ascii_case(&record.user_name)
                || (record.external_id.is_some() && u.external_id == record.external_id)
        });
        if duplicate {
            return Ok(CreateOutcome::Conflict);
        }
        if record.active
            && let Err(err) =
                check_seat_quota_for_activation(appliance_dir, &state, &record.id, now_ms)
        {
            return Ok(CreateOutcome::QuotaDenied(err));
        }
        state.scim_users.push(record.clone());
        save_iam_state(appliance_dir, &state)?;
        Ok(CreateOutcome::Created(record))
    });

    match result {
        Ok(CreateOutcome::Created(created)) => {
            let principal = format!("{}:{}", caller.identity, created.id);
            let _ = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                "scim-user-create",
                "host-accepted",
            );
            HttpResponse::scim_json(
                201,
                "Created",
                &ScimUserView::from_record(&created).to_json(),
            )
        }
        Ok(CreateOutcome::Conflict) => {
            scim_conflict("user with this id, userName, or externalId already exists")
        }
        Ok(CreateOutcome::QuotaDenied(err)) => {
            let principal = format!("{}:{id}", caller.identity);
            let _ = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                "scim-user-create",
                "host-deny-license",
            );
            scim_error(403, "Forbidden", &err)
        }
        Err(err) => scim_error(500, "Internal Server Error", &err),
    }
}

fn ensure_or_find_scim_user_index(
    state: &mut ApplianceIamState,
    user_id: &str,
    now_ms: u64,
) -> ScimUserLookup<usize> {
    if let Some(idx) = state.scim_users.iter().position(|u| u.id == user_id) {
        return ScimUserLookup::Found(idx);
    }
    let mut matches = state.scim_users.iter().enumerate().filter(|(_, u)| {
        u.user_name.eq_ignore_ascii_case(user_id)
            || u.external_id.as_deref().is_some_and(|e| e == user_id)
            || u.email
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(user_id))
    });
    if let Some((first_idx, _)) = matches.next() {
        return if matches.next().is_some() {
            ScimUserLookup::Ambiguous
        } else {
            ScimUserLookup::Found(first_idx)
        };
    }
    // Materialize a legacy credential-only user into `scim_users` so mutations persist.
    let views = collect_scim_users_from_state(state, now_ms);
    let legacy = match find_user_view(&views, user_id) {
        ScimUserLookup::Found(u) => u,
        ScimUserLookup::NotFound => return ScimUserLookup::NotFound,
        ScimUserLookup::Ambiguous => return ScimUserLookup::Ambiguous,
    };
    state.scim_users.push(ScimUserRecord {
        id: legacy.id.clone(),
        external_id: legacy.external_id.clone(),
        user_name: legacy.user_name.clone(),
        display_name: legacy.display_name.clone(),
        email: legacy.email.clone(),
        active: legacy.active,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    });
    ScimUserLookup::Found(state.scim_users.len() - 1)
}

fn revoke_user_in_locked_state(
    appliance_dir: &Path,
    state: &mut ApplianceIamState,
    user: &ScimUserRecord,
    now_ms: u64,
) -> Result<Vec<String>, String> {
    let mut targets: Vec<&str> = vec![user.id.as_str(), user.user_name.as_str()];
    if let Some(ext) = user.external_id.as_deref() {
        targets.push(ext);
    }
    if let Some(em) = user.email.as_deref() {
        targets.push(em);
    }
    let mut svc_cfg = load_service_config_json(appliance_dir)?;
    let (revoked_ids, _, expired_secrets) =
        revoke_matching_credentials_in_state(state, &mut svc_cfg, &targets, now_ms)?;
    if !revoked_ids.is_empty() || !expired_secrets.is_empty() {
        save_service_config_json(appliance_dir, &svc_cfg)?;
    }
    Ok(expired_secrets)
}

fn handle_replace_user(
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
        return scim_error(400, "Bad Request", "SCIM User body must be a JSON object");
    };
    let Some(user_name) = obj
        .get("userName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return scim_error(400, "Bad Request", "SCIM User missing non-empty `userName`");
    };
    let external_id = obj
        .get("externalId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let display_name = obj
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let email = extract_primary_email(obj.get("emails"));
    let active = obj.get("active").and_then(parse_scim_bool).unwrap_or(true);
    let now_ms = now_unix_ms();

    enum PutOutcome {
        Updated(ScimUserRecord, bool, Vec<String>),
        NotFound,
        Ambiguous,
        Conflict,
        QuotaDenied(String),
    }

    let result = with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let idx = match ensure_or_find_scim_user_index(&mut state, user_id, now_ms) {
            ScimUserLookup::Found(idx) => idx,
            ScimUserLookup::NotFound => return Ok(PutOutcome::NotFound),
            ScimUserLookup::Ambiguous => return Ok(PutOutcome::Ambiguous),
        };
        let conflict = state
            .scim_users
            .iter()
            .enumerate()
            .any(|(i, u)| i != idx && u.user_name.eq_ignore_ascii_case(user_name));
        if conflict {
            return Ok(PutOutcome::Conflict);
        }
        let was_active = state.scim_users[idx].active;
        let current_id = state.scim_users[idx].id.clone();
        if active
            && !was_active
            && let Err(err) =
                check_seat_quota_for_activation(appliance_dir, &state, &current_id, now_ms)
        {
            return Ok(PutOutcome::QuotaDenied(err));
        }

        let updated = {
            let user = &mut state.scim_users[idx];
            user.user_name = user_name.to_owned();
            user.display_name = display_name;
            if external_id.is_some() {
                user.external_id = external_id;
            }
            user.email = email;
            user.active = active;
            user.updated_at_ms = now_ms;
            user.clone()
        };
        let expired_secrets = if !active {
            revoke_user_in_locked_state(appliance_dir, &mut state, &updated, now_ms)?
        } else {
            Vec::new()
        };
        save_iam_state(appliance_dir, &state)?;
        Ok(PutOutcome::Updated(updated, !active, expired_secrets))
    });

    match result {
        Ok(PutOutcome::Updated(updated, deactivated, expired_secrets)) => {
            delete_expired_secret_files(appliance_dir, &expired_secrets);
            let principal = format!("{}:{}", caller.identity, updated.id);
            let action = if deactivated {
                "grant-revoke"
            } else {
                "scim-user-replace"
            };
            let _ = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                action,
                "host-accepted",
            );
            HttpResponse::scim_json(200, "OK", &ScimUserView::from_record(&updated).to_json())
        }
        Ok(PutOutcome::NotFound) => scim_error(404, "Not Found", "user not found"),
        Ok(PutOutcome::Ambiguous) => scim_conflict(AMBIGUOUS_USER_DETAIL),
        Ok(PutOutcome::Conflict) => scim_conflict("another user already uses this userName"),
        Ok(PutOutcome::QuotaDenied(err)) => scim_error(403, "Forbidden", &err),
        Err(err) => scim_error(500, "Internal Server Error", &err),
    }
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
    let now_ms = now_unix_ms();

    enum PatchOutcome {
        Updated(ScimUserRecord, bool, Vec<String>),
        NotFound,
        Ambiguous,
        BadRequest(String),
        Conflict,
        QuotaDenied(String),
    }

    let result = with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let idx = match ensure_or_find_scim_user_index(&mut state, user_id, now_ms) {
            ScimUserLookup::Found(idx) => idx,
            ScimUserLookup::NotFound => return Ok(PatchOutcome::NotFound),
            ScimUserLookup::Ambiguous => return Ok(PatchOutcome::Ambiguous),
        };
        let was_active = state.scim_users[idx].active;
        let mut candidate = state.scim_users[idx].clone();
        let mut deactivated_in_patch = false;

        for op in ops {
            let Some(op_obj) = op.as_object() else {
                return Ok(PatchOutcome::BadRequest(
                    "SCIM operation must be a JSON object".to_owned(),
                ));
            };
            let op_name = op_obj
                .get("op")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let path = op_obj.get("path").and_then(Value::as_str).map(str::trim);
            let value = op_obj.get("value");
            if let Err(err) = apply_user_patch_op(&mut candidate, &op_name, path, value) {
                return Ok(PatchOutcome::BadRequest(err));
            }
            if !candidate.active {
                deactivated_in_patch = true;
            }
        }

        let conflict = state
            .scim_users
            .iter()
            .enumerate()
            .any(|(i, u)| i != idx && u.user_name.eq_ignore_ascii_case(&candidate.user_name));
        if conflict {
            return Ok(PatchOutcome::Conflict);
        }
        if candidate.active
            && !was_active
            && let Err(err) =
                check_seat_quota_for_activation(appliance_dir, &state, &candidate.id, now_ms)
        {
            return Ok(PatchOutcome::QuotaDenied(err));
        }

        candidate.updated_at_ms = now_ms;
        state.scim_users[idx] = candidate.clone();
        let expired_secrets = if !candidate.active {
            revoke_user_in_locked_state(appliance_dir, &mut state, &candidate, now_ms)?
        } else {
            Vec::new()
        };
        save_iam_state(appliance_dir, &state)?;
        Ok(PatchOutcome::Updated(
            candidate,
            deactivated_in_patch && !state.scim_users[idx].active,
            expired_secrets,
        ))
    });

    match result {
        Ok(PatchOutcome::Updated(updated, deactivated, expired_secrets)) => {
            delete_expired_secret_files(appliance_dir, &expired_secrets);
            let principal = format!("{}:{}", caller.identity, updated.id);
            let action = if deactivated {
                "grant-revoke"
            } else {
                "scim-user-patch"
            };
            let _ = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                action,
                "host-accepted",
            );
            HttpResponse::scim_json(200, "OK", &ScimUserView::from_record(&updated).to_json())
        }
        Ok(PatchOutcome::NotFound) => scim_error(404, "Not Found", "user not found"),
        Ok(PatchOutcome::Ambiguous) => scim_conflict(AMBIGUOUS_USER_DETAIL),
        Ok(PatchOutcome::BadRequest(msg)) => scim_error(400, "Bad Request", &msg),
        Ok(PatchOutcome::Conflict) => scim_conflict("another user already uses this userName"),
        Ok(PatchOutcome::QuotaDenied(err)) => scim_error(403, "Forbidden", &err),
        Err(err) => scim_error(500, "Internal Server Error", &err),
    }
}

fn handle_delete_user(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    user_id: &str,
) -> HttpResponse {
    let now_ms = now_unix_ms();

    enum DeleteOutcome {
        Deleted(String, Vec<String>),
        NotFound,
        Ambiguous,
    }

    let result = with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let idx = match ensure_or_find_scim_user_index(&mut state, user_id, now_ms) {
            ScimUserLookup::Found(idx) => idx,
            ScimUserLookup::NotFound => return Ok(DeleteOutcome::NotFound),
            ScimUserLookup::Ambiguous => return Ok(DeleteOutcome::Ambiguous),
        };
        let removed = state.scim_users.remove(idx);
        let expired_secrets =
            revoke_user_in_locked_state(appliance_dir, &mut state, &removed, now_ms)?;
        for grp in &mut state.scim_groups {
            grp.members.retain(|m| {
                m != &removed.id
                    && !m.eq_ignore_ascii_case(&removed.user_name)
                    && removed.external_id.as_deref().is_none_or(|ext| m != ext)
                    && removed
                        .email
                        .as_deref()
                        .is_none_or(|em| !m.eq_ignore_ascii_case(em))
            });
        }
        save_iam_state(appliance_dir, &state)?;
        Ok(DeleteOutcome::Deleted(removed.id, expired_secrets))
    });

    match result {
        Ok(DeleteOutcome::Deleted(removed_id, expired_secrets)) => {
            delete_expired_secret_files(appliance_dir, &expired_secrets);
            let principal = format!("{}:{removed_id}", caller.identity);
            if let Err(err) = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                "grant-revoke",
                "host-accepted",
            ) {
                return scim_error(500, "Internal Server Error", &err);
            }
            HttpResponse::no_content()
        }
        Ok(DeleteOutcome::NotFound) => scim_error(404, "Not Found", "user not found"),
        Ok(DeleteOutcome::Ambiguous) => scim_conflict(AMBIGUOUS_USER_DETAIL),
        Err(err) => scim_error(500, "Internal Server Error", &err),
    }
}
