//! RFC 7644 SCIM 2.0 discovery payloads (`/scim/v2/ServiceProviderConfig`,
//! `/scim/v2/ResourceTypes`, and `/scim/v2/Schemas`).

use serde_json::{json, Value};

use super::iam_types::ScimUserRecord;

pub(super) const SCIM_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub(super) const SCIM_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub(super) const SCIM_LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub(super) const SCIM_PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub(super) const SCIM_ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const SCIM_SPC_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
const SCIM_RESOURCE_TYPE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
const SCIM_SCHEMA_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";

/// Maximum results per SCIM list page advertised in `ServiceProviderConfig`.
pub(super) const SCIM_MAX_FILTER_RESULTS: usize = 200;

/// Returns the RFC 7644 Section 4 `/ServiceProviderConfig` JSON document.
#[must_use]
pub(super) fn service_provider_config_json() -> Value {
    json!({
        "schemas": [SCIM_SPC_SCHEMA],
        "documentationUri": "https://datatracker.ietf.org/doc/html/rfc7644",
        "patch": {
            "supported": true
        },
        "bulk": {
            "supported": false,
            "maxOperations": 0,
            "maxPayloadSize": 0
        },
        "filter": {
            "supported": true,
            "maxResults": SCIM_MAX_FILTER_RESULTS
        },
        "changePassword": {
            "supported": false
        },
        "sort": {
            "supported": false
        },
        "etag": {
            "supported": false
        },
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Authentication scheme using the OAuth Bearer Token Standard",
                "specUri": "https://datatracker.ietf.org/doc/html/rfc6750",
                "primary": true
            }
        ],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": "/scim/v2/ServiceProviderConfig"
        }
    })
}

/// Returns the RFC 7644 Section 4 `User` ResourceType metadata.
#[must_use]
pub(super) fn user_resource_type_json() -> Value {
    json!({
        "schemas": [SCIM_RESOURCE_TYPE_SCHEMA],
        "id": "User",
        "name": "User",
        "endpoint": "/Users",
        "description": "User Account",
        "schema": SCIM_USER_SCHEMA,
        "meta": {
            "resourceType": "ResourceType",
            "location": "/scim/v2/ResourceTypes/User"
        }
    })
}

/// Returns the RFC 7644 Section 4 `Group` ResourceType metadata.
#[must_use]
pub(super) fn group_resource_type_json() -> Value {
    json!({
        "schemas": [SCIM_RESOURCE_TYPE_SCHEMA],
        "id": "Group",
        "name": "Group",
        "endpoint": "/Groups",
        "description": "Group",
        "schema": SCIM_GROUP_SCHEMA,
        "meta": {
            "resourceType": "ResourceType",
            "location": "/scim/v2/ResourceTypes/Group"
        }
    })
}

/// Returns the RFC 7644 `/ResourceTypes` `ListResponse`.
#[must_use]
pub(super) fn resource_types_list_json() -> Value {
    let resources = vec![user_resource_type_json(), group_resource_type_json()];
    json!({
        "schemas": [SCIM_LIST_SCHEMA],
        "totalResults": resources.len(),
        "startIndex": 1,
        "itemsPerPage": resources.len(),
        "Resources": resources
    })
}

/// Returns the RFC 7643 core `User` Schema definition.
#[must_use]
pub(super) fn user_schema_json() -> Value {
    json!({
        "schemas": [SCIM_SCHEMA_SCHEMA],
        "id": SCIM_USER_SCHEMA,
        "name": "User",
        "description": "User Account",
        "attributes": [
            {
                "name": "userName",
                "type": "string",
                "multiValued": false,
                "required": true,
                "caseExact": false,
                "mutability": "readWrite",
                "returned": "default",
                "uniqueness": "server"
            },
            {
                "name": "displayName",
                "type": "string",
                "multiValued": false,
                "required": false,
                "caseExact": false,
                "mutability": "readWrite",
                "returned": "default",
                "uniqueness": "none"
            },
            {
                "name": "active",
                "type": "boolean",
                "multiValued": false,
                "required": false,
                "mutability": "readWrite",
                "returned": "default"
            },
            {
                "name": "emails",
                "type": "complex",
                "multiValued": true,
                "required": false,
                "mutability": "readWrite",
                "returned": "default",
                "subAttributes": [
                    {
                        "name": "value",
                        "type": "string",
                        "multiValued": false,
                        "required": false,
                        "caseExact": false,
                        "mutability": "readWrite",
                        "returned": "default",
                        "uniqueness": "none"
                    },
                    {
                        "name": "primary",
                        "type": "boolean",
                        "multiValued": false,
                        "required": false,
                        "mutability": "readWrite",
                        "returned": "default"
                    },
                    {
                        "name": "type",
                        "type": "string",
                        "multiValued": false,
                        "required": false,
                        "caseExact": false,
                        "mutability": "readWrite",
                        "returned": "default",
                        "uniqueness": "none"
                    }
                ]
            }
        ],
        "meta": {
            "resourceType": "Schema",
            "location": format!("/scim/v2/Schemas/{SCIM_USER_SCHEMA}")
        }
    })
}

/// Returns the RFC 7643 core `Group` Schema definition.
#[must_use]
pub(super) fn group_schema_json() -> Value {
    json!({
        "schemas": [SCIM_SCHEMA_SCHEMA],
        "id": SCIM_GROUP_SCHEMA,
        "name": "Group",
        "description": "Group",
        "attributes": [
            {
                "name": "displayName",
                "type": "string",
                "multiValued": false,
                "required": true,
                "caseExact": false,
                "mutability": "readWrite",
                "returned": "default",
                "uniqueness": "none"
            },
            {
                "name": "members",
                "type": "complex",
                "multiValued": true,
                "required": false,
                "mutability": "readWrite",
                "returned": "default",
                "subAttributes": [
                    {
                        "name": "value",
                        "type": "string",
                        "multiValued": false,
                        "required": false,
                        "caseExact": false,
                        "mutability": "immutable",
                        "returned": "default",
                        "uniqueness": "none"
                    },
                    {
                        "name": "$ref",
                        "type": "reference",
                        "multiValued": false,
                        "required": false,
                        "caseExact": false,
                        "mutability": "immutable",
                        "returned": "default",
                        "uniqueness": "none"
                    },
                    {
                        "name": "display",
                        "type": "string",
                        "multiValued": false,
                        "required": false,
                        "caseExact": false,
                        "mutability": "immutable",
                        "returned": "default",
                        "uniqueness": "none"
                    }
                ]
            }
        ],
        "meta": {
            "resourceType": "Schema",
            "location": format!("/scim/v2/Schemas/{SCIM_GROUP_SCHEMA}")
        }
    })
}

/// Returns the RFC 7644 `/Schemas` `ListResponse`.
#[must_use]
pub(super) fn schemas_list_json() -> Value {
    let resources = vec![user_schema_json(), group_schema_json()];
    json!({
        "schemas": [SCIM_LIST_SCHEMA],
        "totalResults": resources.len(),
        "startIndex": 1,
        "itemsPerPage": resources.len(),
        "Resources": resources
    })
}

pub(super) struct ScimQueryParams {
    pub(super) filter: Option<(String, String)>,
    pub(super) start_index: usize,
    pub(super) count: Option<usize>,
}

pub(super) fn paginate_resources(
    resources: Vec<Value>,
    start_index: usize,
    count: Option<usize>,
) -> (usize, usize, Vec<Value>) {
    let total_results = resources.len();
    let clamped_start = start_index.max(1);
    let zero_based = clamped_start - 1;
    let page_limit = count
        .unwrap_or(SCIM_MAX_FILTER_RESULTS)
        .min(SCIM_MAX_FILTER_RESULTS);
    let page = if zero_based >= total_results || page_limit == 0 {
        Vec::new()
    } else {
        resources
            .into_iter()
            .skip(zero_based)
            .take(page_limit)
            .collect()
    };
    (total_results, clamped_start, page)
}

pub(super) fn parse_scim_query(query: Option<&str>) -> Result<ScimQueryParams, String> {
    let mut filter_raw: Option<String> = None;
    let mut start_index: usize = 1;
    let mut count: Option<usize> = None;

    if let Some(q) = query {
        for pair in q.split('&').filter(|p| !p.is_empty()) {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k {
                "filter" => filter_raw = Some(percent_decode(v)?),
                "startIndex" => {
                    let parsed = v
                        .parse::<isize>()
                        .map_err(|_| "invalid SCIM startIndex parameter".to_owned())?;
                    start_index = parsed.max(1) as usize;
                }
                "count" => {
                    let parsed = v
                        .parse::<isize>()
                        .map_err(|_| "invalid SCIM count parameter".to_owned())?;
                    count = Some(parsed.max(0) as usize);
                }
                _ => {}
            }
        }
    }

    let filter = match filter_raw {
        None => None,
        Some(raw) => {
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
            let value = if let Some(unquoted) =
                val_raw.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
            {
                unquoted.to_owned()
            } else if val_raw.eq_ignore_ascii_case("true") || val_raw.eq_ignore_ascii_case("false")
            {
                val_raw.to_ascii_lowercase()
            } else {
                return Err("SCIM filter value must be double-quoted or boolean".to_owned());
            };
            Some((attr, value))
        }
    };

    Ok(ScimQueryParams {
        filter,
        start_index,
        count,
    })
}

pub(super) fn percent_decode(input: &str) -> Result<String, String> {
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

pub(super) fn percent_encode(input: &str) -> String {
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

pub(super) fn extract_primary_email(val: Option<&Value>) -> Option<String> {
    let arr = val?.as_array()?;
    let mut first: Option<String> = None;
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(em) = obj
            .get("value")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if obj.get("primary").and_then(Value::as_bool) == Some(true) {
            return Some(em.to_owned());
        }
        if first.is_none() {
            first = Some(em.to_owned());
        }
    }
    first
}

pub(super) fn parse_scim_bool(val: &Value) -> Option<bool> {
    match val {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

pub(super) fn apply_user_patch_op(
    user: &mut ScimUserRecord,
    op_name: &str,
    path: Option<&str>,
    value: Option<&Value>,
) -> Result<(), String> {
    match op_name {
        "add" | "replace" => match path {
            Some(p) if p.eq_ignore_ascii_case("active") => {
                let b = value
                    .and_then(parse_scim_bool)
                    .ok_or_else(|| "SCIM `active` attribute must be boolean".to_owned())?;
                user.active = b;
                Ok(())
            }
            Some(p) if p.eq_ignore_ascii_case("username") => {
                let s = value
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "SCIM `userName` must be a non-empty string".to_owned())?;
                user.user_name = s.to_owned();
                Ok(())
            }
            Some(p)
                if p.eq_ignore_ascii_case("displayname")
                    || p.eq_ignore_ascii_case("name.formatted") =>
            {
                user.display_name = value
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                Ok(())
            }
            Some(p) if p.eq_ignore_ascii_case("externalid") => {
                user.external_id = value
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                Ok(())
            }
            Some(p) if p.eq_ignore_ascii_case("emails") => {
                user.email = extract_primary_email(value);
                Ok(())
            }
            Some(p) if is_email_value_path(p) => {
                let s = value
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "SCIM email value must be a non-empty string".to_owned())?;
                user.email = Some(s.to_owned());
                Ok(())
            }
            None => {
                let Some(val_obj) = value.and_then(Value::as_object) else {
                    return Err("pathless SCIM PatchOp requires a JSON object value".to_owned());
                };
                if val_obj.is_empty() {
                    return Err("pathless SCIM PatchOp value must not be empty".to_owned());
                }
                for (k, v) in val_obj {
                    apply_user_patch_op(user, op_name, Some(k.as_str()), Some(v))?;
                }
                Ok(())
            }
            Some(other) => Err(format!("unsupported SCIM user PATCH path `{other}`")),
        },
        "remove" => match path {
            Some(p) if p.eq_ignore_ascii_case("displayname") => {
                user.display_name = None;
                Ok(())
            }
            Some(p) if p.eq_ignore_ascii_case("externalid") => {
                user.external_id = None;
                Ok(())
            }
            Some(p) if p.eq_ignore_ascii_case("emails") || is_email_value_path(p) => {
                user.email = None;
                Ok(())
            }
            Some(other) => Err(format!("unsupported SCIM user remove path `{other}`")),
            None => Err("SCIM remove operation requires a `path`".to_owned()),
        },
        other => Err(format!("unsupported SCIM PatchOp `{other}`")),
    }
}

fn is_email_value_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == "emails.value" || (lower.starts_with("emails[") && lower.ends_with("].value"))
}

#[derive(Debug, Clone)]
pub(super) struct ScimUserView {
    pub(super) id: String,
    pub(super) external_id: Option<String>,
    pub(super) user_name: String,
    pub(super) display_name: Option<String>,
    pub(super) email: Option<String>,
    pub(super) active: bool,
}

impl ScimUserView {
    pub(super) fn from_record(rec: &ScimUserRecord) -> Self {
        Self {
            id: rec.id.clone(),
            external_id: rec.external_id.clone(),
            user_name: rec.user_name.clone(),
            display_name: rec.display_name.clone(),
            email: rec.email.clone(),
            active: rec.active,
        }
    }

    pub(super) fn to_json(&self) -> Value {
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
