//! SCIM 2.0 `/scim/v2/Groups` and `/scim/v2/Groups/{id}` CRUD handlers.

use std::collections::HashSet;
use std::path::Path;

use serde_json::{json, Value};

use super::admin_api::{
    append_appliance_governance_event, append_appliance_governance_event_with_state,
    AuthenticatedCaller, HttpResponse,
};
use super::iam::{load_iam_state, save_iam_state, with_iam_state_lock};
use super::iam_types::ScimGroupRecord;
use super::random_bytes;
use super::scim_api::{
    paginate_resources, parse_scim_query, percent_encode, scim_conflict, scim_error,
};
use super::scim_discovery::{SCIM_GROUP_SCHEMA, SCIM_LIST_SCHEMA, SCIM_PATCH_SCHEMA};

fn group_to_scim_json(group: &ScimGroupRecord) -> Value {
    let members: Vec<Value> = group
        .members
        .iter()
        .map(|member_id| {
            json!({
                "value": member_id,
                "$ref": format!("/scim/v2/Users/{}", percent_encode(member_id)),
            })
        })
        .collect();
    let mut obj = serde_json::Map::new();
    obj.insert("schemas".to_owned(), json!([SCIM_GROUP_SCHEMA]));
    obj.insert("id".to_owned(), Value::String(group.id.clone()));
    if let Some(ext) = &group.external_id {
        obj.insert("externalId".to_owned(), Value::String(ext.clone()));
    }
    obj.insert(
        "displayName".to_owned(),
        Value::String(group.display_name.clone()),
    );
    obj.insert("members".to_owned(), Value::Array(members));
    obj.insert(
        "meta".to_owned(),
        json!({
            "resourceType": "Group",
            "location": format!("/scim/v2/Groups/{}", percent_encode(&group.id)),
        }),
    );
    Value::Object(obj)
}

pub(super) fn extract_member_ids(val: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = match v {
        Value::Array(arr) => arr,
        Value::Object(obj) => {
            if let Some(id) = obj
                .get("value")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Ok(vec![id.to_owned()]);
            }
            return Err("SCIM group member object missing non-empty `value`".to_owned());
        }
        Value::String(s) if !s.trim().is_empty() => return Ok(vec![s.trim().to_owned()]),
        _ => return Err("SCIM group `members` must be an array of member objects".to_owned()),
    };
    let mut seen: HashSet<&str> = HashSet::with_capacity(arr.len());
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let id = match item {
            Value::Object(obj) => obj
                .get("value")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "SCIM group member missing non-empty `value`".to_owned())?,
            Value::String(s) if !s.trim().is_empty() => s.trim(),
            _ => return Err("SCIM group member entry must be an object with `value`".to_owned()),
        };
        if seen.insert(id) {
            out.push(id.to_owned());
        }
    }
    Ok(out)
}

pub(super) fn handle_list_groups(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    query: Option<&str>,
) -> HttpResponse {
    let parsed_q = match parse_scim_query(query) {
        Ok(q) => q,
        Err(err) => return scim_error(400, "Bad Request", &err),
    };
    let now_ms = crate::license::current_time_ms();
    let state = match load_iam_state(appliance_dir) {
        Ok(s) => s,
        Err(err) => return scim_error(500, "Internal Server Error", &err),
    };
    let filtered: Vec<Value> = state
        .scim_groups
        .iter()
        .filter(|g| match &parsed_q.filter {
            None => true,
            Some((attr, val)) => match attr.as_str() {
                "displayname" => g.display_name.eq_ignore_ascii_case(val),
                "id" => g.id == *val,
                "externalid" => g.external_id.as_deref().is_some_and(|ext| ext == val),
                _ => false,
            },
        })
        .map(group_to_scim_json)
        .collect();
    let (total_results, start_index, page) =
        paginate_resources(filtered, parsed_q.start_index, parsed_q.count);

    let _ = append_appliance_governance_event_with_state(
        appliance_dir,
        &state,
        now_ms,
        &caller.identity,
        "scim-group-list",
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

pub(super) fn handle_get_group(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    group_id: &str,
) -> HttpResponse {
    let now_ms = crate::license::current_time_ms();
    let state = match load_iam_state(appliance_dir) {
        Ok(s) => s,
        Err(err) => return scim_error(500, "Internal Server Error", &err),
    };
    let Some(group) = state.scim_groups.iter().find(|g| {
        g.id == group_id
            || g.display_name.eq_ignore_ascii_case(group_id)
            || g.external_id.as_deref().is_some_and(|ext| ext == group_id)
    }) else {
        return scim_error(404, "Not Found", "group not found");
    };
    let _ = append_appliance_governance_event_with_state(
        appliance_dir,
        &state,
        now_ms,
        &caller.identity,
        "scim-group-get",
        "host-accepted",
    );
    HttpResponse::scim_json(200, "OK", &group_to_scim_json(group))
}

pub(super) fn handle_create_group(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    body: &[u8],
) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return scim_error(400, "Bad Request", &format!("invalid JSON body: {err}")),
    };
    let Some(obj) = parsed.as_object() else {
        return scim_error(400, "Bad Request", "SCIM Group body must be a JSON object");
    };
    let Some(display_name) = obj
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return scim_error(
            400,
            "Bad Request",
            "SCIM Group missing non-empty `displayName`",
        );
    };
    let external_id = obj
        .get("externalId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let members = match extract_member_ids(obj.get("members")) {
        Ok(m) => m,
        Err(err) => return scim_error(400, "Bad Request", &err),
    };
    let id = match obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => explicit.to_owned(),
        None => match random_bytes::<16>() {
            Ok(bytes) => format!("grp-{}", hex::encode(bytes)),
            Err(err) => return scim_error(500, "Internal Server Error", &err),
        },
    };
    let now_ms = crate::license::current_time_ms();
    let record = ScimGroupRecord {
        id: id.clone(),
        external_id: external_id.clone(),
        display_name: display_name.to_owned(),
        members,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };

    let result = with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let duplicate = state.scim_groups.iter().any(|g| {
            g.id == record.id
                || g.display_name.eq_ignore_ascii_case(&record.display_name)
                || (record.external_id.is_some() && g.external_id == record.external_id)
        });
        if duplicate {
            return Ok(None);
        }
        state.scim_groups.push(record.clone());
        save_iam_state(appliance_dir, &state)?;
        Ok(Some(record))
    });

    match result {
        Ok(Some(created)) => {
            let principal = format!("{}:{}", caller.identity, created.id);
            let _ = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                "scim-group-create",
                "host-accepted",
            );
            HttpResponse::scim_json(201, "Created", &group_to_scim_json(&created))
        }
        Ok(None) => scim_conflict("group with this id, displayName, or externalId already exists"),
        Err(err) => scim_error(500, "Internal Server Error", &err),
    }
}

pub(super) fn handle_replace_group(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    group_id: &str,
    body: &[u8],
) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return scim_error(400, "Bad Request", &format!("invalid JSON body: {err}")),
    };
    let Some(obj) = parsed.as_object() else {
        return scim_error(400, "Bad Request", "SCIM Group body must be a JSON object");
    };
    let Some(display_name) = obj
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return scim_error(
            400,
            "Bad Request",
            "SCIM Group missing non-empty `displayName`",
        );
    };
    let external_id = obj
        .get("externalId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let members = match extract_member_ids(obj.get("members")) {
        Ok(m) => m,
        Err(err) => return scim_error(400, "Bad Request", &err),
    };
    let now_ms = crate::license::current_time_ms();

    enum PutOutcome {
        Updated(ScimGroupRecord),
        NotFound,
        Conflict,
    }

    let result = with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let Some(idx) = state
            .scim_groups
            .iter()
            .position(|g| g.id == group_id || g.display_name.eq_ignore_ascii_case(group_id))
        else {
            return Ok(PutOutcome::NotFound);
        };
        let conflict = state
            .scim_groups
            .iter()
            .enumerate()
            .any(|(i, g)| i != idx && g.display_name.eq_ignore_ascii_case(display_name));
        if conflict {
            return Ok(PutOutcome::Conflict);
        }
        let grp = &mut state.scim_groups[idx];
        grp.display_name = display_name.to_owned();
        if external_id.is_some() {
            grp.external_id = external_id;
        }
        grp.members = members;
        grp.updated_at_ms = now_ms;
        let updated = grp.clone();
        save_iam_state(appliance_dir, &state)?;
        Ok(PutOutcome::Updated(updated))
    });

    match result {
        Ok(PutOutcome::Updated(updated)) => {
            let principal = format!("{}:{}", caller.identity, updated.id);
            let _ = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                "scim-group-replace",
                "host-accepted",
            );
            HttpResponse::scim_json(200, "OK", &group_to_scim_json(&updated))
        }
        Ok(PutOutcome::NotFound) => scim_error(404, "Not Found", "group not found"),
        Ok(PutOutcome::Conflict) => scim_conflict("another group already uses this displayName"),
        Err(err) => scim_error(500, "Internal Server Error", &err),
    }
}

pub(super) fn handle_patch_group(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    group_id: &str,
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
    let parsed_ops = match parse_group_patch_ops(ops) {
        Ok(parsed_ops) => parsed_ops,
        Err(err) => return scim_error(400, "Bad Request", &err),
    };
    let now_ms = crate::license::current_time_ms();

    enum PatchOutcome {
        Updated(ScimGroupRecord),
        NotFound,
    }

    let result = with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let Some(idx) = state
            .scim_groups
            .iter()
            .position(|g| g.id == group_id || g.display_name.eq_ignore_ascii_case(group_id))
        else {
            return Ok(PatchOutcome::NotFound);
        };
        let mut group = state.scim_groups[idx].clone();
        for op in parsed_ops {
            apply_parsed_group_patch_op(&mut group, op);
        }
        group.updated_at_ms = now_ms;
        state.scim_groups[idx] = group.clone();
        save_iam_state(appliance_dir, &state)?;
        Ok(PatchOutcome::Updated(group))
    });

    match result {
        Ok(PatchOutcome::Updated(updated)) => {
            let principal = format!("{}:{}", caller.identity, updated.id);
            let _ = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                "scim-group-patch",
                "host-accepted",
            );
            HttpResponse::scim_json(200, "OK", &group_to_scim_json(&updated))
        }
        Ok(PatchOutcome::NotFound) => scim_error(404, "Not Found", "group not found"),
        Err(err) => scim_error(500, "Internal Server Error", &err),
    }
}

pub(super) enum ParsedGroupPatchOp {
    AddMembers(Vec<String>),
    AddPathless {
        members: Vec<String>,
        display_name: Option<String>,
    },
    ReplaceMembers(Vec<String>),
    ReplacePathless {
        display_name: Option<String>,
        external_id: Option<Option<String>>,
        members: Option<Vec<String>>,
    },
    SetDisplayName(String),
    SetExternalId(Option<String>),
    RemoveMembers(Vec<String>),
    ClearMembers,
    RemoveFilteredMember(String),
}

pub(super) fn parse_group_patch_ops(ops: &[Value]) -> Result<Vec<ParsedGroupPatchOp>, String> {
    let mut parsed = Vec::with_capacity(ops.len());
    for op in ops {
        let Some(op_obj) = op.as_object() else {
            return Err("SCIM operation must be a JSON object".to_owned());
        };
        let op_name = op_obj
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let path = op_obj.get("path").and_then(Value::as_str).map(str::trim);
        let value = op_obj.get("value");
        parsed.push(parse_group_patch_op_parts(&op_name, path, value)?);
    }
    Ok(parsed)
}

fn parse_group_patch_op_parts(
    op_name: &str,
    path: Option<&str>,
    value: Option<&Value>,
) -> Result<ParsedGroupPatchOp, String> {
    match op_name {
        "add" => match path {
            Some(p) if p.eq_ignore_ascii_case("members") => {
                Ok(ParsedGroupPatchOp::AddMembers(extract_member_ids(value)?))
            }
            Some(p) if p.eq_ignore_ascii_case("displayname") => {
                let s = value
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "displayName must be a non-empty string".to_owned())?;
                Ok(ParsedGroupPatchOp::SetDisplayName(s.to_owned()))
            }
            Some(p) if p.eq_ignore_ascii_case("externalid") => {
                let external_id = value
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                Ok(ParsedGroupPatchOp::SetExternalId(external_id))
            }
            None => {
                let Some(obj) = value.and_then(Value::as_object) else {
                    return Err("pathless SCIM group PatchOp requires an object value".to_owned());
                };
                let members = if let Some(m_val) = obj.get("members") {
                    extract_member_ids(Some(m_val))?
                } else {
                    Vec::new()
                };
                let display_name = obj
                    .get("displayName")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                Ok(ParsedGroupPatchOp::AddPathless {
                    members,
                    display_name,
                })
            }
            Some(other) => Err(format!("unsupported SCIM group PATCH path `{other}`")),
        },
        "replace" => match path {
            Some(p) if p.eq_ignore_ascii_case("members") => Ok(ParsedGroupPatchOp::ReplaceMembers(
                extract_member_ids(value)?,
            )),
            Some(p) if p.eq_ignore_ascii_case("displayname") => {
                let s = value
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "displayName must be a non-empty string".to_owned())?;
                Ok(ParsedGroupPatchOp::SetDisplayName(s.to_owned()))
            }
            Some(p) if p.eq_ignore_ascii_case("externalid") => {
                let external_id = value
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                Ok(ParsedGroupPatchOp::SetExternalId(external_id))
            }
            None => {
                let Some(obj) = value.and_then(Value::as_object) else {
                    return Err("pathless SCIM group PatchOp requires an object value".to_owned());
                };
                let display_name = obj
                    .get("displayName")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let external_id = obj.get("externalId").and_then(Value::as_str).map(|ext| {
                    let trimmed = ext.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_owned())
                    }
                });
                let members = if let Some(m_val) = obj.get("members") {
                    Some(extract_member_ids(Some(m_val))?)
                } else {
                    None
                };
                Ok(ParsedGroupPatchOp::ReplacePathless {
                    display_name,
                    external_id,
                    members,
                })
            }
            Some(other) => Err(format!("unsupported SCIM group PATCH path `{other}`")),
        },
        "remove" => match path {
            Some(p) if p.eq_ignore_ascii_case("members") => {
                if let Some(v) = value {
                    Ok(ParsedGroupPatchOp::RemoveMembers(extract_member_ids(
                        Some(v),
                    )?))
                } else {
                    Ok(ParsedGroupPatchOp::ClearMembers)
                }
            }
            Some(p) if let Some(target_member) = parse_members_filter_path(p) => {
                Ok(ParsedGroupPatchOp::RemoveFilteredMember(target_member))
            }
            Some(p) if p.eq_ignore_ascii_case("externalid") => {
                Ok(ParsedGroupPatchOp::SetExternalId(None))
            }
            Some(other) => Err(format!("unsupported SCIM group remove path `{other}`")),
            None => Err("SCIM group remove operation requires a `path`".to_owned()),
        },
        other => Err(format!("unsupported SCIM PatchOp `{other}`")),
    }
}

fn append_unique_members(target: &mut Vec<String>, additions: Vec<String>) {
    if additions.is_empty() {
        return;
    }
    if target.is_empty() {
        *target = additions;
        return;
    }
    let existing: HashSet<&str> = target.iter().map(String::as_str).collect();
    let mut to_append = Vec::new();
    for member in additions {
        if !existing.contains(member.as_str()) {
            to_append.push(member);
        }
    }
    drop(existing);
    target.extend(to_append);
}

fn remove_members(target: &mut Vec<String>, to_remove: &[String]) {
    if target.is_empty() || to_remove.is_empty() {
        return;
    }
    let remove_set: HashSet<&str> = to_remove.iter().map(String::as_str).collect();
    target.retain(|member| !remove_set.contains(member.as_str()));
}

fn apply_parsed_group_patch_op(group: &mut ScimGroupRecord, op: ParsedGroupPatchOp) {
    match op {
        ParsedGroupPatchOp::AddMembers(members) => {
            append_unique_members(&mut group.members, members);
        }
        ParsedGroupPatchOp::AddPathless {
            members,
            display_name,
        } => {
            append_unique_members(&mut group.members, members);
            if let Some(dn) = display_name {
                group.display_name = dn;
            }
        }
        ParsedGroupPatchOp::ReplaceMembers(members) => {
            group.members = members;
        }
        ParsedGroupPatchOp::ReplacePathless {
            display_name,
            external_id,
            members,
        } => {
            if let Some(dn) = display_name {
                group.display_name = dn;
            }
            if let Some(ext) = external_id {
                group.external_id = ext;
            }
            if let Some(m) = members {
                group.members = m;
            }
        }
        ParsedGroupPatchOp::SetDisplayName(dn) => {
            group.display_name = dn;
        }
        ParsedGroupPatchOp::SetExternalId(ext) => {
            group.external_id = ext;
        }
        ParsedGroupPatchOp::RemoveMembers(to_remove) => {
            remove_members(&mut group.members, &to_remove);
        }
        ParsedGroupPatchOp::ClearMembers => {
            group.members.clear();
        }
        ParsedGroupPatchOp::RemoveFilteredMember(target_member) => {
            group.members.retain(|m| m != &target_member);
        }
    }
}

#[cfg(test)]
pub(super) fn apply_group_patch_op(
    group: &mut ScimGroupRecord,
    op_name: &str,
    path: Option<&str>,
    value: Option<&Value>,
) -> Result<(), String> {
    let parsed = parse_group_patch_op_parts(op_name, path, value)?;
    apply_parsed_group_patch_op(group, parsed);
    Ok(())
}

/// Parses `members[value eq "<id>"]` filter paths emitted by Okta and Microsoft Entra ID.
fn parse_members_filter_path(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    if !lower.starts_with("members[") || !path.ends_with(']') {
        return None;
    }
    let inner = &path[8..path.len() - 1];
    let mut parts = inner.trim().splitn(3, ' ');
    let attr = parts.next()?;
    let op = parts.next()?;
    let val_raw = parts.next()?.trim();
    if !attr.eq_ignore_ascii_case("value") || !op.eq_ignore_ascii_case("eq") {
        return None;
    }
    val_raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            val_raw
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .map(ToOwned::to_owned)
}

pub(super) fn handle_delete_group(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    group_id: &str,
) -> HttpResponse {
    let now_ms = crate::license::current_time_ms();
    let result = with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let Some(idx) = state
            .scim_groups
            .iter()
            .position(|g| g.id == group_id || g.display_name.eq_ignore_ascii_case(group_id))
        else {
            return Ok(None);
        };
        let removed = state.scim_groups.remove(idx);
        save_iam_state(appliance_dir, &state)?;
        Ok(Some(removed.id))
    });
    match result {
        Ok(Some(removed_id)) => {
            let principal = format!("{}:{removed_id}", caller.identity);
            let _ = append_appliance_governance_event(
                appliance_dir,
                now_ms,
                &principal,
                "scim-group-delete",
                "host-accepted",
            );
            HttpResponse::no_content()
        }
        Ok(None) => scim_error(404, "Not Found", "group not found"),
        Err(err) => scim_error(500, "Internal Server Error", &err),
    }
}
