//! Lightweight Draft 2020-12 JSON Schema validator for `format_doc` integration tests.

use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn matches_schema_pattern(pattern: &str, value: &str) -> bool {
    match pattern {
        "^(sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$" => {
            if let Some(rest) = value.strip_prefix("sha384:") {
                rest.len() == 96 && is_lower_hex(rest)
            } else if let Some(rest) = value.strip_prefix("sha512:") {
                rest.len() == 128 && is_lower_hex(rest)
            } else {
                false
            }
        }
        "^([0-9a-fA-F]{96}|[0-9a-fA-F]{128})$" => {
            (value.len() == 96 || value.len() == 128) && is_hex(value)
        }
        "^[0-9a-fA-F]{64}$" => value.len() == 64 && is_hex(value),
        "^([0-9a-fA-F]{64}|04[0-9a-fA-F]{128})$" => {
            (value.len() == 64 && is_hex(value))
                || (value.len() == 130 && value.starts_with("04") && is_hex(value))
        }
        "^[0-9a-fA-F]{96}$" => value.len() == 96 && is_hex(value),
        "^[0-9a-fA-F]+$" => !value.is_empty() && is_hex(value),
        "^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$" => {
            let parts: Vec<&str> = value.split('.').collect();
            parts.len() == 3
                && parts.iter().all(|p| {
                    !p.is_empty()
                        && p.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                })
        }
        "^[A-Za-z0-9+/=\\r\\n\\t ]+$" => {
            !value.is_empty()
                && value.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'+' | b'/' | b'=' | b'\r' | b'\n' | b'\t' | b' ')
                })
        }
        other => panic!("unsupported JSON Schema pattern in format_doc.rs validator: {other}"),
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    parse_with_options(
        input,
        ParseOptions {
            max_depth: 32,
            duplicate_keys: DuplicateKeyPolicy::Overwrite,
            surrogates: SurrogatePolicy::Reject,
            leading_zeros: LeadingZeroPolicy::Allow,
            numbers: NumberMode::IntU64OrI64,
        },
    )
    .map_err(|err| err.to_string())
}

fn json_type_name(val: &JsonValue) -> &'static str {
    match val {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "boolean",
        JsonValue::U64(_) | JsonValue::I64(_) => "integer",
        JsonValue::RawNumber(_) => "number",
        JsonValue::String(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

pub fn validate_against_schema(
    instance: &JsonValue,
    schema: &JsonValue,
    path: &str,
) -> Result<(), String> {
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: schema node must be an object"))?;

    if let Some(expected_type) = schema_obj.get("type") {
        let actual_type = json_type_name(instance);
        let type_ok = match expected_type {
            JsonValue::String(t) => t == actual_type,
            JsonValue::Array(ts) => ts.iter().any(|t| t.as_str() == Some(actual_type)),
            _ => return Err(format!("{path}: invalid schema 'type'")),
        };
        if !type_ok {
            return Err(format!(
                "{path}: expected type {expected_type:?}, got {actual_type}"
            ));
        }
    }

    if let Some(c) = schema_obj.get("const")
        && instance != c
    {
        return Err(format!("{path}: expected const {c:?}, got {instance:?}"));
    }

    if let Some(JsonValue::Array(variants)) = schema_obj.get("enum")
        && !variants.iter().any(|v| v == instance)
    {
        return Err(format!(
            "{path}: value {instance:?} not in enum {variants:?}"
        ));
    }

    match instance {
        JsonValue::String(s) => {
            if let Some(min_len) = schema_obj.get("minLength").and_then(JsonValue::as_u64)
                && (s.chars().count() as u64) < min_len
            {
                return Err(format!("{path}: string shorter than minLength {min_len}"));
            }
            if let Some(pattern) = schema_obj.get("pattern").and_then(JsonValue::as_str)
                && !matches_schema_pattern(pattern, s)
            {
                return Err(format!(
                    "{path}: string '{s}' does not match pattern '{pattern}'"
                ));
            }
        }
        JsonValue::U64(n) => {
            if let Some(min) = schema_obj.get("minimum").and_then(JsonValue::as_u64)
                && *n < min
            {
                return Err(format!("{path}: integer {n} < minimum {min}"));
            }
        }
        JsonValue::I64(n) => {
            if let Some(min) = schema_obj.get("minimum").and_then(JsonValue::as_u64)
                && (*n < 0 || (*n as u64) < min)
            {
                return Err(format!("{path}: integer {n} < minimum {min}"));
            }
        }
        JsonValue::Array(items) => {
            if let Some(min_items) = schema_obj.get("minItems").and_then(JsonValue::as_u64)
                && (items.len() as u64) < min_items
            {
                return Err(format!(
                    "{path}: array length {} < minItems {min_items}",
                    items.len()
                ));
            }
            if let Some(item_schema) = schema_obj.get("items") {
                for (i, item) in items.iter().enumerate() {
                    validate_against_schema(item, item_schema, &format!("{path}[{i}]"))?;
                }
            }
        }
        JsonValue::Object(map) => {
            if let Some(JsonValue::Array(reqs)) = schema_obj.get("required") {
                for req in reqs {
                    let key = req.as_str().expect("required entries must be strings");
                    if !map.contains_key(key) {
                        return Err(format!("{path}: missing required key '{key}'"));
                    }
                }
            }
            let props = schema_obj.get("properties").and_then(JsonValue::as_object);
            let disallow_extra = matches!(
                schema_obj.get("additionalProperties"),
                Some(JsonValue::Bool(false))
            );
            for (k, v) in map {
                if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                    validate_against_schema(v, prop_schema, &format!("{path}.{k}"))?;
                } else if disallow_extra {
                    return Err(format!("{path}: unexpected additional property '{k}'"));
                }
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::RawNumber(_) => {}
    }

    if let Some(not_schema) = schema_obj.get("not")
        && validate_against_schema(instance, not_schema, path).is_ok()
    {
        return Err(format!("{path}: instance matched forbidden 'not' schema"));
    }

    if let Some(JsonValue::Array(variants)) = schema_obj.get("oneOf") {
        let mut matched: usize = 0;
        for variant in variants {
            if validate_against_schema(instance, variant, path).is_ok() {
                matched = matched.saturating_add(1);
            }
        }
        if matched != 1 {
            return Err(format!(
                "{path}: expected exactly 1 matching 'oneOf' branch, got {matched}"
            ));
        }
    }

    Ok(())
}
