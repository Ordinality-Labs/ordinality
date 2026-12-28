//! Test-only in-process Draft 2020-12 JSON Schema validator for artifact schemas
//! under `artifacts/*/*.schema.json`.
//!
//! Operates directly on `&serde_json::Value` with zero third-party regex or JSON
//! Schema dependencies and without spawning `python3`.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{Map, Number, Value};

const DRAFT_2020_12_SCHEMA_URI: &str = "https://json-schema.org/draft/2020-12/schema";
const MAX_VALIDATION_DEPTH: usize = 64;

const SUPPORTED_DRAFT_2020_12_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "$defs",
    "$comment",
    "title",
    "description",
    "default",
    "deprecated",
    "readOnly",
    "writeOnly",
    "examples",
    "$ref",
    "type",
    "const",
    "enum",
    "maximum",
    "exclusiveMaximum",
    "minimum",
    "exclusiveMinimum",
    "maxLength",
    "minLength",
    "pattern",
    "items",
    "maxItems",
    "minItems",
    "uniqueItems",
    "properties",
    "additionalProperties",
    "propertyNames",
    "required",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
];

const UNSUPPORTED_DRAFT_2020_12_KEYWORDS: &[&str] = &[
    "$anchor",
    "$dynamicRef",
    "$dynamicAnchor",
    "$vocabulary",
    "multipleOf",
    "format",
    "prefixItems",
    "contains",
    "maxContains",
    "minContains",
    "patternProperties",
    "dependentRequired",
    "dependentSchemas",
    "maxProperties",
    "minProperties",
    "if",
    "then",
    "else",
    "unevaluatedItems",
    "unevaluatedProperties",
];

const VALID_JSON_TYPES: &[&str] = &[
    "object", "array", "string", "integer", "number", "boolean", "null",
];

mod pattern;

use pattern::AnchoredAsciiPattern;

fn is_json_integer(n: &Number) -> bool {
    n.is_i64()
        || n.is_u64()
        || n.as_f64()
            .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
}

fn number_as_i128(n: &Number) -> Option<i128> {
    n.as_i64()
        .map(i128::from)
        .or_else(|| n.as_u64().map(i128::from))
}

fn number_as_finite_f64(n: &Number) -> Option<f64> {
    n.as_f64().filter(|f| f.is_finite())
}

fn as_nonneg_int(val: &Value) -> Option<u64> {
    match val {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok())),
        _ => None,
    }
}

fn value_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if is_json_integer(n) => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn numbers_equal(a: &Number, b: &Number) -> bool {
    match (number_as_i128(a), number_as_i128(b)) {
        (Some(ai), Some(bi)) => ai == bi,
        _ => matches!(
            (number_as_finite_f64(a), number_as_finite_f64(b)),
            (Some(af), Some(bf)) if af == bf
        ),
    }
}

fn json_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::Number(a), Value::Number(b)) => numbers_equal(a, b),
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| json_equal(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|other| json_equal(v, other)))
        }
        _ => false,
    }
}

fn matches_type(value: &Value, expected: &str) -> Result<bool, String> {
    match expected {
        "object" => Ok(value.is_object()),
        "array" => Ok(value.is_array()),
        "string" => Ok(value.is_string()),
        "integer" => Ok(matches!(value, Value::Number(n) if is_json_integer(n))),
        "number" => Ok(matches!(
            value,
            Value::Number(n) if number_as_i128(n).is_some() || number_as_finite_f64(n).is_some()
        )),
        "boolean" => Ok(value.is_boolean()),
        "null" => Ok(value.is_null()),
        other => Err(format!("unsupported JSON Schema type: '{other}'")),
    }
}

fn compare_numbers(left: &Number, right: &Number) -> Result<Ordering, String> {
    if let (Some(a), Some(b)) = (number_as_i128(left), number_as_i128(right)) {
        return Ok(a.cmp(&b));
    }
    let a = number_as_finite_f64(left).ok_or_else(|| "non-finite number".to_owned())?;
    let b = number_as_finite_f64(right).ok_or_else(|| "non-finite number".to_owned())?;
    a.partial_cmp(&b)
        .ok_or_else(|| "non-comparable number".to_owned())
}

fn resolve_pointer<'a>(root: &'a Value, ref_str: &str) -> Result<&'a Value, String> {
    if ref_str == "#" {
        return Ok(root);
    }
    let Some(rest) = ref_str.strip_prefix("#/") else {
        return Err(format!("unsupported non-local $ref: '{ref_str}'"));
    };
    let mut current = root;
    for raw_token in rest.split('/') {
        let token = raw_token.replace("~1", "/").replace("~0", "~");
        current = match current {
            Value::Object(map) => map
                .get(&token)
                .ok_or_else(|| format!("unresolvable $ref pointer '{ref_str}'"))?,
            Value::Array(arr) => {
                let idx = token
                    .parse::<usize>()
                    .map_err(|_| format!("unresolvable $ref pointer '{ref_str}'"))?;
                arr.get(idx)
                    .ok_or_else(|| format!("unresolvable $ref pointer '{ref_str}'"))?
            }
            _ => return Err(format!("unresolvable $ref pointer '{ref_str}'")),
        };
    }
    Ok(current)
}

fn check_schema_keywords(obj: &Map<String, Value>, path: &str, errors: &mut Vec<String>) {
    for key in obj.keys() {
        let k = key.as_str();
        if UNSUPPORTED_DRAFT_2020_12_KEYWORDS.contains(&k) {
            errors.push(format!(
                "{path}: unsupported Draft 2020-12 keyword '{key}' (not enforced by this validator)"
            ));
        } else if !SUPPORTED_DRAFT_2020_12_KEYWORDS.contains(&k) {
            errors.push(format!("{path}: unknown Draft 2020-12 keyword '{key}'"));
        }
    }
}

fn validate_metaschema(
    schema: &Value,
    source: &str,
) -> (Vec<String>, HashMap<String, AnchoredAsciiPattern>) {
    let mut errors = Vec::new();
    let mut patterns = HashMap::new();
    let Some(obj) = schema.as_object() else {
        return (
            vec![format!("{source}: root schema must be a JSON object")],
            patterns,
        );
    };
    if obj.get("$schema").and_then(Value::as_str) != Some(DRAFT_2020_12_SCHEMA_URI) {
        errors.push(format!(
            "{source}: $schema must be '{DRAFT_2020_12_SCHEMA_URI}'"
        ));
    }
    if obj
        .get("$id")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        errors.push(format!("{source}: $id must be a non-empty string"));
    }
    if obj
        .get("title")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        errors.push(format!("{source}: title must be a non-empty string"));
    }
    validate_schema_node(schema, schema, source, &mut errors, &mut patterns);
    (errors, patterns)
}

fn validate_schema_node(
    node: &Value,
    root: &Value,
    path: &str,
    errors: &mut Vec<String>,
    patterns: &mut HashMap<String, AnchoredAsciiPattern>,
) {
    if node.is_boolean() {
        return;
    }
    let Some(obj) = node.as_object() else {
        errors.push(format!("{path}: schema must be an object or boolean"));
        return;
    };
    check_schema_keywords(obj, path, errors);

    if let Some(ref_val) = obj.get("$ref") {
        match ref_val.as_str() {
            Some(ref_str) if ref_str.starts_with('#') => match resolve_pointer(root, ref_str) {
                Ok(t) if t.is_object() || t.is_boolean() => {}
                Ok(_) => errors.push(format!("{path}.$ref: target '{ref_str}' is not a schema")),
                Err(err) => errors.push(format!("{path}.$ref: {err}")),
            },
            _ => errors.push(format!("{path}.$ref: must be a local JSON Pointer string")),
        }
    }
    if let Some(raw_type) = obj.get("type") {
        match raw_type {
            Value::String(t) if VALID_JSON_TYPES.contains(&t.as_str()) => {}
            Value::String(t) => errors.push(format!("{path}.type: invalid type '{t}'")),
            Value::Array(items) if !items.is_empty() => {
                let mut seen = HashSet::new();
                for item in items {
                    match item.as_str() {
                        Some(t) if VALID_JSON_TYPES.contains(&t) => {
                            if !seen.insert(t) {
                                errors.push(format!("{path}.type: duplicate type entry '{t}'"));
                            }
                        }
                        _ => errors.push(format!("{path}.type: invalid type entry {item:?}")),
                    }
                }
            }
            _ => errors.push(format!(
                "{path}.type: must be a type string or non-empty list"
            )),
        }
    }
    if let Some(enum_val) = obj.get("enum")
        && enum_val.as_array().is_none_or(Vec::is_empty)
    {
        errors.push(format!("{path}.enum: must be a non-empty array"));
    }
    if let Some(req_val) = obj.get("required") {
        match req_val.as_array() {
            Some(items) => {
                let mut seen = HashSet::new();
                for item in items {
                    match item.as_str() {
                        Some(k) if !seen.insert(k) => {
                            errors.push(format!("{path}.required: duplicate property '{k}'"));
                        }
                        Some(_) => {}
                        None => {
                            errors.push(format!("{path}.required: must be an array of strings"));
                            break;
                        }
                    }
                }
            }
            None => errors.push(format!("{path}.required: must be an array of strings")),
        }
    }
    for map_kw in ["properties", "$defs"] {
        if let Some(val) = obj.get(map_kw) {
            match val.as_object() {
                Some(mapping) => {
                    for (k, sub) in mapping {
                        validate_schema_node(
                            sub,
                            root,
                            &format!("{path}.{map_kw}.{k}"),
                            errors,
                            patterns,
                        );
                    }
                }
                None => errors.push(format!("{path}.{map_kw}: must be an object")),
            }
        }
    }
    for sub_kw in ["items", "additionalProperties", "not", "propertyNames"] {
        if let Some(sub) = obj.get(sub_kw) {
            validate_schema_node(sub, root, &format!("{path}.{sub_kw}"), errors, patterns);
        }
    }
    for list_kw in ["oneOf", "anyOf", "allOf"] {
        if let Some(val) = obj.get(list_kw) {
            match val.as_array() {
                Some(items) if !items.is_empty() => {
                    for (idx, sub) in items.iter().enumerate() {
                        validate_schema_node(
                            sub,
                            root,
                            &format!("{path}.{list_kw}[{idx}]"),
                            errors,
                            patterns,
                        );
                    }
                }
                _ => errors.push(format!("{path}.{list_kw}: must be a non-empty array")),
            }
        }
    }
    for kw in ["minLength", "maxLength", "minItems", "maxItems"] {
        if let Some(val) = obj.get(kw)
            && as_nonneg_int(val).is_none()
        {
            errors.push(format!("{path}.{kw}: must be a nonnegative integer"));
        }
    }
    if let (Some(lo), Some(hi)) = (
        obj.get("minLength").and_then(as_nonneg_int),
        obj.get("maxLength").and_then(as_nonneg_int),
    ) && lo > hi
    {
        errors.push(format!("{path}: minLength exceeds maxLength"));
    }
    if let (Some(lo), Some(hi)) = (
        obj.get("minItems").and_then(as_nonneg_int),
        obj.get("maxItems").and_then(as_nonneg_int),
    ) && lo > hi
    {
        errors.push(format!("{path}: minItems exceeds maxItems"));
    }
    for kw in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        if let Some(val) = obj.get(kw)
            && !matches!(val, Value::Number(n) if number_as_i128(n).is_some() || number_as_finite_f64(n).is_some())
        {
            errors.push(format!("{path}.{kw}: must be a finite number"));
        }
    }
    if let Some(pat_val) = obj.get("pattern") {
        match pat_val.as_str() {
            Some(pat) if !patterns.contains_key(pat) => match AnchoredAsciiPattern::parse(pat) {
                Ok(compiled) => {
                    patterns.insert(pat.to_owned(), compiled);
                }
                Err(err) => errors.push(format!("{path}.pattern: {err}")),
            },
            Some(_) => {}
            None => errors.push(format!("{path}.pattern: must be a string")),
        }
    }
}

fn validate_instance(
    instance: &Value,
    schema: &Value,
    root: &Value,
    patterns: &HashMap<String, AnchoredAsciiPattern>,
    path: &str,
    depth: usize,
) -> Vec<String> {
    if depth > MAX_VALIDATION_DEPTH {
        return vec![format!("{path}: maximum schema validation depth exceeded")];
    }
    if let Some(b) = schema.as_bool() {
        return if b {
            Vec::new()
        } else {
            vec![format!("{path}: rejected by false schema")]
        };
    }
    let Some(obj) = schema.as_object() else {
        return vec![format!("{path}: invalid schema node {schema:?}")];
    };

    let mut errors = Vec::new();
    check_schema_keywords(obj, path, &mut errors);

    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
        match resolve_pointer(root, ref_str) {
            Ok(target) => errors.extend(validate_instance(
                instance,
                target,
                root,
                patterns,
                path,
                depth + 1,
            )),
            Err(err) => errors.push(format!("{path}: {err}")),
        }
    }
    if let Some(expected) = obj.get("type") {
        let allowed: Vec<&str> = match expected {
            Value::String(s) => vec![s.as_str()],
            Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        let mut matched = false;
        for t in &allowed {
            match matches_type(instance, t) {
                Ok(true) => {
                    matched = true;
                    break;
                }
                Ok(false) => {}
                Err(err) => errors.push(format!("{path}: {err}")),
            }
        }
        if !matched {
            errors.push(format!(
                "{path}: expected type {allowed:?}, got {}",
                value_type_name(instance)
            ));
        }
    }
    if let Some(expected_const) = obj.get("const")
        && !json_equal(instance, expected_const)
    {
        errors.push(format!(
            "{path}: expected const {expected_const:?}, got {instance:?}"
        ));
    }
    if let Some(enum_val) = obj.get("enum").and_then(Value::as_array)
        && !enum_val.iter().any(|c| json_equal(instance, c))
    {
        errors.push(format!(
            "{path}: value {instance:?} not in enum {enum_val:?}"
        ));
    }
    if let Some(s) = instance.as_str() {
        let char_len = s.chars().count() as u64;
        if let Some(min_len) = obj.get("minLength").and_then(as_nonneg_int)
            && char_len < min_len
        {
            errors.push(format!(
                "{path}: string length {char_len} < minLength {min_len}"
            ));
        }
        if let Some(max_len) = obj.get("maxLength").and_then(as_nonneg_int)
            && char_len > max_len
        {
            errors.push(format!(
                "{path}: string length {char_len} > maxLength {max_len}"
            ));
        }
        if let Some(pat) = obj.get("pattern").and_then(Value::as_str) {
            let matched = if let Some(compiled) = patterns.get(pat) {
                Ok(compiled.is_match(s))
            } else {
                AnchoredAsciiPattern::parse(pat).map(|c| c.is_match(s))
            };
            match matched {
                Ok(true) => {}
                Ok(false) => errors.push(format!(
                    "{path}: string '{s}' does not match pattern '{pat}'"
                )),
                Err(err) => errors.push(format!("{path}: {err}")),
            }
        }
    }
    if let Value::Number(num) = instance {
        type BoundCheck = (&'static str, fn(Ordering) -> bool);
        let bounds: [BoundCheck; 4] = [
            ("minimum", Ordering::is_lt),
            ("maximum", Ordering::is_gt),
            ("exclusiveMinimum", Ordering::is_le),
            ("exclusiveMaximum", Ordering::is_ge),
        ];
        for (kw, fail_ord) in bounds {
            if let Some(Value::Number(bound)) = obj.get(kw) {
                match compare_numbers(num, bound) {
                    Ok(ord) if fail_ord(ord) => {
                        errors.push(format!("{path}: value {num} violates {kw} {bound}"))
                    }
                    Ok(_) => {}
                    Err(err) => errors.push(format!("{path}: {kw}: {err}")),
                }
            }
        }
    }
    if let Some(items) = instance.as_array() {
        let len = items.len() as u64;
        if let Some(min_i) = obj.get("minItems").and_then(as_nonneg_int)
            && len < min_i
        {
            errors.push(format!("{path}: array length {len} < minItems {min_i}"));
        }
        if let Some(max_i) = obj.get("maxItems").and_then(as_nonneg_int)
            && len > max_i
        {
            errors.push(format!("{path}: array length {len} > maxItems {max_i}"));
        }
        if obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            for i in 0..items.len() {
                for j in (i + 1)..items.len() {
                    if json_equal(&items[i], &items[j]) {
                        errors.push(format!(
                            "{path}: duplicate array items at indices {i} and {j}"
                        ));
                        break;
                    }
                }
            }
        }
        if let Some(item_schema) = obj.get("items") {
            for (idx, item) in items.iter().enumerate() {
                errors.extend(validate_instance(
                    item,
                    item_schema,
                    root,
                    patterns,
                    &format!("{path}[{idx}]"),
                    depth + 1,
                ));
            }
        }
    }
    if let Some(map) = instance.as_object() {
        if let Some(req) = obj.get("required").and_then(Value::as_array) {
            for req_key in req.iter().filter_map(Value::as_str) {
                if !map.contains_key(req_key) {
                    errors.push(format!("{path}: missing required property '{req_key}'"));
                }
            }
        }
        let props = obj.get("properties").and_then(Value::as_object);
        if let Some(props) = props {
            for (key, prop_schema) in props {
                if let Some(val) = map.get(key) {
                    errors.extend(validate_instance(
                        val,
                        prop_schema,
                        root,
                        patterns,
                        &format!("{path}.{key}"),
                        depth + 1,
                    ));
                }
            }
        }
        if let Some(pn_schema) = obj.get("propertyNames") {
            for key in map.keys() {
                let key_val = Value::String(key.clone());
                errors.extend(validate_instance(
                    &key_val,
                    pn_schema,
                    root,
                    patterns,
                    &format!("{path}.<propertyName:'{key}'>"),
                    depth + 1,
                ));
            }
        }
        if let Some(addl) = obj.get("additionalProperties") {
            for (key, val) in map {
                if props.is_some_and(|p| p.contains_key(key)) {
                    continue;
                }
                match addl {
                    Value::Bool(false) => {
                        errors.push(format!("{path}: unexpected additional property '{key}'"))
                    }
                    Value::Bool(true) => {}
                    sub => errors.extend(validate_instance(
                        val,
                        sub,
                        root,
                        patterns,
                        &format!("{path}.{key}"),
                        depth + 1,
                    )),
                }
            }
        }
    }
    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        for (idx, sub) in all_of.iter().enumerate() {
            for err in validate_instance(instance, sub, root, patterns, path, depth + 1) {
                errors.push(format!("{path} (allOf[{idx}]): {err}"));
            }
        }
    }
    if let Some(any_of) = obj.get("anyOf").and_then(Value::as_array)
        && !any_of
            .iter()
            .any(|sub| validate_instance(instance, sub, root, patterns, path, depth + 1).is_empty())
    {
        errors.push(format!(
            "{path}: instance did not match any branch in anyOf"
        ));
    }
    if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
        let matched = one_of
            .iter()
            .filter(|sub| {
                validate_instance(instance, sub, root, patterns, path, depth + 1).is_empty()
            })
            .count();
        if matched != 1 {
            errors.push(format!(
                "{path}: instance matched {matched} branches in oneOf (expected exactly 1)"
            ));
        }
    }
    if let Some(not_schema) = obj.get("not")
        && validate_instance(instance, not_schema, root, patterns, path, depth + 1).is_empty()
    {
        errors.push(format!(
            "{path}: instance unexpectedly matched `not` schema"
        ));
    }
    errors
}

struct CachedSchema {
    schema: Value,
    patterns: HashMap<String, AnchoredAsciiPattern>,
}

type SchemaCacheMap = HashMap<String, Result<Arc<CachedSchema>, Vec<String>>>;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_cached_schema(schema_rel: &str) -> Result<Arc<CachedSchema>, Vec<String>> {
    static CACHE: OnceLock<Mutex<SchemaCacheMap>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    if let Some(entry) = cache
        .lock()
        .expect("schema cache lock poisoned")
        .get(schema_rel)
        .cloned()
    {
        return entry;
    }

    let loaded = fs::read_to_string(repo_root().join(schema_rel))
        .map_err(|err| vec![format!("schema load error ({schema_rel}): {err}")])
        .and_then(|text| {
            serde_json::from_str::<Value>(&text)
                .map_err(|err| vec![format!("schema load error ({schema_rel}): {err}")])
        })
        .and_then(|schema| {
            let (meta_errors, patterns) = validate_metaschema(&schema, schema_rel);
            if meta_errors.is_empty() {
                Ok(Arc::new(CachedSchema { schema, patterns }))
            } else {
                Err(meta_errors
                    .into_iter()
                    .map(|e| format!("metaschema error: {e}"))
                    .collect())
            }
        });

    let mut guard = cache.lock().expect("schema cache lock poisoned");
    guard
        .entry(schema_rel.to_owned())
        .or_insert_with(|| loaded.clone())
        .clone()
}

/// Validates `instance` against the Draft 2020-12 schema at `schema_rel`
/// (relative to the repository root), caching parsed and metaschema-checked
/// schemas once per process.
pub(crate) fn validate_value(schema_rel: &str, instance: &Value) -> Result<(), Vec<String>> {
    let cached = load_cached_schema(schema_rel)?;
    let errors = validate_instance(
        instance,
        &cached.schema,
        &cached.schema,
        &cached.patterns,
        "$",
        0,
    );
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors
            .into_iter()
            .map(|err| format!("validation error: {err}"))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::{validate_instance, validate_metaschema, AnchoredAsciiPattern};
    use serde_json::{json, Value};
    use std::collections::HashMap;

    fn validate_inline(schema: &Value, instance: &Value) -> Vec<String> {
        let (meta_errors, patterns) = validate_metaschema(schema, "<inline>");
        assert!(
            meta_errors.is_empty(),
            "inline metaschema errors: {meta_errors:?}"
        );
        validate_instance(instance, schema, schema, &patterns, "$", 0)
    }

    #[test]
    fn anchored_ascii_pattern_covers_all_eight_artifact_schema_regexes() {
        let (hex40, hex39, hex41) = ("a".repeat(40), "a".repeat(39), "a".repeat(41));
        let (hex64, hex63, hex64_up) =
            ("0123456789abcdef".repeat(4), "0".repeat(63), "A".repeat(64));
        let (id128, id129, id256, id257) = (
            "A".repeat(128),
            "A".repeat(129),
            "z".repeat(256),
            "z".repeat(257),
        );

        let cases: [(&str, &[&str], &[&str]); 8] = [
            (
                "^[ -~]+$",
                &["hello world ~!", " "],
                &["", "line1\nline2", "\t", "caf\u{00e9}"],
            ),
            (
                "^[!-~]+$",
                &["!abc~", "no-spaces/1.0"],
                &["", "has space", "\t", "\u{007f}"],
            ),
            (
                "^[0-9a-f]{40}$",
                &[&hex40, "0123456789abcdef0123456789abcdef01234567"],
                &[&hex39, &hex41, "0123456789abcdef0123456789abcdef0123456g"],
            ),
            ("^[0-9a-f]{64}$", &[&hex64], &[&hex63, &hex64_up, ""]),
            (
                "^[A-Za-z0-9._:@/-]{1,128}$",
                &["org/repo:v1.0_rc-1@sha", &id128],
                &["", "bad space", &id129, "bad$char"],
            ),
            (
                "^[A-Za-z0-9._:@/-]{1,256}$",
                &["runner/linux-x86_64:1.2.3", &id256],
                &["", "bad space", &id257],
            ),
            (
                "^[a-z0-9-]+$",
                &["artifact-v1", "0-9", "-"],
                &["", "Upper", "has_underscore", "has space"],
            ),
            (
                "^fuzz_decode_[a-z0-9_]+$",
                &["fuzz_decode_wire_v1", "fuzz_decode_0"],
                &["fuzz_decode_", "fuzz_decode_Upper", "x_fuzz_decode_a"],
            ),
        ];

        for (pattern, positives, negatives) in cases {
            let compiled = AnchoredAsciiPattern::parse(pattern)
                .unwrap_or_else(|err| panic!("failed to parse '{pattern}': {err}"));
            for s in positives {
                assert!(
                    compiled.is_match(s),
                    "pattern '{pattern}' should match {s:?}"
                );
            }
            for s in negatives {
                assert!(
                    !compiled.is_match(s),
                    "pattern '{pattern}' should NOT match {s:?}"
                );
            }
        }
    }

    #[test]
    fn unsupported_pattern_syntax_returns_error() {
        for bad in [
            "[a-z]+",
            "^[a-z]+",
            "[a-z]+$",
            "^[^a-z]+$",
            "^\\d+$",
            "^(foo|bar)$",
            "^a.b$",
            "^[a-z]+?$",
            "^[z-a]+$",
            "^[]$",
            "^[a-z$",
            "^[a-z]{5,2}$",
            "^[a-z]{abc}$",
            "^+$",
            "^caf\u{00e9}$",
        ] {
            assert!(
                AnchoredAsciiPattern::parse(bad).is_err(),
                "expected Err for '{bad}'"
            );
        }
    }

    #[test]
    fn one_of_and_any_of_semantics() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/combinators.schema.json",
            "title": "Combinators",
            "type": "object",
            "additionalProperties": false,
            "required": ["exclusive", "either"],
            "properties": {
                "exclusive": {
                    "oneOf": [
                        { "type": "integer", "minimum": 0, "maximum": 10 },
                        { "type": "integer", "minimum": 5, "maximum": 20 }
                    ]
                },
                "either": {
                    "anyOf": [{ "const": "ok" }, { "type": "integer", "minimum": 1 }]
                }
            }
        });

        assert!(validate_inline(&schema, &json!({"exclusive": 2, "either": "ok"})).is_empty());
        assert!(validate_inline(&schema, &json!({"exclusive": 15, "either": 3})).is_empty());

        let both_err = validate_inline(&schema, &json!({"exclusive": 7, "either": "ok"}));
        assert!(
            both_err
                .iter()
                .any(|e| e.contains("matched 2 branches in oneOf")),
            "{both_err:?}"
        );

        let none_err = validate_inline(&schema, &json!({"exclusive": 99, "either": 0}));
        assert!(
            none_err
                .iter()
                .any(|e| e.contains("matched 0 branches in oneOf")),
            "{none_err:?}"
        );
        assert!(
            none_err
                .iter()
                .any(|e| e.contains("did not match any branch in anyOf")),
            "{none_err:?}"
        );
    }

    #[test]
    fn additional_properties_and_ref_resolution() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/ref.schema.json",
            "title": "RefTest",
            "$defs": {
                "hex40": { "type": "string", "pattern": "^[0-9a-f]{40}$" },
                "strict_obj": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["commit"],
                    "properties": { "commit": { "$ref": "#/$defs/hex40" } }
                }
            },
            "$ref": "#/$defs/strict_obj"
        });

        let commit = "a".repeat(40);
        assert!(validate_inline(&schema, &json!({"commit": commit})).is_empty());

        let extra_err = validate_inline(&schema, &json!({"commit": commit, "extra": 1}));
        assert!(
            extra_err
                .iter()
                .any(|e| e.contains("unexpected additional property 'extra'")),
            "{extra_err:?}"
        );

        let bad_pat = validate_inline(&schema, &json!({"commit": "not-hex"}));
        assert!(
            bad_pat.iter().any(|e| e.contains("does not match pattern")),
            "{bad_pat:?}"
        );

        let bad_ref = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/bad-ref.schema.json",
            "title": "BadRef",
            "$ref": "#/$defs/does_not_exist"
        });
        let (meta_errs, _) = validate_metaschema(&bad_ref, "<bad-ref>");
        assert!(
            meta_errs.iter().any(|e| e.contains("unresolvable $ref")),
            "{meta_errs:?}"
        );
    }

    #[test]
    fn integer_vs_number_const_equality_and_unsupported_keyword_rejection() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/numbers.schema.json",
            "title": "Numbers",
            "type": "object",
            "properties": {
                "i": { "type": "integer", "const": 1 },
                "n": { "type": "number", "enum": [1, 2.5] }
            }
        });
        assert!(validate_inline(&schema, &json!({"i": 1.0, "n": 1.0})).is_empty());
        assert!(!validate_inline(&schema, &json!({"i": 1.5, "n": 1})).is_empty());
        assert!(!validate_inline(&schema, &json!({"i": true, "n": 1})).is_empty());

        let unsupported = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/unsupported.schema.json",
            "title": "Unsupported",
            "type": "string",
            "format": "date-time"
        });
        let (meta_errs, _) = validate_metaschema(&unsupported, "<unsupported>");
        assert!(
            meta_errs
                .iter()
                .any(|e| e.contains("unsupported Draft 2020-12 keyword 'format'")),
            "{meta_errs:?}"
        );
        let inst_errs = validate_instance(
            &json!("2026-01-01T00:00:00Z"),
            &unsupported,
            &unsupported,
            &HashMap::new(),
            "$",
            0,
        );
        assert!(
            inst_errs
                .iter()
                .any(|e| e.contains("unsupported Draft 2020-12 keyword 'format'")),
            "{inst_errs:?}"
        );
    }
}
