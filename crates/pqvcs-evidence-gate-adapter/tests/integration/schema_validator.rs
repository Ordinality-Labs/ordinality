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

mod compiled;
mod pattern;

#[cfg(test)]
mod tests;

use compiled::{compile_schema, validate_compiled, CompiledSchema};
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

fn compile_validated_schema(schema: &Value, source: &str) -> Result<CompiledSchema, Vec<String>> {
    let (meta_errors, patterns) = validate_metaschema(schema, source);
    if meta_errors.is_empty() {
        Ok(compile_schema(schema, &patterns))
    } else {
        Err(meta_errors)
    }
}

struct CachedSchema {
    compiled: CompiledSchema,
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
            compile_validated_schema(&schema, schema_rel)
                .map(|compiled| Arc::new(CachedSchema { compiled }))
                .map_err(|meta_errors| {
                    meta_errors
                        .into_iter()
                        .map(|e| format!("metaschema error: {e}"))
                        .collect()
                })
        });

    let mut guard = cache.lock().expect("schema cache lock poisoned");
    guard
        .entry(schema_rel.to_owned())
        .or_insert_with(|| loaded.clone())
        .clone()
}

/// Validates `instance` against the Draft 2020-12 schema at `schema_rel`
/// (relative to the repository root), caching parsed, metaschema-checked,
/// and compiled schemas once per process.
pub(crate) fn validate_value(schema_rel: &str, instance: &Value) -> Result<(), Vec<String>> {
    let cached = load_cached_schema(schema_rel)?;
    let errors = validate_compiled(&cached.compiled, instance);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors
            .into_iter()
            .map(|err| format!("validation error: {err}"))
            .collect())
    }
}
