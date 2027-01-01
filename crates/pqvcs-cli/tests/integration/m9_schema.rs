//! Test-only Draft 2020-12 JSON Schema validator for M9 rehearsal and repair
//! package artifacts.
//!
//! Enforces the same Draft 2020-12 keywords and duplicate-key rejection as
//! `scripts/validate_artifact_schemas.py` without spawning `python3` or adding
//! third-party dependencies.

mod parser;
mod patterns;

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use self::parser::{json_equal, matches_type, parse_json_strict, JsonValue};
use self::patterns::{is_supported_pattern, matches_pattern};

const DRAFT_2020_12_SCHEMA_URI: &str = "https://json-schema.org/draft/2020-12/schema";

const SUPPORTED_DRAFT_2020_12_KEYWORDS: &[&str] = &[
    // Annotation keywords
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
    // Implemented validation keywords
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

fn resolve_pointer<'a>(root: &'a JsonValue, ref_str: &str) -> Result<&'a JsonValue, String> {
    if ref_str == "#" {
        return Ok(root);
    }
    let Some(rest) = ref_str.strip_prefix("#/") else {
        return Err(format!("unsupported non-local $ref: '{ref_str}'"));
    };
    let mut current = root;
    for raw_token in rest.split('/') {
        let token = raw_token.replace("~1", "/").replace("~0", "~");
        match current {
            JsonValue::Object(map) => {
                current = map
                    .get(&token)
                    .ok_or_else(|| format!("unresolvable $ref pointer '{ref_str}'"))?;
            }
            JsonValue::Array(arr) => {
                let idx = token
                    .parse::<usize>()
                    .map_err(|_| format!("unresolvable $ref pointer '{ref_str}'"))?;
                current = arr
                    .get(idx)
                    .ok_or_else(|| format!("unresolvable $ref pointer '{ref_str}'"))?;
            }
            _ => return Err(format!("unresolvable $ref pointer '{ref_str}'")),
        }
    }
    Ok(current)
}

fn check_schema_keywords(
    obj: &std::collections::BTreeMap<String, JsonValue>,
    path: &str,
    errors: &mut Vec<String>,
) {
    for key in obj.keys() {
        if UNSUPPORTED_DRAFT_2020_12_KEYWORDS.contains(&key.as_str()) {
            errors.push(format!(
                "{path}: unsupported Draft 2020-12 keyword '{key}' (not enforced by this validator)"
            ));
        } else if !SUPPORTED_DRAFT_2020_12_KEYWORDS.contains(&key.as_str()) {
            errors.push(format!("{path}: unknown Draft 2020-12 keyword '{key}'"));
        }
    }
}

fn validate_metaschema(schema: &JsonValue, source: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(obj) = schema.as_object() else {
        return vec![format!("{source}: root schema must be a JSON object")];
    };
    if obj.get("$schema").and_then(JsonValue::as_str) != Some(DRAFT_2020_12_SCHEMA_URI) {
        errors.push(format!(
            "{source}: $schema must be '{DRAFT_2020_12_SCHEMA_URI}'"
        ));
    }
    if obj
        .get("$id")
        .and_then(JsonValue::as_str)
        .is_none_or(str::is_empty)
    {
        errors.push(format!("{source}: $id must be a non-empty string"));
    }
    if obj
        .get("title")
        .and_then(JsonValue::as_str)
        .is_none_or(str::is_empty)
    {
        errors.push(format!("{source}: title must be a non-empty string"));
    }
    validate_schema_node(schema, schema, source, &mut errors);
    errors
}

fn validate_schema_node(node: &JsonValue, root: &JsonValue, path: &str, errors: &mut Vec<String>) {
    if matches!(node, JsonValue::Bool(_)) {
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
                Ok(target) if target.is_schema_node() => {}
                Ok(_) => errors.push(format!("{path}.$ref: target '{ref_str}' is not a schema")),
                Err(err) => errors.push(format!("{path}.$ref: {err}")),
            },
            _ => errors.push(format!("{path}.$ref: must be a local JSON Pointer string")),
        }
    }
    if let Some(raw_type) = obj.get("type") {
        match raw_type {
            JsonValue::Str(t) => {
                if !VALID_JSON_TYPES.contains(&t.as_str()) {
                    errors.push(format!("{path}.type: invalid type '{t}'"));
                }
            }
            JsonValue::Array(items) if !items.is_empty() => {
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
        && enum_val.as_array().is_none_or(|a| a.is_empty())
    {
        errors.push(format!("{path}.enum: must be a non-empty array"));
    }
    if let Some(req_val) = obj.get("required") {
        match req_val.as_array() {
            Some(items) => {
                let mut seen = HashSet::new();
                for item in items {
                    match item.as_str() {
                        Some(k) => {
                            if !seen.insert(k) {
                                errors.push(format!(
                                    "{path}.required: contains duplicate property '{k}'"
                                ));
                            }
                        }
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
                    for (sub_key, sub_schema) in mapping {
                        validate_schema_node(
                            sub_schema,
                            root,
                            &format!("{path}.{map_kw}.{sub_key}"),
                            errors,
                        );
                    }
                }
                None => errors.push(format!("{path}.{map_kw}: must be an object")),
            }
        }
    }
    for sub_kw in ["items", "additionalProperties", "not", "propertyNames"] {
        if let Some(sub) = obj.get(sub_kw) {
            validate_schema_node(sub, root, &format!("{path}.{sub_kw}"), errors);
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
                        );
                    }
                }
                _ => errors.push(format!("{path}.{list_kw}: must be a non-empty array")),
            }
        }
    }
    for nonneg_kw in ["minLength", "maxLength", "minItems", "maxItems"] {
        if let Some(val) = obj.get(nonneg_kw)
            && val.as_int().is_none_or(|n| n < 0)
        {
            errors.push(format!("{path}.{nonneg_kw}: must be a nonnegative integer"));
        }
    }
    if let (Some(min_len), Some(max_len)) = (
        obj.get("minLength").and_then(JsonValue::as_int),
        obj.get("maxLength").and_then(JsonValue::as_int),
    ) && min_len > max_len
    {
        errors.push(format!("{path}: minLength exceeds maxLength"));
    }
    if let (Some(min_items), Some(max_items)) = (
        obj.get("minItems").and_then(JsonValue::as_int),
        obj.get("maxItems").and_then(JsonValue::as_int),
    ) && min_items > max_items
    {
        errors.push(format!("{path}: minItems exceeds maxItems"));
    }
    for num_kw in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        if let Some(val) = obj.get(num_kw)
            && val.as_f64().is_none()
        {
            errors.push(format!("{path}.{num_kw}: must be a number"));
        }
    }
    if let Some(pat_val) = obj.get("pattern") {
        match pat_val.as_str() {
            Some(pat) => {
                if !is_supported_pattern(pat) {
                    errors.push(format!(
                        "{path}.pattern: unrecognized schema pattern '{pat}'"
                    ));
                }
            }
            None => errors.push(format!("{path}.pattern: must be a string")),
        }
    }
}

fn validate_instance(
    instance: &JsonValue,
    schema: &JsonValue,
    root: &JsonValue,
    path: &str,
) -> Vec<String> {
    if let JsonValue::Bool(b) = schema {
        return if *b {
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

    if let Some(ref_val) = obj.get("$ref")
        && let Some(ref_str) = ref_val.as_str()
    {
        match resolve_pointer(root, ref_str) {
            Ok(target) => errors.extend(validate_instance(instance, target, root, path)),
            Err(err) => errors.push(format!("{path}: {err}")),
        }
    }

    if let Some(expected) = obj.get("type") {
        let allowed: Vec<&str> = match expected {
            JsonValue::Str(s) => vec![s.as_str()],
            JsonValue::Array(arr) => arr.iter().filter_map(JsonValue::as_str).collect(),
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
                instance.type_name()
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

    if let Some(enum_val) = obj.get("enum").and_then(JsonValue::as_array)
        && !enum_val
            .iter()
            .any(|candidate| json_equal(instance, candidate))
    {
        errors.push(format!(
            "{path}: value {instance:?} not in enum {enum_val:?}"
        ));
    }

    if let JsonValue::Str(s) = instance {
        let char_len = s.chars().count() as i128;
        if let Some(min_len) = obj.get("minLength").and_then(JsonValue::as_int)
            && char_len < min_len
        {
            errors.push(format!(
                "{path}: string length {char_len} < minLength {min_len}"
            ));
        }
        if let Some(max_len) = obj.get("maxLength").and_then(JsonValue::as_int)
            && char_len > max_len
        {
            errors.push(format!(
                "{path}: string length {char_len} > maxLength {max_len}"
            ));
        }
        if let Some(pat_val) = obj.get("pattern") {
            match pat_val.as_str() {
                Some(pat) => match matches_pattern(pat, s) {
                    Ok(true) => {}
                    Ok(false) => errors.push(format!(
                        "{path}: string '{s}' does not match pattern '{pat}'"
                    )),
                    Err(err) => errors.push(format!("{path}: {err}")),
                },
                None => errors.push(format!("{path}.pattern: must be a string")),
            }
        }
    }

    if let Some(num) = instance.as_f64() {
        if let Some(min_val) = obj.get("minimum").and_then(JsonValue::as_f64)
            && num < min_val
        {
            errors.push(format!("{path}: value {num} < minimum {min_val}"));
        }
        if let Some(max_val) = obj.get("maximum").and_then(JsonValue::as_f64)
            && num > max_val
        {
            errors.push(format!("{path}: value {num} > maximum {max_val}"));
        }
        if let Some(excl_min) = obj.get("exclusiveMinimum").and_then(JsonValue::as_f64)
            && num <= excl_min
        {
            errors.push(format!(
                "{path}: value {num} <= exclusiveMinimum {excl_min}"
            ));
        }
        if let Some(excl_max) = obj.get("exclusiveMaximum").and_then(JsonValue::as_f64)
            && num >= excl_max
        {
            errors.push(format!(
                "{path}: value {num} >= exclusiveMaximum {excl_max}"
            ));
        }
    }

    if let JsonValue::Array(items) = instance {
        let len = items.len() as i128;
        if let Some(min_items) = obj.get("minItems").and_then(JsonValue::as_int)
            && len < min_items
        {
            errors.push(format!("{path}: array length {len} < minItems {min_items}"));
        }
        if let Some(max_items) = obj.get("maxItems").and_then(JsonValue::as_int)
            && len > max_items
        {
            errors.push(format!("{path}: array length {len} > maxItems {max_items}"));
        }
        if matches!(obj.get("uniqueItems"), Some(JsonValue::Bool(true))) {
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
                    &format!("{path}[{idx}]"),
                ));
            }
        }
    }

    if let JsonValue::Object(map) = instance {
        if let Some(req) = obj.get("required").and_then(JsonValue::as_array) {
            for req_key in req.iter().filter_map(JsonValue::as_str) {
                if !map.contains_key(req_key) {
                    errors.push(format!("{path}: missing required property '{req_key}'"));
                }
            }
        }

        let props = obj.get("properties").and_then(JsonValue::as_object);
        if let Some(props) = props {
            for (key, prop_schema) in props {
                if let Some(val) = map.get(key) {
                    errors.extend(validate_instance(
                        val,
                        prop_schema,
                        root,
                        &format!("{path}.{key}"),
                    ));
                }
            }
        }

        if let Some(prop_names_schema) = obj.get("propertyNames") {
            for key in map.keys() {
                let key_val = JsonValue::Str(key.clone());
                errors.extend(validate_instance(
                    &key_val,
                    prop_names_schema,
                    root,
                    &format!("{path}.<propertyName:'{key}'>"),
                ));
            }
        }

        if let Some(addl) = obj.get("additionalProperties") {
            for (key, val) in map {
                if props.is_some_and(|p| p.contains_key(key)) {
                    continue;
                }
                match addl {
                    JsonValue::Bool(false) => {
                        errors.push(format!("{path}: unexpected additional property '{key}'"));
                    }
                    JsonValue::Bool(true) => {}
                    sub_schema => {
                        errors.extend(validate_instance(
                            val,
                            sub_schema,
                            root,
                            &format!("{path}.{key}"),
                        ));
                    }
                }
            }
        }
    }

    if let Some(all_of) = obj.get("allOf").and_then(JsonValue::as_array) {
        for (idx, sub) in all_of.iter().enumerate() {
            for err in validate_instance(instance, sub, root, path) {
                errors.push(format!("{path} (allOf[{idx}]): {err}"));
            }
        }
    }

    if let Some(any_of) = obj.get("anyOf").and_then(JsonValue::as_array)
        && !any_of
            .iter()
            .any(|sub| validate_instance(instance, sub, root, path).is_empty())
    {
        errors.push(format!(
            "{path}: instance did not match any branch in anyOf"
        ));
    }

    if let Some(one_of) = obj.get("oneOf").and_then(JsonValue::as_array) {
        let matched = one_of
            .iter()
            .filter(|sub| validate_instance(instance, sub, root, path).is_empty())
            .count();
        if matched != 1 {
            errors.push(format!(
                "{path}: instance matched {matched} branches in oneOf (expected exactly 1)"
            ));
        }
    }

    if let Some(not_schema) = obj.get("not")
        && validate_instance(instance, not_schema, root, path).is_empty()
    {
        errors.push(format!(
            "{path}: instance unexpectedly matched `not` schema"
        ));
    }

    errors
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Validates `json_text` against the Draft 2020-12 schema at `schema_rel`
/// (relative to the repository root), returning any validation errors.
pub fn validate_against_schema(schema_rel: &str, json_text: &str) -> Result<(), Vec<String>> {
    let schema_path = repo_root().join(schema_rel);
    let schema_text = fs::read_to_string(&schema_path)
        .map_err(|err| vec![format!("failed to read schema {schema_rel}: {err}")])?;
    let schema = parse_json_strict(&schema_text)
        .map_err(|err| vec![format!("schema parse error ({schema_rel}): {err}")])?;
    let meta_errors = validate_metaschema(&schema, schema_rel);
    if !meta_errors.is_empty() {
        return Err(meta_errors);
    }
    let instance =
        parse_json_strict(json_text).map_err(|err| vec![format!("instance parse error: {err}")])?;
    let errors = validate_instance(&instance, &schema, &schema, "$");
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Asserts that `json_text` conforms to the Draft 2020-12 schema at `schema_rel`.
pub fn assert_valid_against_schema(schema_rel: &str, json_text: &str) {
    if let Err(errors) = validate_against_schema(schema_rel, json_text) {
        panic!(
            "schema validation failed for {schema_rel}:\n{}\njson: {json_text}",
            errors.join("\n")
        );
    }
}

#[test]
fn m9_schema_rejects_duplicate_keys_and_mutated_invalid_artifacts() {
    // 1. Duplicate keys are rejected.
    let dup = r#"{"schema":"ordinality.cli.v1","schema":"ordinality.cli.v1","command":"rehearse pairs","ok":true,"data":{}}"#;
    let err = validate_against_schema("docs/m9/schemas/rehearsal-v1.schema.json", dup).unwrap_err();
    assert!(
        err.iter().any(|e| e.contains("duplicate JSON object key")),
        "{err:?}"
    );

    // 2. Valid minimal repair-package passes, and deliberately mutated versions fail.
    let valid_pkg = concat!(
        r#"{"schema":"ordinality.cli.v1","command":"rehearse package","ok":true,"data":{"#,
        r#""schema":"pqvcs/repair-package/v1","advisory":true,"#,
        r#""base":{"head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tree":"sha384:bbbb","hash_algorithm":"sha384"},"#,
        r#""candidate":{"source":"git-ref","name":"refs/heads/f2","head":"cccccccccccccccccccccccccccccccccccccccc","state":"rehearsed"},"#,
        r#""conflicting_candidates":[{"source":"git-ref","name":"refs/heads/f1","head":"dddddddddddddddddddddddddddddddddddddddd","wave":1,"paths":["a.txt"],"reason":"pair-conflict"}],"#,
        r#""conflicts":[{"path":"a.txt","kind":"content"}],"#,
        r#""wave":2,"wave_explanation":"wave 2","suggested_order":["git-ref:refs/heads/f1","git-ref:refs/heads/f2"],"checks":["cargo test"],"#,
        r#""digests":{"hash_algorithm":"sha384","base_head":"sha384:1111","base_tree":"sha384:bbbb","candidate_head":"sha384:2222","conflicting_heads":[{"name":"git-ref:refs/heads/f1","head":"dddddddddddddddddddddddddddddddddddddddd","digest":"sha384:3333"}],"rehearsal_sha384":null}}}"#
    );
    assert_valid_against_schema("docs/m9/schemas/repair-package-v1.schema.json", valid_pkg);

    for mutated in [
        valid_pkg.replace("\"advisory\":true,", "\"advisory\":true,\"bogus\":1,"),
        valid_pkg.replace("\"kind\":\"content\"", "\"kind\":\"made-up\""),
        valid_pkg.replace("\"wave\":2,", "\"wave\":0,"),
        valid_pkg.replace("\"checks\":[\"cargo test\"],", ""),
    ] {
        assert!(
            validate_against_schema("docs/m9/schemas/repair-package-v1.schema.json", &mutated)
                .is_err(),
            "expected mutated repair-package to fail schema validation: {mutated}"
        );
    }

    // 3. Rehearsal oneOf completion_rule rejects complete:true with non-null incomplete_reason.
    let bad_completion = concat!(
        r#"{"schema":"ordinality.cli.v1","command":"rehearse pairs","ok":true,"data":{"#,
        r#""schema":"pqvcs/rehearsal/v1","stage":"pairs","base":{"head":"aaaa","tree":"sha384:bbbb"},"#,
        r#""complete":true,"incomplete_reason":"should be null when complete is true","#,
        r#""overlay_cap_bytes":1024,"candidates":[],"pairs":[],"#,
        r#""totals":{"candidates":0,"pairs":0,"clean_disjoint":0,"clean_overlap":0,"conflict":0,"error":0}}}"#
    );
    assert!(
        validate_against_schema("docs/m9/schemas/rehearsal-v1.schema.json", bad_completion)
            .is_err()
    );
}

#[test]
fn m9_schema_enforces_pattern_and_rejects_malformed_digests() {
    let valid_digest = format!("sha384:{}", "a".repeat(96));
    let base_pkg = concat!(
        r#"{"schema":"ordinality.cli.v1","command":"rehearse package","ok":true,"data":{"#,
        r#""schema":"pqvcs/repair-package/v1","advisory":true,"#,
        r#""base":{"head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tree":"sha384:bbbb","hash_algorithm":"sha384"},"#,
        r#""candidate":{"source":"git-ref","name":"refs/heads/f2","head":"cccccccccccccccccccccccccccccccccccccccc","state":"rehearsed"},"#,
        r#""conflicting_candidates":[],"conflicts":[],"wave":1,"wave_explanation":null,"suggested_order":[],"checks":[],"#,
        r#""digests":{"hash_algorithm":"sha384","base_head":"sha384:1111","base_tree":"sha384:bbbb","candidate_head":"sha384:2222","conflicting_heads":[],"rehearsal_sha384":null,"resolution_bundle_sha384":"DIGEST"}}}"#
    );
    assert_valid_against_schema(
        "docs/m9/schemas/repair-package-v1.schema.json",
        &base_pkg.replace("DIGEST", &valid_digest),
    );

    for bad_digest in [
        format!("sha384:{}", "A".repeat(96)),
        format!("sha384:{}", "a".repeat(95)),
        format!("sha512:{}", "a".repeat(128)),
        "not-a-digest".to_owned(),
    ] {
        let errs = validate_against_schema(
            "docs/m9/schemas/repair-package-v1.schema.json",
            &base_pkg.replace("DIGEST", &bad_digest),
        )
        .unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("does not match pattern")),
            "bad_digest={bad_digest} errs={errs:?}"
        );
    }
}

#[test]
fn m9_schema_enforces_property_names_and_rejects_unrecognized_patterns_and_unsupported_keywords() {
    // 1. propertyNames rejects keys that fail the propertyNames subschema.
    let prop_names_schema = parse_json_strict(
        r#"{
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://ordinality.local/test/property-names.schema.json",
            "title": "PropertyNames test",
            "type": "object",
            "propertyNames": {
                "type": "string",
                "pattern": "^[A-Za-z0-9_][A-Za-z0-9._-]*$"
            }
        }"#,
    )
    .unwrap();
    assert!(validate_metaschema(&prop_names_schema, "prop_names").is_empty());

    let valid_obj = parse_json_strict(r#"{"good_key": 1, "also.valid-2": 2}"#).unwrap();
    assert!(validate_instance(&valid_obj, &prop_names_schema, &prop_names_schema, "$").is_empty());

    let bad_obj = parse_json_strict(r#"{"-bad-key": 1}"#).unwrap();
    let prop_errs = validate_instance(&bad_obj, &prop_names_schema, &prop_names_schema, "$");
    assert!(
        prop_errs.iter().any(
            |e| e.contains("<propertyName:'-bad-key'>") && e.contains("does not match pattern")
        ),
        "{prop_errs:?}"
    );

    // 2. Unrecognized pattern fails fast in both metaschema and instance validation.
    let unknown_pat_schema = parse_json_strict(
        r#"{
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://ordinality.local/test/unknown-pattern.schema.json",
            "title": "Unknown pattern test",
            "type": "string",
            "pattern": "^custom-[0-9]+$"
        }"#,
    )
    .unwrap();
    let meta_pat_errs = validate_metaschema(&unknown_pat_schema, "unknown_pat");
    assert!(
        meta_pat_errs
            .iter()
            .any(|e| e.contains("unrecognized schema pattern")),
        "{meta_pat_errs:?}"
    );
    let inst_pat_errs = validate_instance(
        &parse_json_strict(r#""custom-123""#).unwrap(),
        &unknown_pat_schema,
        &unknown_pat_schema,
        "$",
    );
    assert!(
        inst_pat_errs
            .iter()
            .any(|e| e.contains("unrecognized schema pattern")),
        "{inst_pat_errs:?}"
    );

    // 3. Unsupported Draft 2020-12 keywords are rejected rather than silently skipped.
    for (kw, val) in [
        ("format", r#""date-time""#),
        ("multipleOf", "2"),
        ("patternProperties", r#"{"^x-":{"type":"string"}}"#),
        ("unevaluatedProperties", "false"),
        ("if", r#"{"type":"string"}"#),
    ] {
        let raw = format!(
            r#"{{
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "https://ordinality.local/test/unsupported.schema.json",
                "title": "Unsupported keyword test",
                "{kw}": {val}
            }}"#
        );
        let schema = parse_json_strict(&raw).unwrap();
        let meta_errs = validate_metaschema(&schema, "unsupported");
        assert!(
            meta_errs
                .iter()
                .any(|e| e.contains("unsupported Draft 2020-12 keyword") && e.contains(kw)),
            "kw={kw} meta_errs={meta_errs:?}"
        );
        let inst_errs = validate_instance(&parse_json_strict("{}").unwrap(), &schema, &schema, "$");
        assert!(
            inst_errs
                .iter()
                .any(|e| e.contains("unsupported Draft 2020-12 keyword") && e.contains(kw)),
            "kw={kw} inst_errs={inst_errs:?}"
        );
    }
}
