//! Test-only Draft 2020-12 JSON Schema validator for M9 rehearsal and repair
//! package artifacts.
//!
//! Enforces the same Draft 2020-12 keywords and duplicate-key rejection as
//! `scripts/validate_artifact_schemas.py` without spawning `python3` or adding
//! third-party dependencies.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

const DRAFT_2020_12_SCHEMA_URI: &str = "https://json-schema.org/draft/2020-12/schema";
const MAX_DEPTH: usize = 64;

const KNOWN_DRAFT_2020_12_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "$ref",
    "$defs",
    "$anchor",
    "$dynamicRef",
    "$dynamicAnchor",
    "$vocabulary",
    "$comment",
    "title",
    "description",
    "default",
    "deprecated",
    "readOnly",
    "writeOnly",
    "examples",
    "type",
    "const",
    "enum",
    "multipleOf",
    "maximum",
    "exclusiveMaximum",
    "minimum",
    "exclusiveMinimum",
    "maxLength",
    "minLength",
    "pattern",
    "format",
    "items",
    "prefixItems",
    "contains",
    "maxItems",
    "minItems",
    "uniqueItems",
    "maxContains",
    "minContains",
    "properties",
    "patternProperties",
    "additionalProperties",
    "dependentRequired",
    "dependentSchemas",
    "propertyNames",
    "required",
    "maxProperties",
    "minProperties",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
    "unevaluatedItems",
    "unevaluatedProperties",
];

const VALID_JSON_TYPES: &[&str] = &[
    "object", "array", "string", "integer", "number", "boolean", "null",
];

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Int(_) => "integer",
            Self::Float(_) => "number",
            Self::Str(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i128> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(n) => Some(*n as f64),
            Self::Float(f) => Some(*f),
            _ => None,
        }
    }

    fn is_schema_node(&self) -> bool {
        matches!(self, Self::Object(_) | Self::Bool(_))
    }
}

fn json_equal(left: &JsonValue, right: &JsonValue) -> bool {
    match (left, right) {
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Bool(a), JsonValue::Bool(b)) => a == b,
        (JsonValue::Int(a), JsonValue::Int(b)) => a == b,
        (JsonValue::Int(a), JsonValue::Float(b)) => (*a as f64) == *b,
        (JsonValue::Float(a), JsonValue::Int(b)) => *a == (*b as f64),
        (JsonValue::Float(a), JsonValue::Float(b)) => a == b,
        (JsonValue::Str(a), JsonValue::Str(b)) => a == b,
        (JsonValue::Array(a), JsonValue::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| json_equal(x, y))
        }
        (JsonValue::Object(a), JsonValue::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|other| json_equal(v, other)))
        }
        _ => false,
    }
}

fn matches_type(value: &JsonValue, expected: &str) -> Result<bool, String> {
    match expected {
        "object" => Ok(matches!(value, JsonValue::Object(_))),
        "array" => Ok(matches!(value, JsonValue::Array(_))),
        "string" => Ok(matches!(value, JsonValue::Str(_))),
        "integer" => Ok(match value {
            JsonValue::Int(_) => true,
            JsonValue::Float(f) => f.is_finite() && f.fract() == 0.0,
            _ => false,
        }),
        "number" => Ok(matches!(value, JsonValue::Int(_) | JsonValue::Float(_))),
        "boolean" => Ok(matches!(value, JsonValue::Bool(_))),
        "null" => Ok(matches!(value, JsonValue::Null)),
        other => Err(format!("unsupported JSON Schema type: '{other}'")),
    }
}

fn parse_json_strict(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "trailing content after root JSON value at byte {}",
            parser.pos
        ));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn err(&self, msg: &str) -> String {
        format!("JSON parse error at byte {}: {msg}", self.pos)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err(self.err("maximum JSON nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => self.expect_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err(self.err("unexpected token")),
            None => Err(self.err("unexpected end of input")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        for &expected in lit {
            if self.bump() != Some(expected) {
                return Err(self.err("unexpected literal"));
            }
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let first = self.bump().ok_or_else(|| self.err("expected digit"))?;
        match first {
            b'0' => {
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in number"));
                }
            }
            b'1'..=b'9' => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("expected digit")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in number"))?;
        if is_float {
            let value = text
                .parse::<f64>()
                .map_err(|_| self.err("invalid floating-point number"))?;
            if !value.is_finite() {
                return Err(self.err("non-finite floating-point number"));
            }
            Ok(JsonValue::Float(value))
        } else {
            text.parse::<i128>()
                .map(JsonValue::Int)
                .map_err(|_| self.err("integer out of range"))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        let mut out = String::new();
        loop {
            let b = self.bump().ok_or_else(|| self.err("unterminated string"))?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.bump().ok_or_else(|| self.err("unterminated escape"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err(
                                        self.err("expected low surrogate after high surrogate")
                                    );
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid low surrogate"));
                                }
                                let combined = 0x10000u32
                                    + (u32::from(code - 0xD800) << 10)
                                    + u32::from(low - 0xDC00);
                                char::from_u32(combined)
                                    .ok_or_else(|| self.err("invalid unicode scalar"))?
                            } else {
                                char::from_u32(u32::from(code))
                                    .ok_or_else(|| self.err("invalid unicode scalar"))?
                            };
                            out.push(ch);
                        }
                        _ => return Err(self.err("unknown escape sequence")),
                    }
                }
                0x00..=0x1F => return Err(self.err("unescaped control character in string")),
                _ => {
                    let start = self.pos - 1;
                    while let Some(next) = self.peek() {
                        if next == b'"' || next == b'\\' || next < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let text = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| self.err("invalid UTF-8 in string"))?;
                    out.push_str(text);
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let b = self
                .bump()
                .ok_or_else(|| self.err("truncated \\u escape"))?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a') + 10,
                b'A'..=b'F' => u16::from(b - b'A') + 10,
                _ => return Err(self.err("non-hex digit in \\u escape")),
            };
            acc = (acc << 4) | digit;
        }
        Ok(acc)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        let _ = self.bump();
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        let _ = self.bump();
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate JSON object key: '{key}'"));
            }
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
}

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
    for key in obj.keys() {
        if !KNOWN_DRAFT_2020_12_KEYWORDS.contains(&key.as_str()) {
            errors.push(format!("{path}: unknown Draft 2020-12 keyword '{key}'"));
        }
    }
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
    if let Some(enum_val) = obj.get("enum") {
        if enum_val.as_array().is_none_or(|a| a.is_empty()) {
            errors.push(format!("{path}.enum: must be a non-empty array"));
        }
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
    for sub_kw in ["items", "additionalProperties", "not"] {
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
        if let Some(val) = obj.get(nonneg_kw) {
            if val.as_int().is_none_or(|n| n < 0) {
                errors.push(format!("{path}.{nonneg_kw}: must be a nonnegative integer"));
            }
        }
    }
    for num_kw in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        if let Some(val) = obj.get(num_kw) {
            if val.as_f64().is_none() {
                errors.push(format!("{path}.{num_kw}: must be a number"));
            }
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

    if let Some(ref_val) = obj.get("$ref") {
        if let Some(ref_str) = ref_val.as_str() {
            match resolve_pointer(root, ref_str) {
                Ok(target) => errors.extend(validate_instance(instance, target, root, path)),
                Err(err) => errors.push(format!("{path}: {err}")),
            }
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

    if let Some(expected_const) = obj.get("const") {
        if !json_equal(instance, expected_const) {
            errors.push(format!(
                "{path}: expected const {expected_const:?}, got {instance:?}"
            ));
        }
    }

    if let Some(enum_val) = obj.get("enum").and_then(JsonValue::as_array) {
        if !enum_val
            .iter()
            .any(|candidate| json_equal(instance, candidate))
        {
            errors.push(format!(
                "{path}: value {instance:?} not in enum {enum_val:?}"
            ));
        }
    }

    if let JsonValue::Str(s) = instance {
        let char_len = s.chars().count() as i128;
        if let Some(min_len) = obj.get("minLength").and_then(JsonValue::as_int) {
            if char_len < min_len {
                errors.push(format!(
                    "{path}: string length {char_len} < minLength {min_len}"
                ));
            }
        }
        if let Some(max_len) = obj.get("maxLength").and_then(JsonValue::as_int) {
            if char_len > max_len {
                errors.push(format!(
                    "{path}: string length {char_len} > maxLength {max_len}"
                ));
            }
        }
    }

    if let Some(num) = instance.as_f64() {
        if let Some(min_val) = obj.get("minimum").and_then(JsonValue::as_f64) {
            if num < min_val {
                errors.push(format!("{path}: value {num} < minimum {min_val}"));
            }
        }
        if let Some(max_val) = obj.get("maximum").and_then(JsonValue::as_f64) {
            if num > max_val {
                errors.push(format!("{path}: value {num} > maximum {max_val}"));
            }
        }
        if let Some(excl_min) = obj.get("exclusiveMinimum").and_then(JsonValue::as_f64) {
            if num <= excl_min {
                errors.push(format!(
                    "{path}: value {num} <= exclusiveMinimum {excl_min}"
                ));
            }
        }
        if let Some(excl_max) = obj.get("exclusiveMaximum").and_then(JsonValue::as_f64) {
            if num >= excl_max {
                errors.push(format!(
                    "{path}: value {num} >= exclusiveMaximum {excl_max}"
                ));
            }
        }
    }

    if let JsonValue::Array(items) = instance {
        let len = items.len() as i128;
        if let Some(min_items) = obj.get("minItems").and_then(JsonValue::as_int) {
            if len < min_items {
                errors.push(format!("{path}: array length {len} < minItems {min_items}"));
            }
        }
        if let Some(max_items) = obj.get("maxItems").and_then(JsonValue::as_int) {
            if len > max_items {
                errors.push(format!("{path}: array length {len} > maxItems {max_items}"));
            }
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

    if let Some(any_of) = obj.get("anyOf").and_then(JsonValue::as_array) {
        if !any_of
            .iter()
            .any(|sub| validate_instance(instance, sub, root, path).is_empty())
        {
            errors.push(format!(
                "{path}: instance did not match any branch in anyOf"
            ));
        }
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

    if let Some(not_schema) = obj.get("not") {
        if validate_instance(instance, not_schema, root, path).is_empty() {
            errors.push(format!(
                "{path}: instance unexpectedly matched `not` schema"
            ));
        }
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
