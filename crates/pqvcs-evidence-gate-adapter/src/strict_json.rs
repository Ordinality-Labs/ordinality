//! Shared strict JSON helpers for hosted adapter contracts.
//!
//! `serde_json` intentionally keeps only one value for a duplicate object key,
//! while these adapters treat ambiguous input as invalid. These helpers scan
//! already valid JSON before semantic decoding so duplicate keys, excessive
//! nesting and trailing bytes are rejected before allocation in typed output.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::json_util::shape;
use crate::AdapterError;

/// Requires an object's key set to be exactly the closed schema key set.
pub(crate) fn exact_keys(value: &Value, path: &str, expected: &[&str]) -> Result<(), AdapterError> {
    let object = value
        .as_object()
        .ok_or_else(|| shape(path, "expected object"))?;
    let actual: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let wanted: BTreeSet<&str> = expected.iter().copied().collect();
    if actual != wanted {
        return Err(shape(
            path,
            format!(
                "object keys differ from closed schema (missing: {}, unknown: {})",
                wanted
                    .difference(&actual)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(","),
                actual
                    .difference(&wanted)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        ));
    }
    Ok(())
}

fn byte_at(bytes: &[u8], position: usize) -> Result<u8, AdapterError> {
    bytes
        .get(position)
        .copied()
        .ok_or_else(|| shape("json", "unexpected end while scanning object keys"))
}

fn skip_ws(bytes: &[u8], position: &mut usize) {
    while matches!(bytes.get(*position), Some(b' ' | b'\n' | b'\r' | b'\t')) {
        *position = position.saturating_add(1);
    }
}

fn scan_string(bytes: &[u8], position: &mut usize) -> Result<usize, AdapterError> {
    if byte_at(bytes, *position)? != b'\"' {
        return Err(shape("json", "expected string"));
    }
    *position = position.saturating_add(1);
    loop {
        match byte_at(bytes, *position)? {
            b'\"' => {
                *position = position.saturating_add(1);
                return Ok(*position);
            }
            b'\\' => {
                *position = position.saturating_add(2);
            }
            _ => {
                *position = position.saturating_add(1);
            }
        }
    }
}

fn scan_value(
    bytes: &[u8],
    position: &mut usize,
    depth: usize,
    max_depth: usize,
) -> Result<(), AdapterError> {
    if depth > max_depth {
        return Err(shape("json", "nesting depth exceeds adapter limit"));
    }
    skip_ws(bytes, position);
    match byte_at(bytes, *position)? {
        b'\"' => {
            scan_string(bytes, position)?;
        }
        b'{' => {
            *position = position.saturating_add(1);
            let mut keys = BTreeSet::new();
            skip_ws(bytes, position);
            if byte_at(bytes, *position)? == b'}' {
                *position = position.saturating_add(1);
                return Ok(());
            }
            loop {
                skip_ws(bytes, position);
                let start = *position;
                scan_string(bytes, position)?;
                let end = *position;
                let raw = bytes
                    .get(start..end)
                    .ok_or_else(|| shape("json", "object key outside input"))?;
                let key: String = serde_json::from_slice(raw)
                    .map_err(|error| shape("json", format!("invalid object key: {error}")))?;
                if !keys.insert(key) {
                    return Err(shape("json", "duplicate object key"));
                }
                skip_ws(bytes, position);
                if byte_at(bytes, *position)? != b':' {
                    return Err(shape("json", "expected object colon"));
                }
                *position = position.saturating_add(1);
                scan_value(bytes, position, depth.saturating_add(1), max_depth)?;
                skip_ws(bytes, position);
                match byte_at(bytes, *position)? {
                    b',' => {
                        *position = position.saturating_add(1);
                    }
                    b'}' => {
                        *position = position.saturating_add(1);
                        return Ok(());
                    }
                    _ => return Err(shape("json", "expected object separator")),
                }
            }
        }
        b'[' => {
            *position = position.saturating_add(1);
            skip_ws(bytes, position);
            if byte_at(bytes, *position)? == b']' {
                *position = position.saturating_add(1);
                return Ok(());
            }
            loop {
                scan_value(bytes, position, depth.saturating_add(1), max_depth)?;
                skip_ws(bytes, position);
                match byte_at(bytes, *position)? {
                    b',' => {
                        *position = position.saturating_add(1);
                    }
                    b']' => {
                        *position = position.saturating_add(1);
                        return Ok(());
                    }
                    _ => return Err(shape("json", "expected array separator")),
                }
            }
        }
        _ => {
            while !matches!(
                bytes.get(*position),
                None | Some(b',' | b']' | b'}' | b' ' | b'\n' | b'\r' | b'\t')
            ) {
                *position = position.saturating_add(1);
            }
        }
    }
    Ok(())
}

/// Rejects duplicate object keys anywhere in already-valid JSON, plus trailing
/// bytes or nesting beyond `max_depth`.
pub(crate) fn reject_duplicate_keys(bytes: &[u8], max_depth: usize) -> Result<(), AdapterError> {
    let mut position = 0;
    scan_value(bytes, &mut position, 0, max_depth)?;
    skip_ws(bytes, &mut position);
    if position != bytes.len() {
        return Err(shape("json", "trailing bytes"));
    }
    Ok(())
}

/// Decodes one lowercase, non-empty, even-length hexadecimal JSON string.
pub(crate) fn lowercase_hex_field(
    value: &Value,
    path: &str,
    key: &str,
) -> Result<Vec<u8>, AdapterError> {
    let text = value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| shape(path, format!("missing string field {key}")))?;
    if text.is_empty()
        || text.len() % 2 != 0
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(shape(
            path,
            format!("field {key} is not lowercase even hex"),
        ));
    }
    hex::decode(text).map_err(|error| shape(path, format!("invalid hex field {key}: {error}")))
}
