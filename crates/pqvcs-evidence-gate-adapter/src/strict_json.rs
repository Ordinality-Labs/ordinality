//! Shared strict JSON helpers for hosted adapter contracts.
//!
//! `serde_json` intentionally keeps only one value for a duplicate object key,
//! while these adapters treat ambiguous input as invalid. These helpers parse
//! JSON in a single pass with a depth-tracking `DeserializeSeed` visitor so
//! duplicate keys, excessive nesting and trailing bytes are rejected without a
//! second byte scan.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::json_util::shape;
use crate::AdapterError;

/// Requires an object's key set to be exactly the closed schema key set.
pub(crate) fn exact_keys(value: &Value, path: &str, expected: &[&str]) -> Result<(), AdapterError> {
    let object = value
        .as_object()
        .ok_or_else(|| shape(path, "expected object"))?;
    if object.len() == expected.len() && object.keys().all(|key| expected.contains(&key.as_str())) {
        return Ok(());
    }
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

#[derive(Clone, Copy)]
pub(crate) struct StrictValueSeed {
    depth: usize,
    max_depth: usize,
}

impl StrictValueSeed {
    pub(crate) const fn new(depth: usize, max_depth: usize) -> Self {
        Self { depth, max_depth }
    }

    fn child(self) -> Self {
        Self {
            depth: self.depth.saturating_add(1),
            max_depth: self.max_depth,
        }
    }
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > self.max_depth {
            return Err(de::Error::custom("nesting depth exceeds adapter limit"));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValueSeed {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite float"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let child = self.child();
        let mut values = Vec::new();
        while let Some(elem) = seq.next_element_seed(child)? {
            values.push(elem);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let child = self.child();
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate object key"));
            }
            let value = map.next_value_seed(child)?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// Parses JSON in a single pass while rejecting duplicate object keys,
/// nesting beyond `max_depth`, and trailing bytes.
pub(crate) fn parse_strict_json(bytes: &[u8], max_depth: usize) -> Result<Value, AdapterError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValueSeed {
        depth: 0,
        max_depth,
    }
    .deserialize(&mut deserializer)
    .map_err(|error| shape("json", error))?;
    deserializer.end().map_err(|error| shape("json", error))?;
    Ok(value)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Decodes one non-empty, even-length lowercase hexadecimal string in a single pass.
pub(crate) fn decode_lowercase_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if pairs.is_empty() || !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_byte, lo_byte] in pairs {
        let hi = hex_nibble(hi_byte)?;
        let lo = hex_nibble(lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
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
    decode_lowercase_hex(text)
        .ok_or_else(|| shape(path, format!("field {key} is not lowercase even hex")))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parse_strict_json_decodes_all_json_value_types() {
        let input = br#"{"null":null,"bool":true,"neg":-7,"pos":42,"flt":1.5,"str":"hi\u0021","arr":[1,false,null,"x",{"k":"v"}]}"#;
        let parsed = parse_strict_json(input, 8).unwrap();
        assert_eq!(
            parsed,
            json!({
                "null": null,
                "bool": true,
                "neg": -7,
                "pos": 42,
                "flt": 1.5,
                "str": "hi!",
                "arr": [1, false, null, "x", {"k": "v"}]
            })
        );
    }

    #[test]
    fn parse_strict_json_rejects_duplicate_escaped_keys_depth_and_trailing_bytes() {
        let dup = parse_strict_json(br#"{"a":1,"\u0061":2}"#, 8).unwrap_err();
        assert!(matches!(dup, AdapterError::Shape(_)));
        assert!(dup.to_string().contains("duplicate object key"));

        let at_limit = parse_strict_json(br#"[[[]]]"#, 2).unwrap();
        assert_eq!(at_limit, json!([[[]]]));

        let over_limit = parse_strict_json(br#"[[[[]]]]"#, 2).unwrap_err();
        assert!(matches!(over_limit, AdapterError::Shape(_)));
        assert!(over_limit
            .to_string()
            .contains("nesting depth exceeds adapter limit"));

        let trailing = parse_strict_json(br#"{"ok":true} 1"#, 8).unwrap_err();
        assert!(matches!(trailing, AdapterError::Shape(_)));
        assert!(trailing.to_string().contains("trailing"));
    }

    #[test]
    fn exact_keys_accepts_exact_match_and_reports_sorted_missing_and_unknown() {
        exact_keys(&json!({"b": 1, "a": 2}), "obj", &["a", "b"]).unwrap();

        let err =
            exact_keys(&json!({"z": 1, "b": 2, "x": 3}), "obj", &["c", "a", "b"]).unwrap_err();
        assert!(matches!(err, AdapterError::Shape(_)));
        assert_eq!(
            err.to_string(),
            "obj: object keys differ from closed schema (missing: a,c, unknown: x,z)"
        );
    }
}
