use serde_json::json;

use super::{decode_lowercase_hex, exact_keys, lowercase_hex_field, parse_strict_json};
use crate::AdapterError;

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

    let err = exact_keys(&json!({"z": 1, "b": 2, "x": 3}), "obj", &["c", "a", "b"]).unwrap_err();
    assert!(matches!(err, AdapterError::Shape(_)));
    assert_eq!(
        err.to_string(),
        "obj: object keys differ from closed schema (missing: a,c, unknown: x,z)"
    );
}

#[test]
fn decode_lowercase_hex_accepts_valid_lowercase_pairs() {
    assert_eq!(
        decode_lowercase_hex("0123456789abcdef"),
        Some(vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])
    );
    assert_eq!(
        decode_lowercase_hex("00090a0f90999a9fa0a9aaaff0f9faff"),
        Some(vec![
            0x00, 0x09, 0x0a, 0x0f, 0x90, 0x99, 0x9a, 0x9f, 0xa0, 0xa9, 0xaa, 0xaf, 0xf0, 0xf9,
            0xfa, 0xff,
        ])
    );
}

#[test]
fn decode_lowercase_hex_rejects_invalid_inputs() {
    // Empty and odd-length strings.
    assert_eq!(decode_lowercase_hex(""), None);
    assert_eq!(decode_lowercase_hex("0"), None);
    assert_eq!(decode_lowercase_hex("a"), None);
    assert_eq!(decode_lowercase_hex("012"), None);
    assert_eq!(decode_lowercase_hex("abc"), None);

    // Uppercase hex letters.
    assert_eq!(decode_lowercase_hex("A0"), None);
    assert_eq!(decode_lowercase_hex("0F"), None);
    assert_eq!(decode_lowercase_hex("ABCDEF"), None);
    assert_eq!(decode_lowercase_hex("deadBEEF"), None);

    // Non-hex ASCII (including characters adjacent to '0'-'9' and 'a'-'f').
    for bad in [
        "/0", "0/", ":0", "0:", "`0", "0`", "g0", "0g", " 0", "0-", "zz",
    ] {
        assert_eq!(decode_lowercase_hex(bad), None, "expected {bad:?} to fail");
    }

    // Multi-byte UTF-8 inputs (including even byte length).
    assert_eq!("é".len(), 2);
    assert_eq!(decode_lowercase_hex("é"), None);
    assert_eq!(decode_lowercase_hex("00é0"), None);
    assert_eq!(decode_lowercase_hex("🦀"), None);
}

#[test]
fn lowercase_hex_field_decodes_or_reports_shape_error() {
    let ok = lowercase_hex_field(&json!({"blob": "0a1b2c"}), "rec", "blob").unwrap();
    assert_eq!(ok, vec![0x0a, 0x1b, 0x2c]);

    let err = lowercase_hex_field(&json!({"blob": "0A1b"}), "rec", "blob").unwrap_err();
    assert!(matches!(err, AdapterError::Shape(_)));
    assert_eq!(err.to_string(), "rec: field blob is not lowercase even hex");
}
