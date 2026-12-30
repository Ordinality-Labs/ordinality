use serde_json::json;

use crate::strict_json::{decode_lowercase_hex, lowercase_hex_field};
use crate::AdapterError;

#[test]
fn decode_lowercase_hex_decodes_all_lowercase_nibbles() {
    assert_eq!(
        decode_lowercase_hex("0123456789abcdef"),
        Some(vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])
    );
    assert_eq!(
        decode_lowercase_hex("fedcba9876543210"),
        Some(vec![0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10])
    );
    assert_eq!(decode_lowercase_hex("00ff"), Some(vec![0x00, 0xff]));
    assert_eq!(decode_lowercase_hex("0a"), Some(vec![0x0a]));
}

#[test]
fn decode_lowercase_hex_rejects_empty_and_odd_length_inputs() {
    assert_eq!(decode_lowercase_hex(""), None);
    assert_eq!(decode_lowercase_hex("0"), None);
    assert_eq!(decode_lowercase_hex("a"), None);
    assert_eq!(decode_lowercase_hex("abc"), None);
    assert_eq!(decode_lowercase_hex("01234"), None);
}

#[test]
fn decode_lowercase_hex_rejects_uppercase_non_hex_ascii_and_utf8() {
    // Uppercase A-F
    for invalid in ["AA", "aA", "Aa", "0F", "F0", "ABCDEF"] {
        assert_eq!(decode_lowercase_hex(invalid), None, "input={invalid}");
    }
    // Boundary and non-hex ASCII characters
    for invalid in ["0/", "/0", "0:", ":0", "0`", "`0", "0g", "g0", " 0", "-1"] {
        assert_eq!(decode_lowercase_hex(invalid), None, "input={invalid}");
    }
    // Multi-byte UTF-8 sequences (including even byte lengths: 2 and 4 bytes)
    for invalid in ["é", "🦀", "00é", "é00"] {
        assert_eq!(decode_lowercase_hex(invalid), None, "input={invalid}");
    }
}

#[test]
fn lowercase_hex_field_decodes_valid_hex_and_preserves_shape_errors() {
    let valid = json!({"blob": "01abef"});
    assert_eq!(
        lowercase_hex_field(&valid, "obj", "blob").unwrap(),
        vec![0x01, 0xab, 0xef]
    );

    let missing = lowercase_hex_field(&json!({}), "obj", "blob").unwrap_err();
    assert!(matches!(missing, AdapterError::Shape(_)));
    assert_eq!(missing.to_string(), "obj: missing string field blob");

    for bad in ["", "a", "0A", "zz", "é"] {
        let err = lowercase_hex_field(&json!({"blob": bad}), "obj", "blob").unwrap_err();
        assert!(matches!(err, AdapterError::Shape(_)), "bad={bad}");
        assert_eq!(
            err.to_string(),
            "obj: field blob is not lowercase even hex",
            "bad={bad}"
        );
    }
}
