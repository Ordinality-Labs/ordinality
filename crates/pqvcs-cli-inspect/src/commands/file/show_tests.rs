//! Unit tests for `ord file show --json` encoding and base64 helpers.

use super::show::{encode_base64, encode_show_json};

#[test]
fn base64_matches_rfc4648_test_vectors() {
    assert_eq!(encode_base64(b""), "");
    assert_eq!(encode_base64(b"f"), "Zg==");
    assert_eq!(encode_base64(b"fo"), "Zm8=");
    assert_eq!(encode_base64(b"foo"), "Zm9v");
    assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
    assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
    assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    assert_eq!(encode_base64(&[0x00, 0x01, 0x02, 0xff]), "AAEC/w==");
}

#[test]
fn encode_show_json_emits_utf8_for_text_files() {
    let out = encode_show_json("deadbeef", "src/main.rs", 12, b"hello world\n", false);
    assert_eq!(
        out,
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file show\",\"ok\":true,\"data\":{\"revision\":\"deadbeef\",\"path\":\"src/main.rs\",\"size\":12,\"returned_bytes\":12,\"truncated\":false,\"encoding\":\"utf8\",\"content\":\"hello world\\n\"}}\n"
    );
}

#[test]
fn encode_show_json_emits_base64_for_binary_and_non_utf8_files() {
    let nul_out = encode_show_json("abcd", "bin/data.bin", 4, &[0x00, 0x01, 0x02, 0xff], false);
    assert!(nul_out.contains("\"encoding\":\"base64\""));
    assert!(nul_out.contains("\"content\":\"AAEC/w==\""));
    assert!(nul_out.contains("\"size\":4"));
    assert!(nul_out.contains("\"returned_bytes\":4"));
    assert!(nul_out.contains("\"truncated\":false"));

    let invalid_utf8 = encode_show_json("abcd", "bin/raw.bin", 3, &[0x80, 0x81, 0x82], false);
    assert!(invalid_utf8.contains("\"encoding\":\"base64\""));
    assert!(invalid_utf8.contains("\"content\":\"gIGC\""));
}

#[test]
fn encode_show_json_trims_incomplete_trailing_utf8_sequence_when_truncated() {
    // "hi" + first 2 bytes of 4-byte emoji U+1F600 (0xF0, 0x9F, 0x98, 0x80)
    let partial = [b'h', b'i', 0xF0, 0x9F];
    let out = encode_show_json("abcd", "notes.txt", 6, &partial, true);
    assert!(out.contains("\"encoding\":\"utf8\""), "unexpected: {out}");
    assert!(out.contains("\"content\":\"hi\""), "unexpected: {out}");
    assert!(out.contains("\"size\":6"), "unexpected: {out}");
    assert!(out.contains("\"returned_bytes\":2"), "unexpected: {out}");
    assert!(out.contains("\"truncated\":true"), "unexpected: {out}");
}
