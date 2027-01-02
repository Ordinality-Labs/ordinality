//! Unit tests for `ord file show --json` encoding and base64 helpers.

use super::show::{encode_base64, write_show_json};
use crate::commands::RunContext;
use crate::json;
use crate::term::Presentation;

fn encode_show_json(
    rev_hex: &str,
    path_str: &str,
    total_size: u64,
    captured: &[u8],
    truncated: bool,
) -> String {
    let buf = pqvcs_cli_runtime::run_context::OutputBuffer::new();
    let ctx = RunContext::without_directory(Presentation::plain()).with_output_buffers(
        buf.clone(),
        pqvcs_cli_runtime::run_context::OutputBuffer::new(),
    );
    json::print_success_stream(&ctx, "file show", |w| {
        write_show_json(w, rev_hex, path_str, total_size, captured, truncated);
    })
    .unwrap();
    String::from_utf8(buf.take_bytes()).unwrap()
}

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

#[test]
fn write_show_json_streams_multi_chunk_base64_identically_to_encode_base64() {
    // Exceeds the 3072-byte streaming chunk boundary with non-multiple-of-3 tail.
    let payload: Vec<u8> = (0..7001usize).map(|i| (i % 251) as u8).collect();
    let expected_b64 = encode_base64(&payload);
    let out = encode_show_json("deadbeef", "bin/large.bin", 7001, &payload, false);
    assert!(out.contains("\"encoding\":\"base64\""));
    assert!(out.contains("\"returned_bytes\":7001"));
    assert!(out.contains(&format!("\"content\":\"{expected_b64}\"")));
}
