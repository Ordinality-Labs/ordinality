use std::fs;
use std::path::Path;

use pqvcs_kernel::crypto::KeyId;

use super::super::{load_key_file, parse_key_file_bytes, MAX_KEY_FILE_LEN};

#[test]
fn key_file_parses_hex_comments_and_blank_lines() {
    let k1 = "01".repeat(48);
    let k2 = "AB".repeat(48);
    let content = format!(
        "# Release signing keys\n\n  {k1}  \r\n# inline comment below\n{k2} # 2026 key\n   \n"
    );
    let ids = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap();
    assert_eq!(ids, vec![KeyId([0x01; 48]), KeyId([0xab; 48])]);
}

#[test]
fn key_file_rejects_empty_and_comment_only_files() {
    for content in ["", "   \n\t\r\n", "# only a comment\n# and another\n"] {
        let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        assert!(err.to_string().contains("no Key_IDs"), "{err}");
    }
}

#[test]
fn key_file_rejects_malformed_hex_with_line_number() {
    let valid = "aa".repeat(48);
    let content = format!("# header\n{valid}\nnot-a-valid-key\n");
    let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    let msg = err.to_string();
    assert!(msg.contains("line 3"), "{msg}");
    assert!(msg.contains("96 hexadecimal characters"), "{msg}");
}

#[test]
fn key_file_rejects_invalid_utf8() {
    let err = parse_key_file_bytes(Path::new("keys.txt"), &[0xff, 0xfe]).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    assert!(err.to_string().contains("UTF-8"), "{err}");
}

#[test]
fn key_file_rejects_oversized_file() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-key-file-big-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("big.txt");
    fs::write(&path, vec![b'#'; MAX_KEY_FILE_LEN + 1]).unwrap();
    let err = load_key_file(&path).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    assert!(err.to_string().contains("64 KiB"), "{err}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn key_file_handles_empty_and_exact_limit_files() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-sign-key-file-bounds-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let empty_path = dir.join("empty.txt");
    fs::write(&empty_path, b"").unwrap();
    let err = load_key_file(&empty_path).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    assert!(err.to_string().contains("no Key_IDs"), "{err}");
    let exact_path = dir.join("exact.txt");
    let key_hex = "ab".repeat(KeyId::LEN);
    let mut content = format!("{key_hex}\n# ");
    content.push_str(&"x".repeat(MAX_KEY_FILE_LEN - content.len() - 1));
    content.push('\n');
    assert_eq!(content.len(), MAX_KEY_FILE_LEN);
    fs::write(&exact_path, &content).unwrap();
    let ids = load_key_file(&exact_path).unwrap();
    assert_eq!(ids, vec![KeyId([0xab; KeyId::LEN])]);

    fs::remove_dir_all(&dir).unwrap();
}
