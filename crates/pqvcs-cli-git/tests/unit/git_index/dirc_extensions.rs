//! Unit tests for DIRC index extension signature handling (mandatory lowercase
//! rejection, optional uppercase skipping, and malformed extension bounds).

use pqvcs_cli_git::git::index::dirc::{self, DircEntry, StatFields};
use pqvcs_kernel::git::{git_index_checksum, ObjectFormat};

fn base_dirc_body(format: ObjectFormat) -> Vec<u8> {
    let entries = vec![DircEntry {
        stat: StatFields::default(),
        mode: 0o100644,
        oid: vec![0xAB; format.digest_len()],
        skip_worktree: false,
        path: b"hello.txt".to_vec(),
    }];
    let full = dirc::serialize_dirc(format, &entries).expect("serialize base DIRC");
    let body_end = full
        .len()
        .checked_sub(format.digest_len())
        .expect("checksum fits in serialized DIRC");
    full.get(..body_end).expect("base DIRC body slice").to_vec()
}

fn with_extensions(format: ObjectFormat, extensions: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut buf = base_dirc_body(format);
    for (sig, payload) in extensions {
        buf.extend_from_slice(*sig);
        let len = u32::try_from(payload.len()).expect("extension payload fits u32");
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(payload);
    }
    let checksum = git_index_checksum(format, &buf);
    buf.extend_from_slice(&checksum);
    buf
}

fn with_raw_tail(format: ObjectFormat, tail: &[u8]) -> Vec<u8> {
    let mut buf = base_dirc_body(format);
    buf.extend_from_slice(tail);
    let checksum = git_index_checksum(format, &buf);
    buf.extend_from_slice(&checksum);
    buf
}

#[test]
fn rejects_unknown_lowercase_mandatory_extensions() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        for sig in [b"test", b"ieot", b"link", b"sdir", b"aOPT", b"zOPT"] {
            let buf = with_extensions(format, &[(sig, b"payload")]);
            assert!(
                dirc::parse_dirc(format, &buf).is_none(),
                "expected lowercase extension {sig:?} to be rejected for {format:?}"
            );
        }
    }
}

#[test]
fn rejects_unknown_lowercase_extension_after_supported_and_optional_extensions() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let buf = with_extensions(
            format,
            &[
                (b"TREE", b"\x001 0\n"),
                (b"XOPT", b"optional-data"),
                (b"test", b"mandatory-data"),
            ],
        );
        assert!(
            dirc::parse_dirc(format, &buf).is_none(),
            "expected trailing lowercase extension to be rejected for {format:?}"
        );
    }
}

#[test]
fn skips_unknown_uppercase_optional_extensions() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        for sig in [b"XOPT", b"Aopt", b"Zopt", b"UNTR"] {
            let buf = with_extensions(format, &[(sig, b"optional-payload")]);
            let parsed = dirc::parse_dirc(format, &buf).unwrap_or_else(|| {
                panic!("expected uppercase extension {sig:?} to be skipped for {format:?}")
            });
            assert_eq!(parsed.entries.len(), 1);
            assert_eq!(
                parsed.entries.first().map(|entry| entry.path.as_ref()),
                Some(b"hello.txt".as_slice())
            );
            assert!(parsed.tree_extension.is_none());
        }
    }
}

#[test]
fn preserves_tree_extension_alongside_unknown_uppercase_extensions() {
    let tree_payload = b"\x001 0\n";
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let buf = with_extensions(
            format,
            &[
                (b"XOPT", b"before"),
                (b"TREE", tree_payload),
                (b"YOPT", b"after"),
            ],
        );
        let parsed = dirc::parse_dirc(format, &buf).expect("parse DIRC with TREE + optional ext");
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.tree_extension, Some(tree_payload.as_slice()));
    }
}

#[test]
fn rejects_truncated_or_out_of_bounds_extensions() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        // Truncated extension header (< 8 bytes).
        let truncated_hdr = with_raw_tail(format, b"XOPT\x00\x00");
        assert!(dirc::parse_dirc(format, &truncated_hdr).is_none());

        // Declared payload length exceeds remaining body bytes (uppercase).
        let mut oob_upper = Vec::new();
        oob_upper.extend_from_slice(b"XOPT");
        oob_upper.extend_from_slice(&16u32.to_be_bytes());
        oob_upper.extend_from_slice(b"short");
        let oob_upper_buf = with_raw_tail(format, &oob_upper);
        assert!(dirc::parse_dirc(format, &oob_upper_buf).is_none());

        // Declared payload length overflows remaining body (u32::MAX).
        let mut max_len = Vec::new();
        max_len.extend_from_slice(b"XOPT");
        max_len.extend_from_slice(&u32::MAX.to_be_bytes());
        let max_len_buf = with_raw_tail(format, &max_len);
        assert!(dirc::parse_dirc(format, &max_len_buf).is_none());
    }
}
