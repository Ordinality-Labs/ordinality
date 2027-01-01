use pqvcs_kernel::hash::HashAlgorithm;

use super::*;

fn sample_id(byte: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte; 8])
}

#[test]
fn round_trip_checkpoints_codec() {
    let entries = vec![
        CheckpointEntry {
            name: "before-refactor".to_owned(),
            message: Some("tests green".to_owned()),
            created_at: 1_700_000_000_000,
            op_id: sample_id(1),
            view_id: sample_id(2),
        },
        CheckpointEntry {
            name: "after-step-1".to_owned(),
            message: None,
            created_at: 1_700_000_005_000,
            op_id: sample_id(3),
            view_id: sample_id(4),
        },
    ];
    let encoded = encode_checkpoints(&entries).unwrap();
    assert_eq!(decode_checkpoints(&encoded), Some(entries));
}

#[test]
fn decode_rejects_malformed_truncated_oversized_and_trailing_bytes() {
    assert_eq!(decode_checkpoints(b""), None);
    assert_eq!(decode_checkpoints(b"wrong-magic"), None);

    let valid = encode_checkpoints(&[CheckpointEntry {
        name: "cp1".to_owned(),
        message: Some("note".to_owned()),
        created_at: 42,
        op_id: sample_id(9),
        view_id: sample_id(10),
    }])
    .unwrap();

    for len in 0..valid.len() {
        assert_eq!(
            decode_checkpoints(&valid[..len]),
            None,
            "prefix of length {len} unexpectedly decoded"
        );
    }

    let mut with_trailing = valid.clone();
    with_trailing.push(0);
    assert_eq!(decode_checkpoints(&with_trailing), None);

    let oversized = vec![0u8; MAX_CHECKPOINTS_FILE_BYTES + 1];
    assert_eq!(decode_checkpoints(&oversized), None);
}

#[test]
fn encode_rejects_invalid_names_duplicates_and_bounds() {
    assert!(validate_checkpoint_name("").is_err());
    assert!(validate_checkpoint_name("has space").is_err());
    assert!(validate_checkpoint_name("bad\nline").is_err());
    assert!(validate_checkpoint_name(&"a".repeat(MAX_CHECKPOINT_NAME_BYTES + 1)).is_err());
    assert!(validate_checkpoint_name("before-refactor_1.0").is_ok());

    let dup = vec![
        CheckpointEntry {
            name: "dup".to_owned(),
            message: None,
            created_at: 1,
            op_id: sample_id(1),
            view_id: sample_id(2),
        },
        CheckpointEntry {
            name: "dup".to_owned(),
            message: None,
            created_at: 2,
            op_id: sample_id(3),
            view_id: sample_id(4),
        },
    ];
    assert!(encode_checkpoints(&dup).is_err());
}

fn golden_op_id() -> ObjectId {
    ObjectId::parse(&format!("sha384:{}", "01".repeat(48))).unwrap()
}

fn golden_view_id() -> ObjectId {
    ObjectId::parse(&format!("sha384:{}", "02".repeat(48))).unwrap()
}

fn decode_hex_whitespace(hex_str: &str) -> Vec<u8> {
    let compact: String = hex_str.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(compact).unwrap()
}

#[test]
fn golden_vectors_ord_run_checkpoints_v1() {
    // Magic: "ord/run-checkpoints/v1\0" (23 bytes)
    // 6f72642f72756e2d636865636b706f696e74732f763100
    //
    // 1. Empty checkpoint list (count = 0).
    let empty_expected = decode_hex_whitespace(
        "6f72642f72756e2d636865636b706f696e74732f763100
         00000000",
    );
    assert_eq!(encode_checkpoints(&[]).unwrap(), empty_expected);
    assert_eq!(decode_checkpoints(&empty_expected), Some(Vec::new()));

    // 2. Single entry with a message (msg_tag = 1).
    let with_msg_entries = vec![CheckpointEntry {
        name: "before-refactor".to_owned(),
        message: Some("tests green".to_owned()),
        created_at: 1_700_000_005_000, // 0x0000018bcfe57b88
        op_id: golden_op_id(),
        view_id: golden_view_id(),
    }];
    let with_msg_expected = decode_hex_whitespace(&format!(
        "6f72642f72756e2d636865636b706f696e74732f763100
         00000001
         0000000f 6265666f72652d7265666163746f72
         01 0000000b 746573747320677265656e
         0000018bcfe57b88
         00000067 7368613338343a {op_hex}
         00000067 7368613338343a {view_hex}",
        op_hex = "3031".repeat(48),
        view_hex = "3032".repeat(48),
    ));
    assert_eq!(
        encode_checkpoints(&with_msg_entries).unwrap(),
        with_msg_expected
    );
    assert_eq!(
        decode_checkpoints(&with_msg_expected),
        Some(with_msg_entries)
    );

    // 3. Single entry without a message (msg_tag = 0).
    let without_msg_entries = vec![CheckpointEntry {
        name: "step-1".to_owned(),
        message: None,
        created_at: 1_700_000_000_000, // 0x0000018bcfe56800
        op_id: golden_op_id(),
        view_id: golden_view_id(),
    }];
    let without_msg_expected = decode_hex_whitespace(&format!(
        "6f72642f72756e2d636865636b706f696e74732f763100
         00000001
         00000006 737465702d31
         00
         0000018bcfe56800
         00000067 7368613338343a {op_hex}
         00000067 7368613338343a {view_hex}",
        op_hex = "3031".repeat(48),
        view_hex = "3032".repeat(48),
    ));
    assert_eq!(
        encode_checkpoints(&without_msg_entries).unwrap(),
        without_msg_expected
    );
    assert_eq!(
        decode_checkpoints(&without_msg_expected),
        Some(without_msg_entries)
    );

    // 4. Single entry with an empty message Some("") (msg_tag = 1, msg_len = 0).
    let empty_msg_entries = vec![CheckpointEntry {
        name: "empty-msg".to_owned(),
        message: Some(String::new()),
        created_at: 0,
        op_id: golden_op_id(),
        view_id: golden_view_id(),
    }];
    let empty_msg_expected = decode_hex_whitespace(&format!(
        "6f72642f72756e2d636865636b706f696e74732f763100
         00000001
         00000009 656d7074792d6d7367
         01 00000000
         0000000000000000
         00000067 7368613338343a {op_hex}
         00000067 7368613338343a {view_hex}",
        op_hex = "3031".repeat(48),
        view_hex = "3032".repeat(48),
    ));
    assert_eq!(
        encode_checkpoints(&empty_msg_entries).unwrap(),
        empty_msg_expected
    );
    assert_eq!(
        decode_checkpoints(&empty_msg_expected),
        Some(empty_msg_entries)
    );
}

#[test]
fn decode_rejects_bad_msg_tag_invalid_utf8_and_duplicate_names() {
    let base = encode_checkpoints(&[CheckpointEntry {
        name: "cp1".to_owned(),
        message: Some("note".to_owned()),
        created_at: 42,
        op_id: golden_op_id(),
        view_id: golden_view_id(),
    }])
    .unwrap();

    // Layout: magic (23) + count (4) + name_len (4) + "cp1" (3) = offset 34 for msg_tag.
    let name_offset = CHECKPOINTS_MAGIC.len() + 4 + 4;
    let msg_tag_offset = name_offset + 3;
    let msg_offset = msg_tag_offset + 1 + 4;

    // Bad msg_tag values (anything other than 0 or 1).
    for bad_tag in [2u8, 0xff] {
        let mut bad = base.clone();
        bad[msg_tag_offset] = bad_tag;
        assert_eq!(
            decode_checkpoints(&bad),
            None,
            "bad msg_tag {bad_tag} unexpectedly decoded"
        );
    }

    // Invalid UTF-8 in checkpoint name.
    let mut bad_name_utf8 = base.clone();
    bad_name_utf8[name_offset] = 0xff;
    assert_eq!(decode_checkpoints(&bad_name_utf8), None);

    // Invalid UTF-8 in checkpoint message.
    let mut bad_msg_utf8 = base.clone();
    bad_msg_utf8[msg_offset] = 0xff;
    assert_eq!(decode_checkpoints(&bad_msg_utf8), None);

    // Duplicate checkpoint names on decode: build a 2-entry payload by duplicating the single entry.
    let entry_bytes = &base[CHECKPOINTS_MAGIC.len() + 4..];
    let mut dup_payload = Vec::with_capacity(CHECKPOINTS_MAGIC.len() + 4 + entry_bytes.len() * 2);
    dup_payload.extend_from_slice(CHECKPOINTS_MAGIC);
    dup_payload.extend_from_slice(&2u32.to_be_bytes());
    dup_payload.extend_from_slice(entry_bytes);
    dup_payload.extend_from_slice(entry_bytes);
    assert_eq!(decode_checkpoints(&dup_payload), None);
}

#[test]
fn new_checkpoint_name_rejects_reserved_subcommands() {
    for reserved in ["list", "show", "diff"] {
        assert!(
            validate_new_checkpoint_name(reserved).is_err(),
            "expected reserved name '{reserved}' to be rejected"
        );
    }
    assert!(validate_new_checkpoint_name("show-1").is_ok());
    assert!(validate_new_checkpoint_name("diff_v2").is_ok());
}

#[test]
fn cli_args_parse_checkpoint_show_and_diff() {
    use clap::{Args as _, FromArgMatches as _};

    let cmd = AgentCheckpointArgs::augment_args(clap::Command::new("checkpoint"));

    let m = cmd
        .clone()
        .try_get_matches_from([
            "checkpoint",
            "show",
            "step-1",
            "--run",
            "abcd",
            "--stat",
            "--patch",
        ])
        .unwrap();
    let parsed = AgentCheckpointArgs::from_arg_matches(&m).unwrap();
    match parsed.subcommand {
        Some(AgentCheckpointCommand::Show(s)) => {
            assert_eq!(s.name, "step-1");
            assert_eq!(s.run.as_deref(), Some("abcd"));
            assert!(s.stat);
            assert!(s.patch);
        }
        other => panic!("expected Show, got {other:?}"),
    }

    let m = cmd
        .clone()
        .try_get_matches_from([
            "checkpoint",
            "diff",
            "step-1",
            "step-2",
            "--run",
            "abcd",
            "--stat",
            "--",
            "src/lib.rs",
            "README.md",
        ])
        .unwrap();
    let parsed = AgentCheckpointArgs::from_arg_matches(&m).unwrap();
    match parsed.subcommand {
        Some(AgentCheckpointCommand::Diff(d)) => {
            assert_eq!(d.from, "step-1");
            assert_eq!(d.to.as_deref(), Some("step-2"));
            assert_eq!(d.run.as_deref(), Some("abcd"));
            assert!(d.stat);
            assert_eq!(
                d.paths,
                vec![PathBuf::from("src/lib.rs"), PathBuf::from("README.md")]
            );
        }
        other => panic!("expected Diff, got {other:?}"),
    }

    let m = cmd
        .try_get_matches_from(["checkpoint", "diff", "step-1", "--", "src/lib.rs"])
        .unwrap();
    let parsed = AgentCheckpointArgs::from_arg_matches(&m).unwrap();
    match parsed.subcommand {
        Some(AgentCheckpointCommand::Diff(d)) => {
            assert_eq!(d.from, "step-1");
            assert_eq!(d.to, None);
            assert_eq!(d.paths, vec![PathBuf::from("src/lib.rs")]);
        }
        other => panic!("expected Diff with omitted <to>, got {other:?}"),
    }
}
