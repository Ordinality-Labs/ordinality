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
