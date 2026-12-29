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
