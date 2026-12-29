use super::{
    decode_run_metadata, encode_run_metadata, RunMetadata, MAX_METADATA_FILE_BYTES,
    METADATA_MAGIC_V1, METADATA_MAGIC_V2, METADATA_MAGIC_V3, METADATA_MAGIC_V4,
};

#[test]
fn round_trip_v1_v2_v3_v4_and_workspace_name() {
    let v1 = RunMetadata {
        description: Some("v1".to_owned()),
        command: Some(vec!["echo".to_owned()]),
        exit_code: Some(0),
        timed_out: false,
        timeout_ms: None,
        workspace_name: None,
        discarded: false,
    };
    let enc_v1 = encode_run_metadata(&v1);
    assert!(enc_v1.starts_with(METADATA_MAGIC_V1));
    assert_eq!(decode_run_metadata(&enc_v1), Some(v1));

    let v2 = RunMetadata {
        description: Some("v2".to_owned()),
        command: Some(vec!["sleep".to_owned()]),
        exit_code: Some(143),
        timed_out: true,
        timeout_ms: Some(2_000),
        workspace_name: None,
        discarded: false,
    };
    let enc_v2 = encode_run_metadata(&v2);
    assert!(enc_v2.starts_with(METADATA_MAGIC_V2));
    assert_eq!(decode_run_metadata(&enc_v2), Some(v2));

    let v3 = RunMetadata {
        description: Some("v3".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(0),
        timed_out: false,
        timeout_ms: None,
        workspace_name: Some("worker-a".to_owned()),
        discarded: false,
    };
    let enc_v3 = encode_run_metadata(&v3);
    assert!(enc_v3.starts_with(METADATA_MAGIC_V3));
    assert_eq!(decode_run_metadata(&enc_v3), Some(v3));

    let v4 = RunMetadata {
        description: Some("v4".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(0),
        timed_out: false,
        timeout_ms: None,
        workspace_name: Some("worker-b".to_owned()),
        discarded: true,
    };
    let enc_v4 = encode_run_metadata(&v4);
    assert!(enc_v4.starts_with(METADATA_MAGIC_V4));
    assert_eq!(decode_run_metadata(&enc_v4), Some(v4));
}

#[test]
fn encode_v3_bounds_oversized_args_and_preserves_workspace_name() {
    let huge = "a".repeat(MAX_METADATA_FILE_BYTES * 2);
    let meta = RunMetadata {
        description: Some("big cmd".to_owned()),
        command: Some(vec!["sh".to_owned(), "-c".to_owned(), huge]),
        exit_code: Some(2),
        timed_out: false,
        timeout_ms: None,
        workspace_name: Some("linked-ws".to_owned()),
        discarded: false,
    };
    let encoded = encode_run_metadata(&meta);
    assert!(encoded.starts_with(METADATA_MAGIC_V3));
    assert!(encoded.len() <= MAX_METADATA_FILE_BYTES);
    let decoded = decode_run_metadata(&encoded).expect("bounded v3 metadata must decode");
    assert_eq!(decoded.workspace_name.as_deref(), Some("linked-ws"));
    assert_eq!(decoded.exit_code, Some(2));
}
