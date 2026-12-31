use super::{
    decode_run_metadata, encode_run_metadata, RunMetadata, MAX_METADATA_FILE_BYTES,
    METADATA_MAGIC_V1, METADATA_MAGIC_V2, METADATA_MAGIC_V3, METADATA_MAGIC_V4, METADATA_MAGIC_V5,
    METADATA_MAGIC_V6, METADATA_MAGIC_V7,
};

#[test]
fn round_trip_v1_v2_v3_v4_v5_and_workspace_name() {
    let v1 = RunMetadata {
        description: Some("v1".to_owned()),
        command: Some(vec!["echo".to_owned()]),
        exit_code: Some(0),
        ..RunMetadata::default()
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
        ..RunMetadata::default()
    };
    let enc_v2 = encode_run_metadata(&v2);
    assert!(enc_v2.starts_with(METADATA_MAGIC_V2));
    assert_eq!(decode_run_metadata(&enc_v2), Some(v2));

    let v3 = RunMetadata {
        description: Some("v3".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(0),
        workspace_name: Some("worker-a".to_owned()),
        ..RunMetadata::default()
    };
    let enc_v3 = encode_run_metadata(&v3);
    assert!(enc_v3.starts_with(METADATA_MAGIC_V3));
    assert_eq!(decode_run_metadata(&enc_v3), Some(v3));

    let v4 = RunMetadata {
        description: Some("v4".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(0),
        workspace_name: Some("worker-b".to_owned()),
        discarded: true,
        ..RunMetadata::default()
    };
    let enc_v4 = encode_run_metadata(&v4);
    assert!(enc_v4.starts_with(METADATA_MAGIC_V4));
    let dec_v4 = decode_run_metadata(&enc_v4).expect("v4 must decode");
    assert_eq!(dec_v4, v4);
    assert!(!dec_v4.ephemeral_workspace);

    let v5 = RunMetadata {
        description: Some("v5".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(0),
        workspace_name: Some("agent-deadbeef".to_owned()),
        ephemeral_workspace: true,
        ..RunMetadata::default()
    };
    let enc_v5 = encode_run_metadata(&v5);
    assert!(enc_v5.starts_with(METADATA_MAGIC_V5));
    assert_eq!(decode_run_metadata(&enc_v5), Some(v5));

    let mut invalid_v5 = enc_v5.clone();
    *invalid_v5.last_mut().unwrap() = 2;
    assert_eq!(decode_run_metadata(&invalid_v5), None);

    let v6 = RunMetadata {
        description: Some("v6".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(0),
        workspace_name: Some("agent-deadbeef".to_owned()),
        ephemeral_workspace: true,
        max_files: Some(20),
        max_lines: Some(500),
        max_bytes: Some(65_536),
        ..RunMetadata::default()
    };
    let enc_v6 = encode_run_metadata(&v6);
    assert!(enc_v6.starts_with(METADATA_MAGIC_V6));
    assert_eq!(decode_run_metadata(&enc_v6), Some(v6));

    let v7 = RunMetadata {
        description: Some("v7".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(0),
        workspace_name: Some("agent-deadbeef".to_owned()),
        ephemeral_workspace: true,
        max_files: Some(20),
        max_lines: Some(500),
        max_bytes: Some(65_536),
        sandbox_mode: Some("strict".to_owned()),
        sandbox_backend: Some("linux-landlock-userns".to_owned()),
        network_policy: Some("off".to_owned()),
        ..RunMetadata::default()
    };
    let enc_v7 = encode_run_metadata(&v7);
    assert!(enc_v7.starts_with(METADATA_MAGIC_V7));
    assert_eq!(decode_run_metadata(&enc_v7), Some(v7));
}

#[test]
fn encode_v3_and_v5_bound_oversized_args_and_preserve_trailing_fields() {
    let huge = "a".repeat(MAX_METADATA_FILE_BYTES * 2);
    let meta = RunMetadata {
        description: Some("big cmd".to_owned()),
        command: Some(vec!["sh".to_owned(), "-c".to_owned(), huge.clone()]),
        exit_code: Some(2),
        workspace_name: Some("linked-ws".to_owned()),
        ..RunMetadata::default()
    };
    let encoded = encode_run_metadata(&meta);
    assert!(encoded.starts_with(METADATA_MAGIC_V3));
    assert!(encoded.len() <= MAX_METADATA_FILE_BYTES);
    let decoded = decode_run_metadata(&encoded).expect("bounded v3 metadata must decode");
    assert_eq!(decoded.workspace_name.as_deref(), Some("linked-ws"));
    assert_eq!(decoded.exit_code, Some(2));
    assert!(!decoded.ephemeral_workspace);

    let meta_v5 = RunMetadata {
        description: Some("big v5 cmd".to_owned()),
        command: Some(vec!["sh".to_owned(), "-c".to_owned(), huge.clone()]),
        exit_code: Some(7),
        workspace_name: Some("agent-12345678".to_owned()),
        discarded: true,
        ephemeral_workspace: true,
        ..RunMetadata::default()
    };
    let encoded_v5 = encode_run_metadata(&meta_v5);
    assert!(encoded_v5.starts_with(METADATA_MAGIC_V5));
    assert!(encoded_v5.len() <= MAX_METADATA_FILE_BYTES);
    let decoded_v5 = decode_run_metadata(&encoded_v5).expect("bounded v5 metadata must decode");
    assert_eq!(decoded_v5.workspace_name.as_deref(), Some("agent-12345678"));
    assert_eq!(decoded_v5.exit_code, Some(7));
    assert!(decoded_v5.discarded);
    assert!(decoded_v5.ephemeral_workspace);

    let meta_v6 = RunMetadata {
        description: Some("big v6 cmd".to_owned()),
        command: Some(vec!["sh".to_owned(), "-c".to_owned(), huge.clone()]),
        exit_code: Some(9),
        timed_out: true,
        timeout_ms: Some(30_000),
        workspace_name: Some("agent-99999999".to_owned()),
        discarded: true,
        ephemeral_workspace: true,
        max_files: Some(25),
        max_lines: Some(1_000),
        max_bytes: Some(131_072),
        ..RunMetadata::default()
    };
    let encoded_v6 = encode_run_metadata(&meta_v6);
    assert!(encoded_v6.starts_with(METADATA_MAGIC_V6));
    assert!(encoded_v6.len() <= MAX_METADATA_FILE_BYTES);
    let decoded_v6 = decode_run_metadata(&encoded_v6).expect("bounded v6 metadata must decode");
    assert_eq!(decoded_v6.exit_code, Some(9));
    assert!(decoded_v6.timed_out);
    assert_eq!(decoded_v6.timeout_ms, Some(30_000));
    assert_eq!(decoded_v6.workspace_name.as_deref(), Some("agent-99999999"));
    assert!(decoded_v6.discarded);
    assert!(decoded_v6.ephemeral_workspace);
    assert_eq!(decoded_v6.max_files, Some(25));
    assert_eq!(decoded_v6.max_lines, Some(1_000));
    assert_eq!(decoded_v6.max_bytes, Some(131_072));

    let meta_v7 = RunMetadata {
        description: Some("big v7 cmd".to_owned()),
        command: Some(vec!["sh".to_owned(), "-c".to_owned(), huge]),
        exit_code: Some(0),
        workspace_name: Some("default".to_owned()),
        max_files: Some(12),
        sandbox_mode: Some("workspace".to_owned()),
        sandbox_backend: Some("macos-seatbelt".to_owned()),
        network_policy: Some("allowlist".to_owned()),
        ..RunMetadata::default()
    };
    let encoded_v7 = encode_run_metadata(&meta_v7);
    assert!(encoded_v7.starts_with(METADATA_MAGIC_V7));
    assert!(encoded_v7.len() <= MAX_METADATA_FILE_BYTES);
    let decoded_v7 = decode_run_metadata(&encoded_v7).expect("bounded v7 metadata must decode");
    assert_eq!(decoded_v7.max_files, Some(12));
    assert_eq!(decoded_v7.sandbox_mode.as_deref(), Some("workspace"));
    assert_eq!(
        decoded_v7.sandbox_backend.as_deref(),
        Some("macos-seatbelt")
    );
    assert_eq!(decoded_v7.network_policy.as_deref(), Some("allowlist"));
}
