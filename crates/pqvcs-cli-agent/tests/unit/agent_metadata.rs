use pqvcs_cli_agent::commands::agent::metadata::{
    decode_run_metadata, encode_run_metadata, format_list_summary, format_run_status_label,
    RunMetadata, MAX_METADATA_FILE_BYTES, METADATA_MAGIC_V2,
};
use pqvcs_cli_agent::commands::agent::RunStatus;

#[test]
fn round_trip_all_fields_and_negative_exit_code() {
    let meta = RunMetadata {
        description: Some("Refactor parser — handle UTF-8".to_owned()),
        command: Some(vec![
            "cargo".to_owned(),
            "test".to_owned(),
            "--".to_owned(),
            "hello world".to_owned(),
        ]),
        exit_code: Some(-1_073_741_819),
        timed_out: false,
        timeout_ms: None,
    };
    let encoded = encode_run_metadata(&meta);
    assert_eq!(decode_run_metadata(&encoded), Some(meta));
}

#[test]
fn round_trip_timeout_v2_metadata() {
    let meta = RunMetadata {
        description: Some("hung run".to_owned()),
        command: Some(vec!["sleep".to_owned(), "30".to_owned()]),
        exit_code: Some(143),
        timed_out: true,
        timeout_ms: Some(2_000),
    };
    let encoded = encode_run_metadata(&meta);
    assert!(encoded.starts_with(METADATA_MAGIC_V2));
    assert_eq!(decode_run_metadata(&encoded), Some(meta));
}

#[test]
fn round_trip_minimal_and_zero_exit() {
    let meta = RunMetadata {
        description: None,
        command: Some(vec!["true".to_owned()]),
        exit_code: Some(0),
        timed_out: false,
        timeout_ms: None,
    };
    let encoded = encode_run_metadata(&meta);
    assert_eq!(decode_run_metadata(&encoded), Some(meta));
}

#[test]
fn decode_rejects_malformed_truncated_oversized_and_trailing_bytes() {
    assert_eq!(decode_run_metadata(b""), None);
    assert_eq!(decode_run_metadata(b"wrong-magic"), None);

    let valid = encode_run_metadata(&RunMetadata {
        description: Some("ok".to_owned()),
        command: Some(vec!["echo".to_owned(), "hi".to_owned()]),
        exit_code: Some(1),
        timed_out: false,
        timeout_ms: None,
    });
    // Every strict prefix must fail decoding.
    for len in 0..valid.len() {
        assert_eq!(
            decode_run_metadata(&valid[..len]),
            None,
            "prefix of length {len} unexpectedly decoded"
        );
    }
    // Trailing garbage must fail decoding.
    let mut with_trailing = valid.clone();
    with_trailing.push(0);
    assert_eq!(decode_run_metadata(&with_trailing), None);

    // Oversized buffer must fail decoding.
    let oversized = vec![0u8; MAX_METADATA_FILE_BYTES + 1];
    assert_eq!(decode_run_metadata(&oversized), None);
}

#[test]
fn encode_bounds_oversized_command_arguments() {
    let huge = "a".repeat(MAX_METADATA_FILE_BYTES * 2);
    let meta = RunMetadata {
        description: Some("big cmd".to_owned()),
        command: Some(vec!["sh".to_owned(), "-c".to_owned(), huge]),
        exit_code: Some(2),
        timed_out: false,
        timeout_ms: None,
    };
    let encoded = encode_run_metadata(&meta);
    assert!(encoded.len() <= MAX_METADATA_FILE_BYTES);
    let decoded = decode_run_metadata(&encoded).expect("bounded metadata must decode");
    assert_eq!(decoded.description.as_deref(), Some("big cmd"));
    assert_eq!(decoded.exit_code, Some(2));
    assert!(decoded.command.as_ref().is_some_and(|c| c.len() == 3));
}

#[test]
fn status_labels_distinguish_failed_runs() {
    assert_eq!(format_run_status_label(RunStatus::Ended, None), "ended");
    assert_eq!(format_run_status_label(RunStatus::Ended, Some(0)), "ended");
    assert_eq!(
        format_run_status_label(RunStatus::Ended, Some(1)),
        "failed(1)"
    );
    assert_eq!(
        format_run_status_label(RunStatus::Ended, Some(-1)),
        "failed(-1)"
    );
    assert_eq!(
        format_run_status_label(RunStatus::Dead, Some(137)),
        "dead(137)"
    );
    assert_eq!(format_run_status_label(RunStatus::Dead, None), "dead");
    assert_eq!(format_run_status_label(RunStatus::Active, None), "active");
}

#[test]
fn list_summary_escapes_control_chars_and_falls_back_to_command() {
    let (desc, is_fallback) =
        format_list_summary(Some("fix\x1b[31m\nbug"), Some(&["cargo".to_owned()])).unwrap();
    assert!(!is_fallback);
    assert!(!desc.contains('\x1b'));
    assert!(desc.contains(r"fix\x1b[31m\x0abug"));

    let (cmd, is_fallback) = format_list_summary(
        None,
        Some(&["sh".to_owned(), "-c".to_owned(), "exit 1".to_owned()]),
    )
    .unwrap();
    assert!(is_fallback);
    assert_eq!(cmd, "sh -c 'exit 1'");

    assert_eq!(format_list_summary(None, None), None);
}
