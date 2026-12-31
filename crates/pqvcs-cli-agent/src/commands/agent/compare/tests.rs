use super::super::metadata::{decode_run_metadata, encode_run_metadata, RunMetadata};
use super::{format_diffstat_cell, format_timeout_cell};

#[test]
fn metadata_v4_round_trips_discarded_and_workspace() {
    let meta = RunMetadata {
        description: Some("attempt B".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(0),
        timed_out: false,
        timeout_ms: None,
        workspace_name: Some("agent-b".to_owned()),
        discarded: true,
        ephemeral_workspace: false,
        ..RunMetadata::default()
    };
    let encoded = encode_run_metadata(&meta);
    assert!(encoded.starts_with(b"ord/run-meta/v4\0"));
    assert_eq!(decode_run_metadata(&encoded), Some(meta));

    // Truncated v4 payloads must be rejected cleanly.
    for len in 0..encoded.len() {
        assert_eq!(
            decode_run_metadata(encoded.get(..len).unwrap_or(&[])),
            None,
            "v4 prefix of length {len} unexpectedly decoded"
        );
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(decode_run_metadata(&trailing), None);
}

#[test]
fn metadata_v1_v2_and_v3_remain_unchanged_without_v4_fields() {
    let v1 = RunMetadata {
        description: Some("plain".to_owned()),
        command: Some(vec!["true".to_owned()]),
        exit_code: Some(0),
        ..RunMetadata::default()
    };
    let encoded_v1 = encode_run_metadata(&v1);
    assert!(encoded_v1.starts_with(b"ord/run-meta/v1\0"));
    assert_eq!(decode_run_metadata(&encoded_v1), Some(v1));

    let v2 = RunMetadata {
        timed_out: true,
        timeout_ms: Some(5_000),
        ..RunMetadata::default()
    };
    let encoded_v2 = encode_run_metadata(&v2);
    assert!(encoded_v2.starts_with(b"ord/run-meta/v2\0"));
    assert_eq!(decode_run_metadata(&encoded_v2), Some(v2));

    let v3 = RunMetadata {
        workspace_name: Some("agent-a".to_owned()),
        ..RunMetadata::default()
    };
    let encoded_v3 = encode_run_metadata(&v3);
    assert!(encoded_v3.starts_with(b"ord/run-meta/v3\0"));
    assert_eq!(decode_run_metadata(&encoded_v3), Some(v3));
}

#[test]
fn format_timeout_and_diffstat_cells() {
    assert_eq!(format_timeout_cell(false, None), "no");
    assert_eq!(format_timeout_cell(true, None), "yes");
    assert_eq!(format_timeout_cell(true, Some(1_500)), "yes (1500ms)");

    assert_eq!(format_diffstat_cell(3, 1, 0), "+3/-1");
    assert_eq!(format_diffstat_cell(0, 0, 2), "+0/-0 (2 bin)");
}
