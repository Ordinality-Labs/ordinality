use std::path::PathBuf;

use crate::client::{parse_envelope, OrdClient, ENVELOPE_SCHEMA};

#[test]
fn parses_success_envelope() {
    let raw = r#"{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{"working_copy":"abc123","changes":[]}}"#;
    let res = parse_envelope("status", raw, "", Some(0)).expect("valid");
    assert_eq!(res.schema, ENVELOPE_SCHEMA);
    assert_eq!(res.command, "status");
    assert!(res.ok);
    assert_eq!(res.data["working_copy"], "abc123");
}

#[test]
fn parses_error_envelope_with_hint() {
    let err_json = r#"{"schema":"ordinality.cli.v1","command":"status","ok":false,"error":{"kind":"lock_busy","message":"repository lock is busy","hint":"wait or pass --lock-timeout 10s"}}"#;
    let err = parse_envelope("status", "", err_json, Some(1)).unwrap_err();
    assert_eq!(err.kind(), "lock_busy");
    assert_eq!(err.message(), "repository lock is busy");
    assert_eq!(err.hint(), Some("wait or pass --lock-timeout 10s"));
}

#[test]
fn rejects_unknown_schema() {
    let raw = r#"{"schema":"unknown.v9","command":"status","ok":true,"data":{}}"#;
    let err = parse_envelope("status", raw, "", Some(0)).unwrap_err();
    assert_eq!(err.kind(), "protocol_error");
}

#[test]
fn debug_redacts_agent_key() {
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned())
        .with_agent_env(
            Some("run-123".to_owned()),
            Some("super-secret-agent-key-value".to_owned()),
        );
    let debug_str = format!("{client:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("super-secret-agent-key-value"));
}
