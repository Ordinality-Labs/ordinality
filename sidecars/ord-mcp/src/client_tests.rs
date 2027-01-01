use std::path::PathBuf;

use serde_json::json;

use crate::client::{
    parse_envelope, CliEnvelope, EnvelopeError, OrdClient, OrdSuccess, ENVELOPE_SCHEMA,
};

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

#[test]
fn with_repo_dir_overrides_directory_and_preserves_client_settings() {
    let base = OrdClient::new(
        PathBuf::from("/usr/bin/ord"),
        PathBuf::from("/repo/primary"),
        "12s".to_owned(),
    )
    .with_agent_env(Some("run-42".to_owned()), Some("secret-key".to_owned()))
    .with_max_stdout_bytes(4096);

    let scoped = base.clone().with_repo_dir(PathBuf::from("/repo/ws-2"));
    assert_eq!(base.repo_dir(), PathBuf::from("/repo/primary"));
    assert_eq!(scoped.repo_dir(), PathBuf::from("/repo/ws-2"));
    let debug_str = format!("{scoped:?}");
    assert!(debug_str.contains("12s"));
    assert!(debug_str.contains("run-42"));
    assert!(debug_str.contains("[REDACTED]"));
    assert!(debug_str.contains("4096"));
    assert!(!debug_str.contains("secret-key"));
}

#[test]
fn envelope_error_round_trips_with_and_without_hint() {
    let without_hint = EnvelopeError {
        kind: "not_found".to_owned(),
        message: "revision not found".to_owned(),
        hint: None,
    };
    let val = serde_json::to_value(&without_hint).expect("serialize without hint");
    assert!(val.get("hint").is_none());
    let parsed: EnvelopeError = serde_json::from_value(val).expect("deserialize without hint");
    assert_eq!(parsed, without_hint);

    let with_hint = EnvelopeError {
        kind: "lock_busy".to_owned(),
        message: "lock held".to_owned(),
        hint: Some("retry later".to_owned()),
    };
    let val_hint = serde_json::to_value(&with_hint).expect("serialize with hint");
    assert_eq!(val_hint["hint"], "retry later");
    let parsed_hint: EnvelopeError =
        serde_json::from_value(val_hint).expect("deserialize with hint");
    assert_eq!(parsed_hint, with_hint);
}

#[test]
fn cli_envelope_and_ord_success_round_trip() {
    let success = OrdSuccess {
        schema: ENVELOPE_SCHEMA,
        command: "log".to_owned(),
        ok: true,
        data: json!({"entries": [1, 2]}),
    };
    let serialized = serde_json::to_string(&success).expect("serialize OrdSuccess");
    let env: CliEnvelope = serde_json::from_str(&serialized).expect("deserialize CliEnvelope");
    assert_eq!(env.schema, ENVELOPE_SCHEMA);
    assert_eq!(env.command, "log");
    assert!(env.ok);
    assert_eq!(env.data, Some(json!({"entries": [1, 2]})));
    assert_eq!(env.error, None);

    let err_env: CliEnvelope = serde_json::from_str(
        r#"{"schema":"ordinality.cli.v1","command":"diff","ok":false,"error":{"kind":"bad_rev","message":"unknown rev"},"extra":true}"#,
    )
    .expect("deserialize error CliEnvelope");
    assert_eq!(err_env.schema, ENVELOPE_SCHEMA);
    assert_eq!(err_env.command, "diff");
    assert!(!err_env.ok);
    assert_eq!(err_env.data, None);
    assert_eq!(
        err_env.error,
        Some(EnvelopeError {
            kind: "bad_rev".to_owned(),
            message: "unknown rev".to_owned(),
            hint: None,
        })
    );
}
