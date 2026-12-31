use super::{
    command_failure_event, output_log, spawn_failure_event, CommandMetadata, CompletedRun,
    Duration, LogLevel, OsString, OutputStream, StreamCapture, Value, REDACTED,
};
use crate::process::Termination;

fn completed_run(stdout_tail: &str, stderr_tail: &str, tail_truncated: bool) -> CompletedRun {
    CompletedRun {
        termination: Termination::Exit(1),
        exit_code: 1,
        duration: Duration::from_millis(1),
        stdout: StreamCapture {
            tail: stdout_tail.as_bytes().to_vec(),
            tail_truncated,
            ..StreamCapture::default()
        },
        stderr: StreamCapture {
            tail: stderr_tail.as_bytes().to_vec(),
            tail_truncated,
            ..StreamCapture::default()
        },
        child_pid: 123,
    }
}

#[test]
fn metadata_derives_low_cardinality_transaction_name() {
    let command = vec![
        OsString::from("target/release/ord"),
        OsString::from("status"),
        OsString::from("--json"),
    ];
    let metadata = CommandMetadata::new(&command, None, false);
    assert_eq!(metadata.executable_name, "ord");
    assert_eq!(metadata.transaction_name, "ord");
    assert_eq!(metadata.arg_count, 2);
    assert!(metadata.redacted_argv.is_none());
}

#[test]
fn metadata_does_not_infer_transaction_from_secret_valued_arguments() {
    let command = vec![
        OsString::from("ord"),
        OsString::from("--token"),
        OsString::from("abc12345"),
    ];
    let metadata = CommandMetadata::new(&command, None, false);
    assert_eq!(metadata.transaction_name, "ord");
    assert!(!metadata.transaction_name.contains("abc12345"));
}

#[test]
fn metadata_override_wins() {
    let command = vec![OsString::from("ord"), OsString::from("status")];
    let metadata = CommandMetadata::new(&command, Some("ord custom"), true);
    assert_eq!(metadata.transaction_name, "ord custom");
    assert!(metadata.redacted_argv.is_some());
}

#[test]
fn json_output_line_preserves_fields_and_redacts_secrets() {
    let log = output_log(
        OutputStream::Stdout,
        r#"{"level":"error","message":"bad input","token":"abc123","nested":{"password":"swordfish"},"count":2}"#,
    );
    assert_eq!(log.level, LogLevel::Error);
    assert_eq!(log.body, "bad input");
    assert_eq!(log.attributes["token"].0, Value::from(REDACTED));
    assert_eq!(
        log.attributes["nested"].0["password"],
        Value::from(REDACTED)
    );
    assert_eq!(log.attributes["count"].0, Value::from(2));
}

#[test]
fn json_output_without_message_uses_redacted_document_body() {
    let log = output_log(
        OutputStream::Stdout,
        r#"{"token":"abc123","nested":{"password":"swordfish"},"count":2}"#,
    );
    assert!(!log.body.contains("abc123"));
    assert!(!log.body.contains("swordfish"));
    assert!(log.body.contains(REDACTED));
    assert_eq!(log.attributes["output.format"].0, Value::from("json"));
}

#[test]
fn json_object_message_is_serialized_after_redaction() {
    let log = output_log(
        OutputStream::Stdout,
        r#"{"message":{"password":"swordfish","note":"ok"}}"#,
    );
    assert!(!log.body.contains("swordfish"));
    assert!(log.body.contains(REDACTED));
    assert!(log.body.contains("ok"));
}

#[test]
fn valid_json_is_structured_redacted_before_text_redaction() {
    let log = output_log(
        OutputStream::Stdout,
        r#"{"message":"password=alpha","token":"abc123"}"#,
    );
    assert!(!log.body.contains("alpha"));
    assert_eq!(log.attributes["token"].0, Value::from(REDACTED));
}

#[test]
fn failure_event_redacts_structured_json_tails() {
    let command = vec![OsString::from("ord")];
    let metadata = CommandMetadata::new(&command, None, false);
    let run = completed_run(
        r#"{"message":"ok","password":"stdout-secret"}"#,
        r#"{"message":"ok","password":"stderr-secret"}"#,
        false,
    );
    let event = command_failure_event(&metadata, &run);
    let stdout_tail = event.extra["output.stdout.tail"]
        .as_str()
        .unwrap_or_default();
    let stderr_tail = event.extra["output.stderr.tail"]
        .as_str()
        .unwrap_or_default();
    assert!(!stdout_tail.contains("stdout-secret"));
    assert!(!stderr_tail.contains("stderr-secret"));
    assert!(stdout_tail.contains(REDACTED));
    assert!(stderr_tail.contains(REDACTED));
}

#[test]
fn truncated_tail_drops_contextless_first_line() {
    let command = vec![OsString::from("ord")];
    let metadata = CommandMetadata::new(&command, None, false);
    let run = completed_run("", "cdef123456789\npassword=second-secret\n", true);
    let event = command_failure_event(&metadata, &run);
    let stderr_tail = event.extra["output.stderr.tail"]
        .as_str()
        .unwrap_or_default();
    assert!(!stderr_tail.contains("cdef123456789"));
    assert!(!stderr_tail.contains("second-secret"));
    assert!(stderr_tail.contains(REDACTED));
}

#[test]
fn failure_events_do_not_infer_messages_from_secret_valued_arguments() {
    let command = vec![
        OsString::from("ord"),
        OsString::from("--token"),
        OsString::from("abc12345"),
    ];
    let metadata = CommandMetadata::new(&command, None, false);
    let run = completed_run("", "", false);
    let failure = command_failure_event(&metadata, &run);
    let spawn_failure = spawn_failure_event(
        &metadata,
        &std::io::Error::new(std::io::ErrorKind::NotFound, "missing"),
    );
    assert!(!failure
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("abc12345"));
    assert!(!spawn_failure
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("abc12345"));
}

#[test]
fn plain_stderr_infers_error_level() {
    let log = output_log(OutputStream::Stderr, "ord: verify failed");
    assert_eq!(log.level, LogLevel::Error);
    assert_eq!(log.body, "ord: verify failed");
    assert_eq!(log.attributes["output.format"].0, Value::from("plain"));
}
