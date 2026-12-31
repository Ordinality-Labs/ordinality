use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, SystemTime};

use sentry::protocol::{Event, Log, LogAttribute, LogLevel, Value};
use sentry::ClientInitGuard;

use crate::process::{CompletedRun, StreamCapture};
use crate::redact::{
    is_sensitive_key, redacted_argv, scrub_json_value, scrub_output_text, scrub_text, REDACTED,
};

#[derive(Debug)]
pub struct TelemetrySettings {
    pub dsn: String,
    pub release: Option<String>,
    pub environment: String,
    pub traces_sample_rate: f32,
}

#[derive(Debug)]
pub struct CommandMetadata {
    pub executable_name: String,
    pub transaction_name: String,
    pub arg_count: usize,
    pub redacted_argv: Option<Vec<String>>,
}

fn sanitize_component(input: &str) -> String {
    let sanitized: String = input
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        "command".to_owned()
    } else {
        trimmed.to_owned()
    }
}

impl CommandMetadata {
    pub fn new(command: &[OsString], override_name: Option<&str>, capture_args: bool) -> Self {
        let executable_name = command
            .first()
            .and_then(|program| Path::new(program.as_os_str()).file_name())
            .map(|name| sanitize_component(&name.to_string_lossy()))
            .unwrap_or_else(|| "command".to_owned());
        let transaction_name = override_name
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| name.chars().take(128).collect::<String>())
            .unwrap_or_else(|| executable_name.clone());
        Self {
            executable_name,
            transaction_name,
            arg_count: command.len().saturating_sub(1),
            redacted_argv: capture_args.then(|| redacted_argv(command)),
        }
    }
}

fn scrub_event_before_send(mut event: Event<'static>) -> Option<Event<'static>> {
    if let Some(message) = event.message.as_mut() {
        *message = scrub_text(message);
    }
    for value in event.tags.values_mut() {
        *value = scrub_text(value);
    }
    for value in event.extra.values_mut() {
        scrub_json_value(value);
    }
    for exception in event.exception.values.iter_mut() {
        if let Some(value) = exception.value.as_mut() {
            *value = scrub_text(value);
        }
    }
    for breadcrumb in event.breadcrumbs.values.iter_mut() {
        if let Some(message) = breadcrumb.message.as_mut() {
            *message = scrub_text(message);
        }
        for value in breadcrumb.data.values_mut() {
            scrub_json_value(value);
        }
    }
    Some(event)
}

fn scrub_log_before_send(mut log: Log) -> Option<Log> {
    log.body = scrub_text(&log.body);
    for (key, value) in log.attributes.iter_mut() {
        if is_sensitive_key(key) {
            *value = LogAttribute(Value::from(REDACTED));
        } else {
            scrub_json_value(&mut value.0);
        }
    }
    Some(log)
}

/// Initializes Sentry for this process. The caller keeps the guard alive until shutdown.
pub fn init(settings: &TelemetrySettings) -> Option<ClientInitGuard> {
    let options = sentry::ClientOptions::new()
        .dsn(&settings.dsn)
        .maybe_release(settings.release.clone())
        .environment(settings.environment.clone())
        .traces_sample_rate(settings.traces_sample_rate)
        .send_default_pii(false)
        .attach_stacktrace(false)
        .shutdown_timeout(Duration::from_secs(2))
        .before_send(scrub_event_before_send)
        .before_send_log(scrub_log_before_send);
    Some(sentry::init(options))
}

pub fn start_transaction(metadata: &CommandMetadata) -> sentry::Transaction {
    let transaction = sentry::start_transaction(sentry::TransactionContext::new(
        &metadata.transaction_name,
        "cli.command",
    ));
    transaction.set_data(
        "command.executable",
        Value::from(metadata.executable_name.clone()),
    );
    transaction.set_data("command.arg_count", Value::from(metadata.arg_count as u64));
    transaction.set_data("sidecar.name", Value::from("ord-sentry-sidecar"));
    transaction
}

pub fn bind_scope(metadata: &CommandMetadata, transaction: &sentry::Transaction) {
    sentry::configure_scope(|scope| {
        scope.set_tag("sidecar", "ord-sentry-sidecar");
        scope.set_tag("command.executable", &metadata.executable_name);
        scope.set_extra("command.arg_count", Value::from(metadata.arg_count as u64));
        if let Some(argv) = &metadata.redacted_argv {
            scope.set_extra(
                "command.argv.redacted",
                Value::from(
                    argv.iter()
                        .map(|arg| Value::from(arg.clone()))
                        .collect::<Vec<_>>(),
                ),
            );
        }
        scope.set_span(Some(transaction.clone().into()));
    });
}

fn capture_log(
    level: LogLevel,
    body: String,
    attributes: sentry::protocol::Map<String, LogAttribute>,
) {
    sentry::Hub::current().capture_log(Log {
        level,
        body,
        trace_id: None,
        timestamp: SystemTime::now(),
        severity_number: None,
        attributes,
    });
}

fn insert_attr(
    attributes: &mut sentry::protocol::Map<String, LogAttribute>,
    key: &str,
    value: impl Into<Value>,
) {
    attributes.insert(key.to_owned(), LogAttribute(value.into()));
}

fn base_attributes(metadata: &CommandMetadata) -> sentry::protocol::Map<String, LogAttribute> {
    let mut attributes = sentry::protocol::Map::new();
    insert_attr(&mut attributes, "sidecar.name", "ord-sentry-sidecar");
    insert_attr(
        &mut attributes,
        "command.executable",
        metadata.executable_name.clone(),
    );
    insert_attr(
        &mut attributes,
        "command.arg_count",
        metadata.arg_count as u64,
    );
    attributes
}

pub fn capture_started(metadata: &CommandMetadata) {
    capture_log(
        LogLevel::Info,
        "CLI command started".to_owned(),
        base_attributes(metadata),
    );
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

pub fn set_transaction_outcome(transaction: &sentry::Transaction, run: &CompletedRun) {
    transaction.set_data("process.pid", Value::from(run.child_pid));
    transaction.set_data("process.exit_code", Value::from(run.exit_code));
    transaction.set_data(
        "process.duration_ms",
        Value::from(duration_millis(run.duration)),
    );
    transaction.set_data("process.termination", Value::from(run.termination_text()));
    transaction.set_data("output.stdout.bytes", Value::from(run.stdout.byte_count));
    transaction.set_data("output.stderr.bytes", Value::from(run.stderr.byte_count));
    transaction.set_status(if run.succeeded() {
        sentry::protocol::SpanStatus::Ok
    } else {
        sentry::protocol::SpanStatus::InternalError
    });
}

pub fn set_transaction_spawn_failure(transaction: &sentry::Transaction) {
    transaction.set_status(sentry::protocol::SpanStatus::Unavailable);
}

pub fn capture_finished(
    metadata: &CommandMetadata,
    run: &CompletedRun,
    forwarded_stdout: usize,
    forwarded_stderr: usize,
) {
    let mut attributes = base_attributes(metadata);
    insert_attr(&mut attributes, "process.pid", run.child_pid);
    insert_attr(&mut attributes, "process.exit_code", run.exit_code);
    insert_attr(
        &mut attributes,
        "process.duration_ms",
        duration_millis(run.duration),
    );
    insert_attr(
        &mut attributes,
        "process.termination",
        run.termination_text(),
    );
    insert_attr(
        &mut attributes,
        "output.stdout.bytes",
        run.stdout.byte_count,
    );
    insert_attr(
        &mut attributes,
        "output.stderr.bytes",
        run.stderr.byte_count,
    );
    insert_attr(
        &mut attributes,
        "output.stdout.logs_forwarded",
        forwarded_stdout as u64,
    );
    insert_attr(
        &mut attributes,
        "output.stderr.logs_forwarded",
        forwarded_stderr as u64,
    );
    capture_log(
        if run.succeeded() {
            LogLevel::Info
        } else {
            LogLevel::Warn
        },
        format!("CLI command finished with {}", run.termination_text()),
        attributes,
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

impl OutputStream {
    fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

fn level_from_value(value: &Value) -> Option<LogLevel> {
    if let Some(text) = value.as_str() {
        return match text.to_ascii_lowercase().as_str() {
            "trace" => Some(LogLevel::Trace),
            "debug" => Some(LogLevel::Debug),
            "info" | "information" | "notice" => Some(LogLevel::Info),
            "warn" | "warning" => Some(LogLevel::Warn),
            "error" | "err" => Some(LogLevel::Error),
            "fatal" | "critical" | "panic" => Some(LogLevel::Fatal),
            _ => None,
        };
    }
    let number = value.as_u64()?;
    match number {
        1..=4 => Some(LogLevel::Trace),
        5..=8 => Some(LogLevel::Debug),
        9..=12 => Some(LogLevel::Info),
        13..=16 => Some(LogLevel::Warn),
        17..=20 => Some(LogLevel::Error),
        21..=24 => Some(LogLevel::Fatal),
        _ => None,
    }
}

fn take_value(object: &mut serde_json::Map<String, Value>, keys: &[&str]) -> Option<Value> {
    keys.iter().find_map(|key| object.remove(*key))
}

fn plain_line_level(stream: OutputStream, line: &str) -> LogLevel {
    let lower = line.to_ascii_lowercase();
    if lower.contains("panic") || lower.contains("fatal") {
        LogLevel::Fatal
    } else if lower.contains("error") || lower.contains("failed") {
        LogLevel::Error
    } else {
        match stream {
            OutputStream::Stdout => LogLevel::Info,
            OutputStream::Stderr => LogLevel::Warn,
        }
    }
}

/// Converts one captured output line into a Sentry structured log.
pub fn output_log(stream: OutputStream, line: &str) -> Log {
    let mut level = plain_line_level(stream, line);
    let mut body = scrub_text(line);
    let mut output_format = "plain";
    let mut attributes = sentry::protocol::Map::new();
    insert_attr(&mut attributes, "output.stream", stream.as_str());

    if let Ok(mut value) = serde_json::from_str::<Value>(line) {
        scrub_json_value(&mut value);
        if let Value::Object(mut object) = value {
            output_format = "json";
            let redacted_document = Value::Object(object.clone()).to_string();
            if let Some(level_value) = take_value(
                &mut object,
                &["level", "severity", "severity_text", "severity_number"],
            ) && let Some(parsed) = level_from_value(&level_value)
            {
                level = parsed;
            }
            body = match take_value(&mut object, &["message", "msg", "body"]) {
                Some(Value::String(text)) => text,
                Some(message) => message.to_string(),
                None => redacted_document,
            };
            object.remove("timestamp");
            object.remove("time");
            object.remove("ts");
            for (key, mut value) in object {
                if attributes.len() >= 50 {
                    break;
                }
                if is_sensitive_key(&key) {
                    value = Value::from(REDACTED);
                } else {
                    scrub_json_value(&mut value);
                }
                attributes.insert(key, LogAttribute(value));
            }
        }
    }
    insert_attr(&mut attributes, "output.format", output_format);

    Log {
        level,
        body,
        trace_id: None,
        timestamp: SystemTime::now(),
        severity_number: None,
        attributes,
    }
}

pub fn forward_output_lines(capture: &StreamCapture, stream: OutputStream) -> usize {
    let mut forwarded = 0_usize;
    for line in &capture.lines {
        if line.trim().is_empty() {
            continue;
        }
        let log = output_log(stream, line);
        sentry::Hub::current().capture_log(log);
        forwarded = forwarded.saturating_add(1);
    }
    forwarded
}

fn tail_text_for_telemetry(capture: &StreamCapture) -> String {
    let text = capture.tail_text();
    if !capture.tail_truncated {
        return text;
    }
    match text.find('\n') {
        Some(index) if index.saturating_add(1) < text.len() => {
            text[index.saturating_add(1)..].to_owned()
        }
        _ => String::new(),
    }
}

fn scrubbed_output_tail(capture: &StreamCapture) -> String {
    scrub_output_text(&tail_text_for_telemetry(capture))
}

fn command_failure_event(metadata: &CommandMetadata, run: &CompletedRun) -> Event<'static> {
    let mut event = Event {
        level: sentry::Level::Error,
        logger: Some("ord-sentry-sidecar".to_owned()),
        message: Some(format!(
            "CLI command failed: {} ({})",
            metadata.transaction_name,
            run.termination_text()
        )),
        ..Event::default()
    };
    event
        .tags
        .insert("sidecar".to_owned(), "ord-sentry-sidecar".to_owned());
    event.tags.insert(
        "command.executable".to_owned(),
        metadata.executable_name.clone(),
    );
    event.extra.insert(
        "command.arg_count".to_owned(),
        Value::from(metadata.arg_count as u64),
    );
    event
        .extra
        .insert("process.pid".to_owned(), Value::from(run.child_pid));
    event
        .extra
        .insert("process.exit_code".to_owned(), Value::from(run.exit_code));
    event.extra.insert(
        "process.duration_ms".to_owned(),
        Value::from(duration_millis(run.duration)),
    );
    event.extra.insert(
        "process.termination".to_owned(),
        Value::from(run.termination_text()),
    );
    if let Some(argv) = &metadata.redacted_argv {
        event.extra.insert(
            "command.argv.redacted".to_owned(),
            Value::from(
                argv.iter()
                    .map(|arg| Value::from(arg.clone()))
                    .collect::<Vec<_>>(),
            ),
        );
    }
    let stderr_tail = scrubbed_output_tail(&run.stderr);
    if !stderr_tail.trim().is_empty() {
        event
            .extra
            .insert("output.stderr.tail".to_owned(), Value::from(stderr_tail));
    }
    let stdout_tail = scrubbed_output_tail(&run.stdout);
    if !stdout_tail.trim().is_empty() {
        event
            .extra
            .insert("output.stdout.tail".to_owned(), Value::from(stdout_tail));
    }
    event
}

pub fn capture_command_failure(metadata: &CommandMetadata, run: &CompletedRun) {
    sentry::capture_event(command_failure_event(metadata, run));
}

fn spawn_failure_event(metadata: &CommandMetadata, error: &std::io::Error) -> Event<'static> {
    let mut event = Event {
        level: sentry::Level::Error,
        logger: Some("ord-sentry-sidecar".to_owned()),
        message: Some(format!(
            "CLI command failed to start: {}",
            metadata.transaction_name
        )),
        ..Event::default()
    };
    event
        .tags
        .insert("sidecar".to_owned(), "ord-sentry-sidecar".to_owned());
    event.tags.insert(
        "command.executable".to_owned(),
        metadata.executable_name.clone(),
    );
    event.extra.insert(
        "spawn.error".to_owned(),
        Value::from(scrub_text(&error.to_string())),
    );
    event.extra.insert(
        "command.arg_count".to_owned(),
        Value::from(metadata.arg_count as u64),
    );
    event
}

pub fn capture_spawn_failure(metadata: &CommandMetadata, error: &std::io::Error) {
    sentry::capture_event(spawn_failure_event(metadata, error));
}

#[cfg(test)]
mod tests;
