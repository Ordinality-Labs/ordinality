//! Local per-run metadata persisted under `.ord/runs/<run_id>/metadata`.
//!
//! Stores the optional human-readable task label (`-m` / `--message`), the
//! invoked command arguments, and the child process exit status without
//! modifying signed [`pqvcs_kernel::record::LocalOperationRecord`] payloads.
//! Environment variables (including `ORD_AGENT_KEY`) are never written here.

use std::fmt::Write as _;
use std::process::ExitStatus;

#[cfg(test)]
pub(super) use pqvcs_cli_engine::commands::run_meta::{decode_run_metadata, encode_run_metadata};
pub(super) use pqvcs_cli_engine::commands::run_meta::{
    read_run_metadata, write_run_metadata, RunMetadata, MAX_RUN_MESSAGE_BYTES,
};

use crate::display::escape;

use super::RunStatus;

/// Maximum visible characters shown in the trailing summary column of `ord agent list`.
const LIST_SUMMARY_MAX_CHARS: usize = 72;

/// Computes the exit status recorded in local run metadata from a child's
/// [`ExitStatus`].
///
/// Preserves the exact integer exit code (including negative platform exit
/// codes) when available; on Unix signal termination, records `128 + signal`
/// following POSIX shell conventions.
pub(super) fn exit_code_for_metadata(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(signal) = status.signal() {
            return 128i32.saturating_add(signal);
        }
    }
    1
}

/// Formats the status badge text for `ord agent list` and `ord agent show`.
///
/// Ended runs with a non-zero exit code render as `failed(<code>)` so failed
/// runs stand out immediately from successful `ended` runs.
pub(super) fn format_run_status_label(status: RunStatus, exit_code: Option<i32>) -> String {
    match (status, exit_code) {
        (RunStatus::Ended, Some(code)) if code != 0 => format!("failed({code})"),
        (RunStatus::Closed | RunStatus::Dead, Some(code)) if code != 0 => {
            format!("{}({code})", status.as_str())
        }
        _ => status.as_str().to_owned(),
    }
}

/// Formats an invoked command vector for human-readable display, escaping all
/// control characters via [`crate::display::escape`].
pub(super) fn format_command_display(args: &[String]) -> String {
    let mut out = String::new();
    for (idx, arg) in args.iter().enumerate() {
        if idx != 0 {
            out.push(' ');
        }
        let escaped = escape(arg.as_bytes());
        if escaped.is_empty() || escaped.chars().any(char::is_whitespace) {
            out.push('\'');
            out.push_str(&escaped.replace('\'', "'\"'\"'"));
            out.push('\'');
        } else {
            out.push_str(&escaped);
        }
    }
    out
}

/// Formats the trailing summary column for one row of `ord agent list`.
///
/// Prefers the explicit `-m` / `--message` description when present, falling
/// back to the formatted command summary. Returns `(text, is_fallback)` so
/// callers can style fallback commands distinctly from explicit labels.
pub(super) fn format_list_summary(
    description: Option<&str>,
    command: Option<&[String]>,
) -> Option<(String, bool)> {
    if let Some(desc) = description {
        let escaped = escape(desc.as_bytes());
        return Some((truncate_chars(&escaped, LIST_SUMMARY_MAX_CHARS), false));
    }
    let cmd = command.filter(|args| !args.is_empty())?;
    let formatted = format_command_display(cmd);
    Some((truncate_chars(&formatted, LIST_SUMMARY_MAX_CHARS), true))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let keep = max_chars.saturating_sub(3);
        let mut short: String = prefix.chars().take(keep).collect();
        short.push_str("...");
        short
    } else {
        prefix
    }
}

/// Writes formatted `message:`, `command:`, and `exit_code:` lines for
/// `ord agent show`, omitting absent fields.
pub(super) fn write_metadata_lines(
    out: &mut String,
    description: Option<&str>,
    command: Option<&[String]>,
    exit_code: Option<i32>,
    style: crate::term::Style,
) {
    if let Some(description) = description {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("message:"),
            escape(description.as_bytes()),
        );
    }
    if let Some(command) = command.filter(|c| !c.is_empty()) {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("command:"),
            format_command_display(command),
        );
    }
    if let Some(code) = exit_code {
        let code_text = code.to_string();
        let code_styled = if code == 0 {
            style.ok(&code_text)
        } else {
            style.conflict(&code_text)
        };
        let _ = writeln!(out, "{}  {code_styled}", style.header("exit_code:"));
    }
}

/// Writes formatted `sandbox:` and `network:` lines for `ord agent show`,
/// omitting absent fields for pre-v6 runs.
pub(super) fn write_sandbox_metadata_lines(
    out: &mut String,
    sandbox_mode: Option<&str>,
    sandbox_backend: Option<&str>,
    network_policy: Option<&str>,
    style: crate::term::Style,
) {
    if let Some(mode) = sandbox_mode {
        let backend_suffix = sandbox_backend.map_or_else(String::new, |b| {
            format!("  {}", style.dim(&format!("({b})")))
        });
        let _ = writeln!(
            out,
            "{}    {}{backend_suffix}",
            style.header("sandbox:"),
            escape(mode.as_bytes()),
        );
    }
    if let Some(net) = network_policy {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("network:"),
            escape(net.as_bytes()),
        );
    }
}

/// Streams `"description"`, `"command"`, and `"exit_code"` JSON fields to a
/// serialized [`super::RunSummary`] object.
pub(super) fn write_metadata_json<S: crate::json::JsonSink>(
    obj: &mut crate::json::JsonObject<'_, S>,
    description: Option<&str>,
    command: Option<&[String]>,
    exit_code: Option<i32>,
) {
    let desc = description.map(|d| crate::display::escape_cow(d.as_bytes()));
    obj.field_opt_str("description", desc.as_deref());
    match command {
        Some(cmd) => obj.field_array("command", |arr| {
            for arg in cmd {
                let arg_esc = crate::display::escape_cow(arg.as_bytes());
                arr.str(&arg_esc);
            }
        }),
        None => obj.field_null("command"),
    }
    obj.field_opt_i64("exit_code", exit_code.map(i64::from));
}

/// Helper to construct an [`io::Error`] error path for tests if needed.
#[cfg(test)]
mod tests {
    use super::*;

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
            ..RunMetadata::default()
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
            ..RunMetadata::default()
        };
        let encoded = encode_run_metadata(&meta);
        assert!(encoded.starts_with(b"ord/run-meta/v2\0"));
        assert_eq!(decode_run_metadata(&encoded), Some(meta));
    }

    #[test]
    fn round_trip_minimal_and_zero_exit() {
        let meta = RunMetadata {
            description: None,
            command: Some(vec!["true".to_owned()]),
            exit_code: Some(0),
            ..RunMetadata::default()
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
            workspace_name: Some("ws-a".to_owned()),
            ..RunMetadata::default()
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
        let oversized = vec![0u8; 65_536 + 1];
        assert_eq!(decode_run_metadata(&oversized), None);
    }

    #[test]
    fn encode_bounds_oversized_command_arguments() {
        let huge = "a".repeat(65_536 * 2);
        let meta = RunMetadata {
            description: Some("big cmd".to_owned()),
            command: Some(vec!["sh".to_owned(), "-c".to_owned(), huge]),
            exit_code: Some(2),
            workspace_name: Some("worker-big".to_owned()),
            ..RunMetadata::default()
        };
        let encoded = encode_run_metadata(&meta);
        assert!(encoded.len() <= 65_536);
        let decoded = decode_run_metadata(&encoded).expect("bounded metadata must decode");
        assert_eq!(decoded.description.as_deref(), Some("big cmd"));
        assert_eq!(decoded.exit_code, Some(2));
        assert_eq!(decoded.workspace_name.as_deref(), Some("worker-big"));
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
}
