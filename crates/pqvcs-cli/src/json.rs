//! The stable JSON envelope used by machine-readable `ord` output.
//!
//! The schema is deliberately small: a command either writes one minified
//! success envelope to standard output or, when it was invoked with `--json`,
//! one minified error envelope to standard error. Keeping serialization here
//! avoids making the schema depend on a serialization crate's formatting
//! choices.

use crate::CliError;
pub use pqvcs_kernel::json::{Json, JsonArray, JsonObject, JsonWriter};

/// The JSON envelope version. Additive fields do not change it; a breaking
/// change needs a new value.
pub const SCHEMA: &str = "ordinality.cli.v1";

/// One success envelope, terminated by a newline.
pub fn success(command: &str, data: Json) -> String {
    pqvcs_kernel::json::success_envelope(SCHEMA, command, data)
}

/// One success envelope, terminated by a newline, streamed directly into a
/// pre-sized buffer without materializing a [`Json`] DOM tree.
pub fn success_stream(
    command: &str,
    capacity: usize,
    write_data: impl FnOnce(&mut JsonWriter),
) -> String {
    pqvcs_kernel::json::success_envelope_stream(SCHEMA, command, capacity, write_data)
}

/// Fallible counterpart to [`success_stream`] for commands whose payload
/// emission may fail mid-stream.
pub fn try_success_stream<E>(
    command: &str,
    capacity: usize,
    write_data: impl FnOnce(&mut JsonWriter) -> Result<(), E>,
) -> Result<String, E> {
    pqvcs_kernel::json::try_success_envelope_stream(SCHEMA, command, capacity, write_data)
}

/// One runtime-error envelope, terminated by a newline. `message` is a human
/// diagnostic; `error.kind` is the stable machine-readable field.
pub fn error(command: &str, error: &CliError) -> String {
    let extra_fields = match error {
        CliError::Locked {
            lock_path,
            requested_mode,
            waited,
            holder,
        } => {
            let waited_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX);
            let mut fields = vec![
                ("lock_path", Json::text(lock_path.clone())),
                ("requested_mode", Json::text(requested_mode.as_str())),
                ("waited_ms", Json::Number(waited_ms)),
            ];
            if let Some(h) = holder {
                fields.push((
                    "holder",
                    Json::Object(vec![
                        ("pid", Json::Number(u64::from(h.pid))),
                        (
                            "command",
                            Json::text(crate::display::escape(h.command.as_bytes())),
                        ),
                        (
                            "mode",
                            Json::text(crate::display::escape(h.mode.as_bytes())),
                        ),
                        (
                            "started_at",
                            Json::text(crate::display::escape(h.started_at.as_bytes())),
                        ),
                    ]),
                ));
            }
            fields
        }
        _ => Vec::new(),
    };
    pqvcs_kernel::json::error_envelope(
        SCHEMA,
        command,
        error.stable_kind(),
        error.to_string(),
        extra_fields,
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::repo::{LockHolder, LockMode};

    use super::*;

    #[test]
    fn success_envelope_is_minified_and_newline_terminated() {
        let dom = success(
            "version",
            Json::Object(vec![("product", Json::text("Ordinality"))]),
        );
        assert_eq!(
            dom,
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\"}}\n"
        );
        let streamed = success_stream("version", 128, |w| {
            w.object(|obj| {
                obj.field_str("product", "Ordinality");
            });
        });
        assert_eq!(streamed, dom);
    }

    #[test]
    fn locked_error_envelope_includes_additive_lock_metadata() {
        let err = CliError::Locked {
            lock_path: "/tmp/repo/.ord/lock".to_owned(),
            requested_mode: LockMode::Read,
            waited: Duration::from_millis(2000),
            holder: Some(Box::new(LockHolder {
                pid: 1234,
                command: "save".to_owned(),
                mode: "write".to_owned(),
                started_at: "2026-12-23T15:53:32Z".to_owned(),
            })),
        };
        let rendered = error("verify", &err);
        assert!(rendered.ends_with('\n'));
        assert!(rendered.contains("\"kind\":\"locked\""), "{rendered}");
        assert!(
            rendered.contains("\"lock_path\":\"/tmp/repo/.ord/lock\""),
            "{rendered}"
        );
        assert!(
            rendered.contains("\"requested_mode\":\"read\""),
            "{rendered}"
        );
        assert!(rendered.contains("\"waited_ms\":2000"), "{rendered}");
        assert!(
            rendered.contains("\"holder\":{\"pid\":1234,\"command\":\"save\",\"mode\":\"write\",\"started_at\":\"2026-12-23T15:53:32Z\"}"),
            "{rendered}"
        );
    }
}
