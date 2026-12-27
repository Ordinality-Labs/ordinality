//! The stable JSON envelope used by machine-readable `ord` output.
//!
//! The schema is deliberately small: a command either writes one minified
//! success envelope to standard output or, when it was invoked with `--json`,
//! one minified error envelope to standard error. Keeping serialization here
//! avoids making the schema depend on a serialization crate's formatting
//! choices.

use std::io;
use std::path::PathBuf;

use crate::CliError;
pub use pqvcs_kernel::json::{IoSink, Json, JsonArray, JsonObject, JsonSink, JsonWriter};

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

/// Streams one minified, newline-terminated success envelope directly into
/// the run context's buffered standard output sink. A closed pipe
/// (`BrokenPipe`) ends cleanly.
pub fn print_success_stream(
    ctx: &crate::run_context::RunContext,
    command: &str,
    write_data: impl FnOnce(&mut JsonWriter<IoSink<crate::run_context::SinkWriter>>),
) -> Result<(), CliError> {
    match pqvcs_kernel::json::write_success_envelope_stream(
        ctx.stdout_writer(),
        SCHEMA,
        command,
        write_data,
    ) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}

/// One runtime-error envelope, terminated by a newline. `message` is a human
/// diagnostic; `error.kind` is the stable machine-readable field; `error.hint`
/// is an additive recovery hint when one applies.
pub fn error(command: &str, error: &CliError) -> String {
    let diagnostic = error.diagnostic();
    let capacity = 256usize
        .saturating_add(diagnostic.summary.len())
        .saturating_add(diagnostic.hint.as_ref().map_or(0, String::len));
    pqvcs_kernel::json::error_envelope_stream(
        SCHEMA,
        command,
        error.stable_kind(),
        &diagnostic.summary,
        capacity,
        |obj| {
            if let Some(hint) = &diagnostic.hint {
                obj.field_str("hint", hint);
            }
        },
    )
}

/// One runtime-error envelope with structured extra fields on `error`,
/// terminated by a newline.
pub fn error_with_fields(
    command: &str,
    kind: &str,
    message: impl Into<String>,
    extra_fields: Vec<(&'static str, Json)>,
) -> String {
    pqvcs_kernel::json::error_envelope(SCHEMA, command, kind, message, extra_fields)
}

/// Streams one runtime-error envelope directly into the run context's
/// buffered standard error sink; write errors are ignored because there is
/// nowhere left to report them.
pub fn eprint_error_stream(ctx: &crate::run_context::RunContext, command: &str, error: &CliError) {
    let _ = ctx.take_warnings();
    let diagnostic = error.diagnostic();
    let _ = pqvcs_kernel::json::write_error_envelope_stream(
        ctx.stderr_writer(),
        SCHEMA,
        command,
        error.stable_kind(),
        &diagnostic.summary,
        |obj| {
            if let Some(hint) = &diagnostic.hint {
                obj.field_str("hint", hint);
            }
        },
    );
}

#[cfg(test)]
mod tests {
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
    fn error_envelope_includes_additive_hint_when_present() {
        let rendered = error("status", &CliError::NoRepository);
        assert_eq!(
            rendered,
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":false,\"error\":{\"kind\":\"no_repository\",\"message\":\"not in an ord repository (no .ord directory here or above)\",\"hint\":\"run 'ord init' to create a repository here, or pass '-C <dir>' to target an existing repository\"}}\n"
        );
    }

    #[test]
    fn error_envelope_omits_hint_when_absent() {
        let rendered = error(
            "proof create",
            &CliError::ProofCreate {
                output: String::new(),
                exit_code: 3,
                to_stderr: false,
            },
        );
        assert_eq!(
            rendered,
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"proof create\",\"ok\":false,\"error\":{\"kind\":\"proof_creation_failed\",\"message\":\"proof creation failed\"}}\n"
        );
    }

    #[test]
    fn write_warning_buffers_in_json_mode_and_prints_in_human_mode() {
        let human_stdout = crate::run_context::OutputBuffer::new();
        let human_stderr = crate::run_context::OutputBuffer::new();
        let human_ctx =
            crate::run_context::RunContext::without_directory(crate::term::Presentation::plain())
                .with_output_buffers(human_stdout, human_stderr.clone());
        human_ctx.write_warning("disk almost full");
        assert_eq!(
            String::from_utf8(human_stderr.take_bytes()).unwrap(),
            "ord: warning: disk almost full\n"
        );
        assert!(human_ctx.take_warnings().is_empty());

        let json_stdout = crate::run_context::OutputBuffer::new();
        let json_stderr = crate::run_context::OutputBuffer::new();
        let json_ctx =
            crate::run_context::RunContext::without_directory(crate::term::Presentation::json())
                .with_output_buffers(json_stdout, json_stderr.clone());
        json_ctx.write_warning("first warning");
        json_ctx.write_warning("second warning");
        assert_eq!(String::from_utf8(json_stderr.take_bytes()).unwrap(), "");
        assert_eq!(
            json_ctx.take_warnings(),
            vec!["first warning".to_owned(), "second warning".to_owned()]
        );
        assert!(json_ctx.take_warnings().is_empty());
    }

    #[test]
    fn success_with_warnings_omits_field_when_empty_and_merges_when_present() {
        let ctx =
            crate::run_context::RunContext::without_directory(crate::term::Presentation::json());
        let empty = ctx.json_success("status", Json::Object(vec![("ok_flag", Json::Bool(true))]));
        assert_eq!(
            empty,
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":true,\"data\":{\"ok_flag\":true}}\n"
        );

        ctx.write_warning("buffered warning");
        let added = ctx.json_success("status", Json::Object(vec![("ok_flag", Json::Bool(true))]));
        assert_eq!(
            added,
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":true,\"data\":{\"ok_flag\":true,\"warnings\":[\"buffered warning\"]}}\n"
        );

        ctx.write_warning("extra warning");
        let merged = ctx.json_success(
            "status",
            Json::Object(vec![
                ("ok_flag", Json::Bool(true)),
                (
                    "warnings",
                    Json::Array(vec![Json::text("existing warning")]),
                ),
            ]),
        );
        assert_eq!(
            merged,
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":true,\"data\":{\"ok_flag\":true,\"warnings\":[\"existing warning\",\"extra warning\"]}}\n"
        );
        assert_eq!(merged.matches("\"warnings\"").count(), 1);
    }

    #[test]
    fn write_warnings_field_omits_when_empty_and_drains_when_non_empty() {
        let ctx =
            crate::run_context::RunContext::without_directory(crate::term::Presentation::json());
        let without = success_stream("version", 128, |w| {
            w.object(|obj| {
                obj.field_str("product", "Ordinality");
                ctx.write_json_warnings(obj);
            });
        });
        assert!(!without.contains("\"warnings\""));

        ctx.write_warning("streamed warning");
        let with = success_stream("version", 128, |w| {
            w.object(|obj| {
                obj.field_str("product", "Ordinality");
                ctx.write_json_warnings(obj);
            });
        });
        assert_eq!(
            with,
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\",\"warnings\":[\"streamed warning\"]}}\n"
        );
        assert!(ctx.take_warnings().is_empty());
    }

    #[test]
    fn eprint_error_stream_discards_buffered_warnings_and_emits_only_error_envelope() {
        let stdout_buf = crate::run_context::OutputBuffer::new();
        let stderr_buf = crate::run_context::OutputBuffer::new();
        let ctx =
            crate::run_context::RunContext::without_directory(crate::term::Presentation::json())
                .with_output_buffers(stdout_buf.clone(), stderr_buf.clone());
        ctx.write_warning("should be discarded");
        eprint_error_stream(&ctx, "status", &CliError::NoRepository);
        assert!(stdout_buf.take_bytes().is_empty());
        assert_eq!(
            String::from_utf8(stderr_buf.take_bytes()).unwrap(),
            error("status", &CliError::NoRepository)
        );
        assert!(ctx.take_warnings().is_empty());
    }
}
