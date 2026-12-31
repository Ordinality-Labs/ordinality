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
use pqvcs_kernel::json::IoSink;
pub use pqvcs_kernel::json::{Json, JsonArray, JsonObject, JsonSink, JsonWriter};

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
    use super::{error, success, success_stream, CliError, Json};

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
}
