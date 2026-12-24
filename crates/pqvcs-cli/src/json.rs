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
/// diagnostic; `error.kind` is the stable machine-readable field; `error.hint`
/// is an additive recovery hint when one applies.
pub fn error(command: &str, error: &CliError) -> String {
    let diagnostic = error.diagnostic();
    let mut extra = Vec::new();
    if let Some(hint) = diagnostic.hint {
        extra.push(("hint", Json::text(hint)));
    }
    pqvcs_kernel::json::error_envelope(
        SCHEMA,
        command,
        error.stable_kind(),
        diagnostic.summary,
        extra,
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
}
