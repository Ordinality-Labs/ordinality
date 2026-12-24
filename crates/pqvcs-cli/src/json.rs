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
/// locked buffered standard output. A closed pipe (`BrokenPipe`) ends cleanly.
pub(crate) fn print_success_stream(
    command: &str,
    write_data: impl FnOnce(&mut JsonWriter<IoSink<io::StdoutLock<'_>>>),
) -> Result<(), CliError> {
    match pqvcs_kernel::json::write_success_envelope_stream(
        io::stdout().lock(),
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
/// diagnostic; `error.kind` is the stable machine-readable field.
pub fn error(command: &str, error: &CliError) -> String {
    let message = error.to_string();
    let capacity = 256usize.saturating_add(message.len());
    pqvcs_kernel::json::error_envelope_stream(
        SCHEMA,
        command,
        error.stable_kind(),
        &message,
        capacity,
        |_| {},
    )
}

/// Streams one runtime-error envelope directly into locked buffered standard
/// error; write errors are ignored because there is nowhere left to report them.
pub(crate) fn eprint_error_stream(command: &str, error: &CliError) {
    let message = error.to_string();
    let _ = pqvcs_kernel::json::write_error_envelope_stream(
        io::stderr().lock(),
        SCHEMA,
        command,
        error.stable_kind(),
        &message,
        |_| {},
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
}
