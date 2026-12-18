//! The stable JSON envelope used by machine-readable `ord` output,
//! backed by [`pqvcs_cli_common::json`].

use crate::CliError;

pub use pqvcs_cli_common::json::{error_envelope, success, Json, SCHEMA};

/// One runtime-error envelope, terminated by a newline. `message` is a human
/// diagnostic; `error.kind` is the stable machine-readable field.
pub fn error(command: &str, error: &CliError) -> String {
    error_envelope(command, error.stable_kind(), &error.to_string())
}
