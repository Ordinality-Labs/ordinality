//! The stable JSON envelope used by machine-readable `ord` output.
//!
//! The core zero-dependency `Json` builder, [`SCHEMA`], and envelope helpers
//! live in `pqvcs-cli-json` so `ord` and `pqvcs-sign` share one contract.

use crate::CliError;

pub use pqvcs_cli_json::{error_envelope, error_envelope_with_details, success, Json, SCHEMA};

/// One runtime-error envelope, terminated by a newline. `message` is a human
/// diagnostic; `error.kind` is the stable machine-readable field.
pub fn error(command: &str, error: &CliError) -> String {
    error_envelope(command, error.stable_kind(), &error.to_string())
}
