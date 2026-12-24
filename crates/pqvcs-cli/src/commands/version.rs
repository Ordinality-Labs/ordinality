//! `ord version [--json]`: identifies this binary as Ordinality's `ord`.

use clap::Args;

use crate::error::CliError;
use crate::json;

/// Version string passed to `clap`, which prepends the `ord` binary name.
pub const CLAP_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (Ordinality)");

/// Single-line CLI identity banner printed by `ord version`, `ord --version`, and `ord -V`.
pub const VERSION_BANNER: &str = concat!("ord ", env!("CARGO_PKG_VERSION"), " (Ordinality)");

/// Arguments of `ord version`.
#[derive(Debug, Default, Args)]
pub struct VersionArgs {}

/// Prints the CLI identity. Positive identification matters because `ord` is
/// also the name of unrelated software; installers must not guess from the
/// file name alone.
pub fn version(_args: &VersionArgs) -> Result<(), CliError> {
    version_with_options(false, false)
}

/// Prints the CLI identity in either human-readable text or `ordinality.cli.v1` JSON.
pub fn version_with_json(json: bool) -> Result<(), CliError> {
    version_with_options(json, false)
}

/// Prints the CLI identity in JSON or human-readable text, suppressing human output when `quiet` is set.
pub(crate) fn version_with_options(json: bool, quiet: bool) -> Result<(), CliError> {
    if quiet && !json {
        return Ok(());
    }
    let text = if json {
        json::success_stream("version", 256, |w| {
            w.object(|data| {
                data.field_str("product", "Ordinality");
                data.field_str("binary", "ord");
                data.field_str("version", env!("CARGO_PKG_VERSION"));
                data.field_str("package", env!("CARGO_PKG_NAME"));
            });
        })
    } else {
        format!("{VERSION_BANNER}\n")
    };
    crate::term::print_direct(&text)
}
