//! `ord version [--json]`: identifies this binary as Ordinality's `ord`.

use clap::Args;

use crate::error::CliError;
use crate::json::{self, Json};

/// Version string passed to `clap`, which prepends the `ord` binary name.
pub const CLAP_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (Ordinality)");

/// Single-line CLI identity banner printed by `ord version`, `ord --version`, and `ord -V`.
pub const VERSION_BANNER: &str = concat!("ord ", env!("CARGO_PKG_VERSION"), " (Ordinality)");

/// Arguments of `ord version`.
#[derive(Debug, Args)]
pub struct VersionArgs {}

/// Prints the CLI identity. Positive identification matters because `ord` is
/// also the name of unrelated software; installers must not guess from the
/// file name alone.
pub fn version(_args: &VersionArgs, ctx: &super::RunContext) -> Result<(), CliError> {
    version_with_json(ctx.json())
}

/// Prints the CLI identity in either human-readable or `ordinality.cli.v1` JSON format.
pub(crate) fn version_with_json(json: bool) -> Result<(), CliError> {
    let text = if json {
        json::success(
            "version",
            Json::Object(vec![
                ("product", Json::text("Ordinality")),
                ("binary", Json::text("ord")),
                ("version", Json::text(env!("CARGO_PKG_VERSION"))),
                ("package", Json::text(env!("CARGO_PKG_NAME"))),
            ]),
        )
    } else {
        format!("{VERSION_BANNER}\n")
    };
    super::save::write_stdout(&text)
}
