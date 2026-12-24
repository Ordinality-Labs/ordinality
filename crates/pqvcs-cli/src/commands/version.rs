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
pub struct VersionArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Prints the CLI identity. Positive identification matters because `ord` is
/// also the name of unrelated software; installers must not guess from the
/// file name alone.
pub fn version(args: &VersionArgs) -> Result<(), CliError> {
    version_with_quiet(args, false)
}

/// Prints the CLI identity unless `quiet` is true in human-readable mode.
pub(crate) fn version_with_quiet(args: &VersionArgs, quiet: bool) -> Result<(), CliError> {
    if quiet && !args.json {
        return Ok(());
    }
    let text = if args.json {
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
    crate::term::print_direct(&text)
}
