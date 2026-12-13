//! `ord version [--json]`: identifies this binary as Ordinality's `ord`.

use clap::Args;

use crate::error::CliError;
use crate::json::{self, Json};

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
        format!("ord {} (Ordinality)\n", env!("CARGO_PKG_VERSION"))
    };
    super::save::write_stdout(&text)
}
