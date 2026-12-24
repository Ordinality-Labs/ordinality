//! `ord version [--json]`: identifies this binary as Ordinality's `ord`.

use clap::Args;

use crate::error::CliError;
use crate::json;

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
pub fn version(args: &VersionArgs, ctx: &super::RunContext) -> Result<(), CliError> {
    if args.json {
        let text = json::success_stream("version", 256, |w| {
            w.object(|data| {
                data.field_str("product", "Ordinality");
                data.field_str("binary", "ord");
                data.field_str("version", env!("CARGO_PKG_VERSION"));
                data.field_str("package", env!("CARGO_PKG_NAME"));
            });
        });
        ctx.print_stdout(&text)
    } else {
        ctx.print_human(&format!("{VERSION_BANNER}\n"))
    }
}
