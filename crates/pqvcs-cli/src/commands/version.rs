//! `ord version [--json]`: identifies this binary as Ordinality's `ord`.

pub use pqvcs_cli_common::version::VersionArgs;
use pqvcs_cli_common::version::VersionInfo;

use crate::error::CliError;

/// Prints the CLI identity. Positive identification matters because `ord` is
/// also the name of unrelated software; installers must not guess from the
/// file name alone.
pub fn version(args: &VersionArgs) -> Result<(), CliError> {
    let info = VersionInfo {
        binary: "ord",
        version: env!("CARGO_PKG_VERSION"),
        package: env!("CARGO_PKG_NAME"),
        detail: None,
        build: None,
        composite_algorithm: None,
    };
    super::save::write_stdout(&info.render(args.json))
}
