//! `--version` and `version [--json]`: the version, the build kind and the
//! composite algorithm ID (Requirement 11.5), and the build note printed next
//! to new Key_IDs (Requirement 11.2). Task 5.5.

use pqvcs_cli_common::version::VersionInfo;
use pqvcs_kernel::crypto::default_composite_algorithm;

use crate::display::escape;
use crate::error::ToolError;

pub use pqvcs_cli_common::version::{
    build_description, build_kind, interim_key_note, is_default_build, VersionArgs,
};

/// `pqvcs-sign --version` / `pqvcs-sign -V`.
pub fn version() -> Result<(), ToolError> {
    version_cmd(&VersionArgs { json: false })
}

/// `pqvcs-sign version [--json]`.
pub fn version_cmd(args: &VersionArgs) -> Result<(), ToolError> {
    let detail = build_description();
    let alg = escape(default_composite_algorithm().id());
    let info = VersionInfo {
        binary: "pqvcs-sign",
        version: env!("CARGO_PKG_VERSION"),
        package: env!("CARGO_PKG_NAME"),
        detail: Some(&detail),
        build: Some(build_kind()),
        composite_algorithm: Some(&alg),
    };
    let rendered = info.render(args.json);
    outln!("{}", rendered.trim_end_matches('\n'));
    Ok(())
}
