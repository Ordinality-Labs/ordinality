//! `--version` and `version [--json]`: the version, the build kind and the
//! composite algorithm ID (Requirement 11.5), and the build note printed next
//! to new Key_IDs (Requirement 11.2). Task 5.5.

use pqvcs_kernel::crypto::default_composite_algorithm;

use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, Json};
use crate::output::{self, OutputMode};

pub use pqvcs_cli_common::version::{
    build_description, build_kind, interim_key_note, is_default_build, VersionArgs,
};

/// `pqvcs-sign --version` / `pqvcs-sign -V`.
pub fn version() -> Result<(), ToolError> {
    version_with_mode(OutputMode::Human)
}

/// Like [`version`], formatting output according to `mode`.
pub fn version_with_mode(mode: OutputMode) -> Result<(), ToolError> {
    match mode {
        OutputMode::Human => {
            outln!(
                "pqvcs-sign {} ({})",
                env!("CARGO_PKG_VERSION"),
                build_description()
            );
            Ok(())
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let data = Json::Object(vec![
                ("product", Json::text("pqvcs-sign")),
                ("version", Json::text(env!("CARGO_PKG_VERSION"))),
                ("build_kind", Json::text(build_kind())),
                (
                    "composite_algorithm",
                    Json::text(escape(default_composite_algorithm().id())),
                ),
            ]);
            output::write_raw_out(&json::success("version", data))
        }
    }
}
