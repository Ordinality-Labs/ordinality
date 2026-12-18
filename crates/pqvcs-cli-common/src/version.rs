//! Shared version metadata and build-kind helpers for `ord` and `pqvcs-sign`.

use clap::Args;
use pqvcs_kernel::crypto::{default_composite_algorithm, SigAlgorithm};

use crate::display::escape;
use crate::json::{self, Json};

/// The product name shared by every Ordinality binary.
pub const PRODUCT: &str = "Ordinality";

/// Arguments of `<binary> version`.
#[derive(Debug, Args)]
pub struct VersionArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Whether this is a Default_Build, which signs composite keys with the
/// RFC 10073 algorithm ID. An Interim_Build (`--no-default-features`) uses
/// the interim ID.
pub fn is_default_build() -> bool {
    default_composite_algorithm() == SigAlgorithm::CompositeMlDsa87EcdsaP384
}

/// Short machine-readable build kind (`"default"` or `"interim"`).
pub fn build_kind() -> &'static str {
    if is_default_build() {
        "default"
    } else {
        "interim"
    }
}

/// The build description printed in parentheses for build-aware version output.
pub fn build_description() -> String {
    let alg = escape(default_composite_algorithm().id());
    if is_default_build() {
        format!("default build; signs with {alg}")
    } else {
        format!("interim build; signs with {alg}; can't verify RFC 10073 signatures")
    }
}

/// The note printed next to a newly created Key_ID in an Interim_Build,
/// or `None` in a Default_Build.
pub fn interim_key_note(alg: SigAlgorithm) -> Option<String> {
    (alg == SigAlgorithm::InterimMlDsa87EcdsaP384).then(|| {
        format!(
            "Note: this is an interim build, so the key uses {} instead of the RFC 10073 \
             algorithm ID. Default builds verify its signatures; this build can't verify \
             RFC 10073 signatures.",
            escape(alg.id())
        )
    })
}

/// Identity metadata for an Ordinality CLI binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionInfo<'a> {
    /// The binary name (e.g. `"ord"` or `"pqvcs-sign"`).
    pub binary: &'a str,
    /// The package version string.
    pub version: &'a str,
    /// The Cargo package name.
    pub package: &'a str,
    /// Optional parenthetical detail for human-readable output; defaults to [`PRODUCT`].
    pub detail: Option<&'a str>,
    /// Optional build kind (`"default"` or `"interim"`) for JSON output.
    pub build: Option<&'a str>,
    /// Optional composite algorithm ID for JSON output.
    pub composite_algorithm: Option<&'a str>,
}

impl<'a> VersionInfo<'a> {
    /// Renders the human-readable single-line version string, terminated by `\n`.
    pub fn render_text(&self) -> String {
        let detail = self.detail.unwrap_or(PRODUCT);
        format!("{} {} ({detail})\n", self.binary, self.version)
    }

    /// Renders the `ordinality.cli.v1` JSON success envelope, terminated by `\n`.
    pub fn render_json(&self) -> String {
        let mut members = vec![
            ("product", Json::text(PRODUCT)),
            ("binary", Json::text(self.binary)),
            ("version", Json::text(self.version)),
            ("package", Json::text(self.package)),
        ];
        if let Some(build) = self.build {
            members.push(("build", Json::text(build)));
        }
        if let Some(alg) = self.composite_algorithm {
            members.push(("composite_algorithm", Json::text(alg)));
        }
        json::success("version", Json::Object(members))
    }

    /// Renders either JSON or human-readable text according to `json`.
    pub fn render(&self, json: bool) -> String {
        if json {
            self.render_json()
        } else {
            self.render_text()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ord_version_info_keeps_stable_text_and_json() {
        let info = VersionInfo {
            binary: "ord",
            version: "0.1.0",
            package: "pqvcs-cli",
            detail: None,
            build: None,
            composite_algorithm: None,
        };
        assert_eq!(info.render_text(), "ord 0.1.0 (Ordinality)\n");
        assert_eq!(
            info.render_json(),
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\",\"binary\":\"ord\",\"version\":\"0.1.0\",\"package\":\"pqvcs-cli\"}}\n"
        );
    }

    #[test]
    fn pqvcs_sign_version_info_includes_build_metadata() {
        let detail = build_description();
        let alg = escape(default_composite_algorithm().id());
        let info = VersionInfo {
            binary: "pqvcs-sign",
            version: "0.1.0",
            package: "pqvcs-sign",
            detail: Some(&detail),
            build: Some(build_kind()),
            composite_algorithm: Some(&alg),
        };
        assert!(info.render_text().starts_with("pqvcs-sign 0.1.0 ("));
        let json = info.render_json();
        assert!(json.contains("\"binary\":\"pqvcs-sign\""));
        assert!(json.contains(&format!("\"build\":\"{}\"", build_kind())));
        assert!(json.contains(&format!("\"composite_algorithm\":\"{alg}\"")));
    }
}
