//! Errors that prevent the firewall from evaluating its inputs.

use std::fmt;

/// An input could not be read, executed or decoded. Policy violations are
/// reported separately as [`crate::Violation`] values.
#[derive(Debug)]
pub enum FirewallError {
    /// The checkout or one of its sources could not be read.
    Io {
        /// Path being read or traversed.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// `cargo metadata` itself failed.
    CargoMetadata {
        /// Process exit status.
        status: String,
        /// Trimmed standard error.
        stderr: String,
    },
    /// The metadata process did not produce UTF-8 JSON.
    MetadataUtf8,
    /// The JSON text is malformed or exceeds the firewall's bounded decoder.
    Json {
        /// Zero-based byte offset.
        offset: usize,
        /// Error class.
        kind: &'static str,
    },
    /// The JSON is valid but does not have the cargo-metadata shape used here.
    MetadataShape {
        /// Dotted field path.
        path: String,
        /// Expected JSON type.
        expected: &'static str,
    },
    /// Locked dependency qualification refused the candidate graph.
    LockedGraphQualification(crate::QualificationRefusal),
    /// A precomputed graph bundle could not be loaded or failed verification.
    PrecomputedGraph {
        /// Bundle path or environment variable name.
        path: String,
        /// Verification or read failure detail.
        detail: String,
    },
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{path}: {source}"),
            Self::CargoMetadata { status, stderr } => {
                write!(f, "cargo metadata failed ({status}): {stderr}")
            }
            Self::MetadataUtf8 => f.write_str("cargo metadata output is not UTF-8"),
            Self::Json { offset, kind } => {
                write!(f, "cargo metadata JSON error at byte {offset}: {kind}")
            }
            Self::MetadataShape { path, expected } => {
                write!(f, "cargo metadata field {path} is not {expected}")
            }
            Self::LockedGraphQualification(refusal) => {
                write!(f, "locked dependency qualification refused: {refusal}")
            }
            Self::PrecomputedGraph { path, detail } => {
                write!(f, "precomputed firewall graph ({path}): {detail}")
            }
        }
    }
}

impl std::error::Error for FirewallError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::LockedGraphQualification(refusal) => Some(refusal),
            Self::CargoMetadata { .. }
            | Self::MetadataUtf8
            | Self::Json { .. }
            | Self::MetadataShape { .. }
            | Self::PrecomputedGraph { .. } => None,
        }
    }
}

impl From<crate::QualificationRefusal> for FirewallError {
    fn from(value: crate::QualificationRefusal) -> Self {
        Self::LockedGraphQualification(value)
    }
}
