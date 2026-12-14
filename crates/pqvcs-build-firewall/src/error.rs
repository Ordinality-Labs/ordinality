//! Errors that prevent the firewall from evaluating its inputs.

/// An input could not be read, executed or decoded. Policy violations are
/// reported separately as [`crate::Violation`] values.
#[derive(thiserror::Error, Debug)]
pub enum FirewallError {
    /// The checkout or one of its sources could not be read.
    #[error("{path}: {source}")]
    Io {
        /// Path being read or traversed.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// `cargo metadata` itself failed.
    #[error("cargo metadata failed ({status}): {stderr}")]
    CargoMetadata {
        /// Process exit status.
        status: String,
        /// Trimmed standard error.
        stderr: String,
    },
    /// The metadata process did not produce UTF-8 JSON.
    #[error("cargo metadata output is not UTF-8")]
    MetadataUtf8,
    /// The JSON text is malformed or exceeds the firewall's bounded decoder.
    #[error("cargo metadata JSON error at byte {offset}: {kind}")]
    Json {
        /// Zero-based byte offset.
        offset: usize,
        /// Error class.
        kind: &'static str,
    },
    /// The JSON is valid but does not have the cargo-metadata shape used here.
    #[error("cargo metadata field {path} is not {expected}")]
    MetadataShape {
        /// Dotted field path.
        path: String,
        /// Expected JSON type.
        expected: &'static str,
    },
    /// Locked dependency qualification refused the candidate graph.
    #[error("locked dependency qualification refused: {0}")]
    LockedGraphQualification(#[from] crate::QualificationRefusal),
}
