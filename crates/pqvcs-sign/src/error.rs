//! The tool's error type. Every failure maps to exit status 1 (Requirement 9.9).
//!
//! No variant holds key material, and no message echoes secret input
//! (Requirements 2.9, 16.4).

use std::path::PathBuf;

use pqvcs_cli_json::Json;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::{ArtifactError, KernelError};

/// One file signed before a batch stopped early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFile {
    /// The input file that was signed.
    pub file: PathBuf,
    /// The rendered artifact digest.
    pub digest: String,
    /// The written signature file path.
    pub signature: PathBuf,
}

/// Why a command failed.
#[derive(thiserror::Error, Debug)]
pub enum ToolError {
    /// A kernel operation failed, including every secret-key error.
    #[error("{0}")]
    Kernel(#[from] KernelError),
    /// Verification or decoding of a Signature_File failed, with one typed
    /// reason (Requirement 9.8).
    #[error("{}", verify_reason(.0))]
    Verify(#[from] ArtifactError),
    /// The Key_Store or a key file can't be used: unreadable, damaged, already
    /// exists, bad permissions, wrong owner, or no location found.
    #[error("{}: {reason}", path.display())]
    KeyStore {
        /// The file or directory concerned.
        path: PathBuf,
        /// A fixed description of what is wrong.
        reason: &'static str,
    },
    /// `CI` is set, no key was supplied and no laptop key exists (Requirement 3.9).
    #[error(
        "CI is set and no signing key was supplied: run `pqvcs-sign setup-ci` and pass the key \
         in PQVCS_SIGNING_KEY or with --key-file"
    )]
    CiNeedsKey,
    /// `--profile` differs from the key's profile (Requirement 3.8).
    #[error(
        "this key has the {} profile, but --profile asked for {}. A key's profile is fixed \
         when the key is created; to sign with the {} profile, make a key with \
         `pqvcs-sign keygen --out <file> --profile {}` and pass it with --key-file <file>",
        crate::keys::profile_name(*.key),
        crate::keys::profile_name(*.asked),
        crate::keys::profile_name(*.asked),
        crate::keys::profile_name(*.asked)
    )]
    ProfileFixed {
        /// The existing key's profile.
        key: Profile,
        /// The profile asked for.
        asked: Profile,
    },
    /// The Actions secret already exists and `--replace` was not given (Requirement 4.10).
    #[error(
        "The secret {name} already exists. Replacing it destroys the old signing key for good, \
         and everyone who pinned its Key_ID will reject new releases until they pin the new \
         one. Run again with --replace to do that."
    )]
    SecretExists {
        /// The secret's name.
        name: String,
    },
    /// `gh` is missing or failed. Never includes the secret.
    #[error("gh: {0}")]
    Gh(String),
    /// A Signature_File already exists at an output path and `--force` was not given.
    #[error("{} already exists; use --force to replace it", .0.display())]
    OutputExists(PathBuf),
    /// Two inputs would write the same Signature_File.
    #[error(
        "two inputs would write the same signature file {}, or it is one of the inputs",
        .0.display()
    )]
    OutputCollision(PathBuf),
    /// Signing without `--force` needs hard links, which this filesystem lacks.
    #[error(
        "{}: this filesystem has no hard links; use --force or another --out-dir",
        .0.display()
    )]
    NoHardLinks(PathBuf),
    /// An output or key file was linked or renamed into place, but the
    /// directory flush failed. It may be present after a crash, so callers
    /// must not treat the operation as simply unpublished.
    #[error(
        "{} was published, but its directory could not be synchronized; durability is uncertain ({source})",
        path.display()
    )]
    PublicationUncertain {
        /// The file concerned.
        path: PathBuf,
        /// Why the directory synchronization failed.
        source: std::io::Error,
    },
    /// An input is not a regular file (Requirement 5.6).
    #[error("{} is not a regular file", .0.display())]
    NotRegularFile(PathBuf),
    /// An I/O error on a named path.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path concerned.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A batch signing run failed mid-way; carries structured partial results
    /// for `--json` error envelopes.
    #[error("{source}")]
    PartialBatch {
        /// The input file whose signing failed.
        failed_file: PathBuf,
        /// Files durably signed before the failure.
        signed: Vec<SignedFile>,
        /// Files whose publication succeeded but directory flush failed.
        uncertain: Vec<PathBuf>,
        /// Files not signed (including `failed_file` unless it is in `uncertain`).
        not_signed: Vec<PathBuf>,
        /// The underlying error for `failed_file`.
        source: Box<ToolError>,
    },
}

impl ToolError {
    /// A stable, machine-readable identifier for `ordinality.cli.v1` JSON error
    /// envelopes.
    pub fn stable_kind(&self) -> &'static str {
        match self {
            Self::Kernel(_) => "kernel_error",
            Self::Verify(e) => artifact_error_kind(e),
            Self::KeyStore { .. } => "key_store",
            Self::CiNeedsKey => "ci_needs_key",
            Self::ProfileFixed { .. } => "profile_fixed",
            Self::SecretExists { .. } => "secret_exists",
            Self::Gh(_) => "gh_error",
            Self::OutputExists(_) => "output_exists",
            Self::OutputCollision(_) => "output_collision",
            Self::NoHardLinks(_) => "no_hard_links",
            Self::PublicationUncertain { .. } => "publication_uncertain",
            Self::NotRegularFile(_) => "not_regular_file",
            Self::Io { .. } => "io_error",
            Self::PartialBatch { source, .. } => source.stable_kind(),
        }
    }

    /// Optional structured error details for `ordinality.cli.v1` JSON error
    /// envelopes (populated for mid-batch signing failures).
    pub fn json_details(&self) -> Option<Json> {
        match self {
            Self::PartialBatch {
                failed_file,
                signed,
                uncertain,
                not_signed,
                ..
            } => Some(Json::Object(vec![
                ("failed_file", Json::text(failed_file.display().to_string())),
                (
                    "signed",
                    Json::Array(
                        signed
                            .iter()
                            .map(|item| {
                                Json::Object(vec![
                                    ("file", Json::text(item.file.display().to_string())),
                                    ("digest", Json::text(item.digest.clone())),
                                    (
                                        "signature",
                                        Json::text(item.signature.display().to_string()),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "uncertain",
                    Json::Array(
                        uncertain
                            .iter()
                            .map(|path| Json::text(path.display().to_string()))
                            .collect(),
                    ),
                ),
                (
                    "not_signed",
                    Json::Array(
                        not_signed
                            .iter()
                            .map(|path| Json::text(path.display().to_string()))
                            .collect(),
                    ),
                ),
            ])),
            _ => None,
        }
    }
}

fn artifact_error_kind(e: &ArtifactError) -> &'static str {
    match e {
        ArtifactError::NoPins => "no_pins",
        ArtifactError::TooLarge => "signature_too_large",
        ArtifactError::Malformed(_) => "malformed_signature",
        ArtifactError::KeyNotPinned { .. } => "key_not_pinned",
        ArtifactError::ProfileMismatch { .. } => "profile_mismatch",
        ArtifactError::UnsupportedInThisBuild { .. } => "unsupported_in_this_build",
        ArtifactError::BadSignature(_) => "bad_signature",
        ArtifactError::LengthMismatch { .. } => "length_mismatch",
        ArtifactError::DigestMismatch => "digest_mismatch",
        ArtifactError::NameMismatch => "name_mismatch",
        ArtifactError::TagMismatch => "tag_mismatch",
        ArtifactError::DigestNotPinned => "digest_not_pinned",
        ArtifactError::Io(_) => "io_error",
    }
}

/// The reason shown for a failed verification. The kernel's wording, except
/// where the user needs to know what to do next.
fn verify_reason(e: &ArtifactError) -> String {
    match e {
        ArtifactError::KeyNotPinned { signer } => format!(
            "key not pinned: this file claims to be signed by key {}, which you did not pin. \
             Pin only a Key_ID the project publishes, never one read from a signature file.",
            hex::encode(signer.as_bytes())
        ),
        ArtifactError::DigestMismatch => {
            "digest mismatch: the file's bytes differ from the signed ones".to_owned()
        }
        ArtifactError::NameMismatch => {
            "name mismatch: the signature was not made for a file with this name".to_owned()
        }
        ArtifactError::TagMismatch => {
            "tag mismatch: the signature was not made for this release tag".to_owned()
        }
        ArtifactError::DigestNotPinned => {
            "digest not pinned: the file's digest differs from the one given with --digest"
                .to_owned()
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::crypto::{KeyId, SigAlgorithm};

    #[test]
    fn partial_batch_delegates_stable_kind_and_emits_details() {
        let err = ToolError::PartialBatch {
            failed_file: PathBuf::from("b.bin"),
            signed: vec![SignedFile {
                file: PathBuf::from("a.bin"),
                digest: "sha384:abcd".to_owned(),
                signature: PathBuf::from("a.bin.pqsig"),
            }],
            uncertain: vec![PathBuf::from("b.bin")],
            not_signed: vec![PathBuf::from("c.bin")],
            source: Box::new(ToolError::PublicationUncertain {
                path: PathBuf::from("b.bin.pqsig"),
                source: std::io::Error::other("flush failed"),
            }),
        };
        assert_eq!(err.stable_kind(), "publication_uncertain");
        let details = err.json_details().unwrap().render();
        assert_eq!(
            details,
            "{\"failed_file\":\"b.bin\",\"signed\":[{\"file\":\"a.bin\",\"digest\":\"sha384:abcd\",\"signature\":\"a.bin.pqsig\"}],\"uncertain\":[\"b.bin\"],\"not_signed\":[\"c.bin\"]}"
        );
    }

    #[test]
    fn verify_error_variants_map_to_distinct_stable_kinds() {
        assert_eq!(
            ToolError::Verify(ArtifactError::NoPins).stable_kind(),
            "no_pins"
        );
        assert_eq!(
            ToolError::Verify(ArtifactError::TooLarge).stable_kind(),
            "signature_too_large"
        );
        assert_eq!(
            ToolError::Verify(ArtifactError::KeyNotPinned {
                signer: KeyId([0; KeyId::LEN])
            })
            .stable_kind(),
            "key_not_pinned"
        );
        assert_eq!(
            ToolError::Verify(ArtifactError::ProfileMismatch {
                expected: Profile::Default,
                found: Profile::Strict
            })
            .stable_kind(),
            "profile_mismatch"
        );
        assert_eq!(
            ToolError::Verify(ArtifactError::UnsupportedInThisBuild {
                alg: SigAlgorithm::CompositeMlDsa87EcdsaP384
            })
            .stable_kind(),
            "unsupported_in_this_build"
        );
        assert_eq!(
            ToolError::Verify(ArtifactError::DigestMismatch).stable_kind(),
            "digest_mismatch"
        );
        assert_eq!(
            ToolError::Verify(ArtifactError::NameMismatch).stable_kind(),
            "name_mismatch"
        );
        assert_eq!(
            ToolError::Verify(ArtifactError::TagMismatch).stable_kind(),
            "tag_mismatch"
        );
        assert_eq!(
            ToolError::Verify(ArtifactError::DigestNotPinned).stable_kind(),
            "digest_not_pinned"
        );
    }
}
