//! The tool's error type. Every failure maps to exit status 1 (Requirement 9.9).
//!
//! No variant holds key material, and no message echoes secret input
//! (Requirements 2.9, 16.4).

use std::path::PathBuf;

use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::{ArtifactError, KernelError};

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
         and everyone who pinned its key ID will reject new releases until they pin the new \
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
}

/// The reason shown for a failed verification. The kernel's wording, except
/// where the user needs to know what to do next.
fn verify_reason(e: &ArtifactError) -> String {
    match e {
        ArtifactError::KeyNotPinned { signer } => format!(
            "key not pinned: this file claims to be signed by key {}, which you did not pin. \
             Pin only a key ID the project publishes, never one read from a signature file.",
            hex::encode(signer.as_bytes())
        ),
        ArtifactError::DigestMismatch => {
            "digest mismatch: the file's bytes differ from the signed ones".to_owned()
        }
        ArtifactError::NameMismatch { expected, signed } => format!(
            "name mismatch: expected \"{}\", signature signed {}",
            crate::display::escape(expected),
            format_signed_claim(signed.as_deref())
        ),
        ArtifactError::TagMismatch { expected, signed } => format!(
            "tag mismatch: expected \"{}\", signature signed {}",
            crate::display::escape(expected),
            format_signed_claim(signed.as_deref())
        ),
        ArtifactError::DigestNotPinned => {
            "digest not pinned: the file's digest differs from the one given with --digest"
                .to_owned()
        }
        other => other.to_string(),
    }
}

fn format_signed_claim(value: Option<&[u8]>) -> String {
    match value {
        Some(bytes) => format!("\"{}\"", crate::display::escape(bytes)),
        None => "(none)".to_owned(),
    }
}
