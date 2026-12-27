//! Plain-language diagnostic formatting for [`ArtifactError`].

use pqvcs_kernel::error::ArtifactError;

use super::{
    escape_truncated, format_decode_reason, format_io_summary, io_recovery_hint, profile_label,
    CliDiagnostic,
};

pub(super) fn format_artifact_diagnostic(error: &ArtifactError) -> CliDiagnostic {
    match error {
        ArtifactError::NoPins => CliDiagnostic::with_hint(
            "no signer key ID is pinned for artifact verification",
            "pin at least one trusted key ID and retry",
        ),
        ArtifactError::TooLarge => CliDiagnostic::with_hint(
            "signature file exceeds the 64 KiB size limit",
            "check that you passed the signature file rather than the artifact itself",
        ),
        ArtifactError::Malformed(decode) => CliDiagnostic::with_hint(
            format!("signature file is malformed: {}", format_decode_reason(decode)),
            "re-download or regenerate the signature file and retry",
        ),
        ArtifactError::KeyNotPinned { signer } => CliDiagnostic::with_hint(
            format!(
                "artifact signer key {} is not pinned as trusted",
                hex::encode(signer.as_bytes())
            ),
            "verify the signer key ID out of band and pin it before retrying",
        ),
        ArtifactError::ProfileMismatch { expected, found } => CliDiagnostic::with_hint(
            format!(
                "signature profile mismatch: expected '{}' profile, found '{}'",
                profile_label(*expected),
                profile_label(*found)
            ),
            "verify using the matching cryptographic profile",
        ),
        ArtifactError::UnsupportedInThisBuild { alg } => CliDiagnostic::with_hint(
            format!(
                "signature algorithm '{}' is not supported in this build",
                escape_truncated(alg.id())
            ),
            "use a default build of 'ord' that supports this signature algorithm",
        ),
        ArtifactError::BadSignature(_) => CliDiagnostic::with_hint(
            "artifact signature verification failed",
            "confirm the artifact and signature file match and were not modified",
        ),
        ArtifactError::LengthMismatch {
            statement,
            artifact,
        } => CliDiagnostic::with_hint(
            format!(
                "artifact size mismatch: signature expects {statement} bytes, file has {artifact} bytes"
            ),
            "confirm you are verifying the exact file that was signed",
        ),
        ArtifactError::DigestMismatch => CliDiagnostic::with_hint(
            "artifact digest does not match the signed statement",
            "confirm the file was not modified or truncated since it was signed",
        ),
        ArtifactError::NameMismatch => CliDiagnostic::with_hint(
            "artifact name does not match the signed statement",
            "check the expected artifact name and retry",
        ),
        ArtifactError::RepoMismatch => CliDiagnostic::with_hint(
            "source repository does not match the signed statement",
            "check the expected repository identifier and retry",
        ),
        ArtifactError::RevisionMismatch => CliDiagnostic::with_hint(
            "source revision does not match the signed statement",
            "check the expected revision and retry",
        ),
        ArtifactError::TagMismatch => CliDiagnostic::with_hint(
            "release tag does not match the signed statement",
            "check the expected tag and retry",
        ),
        ArtifactError::RunMismatch => CliDiagnostic::with_hint(
            "CI run does not match the signed statement",
            "check the expected run identifier and retry",
        ),
        ArtifactError::DigestNotPinned => CliDiagnostic::with_hint(
            "artifact digest does not match the pinned digest",
            "verify the pinned digest value and confirm the artifact file",
        ),
        ArtifactError::Io(source) => CliDiagnostic::with_hint(
            format!(
                "could not read artifact or signature file: {}",
                format_io_summary(source)
            ),
            io_recovery_hint(source),
        ),
    }
}
