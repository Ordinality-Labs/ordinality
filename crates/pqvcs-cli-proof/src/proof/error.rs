//! Error type for proof snapshot capture.

use std::error::Error;
use std::fmt;

use pqvcs_kernel::KernelError;
use pqvcs_wire_proofs::change_proof::PccRefusal;

use crate::CliError;

/// A proof snapshot capture failure.
#[derive(Debug)]
pub enum ProofSnapshotError {
    /// A repository, object or Git operation failed.
    Cli(CliError),
    /// Canonical PCC record construction failed closed.
    Pcc(PccRefusal),
    /// The scan contained no proposed change.
    UnchangedScan,
    /// The operation log has no current view.
    NoCurrentView,
    /// PCC evidence is fixed to SHA-384 object digests.
    UnsupportedHash,
    /// A canonical object list repeated an object.
    DuplicateObject,
    /// A canonical object list exceeds the PCC object bound.
    TooManyObjects,
    /// The changed-path list exceeds the PCC path bound.
    TooManyPaths,
    /// A changed path is not canonical repository-relative byte form.
    NonCanonicalChangedPath(&'static str),
    /// Two distinct changed paths name the same entry under repository name folding.
    NormalizationCollision,
    /// The scan output does not decode to the expected tree.
    InconsistentScan,
    /// A colocated Git repository could not be observed.
    GitUnavailable(&'static str),
    /// Live Git and the bridge disagree about the object format.
    GitFormatMismatch,
    /// Required post-acceptance Git publication evidence is absent.
    GitPublicationUnavailable(&'static str),
}

impl fmt::Display for ProofSnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli(err) => fmt::Display::fmt(err, f),
            Self::Pcc(err) => fmt::Display::fmt(err, f),
            Self::UnchangedScan => {
                f.write_str("proof snapshot requires a changed working-copy scan")
            }
            Self::NoCurrentView => {
                f.write_str("proof snapshot requires an initialized operation log")
            }
            Self::UnsupportedHash => {
                f.write_str("proof snapshot requires SHA-384 repository object IDs")
            }
            Self::DuplicateObject => {
                f.write_str("proof snapshot object list is not duplicate-free")
            }
            Self::TooManyObjects => {
                f.write_str("proof snapshot object list exceeds the PCC object bound")
            }
            Self::TooManyPaths => {
                f.write_str("proof snapshot path list exceeds the PCC path bound")
            }
            Self::NonCanonicalChangedPath(msg) => write!(
                f,
                "proof snapshot changed path is not canonical repository-relative bytes: {msg}"
            ),
            Self::NormalizationCollision => f.write_str(
                "proof snapshot changed paths collide under repository name normalization",
            ),
            Self::InconsistentScan => {
                f.write_str("working-copy scan output is internally inconsistent")
            }
            Self::GitUnavailable(msg) => write!(f, "colocated Git is unavailable: {msg}"),
            Self::GitFormatMismatch => {
                f.write_str("colocated Git object format differs from the bridge configuration")
            }
            Self::GitPublicationUnavailable(msg) => {
                write!(
                    f,
                    "colocated Git publication evidence is unavailable: {msg}"
                )
            }
        }
    }
}

impl Error for ProofSnapshotError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Cli(err) => Error::source(err),
            Self::Pcc(err) => Error::source(err),
            _ => None,
        }
    }
}

impl From<CliError> for ProofSnapshotError {
    fn from(err: CliError) -> Self {
        Self::Cli(err)
    }
}

impl From<PccRefusal> for ProofSnapshotError {
    fn from(err: PccRefusal) -> Self {
        Self::Pcc(err)
    }
}

impl From<KernelError> for ProofSnapshotError {
    fn from(error: KernelError) -> Self {
        Self::Cli(CliError::from(error))
    }
}
