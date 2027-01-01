//! Typed errors for every failure the kernel defines (Requirement 14.1).
//!
//! Error values never carry private key material (Requirement 14.3). Byte
//! strings taken from untrusted input are shown escaped and truncated, so a
//! hostile input can't flood a log line or inject control characters.

use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use crate::crypto::{KeyId, Profile, SigAlgorithm};
use crate::hash::ObjectId;
use crate::identity::KeyState;
use crate::log::ServerEnvelope;

/// Maximum number of untrusted bytes shown in an error message.
const SHOW_LIMIT: usize = 64;

/// Renders untrusted bytes for an error message: ASCII-escaped and truncated.
fn show(bytes: &[u8]) -> String {
    let shown = bytes.get(..SHOW_LIMIT).unwrap_or(bytes);
    let mut s = shown.escape_ascii().to_string();
    if bytes.len() > SHOW_LIMIT {
        s.push_str("...");
    }
    s
}

/// Errors from decoding canonical bytes (Requirement 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Bytes remain after a complete record (Requirement 1.7).
    TrailingBytes,
    /// The input ended before a complete record (Requirement 1.8).
    Truncated,
    /// The domain tag names a record type or version the kernel does not define (Requirement 1.9).
    UnknownRecord {
        /// The tag bytes read from the input, without the terminating zero byte.
        tag: Vec<u8>,
    },
    /// A byte-string length prefix exceeds the remaining input (Requirement 1.10).
    LengthExceedsInput,
    /// A list count prefix exceeds what the remaining input could hold (Requirement 1.10).
    CountExceedsInput,
    /// A field decoded structurally but holds a value the format does not allow.
    InvalidValue {
        /// Name of the offending field.
        field: &'static str,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TrailingBytes => f.write_str("trailing bytes after a complete record"),
            Self::Truncated => f.write_str("input truncated before a complete record"),
            Self::UnknownRecord { tag } => {
                write!(f, "unknown record type or version: \"{}\"", show(tag))
            }
            Self::LengthExceedsInput => f.write_str("length prefix exceeds remaining input"),
            Self::CountExceedsInput => f.write_str("count prefix exceeds remaining input"),
            Self::InvalidValue { field } => write!(f, "invalid value in field {field}"),
        }
    }
}

impl Error for DecodeError {}

/// Signature verification failures (Requirements 6, 7).
///
/// The variant names the failing half for debugging. Callers must treat every
/// variant as a single failure: one passing half is never partial success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigError {
    /// The signature or public key bytes are not well formed.
    Malformed,
    /// The signature's algorithm differs from the one the payload declares.
    AlgorithmMismatch,
    /// The Key_IDs the payload declares do not match the supplied public key.
    KeyIdMismatch,
    /// The ML-DSA-87 half of a composite signature failed.
    MlDsaFailed,
    /// The ECDSA P-384 half of a composite signature failed.
    EcdsaFailed,
    /// A Strict_Profile (ML-DSA-87 only) signature failed.
    StrictFailed,
}

impl fmt::Display for SigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed signature or key"),
            Self::AlgorithmMismatch => {
                f.write_str("signature algorithm does not match the declared algorithm")
            }
            Self::KeyIdMismatch => f.write_str("declared key IDs do not match the public key"),
            Self::MlDsaFailed => f.write_str("ML-DSA-87 component signature failed"),
            Self::EcdsaFailed => f.write_str("ECDSA P-384 component signature failed"),
            Self::StrictFailed => f.write_str("strict ML-DSA-87 signature failed"),
        }
    }
}

impl Error for SigError {}

/// Merkle proof verification and generation failures (Requirement 10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofError {
    /// The leaf index is not inside the tree.
    IndexOutOfRange {
        /// Requested leaf index.
        index: u64,
        /// Tree size.
        size: u64,
    },
    /// The tree sizes are not valid for the requested proof.
    InvalidSizes {
        /// Smaller (or claimed smaller) size.
        old: u64,
        /// Larger (or claimed larger) size.
        new: u64,
    },
    /// The proof has the wrong number of hashes for the sizes given.
    WrongLength,
    /// A hash in the proof or a supplied root has the wrong length for the algorithm.
    HashLength,
    /// The recomputed root does not equal the expected root.
    RootMismatch,
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfRange { index, size } => {
                write!(f, "leaf index {index} is outside a tree of size {size}")
            }
            Self::InvalidSizes { old, new } => write!(f, "invalid tree sizes: {old} to {new}"),
            Self::WrongLength => f.write_str("proof has the wrong length"),
            Self::HashLength => f.write_str("hash has the wrong length for the algorithm"),
            Self::RootMismatch => f.write_str("recomputed root does not match"),
        }
    }
}

impl Error for ProofError {}

/// Delegation check failures (Requirement 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegationError {
    /// No scope in the delegation covers the action.
    NotCovered {
        /// Which part of the coverage check failed.
        reason: &'static str,
    },
    /// The server time is outside the not-before and expiry times.
    OutsideWindow,
    /// The delegation lasts more than 7 days (Requirement 11.8).
    TooLong,
    /// The delegation was not signed by the delegator's device key.
    BadSignature,
    /// The action names a delegation that was not supplied.
    Missing,
}

impl fmt::Display for DelegationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotCovered { reason } => {
                write!(f, "delegation does not cover the action: {reason}")
            }
            Self::OutsideWindow => f.write_str("server time is outside the delegation window"),
            Self::TooLong => f.write_str("delegation lasts longer than 7 days"),
            Self::BadSignature => {
                f.write_str("delegation signature is not from the delegator's device key")
            }
            Self::Missing => f.write_str("delegation record is missing"),
        }
    }
}

impl Error for DelegationError {}

/// Why an artifact did not verify (signing on-ramp Requirements 7.4, 9.8,
/// 9.10 to 9.12, 11.4). Each failure has one typed reason.
#[derive(Debug)]
pub enum ArtifactError {
    /// No Key_ID was pinned (Requirement 9.10).
    NoPins,
    /// The Signature_File is larger than 64 KiB (Requirement 7.4).
    TooLarge,
    /// The Signature_File doesn't decode, including its statement and the
    /// statement's header checks.
    Malformed(DecodeError),
    /// The signer's Key_ID is not pinned (Requirement 9.5).
    KeyNotPinned {
        /// The Key_ID the file claims; not trusted.
        signer: KeyId,
    },
    /// The statement declares another profile than the configured one (Requirement 9.6).
    ProfileMismatch {
        /// The configured profile, or the signer key's.
        expected: Profile,
        /// The profile the statement declares.
        found: Profile,
    },
    /// An Interim_Build can't verify RFC 10073 signatures (Requirement 11.4).
    UnsupportedInThisBuild {
        /// The signature's algorithm.
        alg: SigAlgorithm,
    },
    /// The signature doesn't verify, or the header doesn't match the signer.
    /// Shown without saying which half failed.
    BadSignature(SigError),
    /// The artifact's length differs from the statement's.
    LengthMismatch {
        /// The length the statement gives.
        statement: u64,
        /// The length read.
        artifact: u64,
    },
    /// The artifact's digest differs from the statement's.
    DigestMismatch,
    /// The signed artifact name is absent or differs from the expected one (Requirement 9.11).
    NameMismatch,
    /// The signed source repository is absent or differs from the expected one.
    RepoMismatch,
    /// The signed source revision is absent or differs from the expected one.
    RevisionMismatch,
    /// The signed release tag is absent or differs from the expected one (Requirement 9.12).
    TagMismatch,
    /// The signed CI run is absent or differs from the expected one.
    RunMismatch,
    /// The artifact's digest differs from the pinned digest (Requirement 9.4).
    DigestNotPinned,
    /// Reading the artifact or the Signature_File failed.
    Io(std::io::Error),
}

impl fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPins => f.write_str("no Key_ID is pinned"),
            Self::TooLarge => f.write_str("signature file is larger than 64 KiB"),
            Self::Malformed(err) => write!(f, "malformed signature file: {err}"),
            Self::KeyNotPinned { signer } => write!(
                f,
                "key not pinned: the file claims signer key {}",
                hex::encode(signer.as_bytes())
            ),
            Self::ProfileMismatch { expected, found } => {
                write!(
                    f,
                    "profile mismatch: expected {expected:?}, found {found:?}"
                )
            }
            Self::UnsupportedInThisBuild { alg } => write!(
                f,
                "unsupported in this build: {} signatures need a Default_Build",
                show(alg.id())
            ),
            Self::BadSignature(_) => f.write_str("bad signature"),
            Self::LengthMismatch {
                statement,
                artifact,
            } => write!(
                f,
                "length mismatch: the statement says {statement} bytes, the file has {artifact}"
            ),
            Self::DigestMismatch => f.write_str("digest mismatch"),
            Self::NameMismatch => f.write_str("name mismatch"),
            Self::RepoMismatch => f.write_str("repository mismatch"),
            Self::RevisionMismatch => f.write_str("revision mismatch"),
            Self::TagMismatch => f.write_str("tag mismatch"),
            Self::RunMismatch => f.write_str("run mismatch"),
            Self::DigestNotPinned => f.write_str("digest not pinned"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl Error for ArtifactError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ArtifactError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// The kernel's top-level error type.
#[derive(Debug)]
pub enum KernelError {
    /// Canonical decoding failed.
    Decode(DecodeError),
    /// An Object_ID or record names a hash algorithm other than SHA-384 or SHA-512 (Requirement 2.7).
    UnsupportedAlgorithm(String),
    /// The object is not in the store (Requirement 3.5).
    NotFound(ObjectId),
    /// The stored bytes do not hash to the requested Object_ID (Requirement 3.4).
    Integrity(ObjectId),
    /// Parameters supplied by the caller are invalid.
    InvalidParams(&'static str),
    /// Signature verification failed.
    Signature(SigError),
    /// A payload declares a Profile other than the one expected (Requirements 7.5, 7.6, 9.5).
    ProfileMismatch {
        /// The configured Profile.
        expected: Profile,
        /// The profile ID bytes the payload declared.
        found: Vec<u8>,
    },
    /// The Entry_ID is already in the log (Requirement 9.3). A client treats a
    /// duplicate of its own Entry_ID as accepted, at the existing envelope.
    DuplicateEntry {
        /// The Entry_ID, rendered as lowercase hex.
        entry_id: String,
        /// The envelope of the entry already in the log.
        existing: Box<ServerEnvelope>,
    },
    /// The signing key is not valid at the entry's Identity_Position.
    KeyState {
        /// The key's Key_ID.
        key: KeyId,
        /// The key's state.
        state: KeyState,
    },
    /// A delegation check failed.
    Delegation(DelegationError),
    /// A Merkle proof failed.
    Proof(ProofError),
    /// A Log_Key_Certificate check failed.
    Certificate(&'static str),
    /// A recovery policy or identity authorization check failed (Requirements 11.2, 11.11).
    Policy(&'static str),
    /// A Local_Operation_Record's previous-operation hash does not match (Requirement 12.4).
    BrokenChain {
        /// Position of the first record whose previous-operation hash is wrong.
        position: u64,
    },
    /// A stored log frame before the final one is damaged.
    Corrupt {
        /// Index of the damaged entry.
        index: u64,
    },
    /// A log append failed and the rollback needed to restore the last
    /// acknowledged prefix could not be made durable. The append may or may
    /// not be present after reopening; the object refuses further appends
    /// until then.
    AppendRollbackUncertain {
        /// Why the append itself failed.
        source: std::io::Error,
        /// Why rollback to the last acknowledged prefix failed.
        rollback: std::io::Error,
    },
    /// A prior append rollback could not establish a known on-disk prefix.
    AppendStateUncertain,
    /// A test-only component was constructed with the production flag set (Requirement 13.5).
    ProductionProfile,
    /// A Secret_Key or Secret_Key_Text can't be loaded (on-ramp Requirement 2):
    /// malformed text, wrong prefix, bad length, a non-canonical ECDSA part or
    /// a Key_ID mismatch. The message is fixed and never echoes the input.
    SecretKey(&'static str),
    /// An on-ramp artifact failed to verify.
    Artifact(ArtifactError),
    /// The ML-DSA context-string capability is not available in this build.
    ContextUnavailable,
    /// A pack index (`.idx`) file is corrupt, truncated, or invalid.
    PackIndex {
        /// Path to the damaged `.idx` file.
        path: PathBuf,
        /// Why validation of the `.idx` file failed.
        reason: String,
    },
    /// A packfile (`.pack`) failed validation during inspection or index rebuild.
    PackFile {
        /// Path to the damaged `.pack` file.
        path: PathBuf,
        /// Why validation of the `.pack` file failed.
        reason: String,
    },
    /// An I/O error from a filesystem-backed component.
    Io(std::io::Error),
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(err) => write!(f, "decode error: {err}"),
            Self::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported algorithm: \"{}\"", show(alg.as_bytes()))
            }
            Self::NotFound(id) => write!(f, "object not found: {id}"),
            Self::Integrity(id) => write!(f, "integrity check failed for object {id}"),
            Self::InvalidParams(msg) => write!(f, "invalid parameters: {msg}"),
            Self::Signature(err) => write!(f, "signature error: {err}"),
            Self::ProfileMismatch { expected, found } => {
                write!(
                    f,
                    "profile mismatch: expected {expected:?}, found \"{}\"",
                    show(found)
                )
            }
            Self::DuplicateEntry { entry_id, .. } => write!(f, "duplicate entry {entry_id}"),
            Self::KeyState { key, state } => {
                write!(f, "key {key:?} is {state:?} at this identity position")
            }
            Self::Delegation(err) => write!(f, "delegation error: {err}"),
            Self::Proof(err) => write!(f, "proof error: {err}"),
            Self::Certificate(msg) => write!(f, "certificate error: {msg}"),
            Self::Policy(msg) => write!(f, "policy error: {msg}"),
            Self::BrokenChain { position } => {
                write!(f, "broken operation chain at position {position}")
            }
            Self::Corrupt { index } => write!(f, "log storage corrupt at entry {index}"),
            Self::AppendRollbackUncertain { source, rollback } => write!(
                f,
                "log append failed: {source}; rollback is uncertain: {rollback}; reopen the log before appending again"
            ),
            Self::AppendStateUncertain => f.write_str(
                "log append state is uncertain after a failed rollback; reopen the log before appending",
            ),
            Self::ProductionProfile => {
                f.write_str("test-only component refused: production profile is set")
            }
            Self::SecretKey(msg) => write!(f, "secret key error: {msg}"),
            Self::Artifact(err) => write!(f, "artifact error: {err}"),
            Self::ContextUnavailable => {
                f.write_str("ML-DSA context strings are not available in this build")
            }
            Self::PackIndex { path, reason } => {
                write!(f, "corrupt pack index {}: {reason}", path.display())
            }
            Self::PackFile { path, reason } => {
                write!(f, "corrupt pack file {}: {reason}", path.display())
            }
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl Error for KernelError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decode(err) => Some(err),
            Self::Signature(err) => Some(err),
            Self::Delegation(err) => Some(err),
            Self::Proof(err) => Some(err),
            Self::AppendRollbackUncertain { source, .. } => Some(source),
            Self::Artifact(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<DecodeError> for KernelError {
    fn from(err: DecodeError) -> Self {
        Self::Decode(err)
    }
}

impl From<SigError> for KernelError {
    fn from(err: SigError) -> Self {
        Self::Signature(err)
    }
}

impl From<DelegationError> for KernelError {
    fn from(err: DelegationError) -> Self {
        Self::Delegation(err)
    }
}

impl From<ProofError> for KernelError {
    fn from(err: ProofError) -> Self {
        Self::Proof(err)
    }
}

impl From<ArtifactError> for KernelError {
    fn from(err: ArtifactError) -> Self {
        Self::Artifact(err)
    }
}

impl From<std::io::Error> for KernelError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
