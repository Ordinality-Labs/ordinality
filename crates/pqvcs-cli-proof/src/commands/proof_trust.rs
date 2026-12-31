//! Shared bounded signer trust-anchor loading and signature verifier for
//! `ord proof protect` and `ord proof verify`.

use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_runtime::trust_anchors::{self, TrustAnchorLoadError as RuntimeTrustAnchorLoadError};
use pqvcs_kernel::crypto::PublicKey;
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{PccRefusal, ProofTrustAnchors, TrustedProofKey};

use super::RunContext;
use crate::error::CliError;

/// Typed failure returned while loading signer trust anchors for `ord proof verify`.
#[derive(Debug)]
pub(crate) enum TrustAnchorLoadError {
    /// Underlying filesystem I/O failure (must remain exit 74 in `ord proof verify`).
    Io(CliError),
    /// A trust-anchor, manifest, or trust-store file exceeded its byte limit.
    TooLarge {
        field: &'static str,
        resource: &'static str,
        limit: u64,
        detail: String,
    },
    /// A trust-anchor path, entry, or `.ord` trust store is a symlink.
    Symlink { field: &'static str, detail: String },
    /// A trust-anchor path or entry is not a regular file (or file/directory).
    NotRegular { field: &'static str, detail: String },
    /// A repository `.ord` or `.ord/signers` path is not a directory.
    NotDirectory { field: &'static str, detail: String },
    /// A trust-anchor file, manifest, or trust store could not be decoded.
    Malformed { field: &'static str, detail: String },
    /// A decoded key or key set was rejected by [`TrustedProofKey::new`] or [`ProofTrustAnchors::new`].
    Refusal { refusal: PccRefusal, detail: String },
}

impl From<RuntimeTrustAnchorLoadError> for TrustAnchorLoadError {
    fn from(err: RuntimeTrustAnchorLoadError) -> Self {
        match err {
            RuntimeTrustAnchorLoadError::Io(io_err) => Self::Io(io_err),
            RuntimeTrustAnchorLoadError::TooLarge {
                field,
                resource,
                limit,
                detail,
            } => Self::TooLarge {
                field,
                resource,
                limit,
                detail,
            },
            RuntimeTrustAnchorLoadError::Symlink { field, detail } => {
                Self::Symlink { field, detail }
            }
            RuntimeTrustAnchorLoadError::NotRegular { field, detail } => {
                Self::NotRegular { field, detail }
            }
            RuntimeTrustAnchorLoadError::NotDirectory { field, detail } => {
                Self::NotDirectory { field, detail }
            }
            RuntimeTrustAnchorLoadError::Malformed { field, detail } => {
                Self::Malformed { field, detail }
            }
        }
    }
}

impl TrustAnchorLoadError {
    pub(crate) fn into_cli_error(self) -> CliError {
        match self {
            Self::Io(err) => err,
            Self::TooLarge { detail, .. }
            | Self::Symlink { detail, .. }
            | Self::NotRegular { detail, .. }
            | Self::NotDirectory { detail, .. }
            | Self::Malformed { detail, .. }
            | Self::Refusal { detail, .. } => CliError::ProofProtect(detail),
        }
    }
}

pub(crate) fn read_bounded_with_limit_message(
    path: &Path,
    limit: u64,
    what: &str,
    too_large_detail: &str,
) -> Result<Vec<u8>, CliError> {
    match regular_file::read_bounded(path, limit) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes),
        Ok(BoundedFile::NotFound) => Err(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::from(io::ErrorKind::NotFound),
        }),
        Ok(BoundedFile::NotRegular) => Err(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{what} is not a regular file"),
            ),
        }),
        Ok(BoundedFile::TooLarge) => {
            Err(CliError::ProofProtect(format!("{what} {too_large_detail}")))
        }
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

#[cfg(test)]
pub(crate) fn read_bounded_limit(path: &Path, limit: u64, what: &str) -> Result<Vec<u8>, CliError> {
    read_bounded_with_limit_message(path, limit, what, "exceeds the input byte limit")
}

fn to_trusted_proof_keys(
    keys: Vec<PublicKey>,
) -> Result<Vec<TrustedProofKey>, TrustAnchorLoadError> {
    let mut trusted = Vec::with_capacity(keys.len());
    for key in keys {
        let alg = key.alg().id().to_vec();
        let pk = key.encode();
        let entry =
            TrustedProofKey::new(alg, pk).map_err(|refusal| TrustAnchorLoadError::Refusal {
                detail: format!(
                    "invalid trust anchor key: {} at {}",
                    refusal.code_str(),
                    refusal.field
                ),
                refusal,
            })?;
        trusted.push(entry);
    }
    Ok(trusted)
}

#[cfg(all(test, unix))]
pub(crate) fn load_trust_anchor_path(
    path: &Path,
    keys: &mut Vec<TrustedProofKey>,
) -> Result<(), CliError> {
    let mut raw = Vec::new();
    trust_anchors::load_trust_anchor_path(path, &mut raw)
        .map_err(|err| TrustAnchorLoadError::from(err).into_cli_error())?;
    keys.extend(to_trusted_proof_keys(raw).map_err(TrustAnchorLoadError::into_cli_error)?);
    Ok(())
}

fn collect_keys_typed(
    trust_anchors: &[PathBuf],
    repo: Option<&Path>,
    ctx: &RunContext,
) -> Result<Vec<TrustedProofKey>, TrustAnchorLoadError> {
    let raw = trust_anchors::collect_trust_anchor_keys(trust_anchors, repo, ctx)?;
    to_trusted_proof_keys(raw)
}

/// Loads required signer trust anchors for `ord proof protect`.
///
/// Fails with [`CliError::ProofProtect`] if neither `--trust-anchors` nor `--repo` was
/// supplied or if the resolved trust store contains no keys.
pub(crate) fn load_required_trust_anchors(
    trust_anchors: &[PathBuf],
    repo: Option<&Path>,
    ctx: &RunContext,
) -> Result<ProofTrustAnchors, CliError> {
    if trust_anchors.is_empty() && repo.is_none() {
        return Err(CliError::ProofProtect(
            "trust anchors are required: pass --trust-anchors <PATH> or --repo <PATH>".to_owned(),
        ));
    }
    let keys = collect_keys_typed(trust_anchors, repo, ctx)
        .map_err(TrustAnchorLoadError::into_cli_error)?;
    if keys.is_empty() {
        return Err(CliError::ProofProtect(
            "trust anchors are empty; at least one trusted signer public key is required"
                .to_owned(),
        ));
    }
    let anchors = ProofTrustAnchors::new(keys).map_err(|error| {
        CliError::ProofProtect(format!(
            "trust anchors rejected: {} at {}",
            error.code_str(),
            error.field
        ))
    })?;
    Ok(anchors.with_verifier(pqvcs_proof_verifier::shared_kernel_proof_verifier()))
}

/// Loads signer trust anchors for `ord proof verify`.
///
/// When no trust anchors are supplied (or the supplied directories are empty),
/// returns an empty [`ProofTrustAnchors`] with the shared kernel verifier
/// attached so `evaluate_verified_with_objects` fails closed with a structured
/// [`pqvcs_wire_proofs::change_proof::ProofVerdict::Refused`].
pub(crate) fn load_verify_trust_anchors(
    trust_anchors: &[PathBuf],
    repo: Option<&Path>,
    ctx: &RunContext,
) -> Result<ProofTrustAnchors, TrustAnchorLoadError> {
    let keys = collect_keys_typed(trust_anchors, repo, ctx)?;
    let anchors = if keys.is_empty() {
        ProofTrustAnchors::empty()
    } else {
        ProofTrustAnchors::new(keys).map_err(|refusal| TrustAnchorLoadError::Refusal {
            detail: format!(
                "trust anchors rejected: {} at {}",
                refusal.code_str(),
                refusal.field
            ),
            refusal,
        })?
    };
    Ok(anchors.with_verifier(pqvcs_proof_verifier::shared_kernel_proof_verifier()))
}
