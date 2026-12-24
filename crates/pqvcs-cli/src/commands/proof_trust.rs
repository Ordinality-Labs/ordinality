//! Shared bounded signer trust-anchor loading and signature verifier for
//! `ord proof protect` and `ord proof verify`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pqvcs_kernel::crypto::{verify_signature, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{
    ProofSignatureVerifier, ProofTrustAnchors, SignatureVerificationRefusal, TrustedProofKey,
};

use super::RunContext;
use crate::error::CliError;

pub(crate) const MAX_TRUST_ANCHOR_FILE_BYTES: u64 = 65_536;

#[derive(Debug)]
pub(crate) struct KernelProofSignatureVerifier;

impl ProofSignatureVerifier for KernelProofSignatureVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key_bytes: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        let alg = SigAlgorithm::from_id(algorithm)
            .ok_or(SignatureVerificationRefusal::UnsupportedAlgorithm)?;
        let pk = PublicKey::from_encoded(alg, public_key_bytes)
            .map_err(|_| SignatureVerificationRefusal::Malformed)?;
        let sig = Signature::new(alg, signature.to_vec());
        verify_signature(&pk, payload, &sig).map_err(|_| SignatureVerificationRefusal::Invalid)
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
        Ok(BoundedFile::TooLarge) => Err(CliError::Proof(format!("{what} {too_large_detail}"))),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub(crate) fn read_bounded_limit(path: &Path, limit: u64, what: &str) -> Result<Vec<u8>, CliError> {
    read_bounded_with_limit_message(path, limit, what, "exceeds the input byte limit")
}

fn load_trust_anchor_file(path: &Path) -> Result<TrustedProofKey, CliError> {
    let bytes = read_bounded_limit(path, MAX_TRUST_ANCHOR_FILE_BYTES, "trust anchor file")?;
    let pk_file = PublicKeyFile::decode(&bytes).map_err(|error| {
        CliError::Proof(format!(
            "invalid trust anchor file {}: {error}",
            path.display()
        ))
    })?;
    let alg = pk_file.key.alg().id().to_vec();
    let pk = pk_file.key.encode();
    TrustedProofKey::new(alg, pk).map_err(|error| {
        CliError::Proof(format!(
            "invalid trust anchor key in {}: {} at {}",
            path.display(),
            error.code_str(),
            error.field
        ))
    })
}

pub(crate) fn load_trust_anchor_path(
    path: &Path,
    keys: &mut Vec<TrustedProofKey>,
) -> Result<(), CliError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() {
        return Err(CliError::Proof(format!(
            "trust anchor path {} must not be a symlink",
            path.display()
        )));
    }
    if metadata.is_file() {
        keys.push(load_trust_anchor_file(path)?);
        return Ok(());
    }
    if metadata.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(path)
            .map_err(|source| CliError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .map(|entry| {
                entry.map(|e| e.path()).map_err(|source| CliError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            })
            .collect::<Result<_, _>>()?;
        entries.sort();
        for entry in entries {
            let entry_meta = fs::symlink_metadata(&entry).map_err(|source| CliError::Io {
                path: entry.clone(),
                source,
            })?;
            if entry_meta.file_type().is_symlink() {
                return Err(CliError::Proof(format!(
                    "trust anchor entry {} must not be a symlink",
                    entry.display()
                )));
            }
            if !entry_meta.is_file() {
                return Err(CliError::Proof(format!(
                    "trust anchor entry {} is not a regular file",
                    entry.display()
                )));
            }
            keys.push(load_trust_anchor_file(&entry)?);
        }
        return Ok(());
    }
    Err(CliError::Proof(format!(
        "trust anchor path {} is neither a regular file nor a directory",
        path.display()
    )))
}

fn load_repo_signers(repo: &Path, keys: &mut Vec<TrustedProofKey>) -> Result<(), CliError> {
    let ord_dir = repo.join(".ord");
    let ord_meta = fs::symlink_metadata(&ord_dir).map_err(|source| CliError::Io {
        path: ord_dir.clone(),
        source,
    })?;
    if ord_meta.file_type().is_symlink() {
        return Err(CliError::Proof(format!(
            "repository metadata directory {} must not be a symlink",
            ord_dir.display()
        )));
    }
    if !ord_meta.is_dir() {
        return Err(CliError::Proof(format!(
            "repository metadata directory {} is not a directory",
            ord_dir.display()
        )));
    }
    let signers_dir = ord_dir.join("signers");
    let meta = fs::symlink_metadata(&signers_dir).map_err(|source| CliError::Io {
        path: signers_dir.clone(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(CliError::Proof(format!(
            "repository trust store {} must not be a symlink",
            signers_dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(CliError::Proof(format!(
            "repository trust store {} is not a directory",
            signers_dir.display()
        )));
    }
    load_trust_anchor_path(&signers_dir, keys)
}

fn collect_keys(
    trust_anchors: &[PathBuf],
    repo: Option<&Path>,
    ctx: &RunContext,
) -> Result<Vec<TrustedProofKey>, CliError> {
    let mut keys = Vec::new();
    for anchor_path in trust_anchors {
        let resolved = ctx.resolve_external(anchor_path);
        load_trust_anchor_path(&resolved, &mut keys)?;
    }
    if let Some(repo) = repo {
        let resolved_repo = ctx.resolve_external(repo);
        load_repo_signers(&resolved_repo, &mut keys)?;
    }
    Ok(keys)
}

/// Loads required signer trust anchors for `ord proof protect`.
///
/// Fails with [`CliError::Proof`] if neither `--trust-anchors` nor `--repo` was
/// supplied or if the resolved trust store contains no keys.
pub(crate) fn load_required_trust_anchors(
    trust_anchors: &[PathBuf],
    repo: Option<&Path>,
    ctx: &RunContext,
) -> Result<ProofTrustAnchors, CliError> {
    if trust_anchors.is_empty() && repo.is_none() {
        return Err(CliError::Proof(
            "trust anchors are required: pass --trust-anchors <PATH> or --repo <PATH>".to_owned(),
        ));
    }
    let keys = collect_keys(trust_anchors, repo, ctx)?;
    if keys.is_empty() {
        return Err(CliError::Proof(
            "trust anchors are empty; at least one trusted signer public key is required"
                .to_owned(),
        ));
    }
    let anchors = ProofTrustAnchors::new(keys).map_err(|error| {
        CliError::Proof(format!(
            "trust anchors rejected: {} at {}",
            error.code_str(),
            error.field
        ))
    })?;
    Ok(anchors.with_verifier(Arc::new(KernelProofSignatureVerifier)))
}

/// Loads signer trust anchors for `ord proof verify`.
///
/// When no trust anchors are supplied (or the supplied directories are empty),
/// returns an empty [`ProofTrustAnchors`] with [`KernelProofSignatureVerifier`]
/// attached so `evaluate_verified_with_objects` fails closed with a structured
/// [`pqvcs_wire_proofs::change_proof::ProofVerdict::Refused`].
pub(crate) fn load_verify_trust_anchors(
    trust_anchors: &[PathBuf],
    repo: Option<&Path>,
    ctx: &RunContext,
) -> Result<ProofTrustAnchors, CliError> {
    let keys = collect_keys(trust_anchors, repo, ctx)?;
    let anchors = if keys.is_empty() {
        ProofTrustAnchors::empty()
    } else {
        ProofTrustAnchors::new(keys).map_err(|error| {
            CliError::Proof(format!(
                "trust anchors rejected: {} at {}",
                error.code_str(),
                error.field
            ))
        })?
    };
    Ok(anchors.with_verifier(Arc::new(KernelProofSignatureVerifier)))
}
