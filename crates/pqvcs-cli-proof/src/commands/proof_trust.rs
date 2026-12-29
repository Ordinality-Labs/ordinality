//! Shared bounded signer trust-anchor loading and signature verifier for
//! `ord proof protect` and `ord proof verify`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{PccRefusal, ProofTrustAnchors, TrustedProofKey};

use super::RunContext;
use crate::error::CliError;

pub(crate) const MAX_TRUST_ANCHOR_FILE_BYTES: u64 = 65_536;

/// Typed failure returned while loading signer trust anchors for `ord proof verify`.
#[derive(Debug)]
pub(crate) enum TrustAnchorLoadError {
    /// Underlying filesystem I/O failure (must remain exit 74 in `ord proof verify`).
    Io(CliError),
    /// A trust-anchor file exceeded [`MAX_TRUST_ANCHOR_FILE_BYTES`].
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
    /// A trust-anchor file could not be decoded as a canonical [`PublicKeyFile`].
    Malformed { field: &'static str, detail: String },
    /// A decoded key or key set was rejected by [`TrustedProofKey::new`] or [`ProofTrustAnchors::new`].
    Refusal { refusal: PccRefusal, detail: String },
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

#[derive(Debug, Clone, Copy)]
struct AnchorFieldNames {
    path: &'static str,
    bytes: &'static str,
    public_key: &'static str,
}

const EXPLICIT_ANCHOR_FIELDS: AnchorFieldNames = AnchorFieldNames {
    path: "trustAnchors.path",
    bytes: "trustAnchors.bytes",
    public_key: "trustAnchors.publicKey",
};

const REPO_SIGNER_FIELDS: AnchorFieldNames = AnchorFieldNames {
    path: "repository.signers",
    bytes: "repository.signers.bytes",
    public_key: "repository.signers.publicKey",
};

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

fn load_trust_anchor_file_typed(
    path: &Path,
    fields: AnchorFieldNames,
) -> Result<TrustedProofKey, TrustAnchorLoadError> {
    let bytes = match regular_file::read_bounded(path, MAX_TRUST_ANCHOR_FILE_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => {
            return Err(TrustAnchorLoadError::Io(CliError::Io {
                path: path.to_path_buf(),
                source: io::Error::from(io::ErrorKind::NotFound),
            }));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(TrustAnchorLoadError::Io(CliError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "trust anchor file is not a regular file",
                ),
            }));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(TrustAnchorLoadError::TooLarge {
                field: fields.bytes,
                resource: "trust-anchor file bytes",
                limit: MAX_TRUST_ANCHOR_FILE_BYTES,
                detail: "trust anchor file exceeds the input byte limit".to_owned(),
            });
        }
        Err(source) => {
            return Err(TrustAnchorLoadError::Io(CliError::Io {
                path: path.to_path_buf(),
                source,
            }));
        }
    };
    let pk_file =
        PublicKeyFile::decode(&bytes).map_err(|error| TrustAnchorLoadError::Malformed {
            field: fields.public_key,
            detail: format!("invalid trust anchor file {}: {error}", path.display()),
        })?;
    let alg = pk_file.key.alg().id().to_vec();
    let pk = pk_file.key.encode();
    TrustedProofKey::new(alg, pk).map_err(|refusal| TrustAnchorLoadError::Refusal {
        detail: format!(
            "invalid trust anchor key in {}: {} at {}",
            path.display(),
            refusal.code_str(),
            refusal.field
        ),
        refusal,
    })
}

fn load_trust_anchor_path_typed(
    path: &Path,
    keys: &mut Vec<TrustedProofKey>,
    fields: AnchorFieldNames,
) -> Result<(), TrustAnchorLoadError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| {
        TrustAnchorLoadError::Io(CliError::Io {
            path: path.to_path_buf(),
            source,
        })
    })?;
    if metadata.file_type().is_symlink() {
        return Err(TrustAnchorLoadError::Symlink {
            field: fields.path,
            detail: format!("trust anchor path {} must not be a symlink", path.display()),
        });
    }
    if metadata.is_file() {
        keys.push(load_trust_anchor_file_typed(path, fields)?);
        return Ok(());
    }
    if metadata.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(path)
            .map_err(|source| {
                TrustAnchorLoadError::Io(CliError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            })?
            .map(|entry| {
                entry.map(|e| e.path()).map_err(|source| {
                    TrustAnchorLoadError::Io(CliError::Io {
                        path: path.to_path_buf(),
                        source,
                    })
                })
            })
            .collect::<Result<_, _>>()?;
        entries.sort();
        for entry in entries {
            let entry_meta = fs::symlink_metadata(&entry).map_err(|source| {
                TrustAnchorLoadError::Io(CliError::Io {
                    path: entry.clone(),
                    source,
                })
            })?;
            if entry_meta.file_type().is_symlink() {
                return Err(TrustAnchorLoadError::Symlink {
                    field: fields.path,
                    detail: format!(
                        "trust anchor entry {} must not be a symlink",
                        entry.display()
                    ),
                });
            }
            if !entry_meta.is_file() {
                return Err(TrustAnchorLoadError::NotRegular {
                    field: fields.path,
                    detail: format!(
                        "trust anchor entry {} is not a regular file",
                        entry.display()
                    ),
                });
            }
            keys.push(load_trust_anchor_file_typed(&entry, fields)?);
        }
        return Ok(());
    }
    Err(TrustAnchorLoadError::NotRegular {
        field: fields.path,
        detail: format!(
            "trust anchor path {} is neither a regular file nor a directory",
            path.display()
        ),
    })
}

#[cfg(all(test, unix))]
pub(crate) fn load_trust_anchor_path(
    path: &Path,
    keys: &mut Vec<TrustedProofKey>,
) -> Result<(), CliError> {
    load_trust_anchor_path_typed(path, keys, EXPLICIT_ANCHOR_FIELDS)
        .map_err(TrustAnchorLoadError::into_cli_error)
}

fn load_repo_signers_typed(
    repo: &Path,
    keys: &mut Vec<TrustedProofKey>,
) -> Result<(), TrustAnchorLoadError> {
    let ord_dir = repo.join(".ord");
    let ord_meta = fs::symlink_metadata(&ord_dir).map_err(|source| {
        TrustAnchorLoadError::Io(CliError::Io {
            path: ord_dir.clone(),
            source,
        })
    })?;
    if ord_meta.file_type().is_symlink() {
        return Err(TrustAnchorLoadError::Symlink {
            field: "repository.metadata",
            detail: format!(
                "repository metadata directory {} must not be a symlink",
                ord_dir.display()
            ),
        });
    }
    if !ord_meta.is_dir() {
        return Err(TrustAnchorLoadError::NotDirectory {
            field: "repository.metadata",
            detail: format!(
                "repository metadata directory {} is not a directory",
                ord_dir.display()
            ),
        });
    }
    let signers_dir = ord_dir.join("signers");
    let meta = fs::symlink_metadata(&signers_dir).map_err(|source| {
        TrustAnchorLoadError::Io(CliError::Io {
            path: signers_dir.clone(),
            source,
        })
    })?;
    if meta.file_type().is_symlink() {
        return Err(TrustAnchorLoadError::Symlink {
            field: "repository.signers",
            detail: format!(
                "repository trust store {} must not be a symlink",
                signers_dir.display()
            ),
        });
    }
    if !meta.is_dir() {
        return Err(TrustAnchorLoadError::NotDirectory {
            field: "repository.signers",
            detail: format!(
                "repository trust store {} is not a directory",
                signers_dir.display()
            ),
        });
    }
    load_trust_anchor_path_typed(&signers_dir, keys, REPO_SIGNER_FIELDS)
}

fn collect_keys_typed(
    trust_anchors: &[PathBuf],
    repo: Option<&Path>,
    ctx: &RunContext,
) -> Result<Vec<TrustedProofKey>, TrustAnchorLoadError> {
    let mut keys = Vec::new();
    for anchor_path in trust_anchors {
        let resolved = ctx.resolve_external(anchor_path);
        load_trust_anchor_path_typed(&resolved, &mut keys, EXPLICIT_ANCHOR_FIELDS)?;
    }
    if let Some(repo) = repo {
        let resolved_repo = ctx.resolve_external(repo);
        load_repo_signers_typed(&resolved_repo, &mut keys)?;
    }
    Ok(keys)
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
