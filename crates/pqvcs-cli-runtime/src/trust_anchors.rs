//! Shared bounded, symlink-safe signer trust-anchor loader for proof and PR commands.
//!
//! Supports:
//! - Explicit binary `pqvcs/publickey/v1` files and directories of public key files.
//! - Explicit plain-text `format = 1` [`TrustManifest`] files (loading only `active`
//!   entries with valid public keys and excluding `revoked` entries).
//! - Repository `.ord/signers/` directories filtered against the merged [`TrustStore`]
//!   (excluding keys that are revoked or explicitly untrusted).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::PublicKey;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_kernel::regular_file::{self, BoundedFile};

use crate::error::CliError;
use crate::run_context::RunContext;
use crate::trust::{
    global_store_path, ScopeStore, TrustStore, MAX_TRUST_STORE_LEN, TRUST_STORE_FILE,
};
use crate::trust_manifest::{
    decode_and_check_key_id, looks_like_manifest, resolve_no_symlink_relative, ManifestPublicKey,
    ManifestStatus, RelativePathError, TrustManifest, MAX_MANIFEST_LEN,
    MAX_MANIFEST_PUBLIC_KEY_LEN,
};

/// Maximum size of a single binary `pqvcs/publickey/v1` trust-anchor file (64 KiB).
pub const MAX_TRUST_ANCHOR_FILE_BYTES: u64 = 65_536;

/// Typed failure returned while loading signer trust anchors.
#[derive(Debug)]
pub enum TrustAnchorLoadError {
    /// Underlying filesystem I/O failure (kept distinct for exit-code mapping).
    Io(CliError),
    /// A trust-anchor, manifest, or trust-store file exceeded its byte limit.
    TooLarge {
        /// Structured field name for verifier refusals.
        field: &'static str,
        /// Resource label for refusal details.
        resource: &'static str,
        /// Maximum permitted byte count.
        limit: u64,
        /// Human-readable error detail.
        detail: String,
    },
    /// A trust-anchor path, manifest path, or `.ord` trust directory is a symlink.
    Symlink {
        /// Structured field name for verifier refusals.
        field: &'static str,
        /// Human-readable error detail.
        detail: String,
    },
    /// A trust-anchor path or entry is not a regular file (or file/directory).
    NotRegular {
        /// Structured field name for verifier refusals.
        field: &'static str,
        /// Human-readable error detail.
        detail: String,
    },
    /// A repository `.ord` or `.ord/signers` path is not a directory.
    NotDirectory {
        /// Structured field name for verifier refusals.
        field: &'static str,
        /// Human-readable error detail.
        detail: String,
    },
    /// A trust-anchor file, manifest, or trust store is malformed or contains forbidden material.
    Malformed {
        /// Structured field name for verifier refusals.
        field: &'static str,
        /// Human-readable error detail.
        detail: String,
    },
}

impl TrustAnchorLoadError {
    /// Returns the human-readable detail message for this load error.
    pub fn detail(&self) -> String {
        match self {
            Self::Io(err) => err.to_string(),
            Self::TooLarge { detail, .. }
            | Self::Symlink { detail, .. }
            | Self::NotRegular { detail, .. }
            | Self::NotDirectory { detail, .. }
            | Self::Malformed { detail, .. } => detail.clone(),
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

/// Loads binary `pqvcs/publickey/v1` files or plain-text `format = 1` manifests from `path`
/// (either a single regular file or a directory of regular files), rejecting symlinks.
pub fn load_trust_anchor_path(
    path: &Path,
    keys: &mut Vec<PublicKey>,
) -> Result<(), TrustAnchorLoadError> {
    load_trust_anchor_path_inner(path, keys, EXPLICIT_ANCHOR_FIELDS, true, None)
}

/// Loads active repository signers from `<repo_root>/.ord/signers/`, filtering out any signer
/// marked revoked or explicitly untrusted in the merged user-global + repo-local [`TrustStore`].
pub fn load_repo_signers(
    repo_root: &Path,
    keys: &mut Vec<PublicKey>,
) -> Result<(), TrustAnchorLoadError> {
    let ord_dir = repo_root.join(".ord");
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

    let trust_store = load_repo_merged_trust_store(&ord_dir)?;
    load_trust_anchor_path_inner(
        &signers_dir,
        keys,
        REPO_SIGNER_FIELDS,
        false,
        Some(&trust_store),
    )
}

/// Collects trusted signer public keys from explicit `--trust-anchors` paths and an optional
/// `--repo` path using `ctx` for external path resolution.
pub fn collect_trust_anchor_keys(
    trust_anchors: &[PathBuf],
    repo: Option<&Path>,
    ctx: &RunContext,
) -> Result<Vec<PublicKey>, TrustAnchorLoadError> {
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

fn load_repo_merged_trust_store(ord_dir: &Path) -> Result<TrustStore, TrustAnchorLoadError> {
    let local_path = ord_dir.join(TRUST_STORE_FILE);
    let local = load_scope_store_fail_closed(&local_path, "repository.trustStore")?;
    let global = match crate::keys::device_key_store() {
        Ok(store) => load_scope_store_fail_closed(&global_store_path(&store), "trustStore.global")?,
        Err(_) => ScopeStore::default(),
    };
    Ok(TrustStore::merge(&global, &local))
}

fn load_scope_store_fail_closed(
    path: &Path,
    field: &'static str,
) -> Result<ScopeStore, TrustAnchorLoadError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(TrustAnchorLoadError::Symlink {
                field,
                detail: format!("trust store path {} must not be a symlink", path.display()),
            });
        }
        Ok(meta) if !meta.is_file() => {
            return Err(TrustAnchorLoadError::NotRegular {
                field,
                detail: format!("trust store path {} is not a regular file", path.display()),
            });
        }
        Ok(_) => {}
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(ScopeStore::default());
        }
        Err(source) => {
            return Err(TrustAnchorLoadError::Io(CliError::Io {
                path: path.to_path_buf(),
                source,
            }));
        }
    }
    let bytes = match regular_file::read_bounded(path, MAX_TRUST_STORE_LEN) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(ScopeStore::default()),
        Ok(BoundedFile::NotRegular) => {
            return Err(TrustAnchorLoadError::NotRegular {
                field,
                detail: format!("trust store path {} is not a regular file", path.display()),
            });
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(TrustAnchorLoadError::TooLarge {
                field,
                resource: "trust store bytes",
                limit: MAX_TRUST_STORE_LEN,
                detail: format!(
                    "trust store {} exceeds maximum size ({MAX_TRUST_STORE_LEN} bytes)",
                    path.display()
                ),
            });
        }
        Err(source) => {
            return Err(TrustAnchorLoadError::Io(CliError::Io {
                path: path.to_path_buf(),
                source,
            }));
        }
    };
    ScopeStore::parse(&bytes, path).map_err(|err| TrustAnchorLoadError::Malformed {
        field,
        detail: err.to_string(),
    })
}

fn load_trust_anchor_path_inner(
    path: &Path,
    keys: &mut Vec<PublicKey>,
    fields: AnchorFieldNames,
    allow_manifest: bool,
    filter: Option<&TrustStore>,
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
        load_trust_anchor_file(path, keys, fields, allow_manifest, filter)?;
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
            load_trust_anchor_file(&entry, keys, fields, allow_manifest, filter)?;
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

fn load_trust_anchor_file(
    path: &Path,
    keys: &mut Vec<PublicKey>,
    fields: AnchorFieldNames,
    allow_manifest: bool,
    filter: Option<&TrustStore>,
) -> Result<(), TrustAnchorLoadError> {
    if !allow_manifest {
        let bytes = read_regular_bounded(
            path,
            MAX_TRUST_ANCHOR_FILE_BYTES,
            fields.bytes,
            "trust-anchor file bytes",
            "trust anchor file exceeds the input byte limit",
            "trust anchor file is not a regular file",
        )?;
        let pk_file =
            PublicKeyFile::decode(&bytes).map_err(|error| TrustAnchorLoadError::Malformed {
                field: fields.public_key,
                detail: format!("invalid trust anchor file {}: {error}", path.display()),
            })?;
        if filter.is_some_and(|store| store.is_excluded_signer(&pk_file.key.key_id())) {
            return Ok(());
        }
        keys.push(pk_file.key);
        return Ok(());
    }

    // Explicit `--trust-anchors` file: read up to MAX_TRUST_ANCHOR_FILE_BYTES first so
    // non-manifest oversized files preserve the 64 KiB limit, while plain-text `format = 1`
    // team manifests may grow up to MAX_MANIFEST_LEN (4 MiB).
    let mut file = match regular_file::open_read_only(path) {
        Ok(file) => file,
        Err(source) => {
            return Err(TrustAnchorLoadError::Io(CliError::Io {
                path: path.to_path_buf(),
                source,
            }));
        }
    };
    let meta = file.metadata().map_err(|source| {
        TrustAnchorLoadError::Io(CliError::Io {
            path: path.to_path_buf(),
            source,
        })
    })?;
    if !meta.is_file() {
        return Err(TrustAnchorLoadError::Io(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                "trust anchor file is not a regular file",
            ),
        }));
    }

    let initial_limit = MAX_TRUST_ANCHOR_FILE_BYTES.saturating_add(1);
    let mut buf = Vec::new();
    regular_file::append_bounded_from_file(&mut file, &mut buf, Some(meta.len()), initial_limit)
        .map_err(|source| {
            TrustAnchorLoadError::Io(CliError::Io {
                path: path.to_path_buf(),
                source,
            })
        })?;

    let is_oversized_for_binary =
        u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_TRUST_ANCHOR_FILE_BYTES;
    if looks_like_manifest(&buf) {
        if is_oversized_for_binary {
            let already_read = u64::try_from(buf.len()).unwrap_or(u64::MAX);
            let remaining = MAX_MANIFEST_LEN
                .saturating_add(1)
                .saturating_sub(already_read);
            let remaining_hint = meta.len().saturating_sub(already_read);
            regular_file::append_bounded_from_file(
                &mut file,
                &mut buf,
                Some(remaining_hint),
                remaining,
            )
            .map_err(|source| {
                TrustAnchorLoadError::Io(CliError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            })?;
            if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_LEN {
                return Err(TrustAnchorLoadError::TooLarge {
                    field: fields.bytes,
                    resource: "trust-manifest bytes",
                    limit: MAX_MANIFEST_LEN,
                    detail: "trust manifest exceeds the input byte limit".to_owned(),
                });
            }
        }
        return load_manifest_keys(path, &buf, keys, fields);
    }

    if is_oversized_for_binary {
        return Err(TrustAnchorLoadError::TooLarge {
            field: fields.bytes,
            resource: "trust-anchor file bytes",
            limit: MAX_TRUST_ANCHOR_FILE_BYTES,
            detail: "trust anchor file exceeds the input byte limit".to_owned(),
        });
    }

    let pk_file = PublicKeyFile::decode(&buf).map_err(|error| TrustAnchorLoadError::Malformed {
        field: fields.public_key,
        detail: format!("invalid trust anchor file {}: {error}", path.display()),
    })?;
    keys.push(pk_file.key);
    Ok(())
}

fn load_manifest_keys(
    path: &Path,
    bytes: &[u8],
    keys: &mut Vec<PublicKey>,
    fields: AnchorFieldNames,
) -> Result<(), TrustAnchorLoadError> {
    let manifest =
        TrustManifest::parse(bytes, path).map_err(|err| TrustAnchorLoadError::Malformed {
            field: fields.public_key,
            detail: err.to_string(),
        })?;
    let manifest_dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    for entry in manifest.entries().values() {
        if entry.status == ManifestStatus::Revoked {
            continue;
        }
        let Some(pk_source) = &entry.public_key else {
            continue;
        };
        let pk_bytes = match pk_source {
            ManifestPublicKey::Inline(raw) => raw.clone(),
            ManifestPublicKey::Path(rel) => {
                let full_path =
                    resolve_no_symlink_relative(manifest_dir, rel).map_err(|err| match err {
                        RelativePathError::Symlink(sym) => TrustAnchorLoadError::Symlink {
                            field: fields.path,
                            detail: format!(
                                "manifest public key path {} must not be a symlink",
                                sym.display()
                            ),
                        },
                        RelativePathError::Io(io_path, source) => {
                            TrustAnchorLoadError::Io(CliError::Io {
                                path: io_path,
                                source,
                            })
                        }
                    })?;
                read_regular_bounded(
                    &full_path,
                    MAX_MANIFEST_PUBLIC_KEY_LEN,
                    fields.bytes,
                    "trust-anchor file bytes",
                    "manifest public key file exceeds the input byte limit",
                    "manifest public key file is not a regular file",
                )?
            }
        };
        let key = decode_and_check_key_id(&pk_bytes, entry.key_id).map_err(|err| {
            TrustAnchorLoadError::Malformed {
                field: fields.public_key,
                detail: err.to_string(),
            }
        })?;
        keys.push(key);
    }
    Ok(())
}

fn read_regular_bounded(
    path: &Path,
    limit: u64,
    bytes_field: &'static str,
    resource: &'static str,
    too_large_detail: &str,
    not_regular_detail: &str,
) -> Result<Vec<u8>, TrustAnchorLoadError> {
    match regular_file::read_bounded(path, limit) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes),
        Ok(BoundedFile::NotFound) => Err(TrustAnchorLoadError::Io(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::from(io::ErrorKind::NotFound),
        })),
        Ok(BoundedFile::NotRegular) => Err(TrustAnchorLoadError::Io(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, not_regular_detail),
        })),
        Ok(BoundedFile::TooLarge) => Err(TrustAnchorLoadError::TooLarge {
            field: bytes_field,
            resource,
            limit,
            detail: too_large_detail.to_owned(),
        }),
        Err(source) => Err(TrustAnchorLoadError::Io(CliError::Io {
            path: path.to_path_buf(),
            source,
        })),
    }
}
